//! Frontend contract: modules that drive the shared `NodeCore` (link now; cli/mcp later).
pub mod admin;
pub mod cli;
pub mod link;
#[cfg(feature = "front-mcp")]
pub mod mcp;

use crate::core::NodeCore;
use crate::events::{health, log, EventSink};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

// shortcut: Local is unused until the cli/mcp frontends land (core/front are crate-private now)
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Local,
    Server,
}

impl Owner {
    /// Value of the `ct.owner` label.
    pub fn as_str(self) -> &'static str {
        match self {
            Owner::Local => "local",
            Owner::Server => "server",
        }
    }
    /// Owner from a `ct.owner` label value; missing or unknown = server (containers from before the label).
    pub fn of(label: Option<&str>) -> Owner {
        if label == Some("local") {
            Owner::Local
        } else {
            Owner::Server
        }
    }
}

#[async_trait::async_trait]
pub trait Frontend: Send + Sync {
    fn name(&self) -> &'static str;
    #[allow(dead_code)]
    fn owner(&self) -> Owner;
    /// Runs until `stop` or error. Only touches the node through `core`.
    async fn run(
        self: Box<Self>,
        core: Arc<NodeCore>,
        stop: CancellationToken,
    ) -> anyhow::Result<()>;
}

/// Grace given to frontends to stop after `stop` fires, before they are aborted.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a shutting-down process waits for queued usage events to reach the disk.
const FLUSH_GRACE: Duration = Duration::from_secs(5);

/// Usage event log of `state`. The writer assumes one process per state dir: call only while holding its `StateLock`.
/// `None` = events off (unwritable dir); the node runs anyway.
pub(crate) fn open_log(state: &Path) -> Option<(Arc<dyn EventSink>, log::LogHandle)> {
    log::open_sink_with_shutdown(&state.join("events"), log::LogCfg::from_env())
        .map_err(|e| tracing::warn!("usage events off: {e}"))
        .ok()
}

pub(crate) async fn close_log(handle: log::LogHandle) {
    if let Err(e) = handle.shutdown(FLUSH_GRACE).await {
        tracing::warn!("usage events not flushed: {e}");
    }
}

/// Daemon sink: installed in the core (and process-wide); the handle flushes it at shutdown.
fn open_events(core: &NodeCore) -> Option<log::LogHandle> {
    // shortcut: replaces NodeCore::open_events (core.rs was owned by another change); delete it there with this line
    let _ = NodeCore::open_events;
    let (sink, handle) = open_log(&core.cfg.state_dir)?;
    if core.events.set(sink.clone()).is_err() {
        return None;
    }
    // unit tests share the process-global sink: only the real binary installs it
    #[cfg(not(test))]
    crate::events::set_global(sink.clone());
    for (ext, code) in core.ext_mgr.registry().rejected() {
        sink.emit(
            crate::events::UsageEvent::new(crate::events::EventKind::ExtRejected)
                .data(serde_json::json!({"ext": crate::events::clean_text(ext, 64), "code": code})),
        );
    }
    Some(handle)
}

type Joined = (&'static str, anyhow::Result<()>);

/// One task per frontend; an Err/panic in one is logged and the others keep running.
/// Returns when `stop` fires (Ok) or every frontend has ended (Err if any failed or panicked,
/// so the node exits non-zero and systemd sees it). On stop, frontends get `STOP_GRACE` then are aborted.
pub async fn supervise(
    core: Arc<NodeCore>,
    fronts: Vec<Box<dyn Frontend>>,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    // usage events + health tick live exactly as long as the daemon's frontends
    let log = open_events(&core);
    let health_stop = stop.child_token();
    let health = health::spawn(
        Arc::new(health::CoreProbe::new(core.clone())),
        core.events(),
        health::HealthCfg::from_env(),
        health_stop.clone(),
    );
    let mut set = tokio::task::JoinSet::new();
    for f in fronts {
        let (name, core, stop) = (f.name(), core.clone(), stop.child_token());
        set.spawn(async move { (name, f.run(core, stop).await) });
    }
    let out = drain(set, stop, STOP_GRACE).await;
    health_stop.cancel();
    let _ = health.await; // no emitter may outlive the writer
    if let Some(log) = log {
        close_log(log).await;
    }
    out
}

fn note(r: Result<Joined, tokio::task::JoinError>, failed: &mut Vec<String>) {
    match r {
        Ok((n, Ok(()))) => tracing::info!("frontend {n} ended"),
        Ok((n, Err(e))) => {
            tracing::error!("frontend {n} failed: {e:#}");
            failed.push(n.to_string());
        }
        Err(e) if e.is_cancelled() => tracing::warn!("frontend aborted after stop grace"),
        Err(e) => {
            tracing::error!("frontend panicked: {e}");
            failed.push("panic".to_string());
        }
    }
}

async fn drain(
    mut set: tokio::task::JoinSet<Joined>,
    stop: CancellationToken,
    grace: std::time::Duration,
) -> anyhow::Result<()> {
    let mut failed: Vec<String> = Vec::new();
    loop {
        tokio::select! {
            r = set.join_next() => match r {
                Some(r) => note(r, &mut failed),
                None => break,
            },
            _ = stop.cancelled() => {
                let rest = async { while let Some(r) = set.join_next().await { note(r, &mut failed); } };
                if tokio::time::timeout(grace, rest).await.is_err() {
                    tracing::warn!("frontends did not stop within {grace:?}, aborting");
                    set.abort_all();
                    while let Some(r) = set.join_next().await { note(r, &mut failed); }
                }
                return Ok(());
            }
        }
    }
    if failed.is_empty() || stop.is_cancelled() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("frontend failed: {}", failed.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::task::JoinSet;

    const G: Duration = Duration::from_millis(200);

    struct LastWords;
    #[async_trait::async_trait]
    impl Frontend for LastWords {
        fn name(&self) -> &'static str {
            "last-words"
        }
        fn owner(&self) -> Owner {
            Owner::Local
        }
        async fn run(
            self: Box<Self>,
            core: Arc<NodeCore>,
            _: CancellationToken,
        ) -> anyhow::Result<()> {
            core.events().emit(
                crate::events::UsageEvent::new(crate::events::EventKind::Audit)
                    .actor("t-last-words"),
            );
            Ok(())
        }
    }

    #[tokio::test]
    async fn event_emitted_right_before_shutdown_is_on_disk() {
        let d = tempfile::tempdir().unwrap();
        let cfg = crate::agent::AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.path().join("no.sock"),
            monitor: crate::monitor::MonitorCfg::default(),
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        let core = NodeCore::start(cfg).await.unwrap();
        supervise(core, vec![Box::new(LastWords)], CancellationToken::new())
            .await
            .unwrap();
        // read with no await in between: only an explicit flush can have written it
        let log = std::fs::read_to_string(d.path().join("events/events.jsonl")).unwrap();
        assert!(log.contains("t-last-words"), "{log}");
    }

    #[tokio::test]
    async fn drain_ok_when_all_end_ok() {
        let mut s = JoinSet::new();
        s.spawn(async { ("a", Ok(())) });
        assert!(drain(s, CancellationToken::new(), G).await.is_ok());
    }

    #[tokio::test]
    async fn drain_err_on_failure_but_others_finish() {
        let mut s = JoinSet::new();
        s.spawn(async { ("bad", Err(anyhow::anyhow!("boom"))) });
        s.spawn(async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            ("good", Ok(()))
        });
        let e = drain(s, CancellationToken::new(), G)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("bad") && !e.contains("good"), "{e}");
    }

    #[tokio::test]
    async fn drain_err_on_panic() {
        let mut s: JoinSet<Joined> = JoinSet::new();
        s.spawn(async { panic!("x") });
        assert!(drain(s, CancellationToken::new(), G).await.is_err());
    }

    #[tokio::test]
    async fn panic_in_one_other_keeps_running_until_stop() {
        let stop = CancellationToken::new();
        let ran = Arc::new(AtomicBool::new(false));
        let mut s: JoinSet<Joined> = JoinSet::new();
        s.spawn(async { panic!("x") });
        let (st, r) = (stop.child_token(), ran.clone());
        s.spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            r.store(true, Ordering::SeqCst);
            st.cancelled().await;
            ("b", Ok(()))
        });
        let st2 = stop.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            st2.cancel();
        });
        assert!(drain(s, stop, Duration::from_secs(2)).await.is_ok());
        assert!(ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn err_in_one_then_err_after_other_ends() {
        let mut s: JoinSet<Joined> = JoinSet::new();
        s.spawn(async { ("a", Err(anyhow::anyhow!("boom"))) });
        s.spawn(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            ("b", Ok(()))
        });
        let e = drain(s, CancellationToken::new(), G)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains('a') && !e.contains('b'), "{e}");
    }

    #[tokio::test]
    async fn stop_stops_all_and_ok() {
        let stop = CancellationToken::new();
        let mut s: JoinSet<Joined> = JoinSet::new();
        for n in ["a", "b"] {
            let st = stop.child_token();
            s.spawn(async move {
                st.cancelled().await;
                (n, Ok(()))
            });
        }
        stop.cancel();
        assert!(drain(s, stop, Duration::from_secs(2)).await.is_ok());
    }

    #[tokio::test]
    async fn hung_frontend_aborted_after_grace() {
        let stop = CancellationToken::new();
        let mut s: JoinSet<Joined> = JoinSet::new();
        s.spawn(async {
            std::future::pending::<()>().await;
            ("hung", Ok(()))
        });
        stop.cancel();
        let t = std::time::Instant::now();
        assert!(drain(s, stop, Duration::from_millis(100)).await.is_ok());
        assert!(t.elapsed() < Duration::from_secs(2));
    }
}
