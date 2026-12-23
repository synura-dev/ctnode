//! Lock-free observability snapshot hub backed by `tokio::sync::watch`.
//!
//! Background refresher periodically collects metrics into a `TelemetrySnapshot`
//! and publishes it to a `watch::channel`. Readers call `TelemetryHub::snapshot()`
//! to clone the latest `Arc<TelemetrySnapshot>` without acquiring runtime mutexes.

use crate::core::NodeCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct TelemetrySnapshot {
    pub updated_at_secs: u64,
    pub egress: Value,
    pub pkgcache: Option<Value>,
    pub audit_count: usize,
}

pub struct TelemetryHub {
    tx: watch::Sender<Arc<TelemetrySnapshot>>,
    rx: watch::Receiver<Arc<TelemetrySnapshot>>,
}

impl Default for TelemetryHub {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryHub {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(Arc::new(TelemetrySnapshot::default()));
        Self { tx, rx }
    }

    /// Lock-free read of the latest published telemetry snapshot.
    pub fn snapshot(&self) -> Arc<TelemetrySnapshot> {
        self.rx.borrow().clone()
    }

    /// Publish a new snapshot to all readers.
    pub fn publish(&self, snap: TelemetrySnapshot) {
        let _ = self.tx.send(Arc::new(snap));
    }

    /// Collect a fresh snapshot from node subsystems.
    pub(crate) fn collect(core: &NodeCore) -> TelemetrySnapshot {
        let updated_at_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let egress = crate::egress::stats::global_metrics().snapshot();
        let pkgcache = core.pkgcache_handle().map(|pk| {
            let mut v = pk.stats_json();
            v["enabled"] = json!(pk.enabled.load(Ordering::Relaxed));
            v
        });
        let audit_count = crate::front::admin::audit_count();
        TelemetrySnapshot {
            updated_at_secs,
            egress,
            pkgcache,
            audit_count,
        }
    }

    /// Spawn a background task that refreshes `core.telemetry` every `interval`
    /// until `stop` is cancelled.
    pub(crate) fn spawn_refresher(
        core: Arc<NodeCore>,
        interval: Duration,
        stop: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            core.telemetry.publish(Self::collect(&core));
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick since we just published.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = ticker.tick() => {
                        core.telemetry.publish(Self::collect(&core));
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentCfg;
    use crate::core::{Boot, GvState, NetState};
    #[cfg(feature = "runtime-podman")]
    use crate::local::LocalPodman;
    use crate::monitor::LimitStore;

    struct NoopBoot;
    #[async_trait::async_trait]
    impl Boot for NoopBoot {
        async fn net(&self) -> anyhow::Result<NetState> {
            Ok(NetState { pk: None })
        }
        async fn gvisor(&self) -> GvState {
            GvState {
                gv: Arc::new(std::sync::RwLock::new(vec![])),
            }
        }
        fn monitor(&self) {}
        fn xfer(&self) {}
        async fn has_running(&self) -> anyhow::Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn publish_and_snapshot_is_lock_free_and_reflects_latest() {
        let hub = TelemetryHub::new();
        assert_eq!(hub.snapshot().updated_at_secs, 0);
        assert_eq!(hub.snapshot().audit_count, 0);

        let snap1 = TelemetrySnapshot {
            updated_at_secs: 100,
            egress: json!({ "allowed": 3, "blocked": 1 }),
            pkgcache: Some(json!({ "enabled": true, "hits": 5 })),
            audit_count: 2,
        };
        hub.publish(snap1.clone());
        assert_eq!(*hub.snapshot(), snap1);

        let snap2 = TelemetrySnapshot {
            updated_at_secs: 200,
            egress: json!({ "allowed": 10, "blocked": 2 }),
            pkgcache: None,
            audit_count: 7,
        };
        hub.publish(snap2.clone());
        assert_eq!(*hub.snapshot(), snap2);
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn refresher_updates_snapshot_and_stops_cleanly() {
        let td = tempfile::tempdir().unwrap();
        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "http://127.0.0.1:1".parse().unwrap(),
                node_id: "test-node".into(),
                node_token: "test-token".into(),
                server_secret: "test-secret".into(),
            },
            recipe: crate::recipe::NodeRecipe::default(),
            sock: td.path().join("podman.sock"),
            monitor: crate::monitor::MonitorCfg::default(),
            state_dir: td.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::default(),
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(td.path().join("limits.json")));
        let core = NodeCore::assemble(
            cfg,
            lp,
            limits,
            Default::default(),
            Default::default(),
            Arc::new(NoopBoot),
        );

        let stop = CancellationToken::new();
        let handle =
            TelemetryHub::spawn_refresher(core.clone(), Duration::from_millis(20), stop.clone());

        // Wait briefly for initial publish
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = core.telemetry.snapshot();
        assert!(snap.updated_at_secs > 0);
        assert!(snap.egress.get("allowed").is_some());
        assert!(snap.pkgcache.is_none());

        stop.cancel();
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("refresher should stop promptly")
            .unwrap();
    }
}
