//! Edge-triggered health tick: records state changes only; never restarts or stops anything.

use super::{clean_text, EventKind, EventSink, UsageEvent, MAX_NOTE_CHARS};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SUMMARY_EVERY: Duration = Duration::from_secs(600);

#[async_trait::async_trait]
pub trait HealthProbe: Send + Sync {
    /// (ext id, Some(reason) if its child exited/failed to start)
    async fn ext_children(&self) -> Vec<(String, Option<String>)>;
    async fn runtime_ok(&self) -> Result<(), String>;
    /// (free_bytes, total_bytes) of state_dir
    fn host_disk(&self) -> Option<(u64, u64)>;
    /// (sandbox key, oom_kill counter, pids max counter); empty when cgroup paths are unknown
    async fn cgroup_counters(&self) -> Vec<(String, u64, u64)>;
}

pub struct HealthCfg {
    pub interval: Duration,
    pub runtime_timeout: Duration,
    pub disk_low_pct: u8,
    pub disk_low_bytes: u64,
}

impl HealthCfg {
    /// CTNODE_HEALTH_SECS 5..300, default 30; timeout 5s; 10%; 1 GiB
    pub fn from_env() -> HealthCfg {
        Self::with_secs(std::env::var("CTNODE_HEALTH_SECS").ok().as_deref())
    }

    fn with_secs(raw: Option<&str>) -> HealthCfg {
        let secs = match raw.map(|r| r.trim().parse::<u64>()) {
            None => 30,
            Some(Ok(n)) => {
                if !(5..=300).contains(&n) {
                    tracing::warn!("CTNODE_HEALTH_SECS={n} outside 5..300, clamped");
                }
                n.clamp(5, 300)
            }
            Some(Err(_)) => {
                tracing::warn!("CTNODE_HEALTH_SECS is not a number, using 30");
                30
            }
        };
        HealthCfg {
            interval: Duration::from_secs(secs),
            runtime_timeout: Duration::from_secs(5),
            disk_low_pct: 10,
            disk_low_bytes: 1 << 30,
        }
    }
}

pub struct CoreProbe {
    core: Arc<crate::core::NodeCore>,
}

impl CoreProbe {
    pub fn new(core: Arc<crate::core::NodeCore>) -> Self {
        CoreProbe { core }
    }
}

#[async_trait::async_trait]
impl HealthProbe for CoreProbe {
    async fn ext_children(&self) -> Vec<(String, Option<String>)> {
        self.core.ext_mgr.probe_children().await
    }
    async fn runtime_ok(&self) -> Result<(), String> {
        // the tick bounds this with `runtime_timeout`
        let rt = self.core.active_runtime();
        rt.list().await.map(drop).map_err(|e| e.to_string())
    }
    fn host_disk(&self) -> Option<(u64, u64)> {
        statvfs_free_total(&self.core.cfg.state_dir)
    }
    async fn cgroup_counters(&self) -> Vec<(String, u64, u64)> {
        // shortcut: `Runtime` exposes no host cgroup path per sandbox (podman/runsc hide it; crun-direct only
        // reaches it through a private pid that is gone after an OOM), so oom_kill/pids_max stay silent until
        // the runtime contract can return the path.
        Vec::new()
    }
}

fn statvfs_free_total(dir: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: zeroed statvfs is a valid out-parameter; `c` is a NUL-terminated path
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let bytes = |blocks: u64| blocks.saturating_mul(s.f_frsize as u64);
    Some((bytes(s.f_bavail as u64), bytes(s.f_blocks as u64)))
}

/// Last seen state, so only changes are recorded.
struct Watch {
    bad_exts: HashSet<String>,
    runtime_down: bool,
    disk_low: bool,
    counters: HashMap<String, (u64, u64)>,
    since: Instant,
    ticks: u64,
    events: u64,
}

impl Watch {
    fn new(now: Instant) -> Self {
        Watch {
            bad_exts: HashSet::new(),
            runtime_down: false,
            disk_low: false,
            counters: HashMap::new(),
            since: now,
            ticks: 0,
            events: 0,
        }
    }

    async fn tick(&mut self, probe: &dyn HealthProbe, sink: &dyn EventSink, cfg: &HealthCfg, now: Instant) {
        let mut out = Vec::new();

        let mut bad = HashSet::new();
        for (id, reason) in probe.ext_children().await {
            match reason {
                Some(reason) => {
                    if !self.bad_exts.contains(&id) {
                        let reason = clean_text(&reason, MAX_NOTE_CHARS);
                        out.push(
                            UsageEvent::new(EventKind::ExtUnhealthy)
                                .ok(false)
                                .data(json!({"id": id, "reason": reason})),
                        );
                    }
                    bad.insert(id);
                }
                None if self.bad_exts.contains(&id) => out.push(
                    UsageEvent::new(EventKind::ExtRecovered)
                        .ok(true)
                        .data(json!({"id": id})),
                ),
                None => {}
            }
        }
        // ids no longer listed (disabled) are dropped without a recovery
        self.bad_exts = bad;

        let runtime = match tokio::time::timeout(cfg.runtime_timeout, probe.runtime_ok()).await {
            Ok(r) => r,
            Err(_) => Err("timeout".into()),
        };
        match runtime {
            Err(reason) if !self.runtime_down => {
                let reason = clean_text(&reason, MAX_NOTE_CHARS);
                out.push(
                    UsageEvent::new(EventKind::RuntimeUnresponsive)
                        .ok(false)
                        .data(json!({"reason": reason})),
                );
                self.runtime_down = true;
            }
            Ok(()) if self.runtime_down => {
                out.push(UsageEvent::new(EventKind::RuntimeRecovered).ok(true));
                self.runtime_down = false;
            }
            _ => {}
        }

        // an unreadable disk keeps the previous state
        if let Some((free, total)) = probe.host_disk() {
            let low = free < cfg.disk_low_bytes
                || u128::from(free) * 100 < u128::from(total) * u128::from(cfg.disk_low_pct);
            if low && !self.disk_low {
                out.push(
                    UsageEvent::new(EventKind::HostDiskLow)
                        .ok(false)
                        .data(json!({"free": free, "total": total})),
                );
            }
            self.disk_low = low;
        }

        let mut counters = HashMap::new();
        for (sb, oom, pids) in probe.cgroup_counters().await {
            // the first reading is the baseline; a lower value means a new cgroup
            if let Some(&(old_oom, old_pids)) = self.counters.get(&sb) {
                for (kind, old, new) in [
                    (EventKind::OomKill, old_oom, oom),
                    (EventKind::PidsMax, old_pids, pids),
                ] {
                    if new > old {
                        out.push(
                            UsageEvent::new(kind)
                                .sb(sb.as_str())
                                .ok(false)
                                .data(json!({"count": new - old})),
                        );
                    }
                }
            }
            counters.insert(sb, (oom, pids));
        }
        self.counters = counters;

        self.ticks += 1;
        self.events += out.len() as u64;
        for ev in out {
            sink.emit(ev);
        }
        if now.saturating_duration_since(self.since) >= SUMMARY_EVERY {
            sink.emit(UsageEvent::new(EventKind::HealthTick).data(json!({
                "ticks": self.ticks,
                "events": self.events,
                "bad_exts": self.bad_exts.len(),
                "runtime_ok": !self.runtime_down,
                "disk_low": self.disk_low,
            })));
            self.since = now;
            self.ticks = 0;
            self.events = 0;
        }
    }
}

pub fn spawn(
    probe: Arc<dyn HealthProbe>,
    sink: Arc<dyn EventSink>,
    cfg: HealthCfg,
    stop: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(cfg.interval);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut watch = Watch::new(Instant::now());
        let run = async {
            loop {
                every.tick().await;
                watch.tick(&*probe, &*sink, &cfg, Instant::now()).await;
            }
        };
        // cancelling also interrupts a tick stuck in a probe
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = run => {}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::super::VecSink;
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeProbe {
        exts: Mutex<Vec<(String, Option<String>)>>,
        rt_err: Mutex<Option<String>>,
        rt_hang: bool,
        disk: Mutex<Option<(u64, u64)>>,
        cg: Mutex<Vec<(String, u64, u64)>>,
    }

    #[async_trait::async_trait]
    impl HealthProbe for FakeProbe {
        async fn ext_children(&self) -> Vec<(String, Option<String>)> {
            self.exts.lock().unwrap().clone()
        }
        async fn runtime_ok(&self) -> Result<(), String> {
            if self.rt_hang {
                std::future::pending::<()>().await;
            }
            match self.rt_err.lock().unwrap().clone() {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        fn host_disk(&self) -> Option<(u64, u64)> {
            *self.disk.lock().unwrap()
        }
        async fn cgroup_counters(&self) -> Vec<(String, u64, u64)> {
            self.cg.lock().unwrap().clone()
        }
    }

    fn cfg() -> HealthCfg {
        HealthCfg {
            interval: Duration::from_millis(20),
            runtime_timeout: Duration::from_millis(30),
            disk_low_pct: 10,
            disk_low_bytes: 100,
        }
    }

    fn drain(sink: &VecSink) -> Vec<UsageEvent> {
        std::mem::take(&mut *sink.0.lock().unwrap())
    }

    fn kinds(sink: &VecSink) -> Vec<EventKind> {
        drain(sink).iter().map(|e| e.kind).collect()
    }

    async fn run(w: &mut Watch, p: &FakeProbe, s: &VecSink, n: usize) {
        for _ in 0..n {
            let now = w.since;
            w.tick(p, s, &cfg(), now).await;
        }
    }

    #[tokio::test]
    async fn ext_edges() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let mut w = Watch::new(Instant::now());
        let set = |r: Option<&str>| {
            *p.exts.lock().unwrap() = vec![("demo".into(), r.map(String::from))]
        };
        set(None);
        run(&mut w, &p, &s, 2).await;
        assert!(kinds(&s).is_empty());
        set(Some("exited:\n1"));
        run(&mut w, &p, &s, 3).await;
        let got = drain(&s);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].kind, got[0].ok), (EventKind::ExtUnhealthy, Some(false)));
        assert_eq!(got[0].data, json!({"id": "demo", "reason": "exited:1"}));
        set(None);
        run(&mut w, &p, &s, 3).await;
        assert_eq!(kinds(&s), [EventKind::ExtRecovered]);
        // disabled while bad is not a recovery; bad again afterwards is reported again
        set(Some("x"));
        run(&mut w, &p, &s, 1).await;
        p.exts.lock().unwrap().clear();
        run(&mut w, &p, &s, 1).await;
        set(Some("x"));
        run(&mut w, &p, &s, 1).await;
        assert_eq!(kinds(&s), [EventKind::ExtUnhealthy, EventKind::ExtUnhealthy]);
    }

    #[tokio::test]
    async fn runtime_edges() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let mut w = Watch::new(Instant::now());
        *p.rt_err.lock().unwrap() = Some("boom".into());
        run(&mut w, &p, &s, 3).await;
        assert_eq!(kinds(&s), [EventKind::RuntimeUnresponsive]);
        *p.rt_err.lock().unwrap() = None;
        run(&mut w, &p, &s, 3).await;
        assert_eq!(kinds(&s), [EventKind::RuntimeRecovered]);
    }

    #[tokio::test]
    async fn disk_low_by_percent_or_bytes() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let mut w = Watch::new(Instant::now());
        // (free, total, events): 5% free; healthy again; above 10% but under the byte floor
        for (free, total, want) in [(500, 10_000, 1), (5_000, 10_000, 0), (99, 200, 1)] {
            *p.disk.lock().unwrap() = Some((free, total));
            run(&mut w, &p, &s, 3).await;
            assert_eq!(kinds(&s), vec![EventKind::HostDiskLow; want], "free={free}");
        }
    }

    #[tokio::test]
    async fn cgroup_counter_increases() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let mut w = Watch::new(Instant::now());
        let set = |o, m| *p.cg.lock().unwrap() = vec![("l-a".into(), o, m)];
        set(2, 0);
        run(&mut w, &p, &s, 2).await;
        assert!(kinds(&s).is_empty(), "first reading is only a baseline");
        set(3, 4);
        run(&mut w, &p, &s, 2).await;
        let got = drain(&s);
        assert_eq!(
            got.iter().map(|e| (e.kind, e.sb.as_deref())).collect::<Vec<_>>(),
            [(EventKind::OomKill, Some("l-a")), (EventKind::PidsMax, Some("l-a"))]
        );
        // counter reset (new container) rebaselines, then counts again
        set(0, 0);
        run(&mut w, &p, &s, 1).await;
        set(1, 0);
        run(&mut w, &p, &s, 1).await;
        assert_eq!(kinds(&s), [EventKind::OomKill]);
    }

    #[tokio::test]
    async fn summary_every_ten_minutes() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        *p.rt_err.lock().unwrap() = Some("boom".into());
        for secs in [0, 300, 599] {
            w.tick(&p, &s, &cfg(), t0 + Duration::from_secs(secs)).await;
        }
        assert_eq!(kinds(&s), [EventKind::RuntimeUnresponsive]);
        for secs in [600, 900] {
            w.tick(&p, &s, &cfg(), t0 + Duration::from_secs(secs)).await;
        }
        let got = drain(&s);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, EventKind::HealthTick);
        assert_eq!(
            got[0].data,
            json!({"ticks": 4, "events": 1, "bad_exts": 0, "runtime_ok": false, "disk_low": false})
        );
    }

    #[tokio::test]
    async fn spawned_tick_detects_hang_and_stops() {
        let p = Arc::new(FakeProbe {
            rt_hang: true,
            ..Default::default()
        });
        let s = Arc::new(VecSink::default());
        let stop = tokio_util::sync::CancellationToken::new();
        let h = spawn(p.clone(), s.clone(), cfg(), stop.clone());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(kinds(&s), [EventKind::RuntimeUnresponsive]);
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(1), h).await.expect("stops").unwrap();

        // stop also interrupts a tick stuck on a hung runtime
        let slow = HealthCfg {
            runtime_timeout: Duration::from_secs(60),
            ..cfg()
        };
        let stop = tokio_util::sync::CancellationToken::new();
        let h = spawn(p, s, slow, stop.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(1), h).await.expect("stops").unwrap();
    }

    #[test]
    fn interval_is_clamped() {
        for (raw, secs) in [
            (None, 30),
            (Some("60"), 60),
            (Some("1"), 5),
            (Some("9999"), 300),
            (Some("abc"), 30),
        ] {
            assert_eq!(HealthCfg::with_secs(raw).interval.as_secs(), secs, "{raw:?}");
        }
    }

    #[test]
    fn statvfs_reads_a_real_dir() {
        let (free, total) = statvfs_free_total(std::path::Path::new("/")).unwrap();
        assert!(total > 0 && free <= total);
        assert!(statvfs_free_total(std::path::Path::new("/nonexistent-ct")).is_none());
    }
}
