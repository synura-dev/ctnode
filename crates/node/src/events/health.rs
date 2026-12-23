//! Edge-triggered health tick: records state changes only; never restarts or stops anything.

use super::{clean_text, EventKind, EventSink, UsageEvent, MAX_NOTE_CHARS};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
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
        use crate::front::Owner;
        // podman lists are owner-scoped; the other drivers return the same list twice (deduped by key)
        let mut out = counters_of(&*self.core.active_runtime_for(Owner::Server)).await;
        for c in counters_of(&*self.core.active_runtime_for(Owner::Local)).await {
            if !out.iter().any(|o| o.0 == c.0) {
                out.push(c);
            }
        }
        out
    }
}

/// (sandbox key, oom_kill, pids max) for every sandbox whose cgroup the runtime exposes and that is readable.
pub(crate) async fn counters_of(rt: &dyn ctcommon::runtime::Runtime) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for sb in rt.list().await.unwrap_or_default() {
        if let Some((oom, pids)) = rt.cgroup_dir(&sb.id).await.and_then(|d| read_counters(&d)) {
            out.push((sb.key, oom, pids));
        }
    }
    out
}

/// `memory.events:oom_kill` and `pids.events:max`; None if either is unreadable (cgroup gone).
fn read_counters(dir: &Path) -> Option<(u64, u64)> {
    let field = |file: &str, key: &str| -> Option<u64> {
        let body = std::fs::read_to_string(dir.join(file)).ok()?;
        body.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
    };
    Some((field("memory.events", "oom_kill")?, field("pids.events", "max")?))
}

/// `/sys/fs/cgroup` + a runtime-reported cgroup path. The path must be this sandbox's own group
/// (last component names `id`), never a shared parent whose counters belong to others.
pub(crate) fn sandbox_cgroup_dir(reported: &str, id: &str) -> Option<PathBuf> {
    let rel = Path::new(reported.strip_prefix('/')?);
    let own = !id.is_empty() && rel.file_name()?.to_str()?.contains(id);
    let plain = rel.components().all(|c| matches!(c, std::path::Component::Normal(_)));
    (own && plain).then(|| Path::new("/sys/fs/cgroup").join(rel))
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
    /// a full counter reading has been taken
    primed: bool,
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
            primed: false,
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
        // a stuck runtime must not stall the tick; a timed-out reading keeps the previous baselines
        let read = tokio::time::timeout(cfg.runtime_timeout, probe.cgroup_counters()).await;
        let timed_out = read.is_err();
        for (sb, oom, pids) in read.unwrap_or_default() {
            // cgroup counters start at 0: a sandbox first seen after this process's first reading is
            // compared with 0; those already there then are only a baseline (old incidents stay old)
            let old = self.counters.get(&sb).copied().or(self.primed.then_some((0, 0)));
            if let Some((old_oom, old_pids)) = old {
                for (kind, old, new) in [
                    (EventKind::OomKill, old_oom, oom),
                    (EventKind::PidsMax, old_pids, pids),
                ] {
                    // a lower value means a new cgroup, which again started at 0
                    let count = new.checked_sub(old).unwrap_or(new);
                    if count > 0 {
                        out.push(
                            UsageEvent::new(kind)
                                .sb(sb.as_str())
                                .ok(false)
                                .data(json!({"count": count})),
                        );
                    }
                }
            }
            counters.insert(sb, (oom, pids));
        }
        if !timed_out {
            if self.runtime_down {
                // the listing is empty or partial: forget nothing
                self.counters.extend(counters);
            } else {
                self.counters = counters;
                self.primed = true;
            }
        }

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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeProbe {
        exts: Mutex<Vec<(String, Option<String>)>>,
        rt_err: Mutex<Option<String>>,
        rt_hang: bool,
        cg_hang: AtomicBool,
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
            if self.cg_hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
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
    async fn hung_cgroup_read_keeps_the_baseline() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let mut w = Watch::new(Instant::now());
        *p.cg.lock().unwrap() = vec![("l-a".into(), 0, 0)];
        run(&mut w, &p, &s, 1).await;
        p.cg_hang.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(1), run(&mut w, &p, &s, 1))
            .await
            .expect("tick is bounded");
        p.cg_hang.store(false, Ordering::SeqCst);
        *p.cg.lock().unwrap() = vec![("l-a".into(), 1, 0)];
        run(&mut w, &p, &s, 1).await;
        assert_eq!(kinds(&s), [EventKind::OomKill]);
    }

    #[tokio::test]
    async fn a_sandbox_appearing_after_the_first_tick_counts_from_zero() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let mut w = Watch::new(Instant::now());
        *p.cg.lock().unwrap() = vec![("l-old".into(), 2, 1)];
        run(&mut w, &p, &s, 1).await;
        p.cg.lock().unwrap().push(("l-new".into(), 3, 0));
        run(&mut w, &p, &s, 2).await;
        let got = drain(&s);
        assert_eq!(
            got.iter().map(|e| (e.kind, e.sb.as_deref(), e.data["count"].clone())).collect::<Vec<_>>(),
            [(EventKind::OomKill, Some("l-new"), json!(3))]
        );
        // a new cgroup under the same key (restart between two ticks) also starts from zero
        *p.cg.lock().unwrap() = vec![("l-old".into(), 1, 0), ("l-new".into(), 3, 0)];
        run(&mut w, &p, &s, 1).await;
        assert_eq!(kinds(&s), [EventKind::OomKill]);
    }

    #[tokio::test]
    async fn a_runtime_outage_neither_primes_nor_forgets_baselines() {
        let (p, s) = (FakeProbe::default(), VecSink::default());
        let mut w = Watch::new(Instant::now());
        // runtime down at daemon start: the first good reading is still the baseline
        *p.rt_err.lock().unwrap() = Some("boom".into());
        run(&mut w, &p, &s, 1).await;
        *p.rt_err.lock().unwrap() = None;
        *p.cg.lock().unwrap() = vec![("l-a".into(), 2, 0)];
        run(&mut w, &p, &s, 1).await;
        // an outage empties the listing; old incidents are not reported again afterwards
        *p.rt_err.lock().unwrap() = Some("boom".into());
        p.cg.lock().unwrap().clear();
        run(&mut w, &p, &s, 1).await;
        *p.rt_err.lock().unwrap() = None;
        *p.cg.lock().unwrap() = vec![("l-a".into(), 2, 0)];
        run(&mut w, &p, &s, 1).await;
        assert_eq!(
            kinds(&s),
            [
                EventKind::RuntimeUnresponsive,
                EventKind::RuntimeRecovered,
                EventKind::RuntimeUnresponsive,
                EventKind::RuntimeRecovered
            ]
        );
    }

    #[test]
    fn counters_come_from_the_events_files() {
        let tmp = tempfile::tempdir().unwrap();
        let put = |f: &str, body: &str| std::fs::write(tmp.path().join(f), body).unwrap();
        assert_eq!(read_counters(tmp.path()), None);
        put("memory.events", "low 0\nmax 44\noom 5\noom_kill 2\noom_group_kill 0\n");
        assert_eq!(read_counters(tmp.path()), None, "pids.events missing");
        put("pids.events", "max 3\n");
        assert_eq!(read_counters(tmp.path()), Some((2, 3)));
    }

    #[test]
    fn only_the_sandbox_own_cgroup_is_accepted() {
        assert_eq!(
            sandbox_cgroup_dir("/user.slice/libpod-abc.scope", "abc"),
            Some("/sys/fs/cgroup/user.slice/libpod-abc.scope".into())
        );
        for bad in ["", "/", "/user.slice/app.slice", "abc", "/a/../abc"] {
            assert_eq!(sandbox_cgroup_dir(bad, "abc"), None, "{bad}");
        }
        assert_eq!(sandbox_cgroup_dir("/user.slice/x", ""), None);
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
