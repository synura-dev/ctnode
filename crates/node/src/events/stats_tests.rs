//! Statistical go/no-go suite for usage telemetry (spec 2026-12-23, section 5).
//! `stats_suite`: fake runtime + real jsonl log, writes `usage-stats.{json,md}` to `$CTNODE_STATS_OUT`.
//! `real_runtime_faults`: podman, gated by `CTNODE_IT_SOCKET` (`run_local` is `pub(crate)`, so it cannot live in `tests/`).
//! G1/G3/G4/G5 are asserted always (G1 over the classes that have a signal path; the report counts all of them);
//! G2 only with `--release` and `CTNODE_STATS_PERF=1`.
use super::health::{self, HealthCfg, HealthProbe};
use super::log::{self, LogCfg};
use super::{from_node_event, EventKind, EventSink, NoopSink, UsageEvent};
use crate::front::cli::{run_local, Backend, LocalErr, TELEMETRY_NS};
use crate::front::Owner;
use crate::monitor::{self, MonitorCfg};
use ctcommon::proto::{RpcOk, RpcOp};
use ctcommon::{ExecOut, ExecReq, RtError, Runtime, SandboxSpec};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const N: usize = 20;
const MARKER: &str = "SECRET-MARKER-7f3a9c";
const HEALTH_INTERVAL: Duration = Duration::from_secs(1);
const EXEC_DELAY: Duration = Duration::from_millis(5);

/// Containers as (key, running); the exec behaviour is chosen by argv[0].
#[derive(Default)]
struct FakeRt {
    keys: Mutex<BTreeSet<String>>,
    disk: Mutex<HashMap<String, u64>>,
    /// fake cgroupfs: `<dir>/<id>/{memory.events,pids.events}`
    cgroups: Option<PathBuf>,
    /// sandbox state reported by `list` (empty = running)
    state: Mutex<String>,
    lookup_delay: Duration,
    /// `cgroup_dir`: (calls, running now, peak)
    lookups: Mutex<(usize, usize, usize)>,
}

impl FakeRt {
    fn known(&self, id: &str) -> Result<(), RtError> {
        let k = self.keys.lock().unwrap();
        match id.strip_prefix("id-").is_some_and(|key| k.contains(key)) {
            true => Ok(()),
            false => Err(RtError::NotFound),
        }
    }
}

#[async_trait::async_trait]
impl Runtime for FakeRt {
    async fn create(&self, s: &SandboxSpec) -> Result<String, RtError> {
        if s.key.contains("bad") {
            return Err(RtError::Other(format!("open /home/{MARKER}: denied")));
        }
        self.keys.lock().unwrap().insert(s.key.clone());
        Ok(format!("id-{}", s.key))
    }
    async fn start(&self, id: &str) -> Result<(), RtError> {
        self.known(id)
    }
    async fn stop(&self, id: &str, _: u64) -> Result<(), RtError> {
        self.known(id)
    }
    async fn pause(&self, id: &str) -> Result<(), RtError> {
        self.known(id)
    }
    async fn unpause(&self, id: &str) -> Result<(), RtError> {
        self.known(id)
    }
    async fn update(&self, id: &str, _: ctcommon::ResourceUpdate) -> Result<(), RtError> {
        self.known(id)
    }
    async fn restart(&self, id: &str) -> Result<(), RtError> {
        self.known(id)
    }
    async fn remove(&self, id: &str, _: bool) -> Result<(), RtError> {
        self.known(id)?;
        self.keys.lock().unwrap().remove(&id[3..]);
        Ok(())
    }
    async fn find(&self, k: &str) -> Result<Option<String>, RtError> {
        Ok(self.keys.lock().unwrap().get(k).map(|k| format!("id-{k}")))
    }
    async fn list(&self) -> Result<Vec<ctcommon::SandboxState>, RtError> {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .iter()
            .map(|k| ctcommon::SandboxState {
                key: k.clone(),
                id: format!("id-{k}"),
                state: match self.state.lock().unwrap().as_str() {
                    "" => "running".into(),
                    s => s.into(),
                },
            })
            .collect())
    }
    async fn inspect(&self, _: &str) -> Result<ctcommon::SandboxInfo, RtError> {
        Err(RtError::NotFound)
    }
    async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
        Ok(vec![])
    }
    async fn stats(&self, _: &str) -> Result<Value, RtError> {
        Ok(json!({}))
    }
    async fn disk_used(&self, id: &str) -> Result<Option<u64>, RtError> {
        Ok(self.disk.lock().unwrap().get(id).copied())
    }
    async fn cgroup_dir(&self, id: &str) -> Option<PathBuf> {
        {
            let mut l = self.lookups.lock().unwrap();
            *l = (l.0 + 1, l.1 + 1, l.2.max(l.1 + 1));
        }
        if !self.lookup_delay.is_zero() {
            tokio::time::sleep(self.lookup_delay).await;
        }
        self.lookups.lock().unwrap().1 -= 1;
        // same own-group filter as the real drivers, rooted at the fake cgroupfs
        let reported = format!("/{id}");
        let rel = health::own_cgroup_rel(&reported, id)?;
        self.cgroups.as_ref().map(|d| d.join(rel))
    }
    async fn exec(&self, id: &str, r: ExecReq) -> Result<ExecOut, RtError> {
        self.known(id)?;
        let mut out = ExecOut {
            stdout: b"ok".to_vec(),
            stderr: vec![],
            exit_code: Some(0),
            truncated: false,
            timed_out: false,
        };
        match r.argv.first().map(String::as_str) {
            // blocking on purpose: tokio's 1 ms timer would add more jitter than the overhead measured
            Some("work") => std::thread::sleep(EXEC_DELAY),
            Some("timeout") => (out.exit_code, out.timed_out) = (None, true),
            Some("oom") => out.exit_code = Some(137),
            Some("secret") => {
                out.stdout = MARKER.into();
                out.stderr = MARKER.into();
            }
            Some("fail") => return Err(RtError::Other(MARKER.into())),
            _ => {}
        }
        Ok(out)
    }
    async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> Result<(), RtError> {
        Ok(())
    }
    async fn capacity(&self) -> Result<ctcommon::NodeCapacity, RtError> {
        Ok(ctcommon::NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        })
    }
}

struct Be {
    rt: Arc<dyn Runtime>,
    sink: Arc<dyn EventSink>,
}

#[async_trait::async_trait]
impl Backend for Be {
    async fn ensure(&self, _: &RpcOp) -> anyhow::Result<()> {
        Ok(())
    }
    fn rt(&self, _: Owner) -> Arc<dyn Runtime> {
        self.rt.clone()
    }
    async fn after(&self, _: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
        res
    }
    fn events(&self) -> Arc<dyn EventSink> {
        self.sink.clone()
    }
}

/// A real log in its own directory.
struct Log {
    dir: PathBuf,
    sink: Arc<dyn EventSink>,
}

impl Log {
    fn open(root: &Path, name: &str, max_bytes: u64, chan_cap: usize) -> Log {
        let dir = root.join(name);
        let cfg = LogCfg {
            max_bytes,
            keep: 3,
            chan_cap,
            flush_ms: 5,
        };
        let sink = log::open_sink(&dir, cfg).unwrap();
        Log { dir, sink }
    }

    /// Every line of every file, oldest first: (events, bad lines, bytes, files).
    fn scan(&self) -> (Vec<UsageEvent>, usize, u64, usize) {
        let (mut evs, mut bad, mut bytes, mut files) = (Vec::new(), 0, 0, 0);
        for name in [".3", ".2", ".1", ""] {
            let Ok(text) = std::fs::read_to_string(self.dir.join(format!("events.jsonl{name}")))
            else {
                continue;
            };
            files += 1;
            bytes += text.len() as u64;
            for l in text.lines() {
                match serde_json::from_str::<UsageEvent>(l) {
                    Ok(e) => evs.push(e),
                    Err(_) => bad += 1,
                }
            }
        }
        (evs, bad, bytes, files)
    }

    async fn wait_seq(&self, seq: u64) {
        for _ in 0..6000 {
            if !log::tail(&self.dir, seq - 1, 1, &[])
                .unwrap()
                .events
                .is_empty()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("writer never reached seq {seq} in {:?}", self.dir);
    }

    /// First event matching `pred`, or None after `wait`.
    async fn wait_for(
        &self,
        wait: Duration,
        pred: impl Fn(&UsageEvent) -> bool,
    ) -> Option<UsageEvent> {
        let end = Instant::now() + wait;
        loop {
            if let Some(e) = self.scan().0.into_iter().find(|e| pred(e)) {
                return Some(e);
            }
            if Instant::now() >= end {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn pct(v: &mut [u64], p: usize) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[(v.len() * p).div_ceil(100).clamp(1, v.len()) - 1]
}

/// part/whole as a percentage; None on an empty sample.
fn ratio_pct(part: usize, whole: usize) -> Option<f64> {
    (whole > 0).then(|| part as f64 * 100.0 / whole as f64)
}

/// None on an empty sample: it must FAIL, not average to 0.
fn mean(total: u64, n: usize) -> Option<f64> {
    (n > 0).then(|| total as f64 / n as f64)
}

fn overhead_pct(off: u64, on: u64) -> Option<f64> {
    (off > 0).then(|| (on as f64 - off as f64) * 100.0 / off as f64)
}

/// Report cell for a percentage that may have no sample.
fn pct_cell(v: Option<f64>, digits: usize) -> String {
    v.map_or("n=0".into(), |v| format!("{v:.digits$}%"))
}

#[test]
fn empty_samples_report_n0_and_never_pass() {
    assert_eq!((ratio_pct(0, 0), overhead_pct(0, 7)), (None, None));
    assert_eq!(pct_cell(ratio_pct(0, 0), 1), "n=0");
    assert_eq!(mean(0, 0), None);
    assert_eq!(mean(10, 4), Some(2.5));
    assert!(!ratio_pct(0, 0).is_some_and(|p| p >= 95.0));
    assert_eq!(pct_cell(overhead_pct(100, 103), 2), "3.00%");
    assert_eq!(ratio_pct(19, 20), Some(95.0));
}

/// Rows of `counters_of` for one fake runtime, sorted by key.
async fn rows(rt: &FakeRt, paths: &health::PathCache) -> Vec<(String, health::Reading)> {
    let mut r = health::counters_of(&[rt], paths).await.unwrap();
    r.sort_by(|a, b| a.0.cmp(&b.0));
    r
}

fn put_counters(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("memory.events"), "oom_kill 1\n").unwrap();
    std::fs::write(dir.join("pids.events"), "max 2\n").unwrap();
}

#[tokio::test]
async fn cgroup_lookups_are_bounded_parallel_and_cached() {
    let d = tempfile::tempdir().unwrap();
    let keys: BTreeSet<String> = (0..40).map(|i| format!("k{i:02}")).collect();
    keys.iter().for_each(|k| put_counters(&d.path().join(format!("id-{k}"))));
    let rt = FakeRt {
        keys: Mutex::new(keys),
        cgroups: Some(d.path().into()),
        lookup_delay: Duration::from_millis(100),
        ..Default::default()
    };
    let paths = health::PathCache::default();
    // 40 sequential lookups would take 4 s
    let first = tokio::time::timeout(Duration::from_secs(2), rows(&rt, &paths)).await.unwrap();
    assert_eq!(first.len(), 40);
    assert!(first.iter().all(|r| r.1 == health::Reading::Counters(1, 2)));
    assert_eq!(rows(&rt, &paths).await, first);
    assert_eq!(*rt.lookups.lock().unwrap(), (40, 0, 8));
}

#[tokio::test]
async fn unreadable_cgroup_is_told_apart_from_stopped_and_gone() {
    use health::Reading::{Counters, Stopped, Unreadable};
    let d = tempfile::tempdir().unwrap();
    let cg = d.path().join("id-a");
    put_counters(&cg);
    let rt = FakeRt {
        keys: Mutex::new(BTreeSet::from(["a".to_string()])),
        cgroups: Some(d.path().into()),
        ..Default::default()
    };
    let paths = health::PathCache::default();
    let one = |r| vec![("a".to_string(), r)];
    assert_eq!(rows(&rt, &paths).await, one(Counters(1, 2)));
    std::fs::remove_dir_all(&cg).unwrap();
    assert_eq!(rows(&rt, &paths).await, one(Unreadable));
    *rt.state.lock().unwrap() = "exited".into();
    assert_eq!(rows(&rt, &paths).await, one(Stopped));
    rt.keys.lock().unwrap().clear();
    assert!(rows(&rt, &paths).await.is_empty());
    assert!(paths.lock().unwrap().is_empty(), "gone sandboxes leave the cache");
}

fn op(v: Value) -> RpcOp {
    serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{e}: {v}"))
}

fn create(key: &str, extra: &str) -> RpcOp {
    op(
        json!({"op": "create", "spec": {"key": key, "image": format!("img{extra}"), "cpus": 1.0, "cpu_weight": 1,
        "memory_bytes": 1, "swap_bytes": 1, "pids": 1, "nofile": 1, "disk_bytes": 1, "egress": "proxy_allowlist",
        "egress_allow": [], "labels": {"l": extra}}}),
    )
}

fn exec(id: &str, cmd: &str) -> RpcOp {
    RpcOp::Exec {
        id: id.into(),
        req: ExecReq {
            argv: vec![cmd.into(), MARKER.into()],
            workdir: Some(format!("/{MARKER}")),
            env: vec![("TOKEN".into(), MARKER.into())],
            timeout_secs: 1,
            cap: 65536,
        },
    }
}

/// Runs one op; the answer itself is irrelevant to the statistics.
async fn run(be: &Arc<Be>, op: RpcOp) {
    match run_local(be.clone(), op).await {
        Ok(_) | Err(LocalErr::Rt(_)) => {}
        Err(LocalErr::NotReady(e)) => panic!("{e}"),
    }
}

struct Class {
    name: &'static str,
    injected: usize,
    lat_ms: Vec<u64>,
    /// why there is no signal path at all
    unsupported: Option<&'static str>,
}

impl Class {
    fn new(name: &'static str) -> Class {
        Class {
            name,
            injected: 0,
            lat_ms: Vec::new(),
            unsupported: None,
        }
    }
    fn rate(&self) -> f64 {
        self.lat_ms.len() as f64 * 100.0 / self.injected.max(1) as f64
    }
    fn saw(&mut self, t0: u64, ev: Option<UsageEvent>) {
        self.injected += 1;
        if let Some(e) = ev {
            self.lat_ms.push(e.ts_ms.saturating_sub(t0));
        }
    }
}

// ---- detection ----

async fn exec_faults(root: &Path) -> Vec<Class> {
    let log = Log::open(root, "exec", 4 << 20, 4096);
    let be = Arc::new(Be {
        rt: Arc::new(FakeRt::default()),
        sink: log.sink.clone(),
    });
    let mut timeout = Class::new("exec_timeout");
    let mut oom = Class::new("exec_oom_exit137");
    let mut bad = Class::new("create_error");
    run(&be, create("ef", "")).await;
    let mut seq = 1;
    for i in 0..N {
        for (class, op, kind) in [
            (&mut timeout, exec("id-l-ef", "timeout"), EventKind::Exec),
            (&mut oom, exec("id-l-ef", "oom"), EventKind::Exec),
            (
                &mut bad,
                create(&format!("bad{i}"), ""),
                EventKind::OpError,
            ),
        ] {
            let name = class.name;
            let t0 = now_ms();
            run(&be, op).await;
            seq += 1;
            log.wait_seq(seq).await;
            let ev = log::tail(&log.dir, seq - 1, 1, &[]).unwrap().events.pop();
            class.saw(
                t0,
                ev.filter(|e| {
                    e.kind == kind
                        && match name {
                            "exec_timeout" => e.data["timed_out"] == true,
                            "exec_oom_exit137" => e.data["exit_code"] == 137,
                            _ => e.ok == Some(false) && e.data["class"] == "Other",
                        }
                }),
            );
        }
    }
    vec![timeout, oom, bad]
}

/// Real `monitor::tick` over the fake runtime; the tee line of `core.rs` (`emit(from_node_event)`) is replicated here.
async fn disk_faults(root: &Path) -> Class {
    let log = Log::open(root, "disk", 4 << 20, 4096);
    let rt = FakeRt::default();
    let mut class = Class::new("disk_over");
    let mut fails = HashMap::new();
    for i in 0..N {
        let key = format!("l-d{i}");
        rt.keys.lock().unwrap().clear();
        rt.keys.lock().unwrap().insert(key.clone());
        rt.disk.lock().unwrap().insert(format!("id-{key}"), 1000);
        let limits = HashMap::from([(key.clone(), (100u64, false))]);
        let t0 = now_ms();
        for ev in monitor::tick(&rt, &limits, &mut fails, &MonitorCfg::default()).await {
            log.sink.emit(from_node_event(&ev));
        }
        let ev = log
            .wait_for(Duration::from_secs(2), |e| {
                e.kind == EventKind::DiskOver && e.sb.as_deref() == Some(key.as_str())
            })
            .await;
        class.saw(t0, ev);
    }
    class
}

/// The real egress recorder, through the process-global sink.
async fn egress_faults(root: &Path) -> Class {
    let _guard = super::test_global_lock();
    let log = Log::open(root, "egress", 4 << 20, 4096);
    super::set_global(log.sink.clone());
    let metrics = crate::egress::stats::EgressMetrics::default();
    let mut class = Class::new("egress_blocked");
    for i in 0..N {
        let host = format!("h{i}.stats-suite.invalid");
        let t0 = now_ms();
        metrics.record_block("l-eg", &host, 443, "not_allowed");
        let ev = log
            .wait_for(Duration::from_secs(2), |e| {
                e.kind == EventKind::EgressBlocked && e.data["host"] == host.as_str()
            })
            .await;
        class.saw(t0, ev);
    }
    super::set_global(Arc::new(NoopSink));
    class
}

#[derive(Default)]
struct Probe {
    children: Mutex<Vec<(String, std::process::Child)>>,
    hang: AtomicBool,
    rt: Option<Arc<dyn Runtime>>,
    paths: health::PathCache,
}

#[async_trait::async_trait]
impl HealthProbe for Probe {
    async fn ext_children(&self) -> Vec<(String, Option<String>)> {
        self.children
            .lock()
            .unwrap()
            .iter_mut()
            .map(|(id, c)| {
                let dead = c.try_wait().ok().flatten().map(|s| format!("exited: {s}"));
                (id.clone(), dead)
            })
            .collect()
    }
    async fn runtime_ok(&self) -> Result<(), String> {
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    fn host_disk(&self) -> Option<(u64, u64)> {
        None
    }
    async fn cgroup_counters(&self) -> Result<Vec<(String, health::Reading)>, String> {
        match &self.rt {
            Some(rt) =>health::counters_of(&[&**rt], &self.paths).await,
            None => Ok(Vec::new()),
        }
    }
}

fn health_cfg() -> HealthCfg {
    HealthCfg {
        interval: HEALTH_INTERVAL,
        runtime_timeout: Duration::from_millis(200),
        disk_low_pct: 10,
        disk_low_bytes: 1 << 30,
    }
}

/// The real health loop with a real child process / a hanging runtime.
async fn ext_faults(root: &Path) -> Class {
    let log = Log::open(root, "ext", 4 << 20, 4096);
    let probe = Arc::new(Probe::default());
    let stop = tokio_util::sync::CancellationToken::new();
    let task = health::spawn(probe.clone(), log.sink.clone(), health_cfg(), stop.clone());
    let mut class = Class::new("ext_child_dead");
    for i in 0..N {
        let id = format!("ext{i}");
        let child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        probe.children.lock().unwrap().push((id.clone(), child));
        let t0 = now_ms();
        probe
            .children
            .lock()
            .unwrap()
            .last_mut()
            .unwrap()
            .1
            .kill()
            .unwrap();
        let ev = log
            .wait_for(Duration::from_secs(5), |e| {
                e.kind == EventKind::ExtUnhealthy && e.data["id"] == id.as_str()
            })
            .await;
        class.saw(t0, ev);
    }
    stop.cancel();
    task.await.unwrap();
    class
}

async fn runtime_faults(root: &Path) -> Class {
    let log = Log::open(root, "runtime", 4 << 20, 4096);
    let probe = Arc::new(Probe::default());
    let stop = tokio_util::sync::CancellationToken::new();
    let task = health::spawn(probe.clone(), log.sink.clone(), health_cfg(), stop.clone());
    let mut class = Class::new("runtime_hung");
    let mut after = 0;
    for _ in 0..N {
        let t0 = now_ms();
        probe.hang.store(true, Ordering::SeqCst);
        let ev = log
            .wait_for(Duration::from_secs(5), |e| {
                e.seq > after && e.kind == EventKind::RuntimeUnresponsive
            })
            .await;
        after = ev.as_ref().map_or(after, |e| e.seq);
        class.saw(t0, ev);
        probe.hang.store(false, Ordering::SeqCst);
        let ok = log
            .wait_for(Duration::from_secs(5), |e| {
                e.seq > after && e.kind == EventKind::RuntimeRecovered
            })
            .await;
        after = ok.map_or(after, |e| e.seq);
    }
    stop.cancel();
    task.await.unwrap();
    class
}

/// The real health tick reading counter files laid out the way the kernel writes them.
/// Ticks are driven here: with the timer loop a stalled host read as a missed event.
async fn cgroup_faults(root: &Path, name: &'static str, kind: EventKind) -> Class {
    let log = Log::open(root, name, 4 << 20, 4096);
    let dir = root.join(format!("{name}-cg"));
    let cg = dir.join("id-l-cg");
    std::fs::create_dir_all(&cg).unwrap();
    let write = |n: usize| {
        let (oom, pids) = if kind == EventKind::OomKill { (n, 0) } else { (0, n) };
        let mem = format!("low 0\noom {oom}\noom_kill {oom}\n");
        std::fs::write(cg.join("memory.events"), mem).unwrap();
        std::fs::write(cg.join("pids.events"), format!("max {pids}\n")).unwrap();
    };
    write(0);
    let probe = Probe {
        rt: Some(Arc::new(FakeRt {
            keys: Mutex::new(BTreeSet::from(["l-cg".to_string()])),
            cgroups: Some(dir.clone()),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mut ticker = health::Ticker::new();
    let cfg = health_cfg();
    // baseline
    ticker.tick(&probe, &*log.sink, &cfg).await;
    let mut class = Class::new(name);
    for i in 1..=N {
        let before = log::tail(&log.dir, 0, 500, &[]).map_or(0, |t| t.next_seq);
        let t0 = now_ms();
        write(i);
        ticker.tick(&probe, &*log.sink, &cfg).await;
        // the tick has emitted; this only waits for the log writer (hang guard, not a latency bound)
        let ev = log
            .wait_for(Duration::from_secs(30), |e| {
                e.seq > before && e.kind == kind && e.sb.as_deref() == Some("l-cg")
            })
            .await;
        let missed = ev.is_none();
        class.saw(t0, ev);
        if missed {
            break;
        }
    }
    class.injected = N;
    class
}

// ---- overhead ----

struct Perf {
    off_us: (u64, u64),
    on_us: (u64, u64),
    /// None = no sample to divide by
    overhead_p95_pct: Option<f64>,
    emit_ns: (u64, u64),
    cpu_us_per_event: f64,
    execs: usize,
    emits: usize,
}

fn cpu_us() -> f64 {
    // SAFETY: zeroed rusage is a valid out-parameter
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) }, 0);
    let t = |v: libc::timeval| v.tv_sec as f64 * 1e6 + v.tv_usec as f64;
    t(u.ru_utime) + t(u.ru_stime)
}

fn sample_event() -> UsageEvent {
    UsageEvent::new(EventKind::Exec)
        .sb("l-bench-sandbox")
        .actor("cli")
        .ok(true)
        .dur_ms(12)
        .data(json!({"exit_code": 0, "timed_out": false, "truncated": false, "out_bytes": 1234}))
}

async fn overhead(root: &Path) -> Perf {
    let execs = 2000;
    let log = Log::open(root, "overhead", 4 << 20, 4096);
    let rt: Arc<dyn Runtime> = Arc::new(FakeRt::default());
    let off = Arc::new(Be {
        rt: rt.clone(),
        sink: Arc::new(NoopSink),
    });
    let on = Arc::new(Be {
        rt,
        sink: log.sink.clone(),
    });
    run(&off, create("oh", "")).await;
    let (mut t_off, mut t_on) = (Vec::new(), Vec::new());
    for i in 0..execs * 2 {
        // alternate off/on (order swapped each pair) so drift hits both alike
        let with = (i % 2 == 1) ^ (i / 2 % 2 == 1);
        let (be, times) = if with {
            (&on, &mut t_on)
        } else {
            (&off, &mut t_off)
        };
        let t = Instant::now();
        run(be, exec("id-l-oh", "work")).await;
        times.push(t.elapsed().as_micros() as u64);
    }
    let off_us = (pct(&mut t_off, 50), pct(&mut t_off, 95));
    let on_us = (pct(&mut t_on, 50), pct(&mut t_on, 95));

    let emits = 100_000;
    // room for everything: a full channel would make emit look cheaper than it is
    let log = Log::open(root, "emit", 64 << 20, 200_000);
    let events: Vec<_> = (0..emits).map(|_| sample_event()).collect();
    let mut ns = Vec::with_capacity(emits);
    let cpu0 = cpu_us();
    for ev in events {
        let t = Instant::now();
        log.sink.emit(ev);
        ns.push(t.elapsed().as_nanos() as u64);
    }
    // wait on the file size only: parsing the log here would be billed to the events
    let file = log.dir.join("events.jsonl");
    let (mut len, mut still) = (0, 0);
    while still < 20 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let now = std::fs::metadata(&file).map_or(0, |m| m.len());
        still = if now == len && now > 0 { still + 1 } else { 0 };
        len = now;
    }
    let cpu_us_per_event = (cpu_us() - cpu0) / emits as f64;
    log.wait_seq(emits as u64).await;
    assert_eq!(log.sink.dropped(), 0);
    Perf {
        off_us,
        on_us,
        overhead_p95_pct: overhead_pct(off_us.1, on_us.1),
        emit_ns: (pct(&mut ns, 50), pct(&mut ns, 95)),
        cpu_us_per_event,
        execs,
        emits,
    }
}

// ---- size ----

struct Size {
    emitted: u64,
    files: usize,
    bytes_total: u64,
    cap: u64,
    bad_lines: usize,
    contiguous: bool,
    dropped: u64,
    dropped_reported: u64,
}

async fn size(root: &Path) -> Size {
    let (emitted, max) = (100_000u64, 256u64 << 10);
    let log = Log::open(root, "size", max, 200_000);
    for _ in 0..emitted {
        log.sink.emit(sample_event());
    }
    log.wait_seq(emitted).await;
    let (evs, bad_lines, bytes_total, files) = log.scan();
    let contiguous = evs.windows(2).all(|w| w[1].seq == w[0].seq + 1)
        && evs.last().is_some_and(|e| e.seq == emitted);

    // saturation: every dropped event must be accounted for in the log itself
    let small = Log::open(root, "saturate", 4 << 20, 4);
    for _ in 0..10_000 {
        small.sink.emit(sample_event());
    }
    let dropped = small.sink.dropped();
    let mut dropped_reported = 0;
    for _ in 0..1000 {
        dropped_reported = small
            .scan()
            .0
            .iter()
            .filter(|e| e.kind == EventKind::EventsDropped)
            .filter_map(|e| e.data["n"].as_u64())
            .sum();
        if dropped_reported == dropped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Size {
        emitted,
        files,
        bytes_total,
        cap: max * 4,
        bad_lines,
        contiguous,
        dropped,
        dropped_reported,
    }
}

// ---- completeness, join, privacy ----

struct Complete {
    ops: usize,
    logged: usize,
    mismatched: usize,
    dropped: u64,
    outcomes: usize,
    joined: usize,
    bytes_per_event: Option<f64>,
    max_line: usize,
}

/// `task_report` over real HTTP, as an agent would call it.
#[cfg(feature = "front-mcp")]
async fn reports(be: Arc<Be>, state: &Path, names: &[String]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (_, tok) = crate::mcp_token::new(state).unwrap();
    let cfg = crate::front::mcp::McpCfg {
        bind: "127.0.0.1:0".parse().unwrap(),
    };
    let store = Arc::new(crate::mcp_token::TokenStore::new(state));
    let srv = crate::front::mcp::start(&cfg, store, be).await.unwrap();
    let addr = srv.local_addr();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(srv.serve(stop.clone()));
    for (i, name) in names.iter().enumerate() {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "task_report",
            "arguments": {"task": format!("t-{i}"), "status": "ok", "sandbox": name, "purpose": "stats",
            "note": "stats suite"}}})
        .to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.contains("recorded"), "{out}");
    }
    stop.cancel();
    let _ = task.await;
}

async fn completeness(root: &Path) -> Complete {
    let log = Log::open(root, "complete", 4 << 20, 4096);
    let be = Arc::new(Be {
        rt: Arc::new(FakeRt::default()),
        sink: log.sink.clone(),
    });
    let mut want: Vec<(EventKind, String)> = Vec::new();
    for i in 0..100 {
        let (key, id) = (format!("l-c{i}"), format!("id-l-c{i}"));
        let secret = if i % 10 == 0 { MARKER } else { "" };
        let ops = [
            (create(&key, secret), EventKind::SbCreate),
            (exec(&id, "secret"), EventKind::Exec),
            (op(json!({"op": "pause", "id": id})), EventKind::SbPause),
            (op(json!({"op": "unpause", "id": id})), EventKind::SbUnpause),
            (
                op(json!({"op": "stop", "id": id, "timeout_secs": 1})),
                EventKind::SbStop,
            ),
            (op(json!({"op": "start", "id": id})), EventKind::SbStart),
            (
                op(json!({"op": "update", "id": id, "patch": {}})),
                EventKind::SbUpdate,
            ),
            (op(json!({"op": "restart", "id": id})), EventKind::SbStart),
            (exec(&id, "fail"), EventKind::OpError),
            (
                op(json!({"op": "remove", "id": id, "purge_work": false})),
                EventKind::SbRemove,
            ),
        ];
        for (o, kind) in ops {
            run(&be, o).await;
            want.push((kind, key.clone()));
            // read-only ops must not add events
            run(&be, RpcOp::List {}).await;
        }
    }
    // 20 = the MCP tools/call burst per token
    let names: Vec<String> = (0..N).map(|i| format!("j{i}")).collect();
    for n in &names {
        run(&be, create(n, "")).await;
        want.push((EventKind::SbCreate, format!("l-{n}")));
        run(&be, exec(&format!("id-l-{n}"), "secret")).await;
        want.push((EventKind::Exec, format!("l-{n}")));
    }
    let ops = want.len();
    #[cfg(feature = "front-mcp")]
    reports(be, root, &names).await;
    let outcomes_wanted = if cfg!(feature = "front-mcp") {
        names.len()
    } else {
        0
    };
    log.wait_seq((ops + outcomes_wanted) as u64).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (evs, bad, bytes, _) = log.scan();
    assert_eq!(bad, 0);
    let (outcomes, ops_evs): (Vec<_>, Vec<_>) =
        evs.iter().partition(|e| e.kind == EventKind::Outcome);
    let sb_of = |e: &UsageEvent| e.sb.clone().unwrap_or_default();
    // multiset match of (kind, sandbox)
    let mut left: HashMap<(EventKind, String), usize> = HashMap::new();
    for w in want {
        *left.entry(w).or_default() += 1;
    }
    let mut mismatched = 0;
    for e in &ops_evs {
        match left.get_mut(&(e.kind, sb_of(e))) {
            Some(n) if *n > 0 => *n -= 1,
            _ => mismatched += 1,
        }
    }
    mismatched += left.values().sum::<usize>();
    let joined = outcomes
        .iter()
        .filter(|o| {
            ops_evs.iter().any(|e| {
                e.sb == o.sb && matches!(e.kind, EventKind::SbCreate | EventKind::Exec)
            })
        })
        .count();
    Complete {
        ops,
        logged: ops_evs.len(),
        mismatched,
        dropped: log.sink.dropped(),
        outcomes: outcomes.len(),
        joined,
        bytes_per_event: mean(bytes, evs.len()),
        max_line: evs
            .iter()
            .map(|e| serde_json::to_string(e).unwrap().len() + 1)
            .max()
            .unwrap_or(0),
    }
}

/// Marker hits in every file of every log directory under `root`: (hits, files scanned).
fn marker_hits(root: &Path) -> (usize, usize) {
    let (mut hits, mut files) = (0, 0);
    for dir in std::fs::read_dir(root).unwrap().flatten() {
        let Ok(inner) = std::fs::read_dir(dir.path()) else {
            continue;
        };
        for f in inner.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if !name.starts_with("events.jsonl") {
                continue;
            }
            files += 1;
            let bytes = std::fs::read(f.path()).unwrap();
            hits += String::from_utf8_lossy(&bytes).matches(MARKER).count();
        }
    }
    (hits, files)
}

// ---- report ----

#[derive(Default)]
struct Table {
    md: String,
    /// G-id -> any row failed
    failed: BTreeSet<&'static str>,
}

impl Table {
    fn row(
        &mut self,
        g: &'static str,
        metric: &str,
        value: String,
        threshold: &str,
        pass: Option<bool>,
        n: usize,
    ) {
        let status = match pass {
            Some(true) => "PASS",
            Some(false) => {
                self.failed.insert(g);
                "FAIL"
            }
            None => "INFO",
        };
        self.md.push_str(&format!(
            "| {g} | {metric} | {value} | {threshold} | {status} | {n} |\n"
        ));
    }
}

fn out_dir() -> PathBuf {
    let env = |k| std::env::var_os(k).map(PathBuf::from);
    env("CTNODE_STATS_OUT").unwrap_or_else(|| {
        env("CARGO_TARGET_DIR")
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"))
            .join("usage-stats")
    })
}

fn write_report(name: &str, json: &Value, md: &str) {
    let dir = out_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(format!("{name}.json")),
        serde_json::to_string_pretty(json).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join(format!("{name}.md")), md).unwrap();
    println!("{md}\nreport: {}", dir.join(format!("{name}.md")).display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stats_suite() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let perf_on = !cfg!(debug_assertions)
        && std::env::var("CTNODE_STATS_PERF").as_deref() == Ok("1");

    // timing first, while nothing else of this suite is running
    let perf = overhead(root).await;
    let mut classes = exec_faults(root).await;
    classes.push(disk_faults(root).await);
    classes.push(egress_faults(root).await);
    let (ext, runtime, oom, pids) = tokio::join!(
        ext_faults(root),
        runtime_faults(root),
        cgroup_faults(root, "oom_kill_background", EventKind::OomKill),
        cgroup_faults(root, "pids_max", EventKind::PidsMax),
    );
    classes.extend([ext, runtime, oom, pids]);
    let size = size(root).await;
    let done = completeness(root).await;
    let (hits, scanned) = marker_hits(root);

    let mut t = Table::default();
    let health_limit = HEALTH_INTERVAL.as_millis() as u64 + 500;
    let mut detection = serde_json::Map::new();
    let mut supported_ok = true;
    for c in &mut classes {
        let (p50, p95) = (pct(&mut c.lat_ms, 50), pct(&mut c.lat_ms, 95));
        let detected = c.lat_ms.len();
        let value = match c.unsupported {
            Some(why) => format!("{:.0}% ({why})", c.rate()),
            None => format!("{:.0}% (p50 {p50} ms, p95 {p95} ms)", c.rate()),
        };
        t.row(
            "G1",
            &format!("phát hiện {}", c.name),
            value,
            ">= 90%",
            Some(c.rate() >= 90.0),
            c.injected,
        );
        if c.unsupported.is_none() {
            supported_ok &= c.rate() >= 90.0;
        }
        if matches!(c.name, "ext_child_dead" | "runtime_hung") {
            let ok = detected > 0 && p95 <= health_limit;
            supported_ok &= ok;
            t.row(
                "G1",
                &format!("độ trễ p95 {}", c.name),
                format!("{p95} ms"),
                "<= interval + 500 ms (interval test 1 s)",
                Some(ok),
                detected,
            );
        }
        detection.insert(
            c.name.into(),
            json!({"injected": c.injected, "detected": detected, "p50_ms": p50, "p95_ms": p95,
                "supported": c.unsupported.is_none()}),
        );
    }
    let total = |only_supported: bool| {
        let it = classes
            .iter()
            .filter(|c| !only_supported || c.unsupported.is_none());
        let (d, i) = it.fold((0, 0), |a, c| (a.0 + c.lat_ms.len(), a.1 + c.injected));
        (ratio_pct(d, i), i)
    };
    let (all, all_n) = total(false);
    let (sup, sup_n) = total(true);
    supported_ok &= sup.is_some_and(|p| p >= 95.0);
    t.row(
        "G1",
        "tổng phát hiện, TÍNH lớp không hỗ trợ",
        pct_cell(all, 1),
        ">= 95%",
        Some(all.is_some_and(|p| p >= 95.0)),
        all_n,
    );
    t.row(
        "G1",
        "tổng phát hiện, không tính lớp không hỗ trợ (tham khảo)",
        pct_cell(sup, 1),
        ">= 95%",
        None,
        sup_n,
    );

    let gate = |ok: bool| perf_on.then_some(ok);
    let note = if perf_on { "" } else { " (debug/không PERF: không xét)" };
    t.row(
        "G2",
        &format!("overhead exec p95, fake 5 ms{note}"),
        format!(
            "{} (tắt {} us, bật {} us)",
            pct_cell(perf.overhead_p95_pct, 2), perf.off_us.1, perf.on_us.1
        ),
        "<= 3%",
        gate(perf.overhead_p95_pct.is_some_and(|p| p <= 3.0)),
        perf.execs,
    );
    t.row(
        "G2",
        &format!("emit p95{note}"),
        format!("{} ns (p50 {} ns)", perf.emit_ns.1, perf.emit_ns.0),
        "<= 20000 ns",
        gate(perf.emit_ns.1 <= 20_000),
        perf.emits,
    );
    t.row(
        "G2",
        &format!("CPU mỗi sự kiện{note}"),
        format!("{:.2} us", perf.cpu_us_per_event),
        "<= 10 us",
        gate(perf.cpu_us_per_event <= 10.0),
        perf.emits,
    );

    t.row(
        "G3",
        "byte/sự kiện trung bình (mẫu op trộn)",
        format!(
            "{} (dòng lớn nhất {} B)",
            done.bytes_per_event.map_or("n=0".into(), |b| format!("{b:.0} B")),
            done.max_line
        ),
        "<= 300 B",
        Some(done.bytes_per_event.is_some_and(|b| b <= 300.0)),
        done.logged + done.outcomes,
    );
    t.row(
        "G3",
        "tổng đĩa sau xoay vòng 256 KiB keep 3",
        format!("{} B / {} file", size.bytes_total, size.files),
        &format!("<= {} B, <= 4 file", size.cap),
        Some(size.bytes_total <= size.cap && size.files <= 4),
        size.emitted as usize,
    );
    t.row(
        "G3",
        "dòng hỏng; seq liên tục",
        format!("{}; {}", size.bad_lines, size.contiguous),
        "0; true",
        Some(size.bad_lines == 0 && size.contiguous),
        size.emitted as usize,
    );

    let logged_pct = (done.ops - done.mismatched.min(done.ops)) as f64 * 100.0 / done.ops as f64;
    t.row(
        "G4",
        "op run_local có đúng sự kiện (kind, sandbox)",
        format!("{logged_pct:.2}% ({} sự kiện / {} op, lệch {})", done.logged, done.ops, done.mismatched),
        "100%",
        Some(done.mismatched == 0 && done.logged == done.ops),
        done.ops,
    );
    t.row(
        "G4",
        "join task_report (MCP HTTP) với sb_create/exec",
        format!("{}/{}", done.joined, done.outcomes),
        "100%",
        Some(done.outcomes > 0 && done.joined == done.outcomes),
        done.outcomes,
    );
    t.row(
        "G4",
        "dropped khi không bão hoà",
        done.dropped.to_string(),
        "0",
        Some(done.dropped == 0),
        done.ops,
    );
    t.row(
        "G4",
        "dropped khi bão hoà được ghi vào log",
        format!("{}/{}", size.dropped_reported, size.dropped),
        "bằng nhau",
        Some(size.dropped > 0 && size.dropped_reported == size.dropped),
        10_000,
    );
    t.row(
        "G4",
        "đường one-shot `ctnode sb` không daemon (không đo)",
        "chưa ghi sự kiện".into(),
        "nối ở task sau",
        None,
        0,
    );
    t.row(
        "G4",
        "thao tác qua MCP (không đo)",
        "ghi actor \"cli\"".into(),
        "chỉ task_report ghi id token",
        None,
        0,
    );
    t.row(
        "G5",
        "số lần marker bí mật xuất hiện trong log",
        format!("{hits} ({scanned} file)"),
        "0",
        Some(hits == 0 && scanned > 0),
        done.ops,
    );

    let verdict = |g: &str| match (t.failed.contains(g), g == "G2" && !perf_on) {
        (true, _) => "fail",
        (_, true) => "not_measured",
        _ => "pass",
    };
    let verdicts: Vec<_> = ["G1", "G2", "G3", "G4", "G5"]
        .iter()
        .map(|g| (*g, verdict(g)))
        .collect();
    let overall = if verdicts.iter().any(|v| v.1 == "fail") {
        "NO-GO"
    } else if verdicts.iter().any(|v| v.1 == "not_measured") {
        "CHƯA ĐỦ (G2 chưa đo)"
    } else {
        "GO"
    };
    let md = format!(
        "# Usage telemetry: go/no-go (fake runtime)\n\nKết luận: **{overall}** (build {}, PERF={})\n\n{}\n\n\
         | Nhóm | Chỉ tiêu | Giá trị | Ngưỡng | Kết quả | n |\n| --- | --- | --- | --- | --- | ---: |\n{}\n\
         Giới hạn phép đo: tee monitor trong `core.rs` được mô phỏng lại (tick thật + `from_node_event`); \
         health dùng interval 1 s, timeout 200 ms (mặc định sản phẩm 30 s / 5 s); ext dùng tiến trình `sleep` thật qua \
         probe của test, không qua `ExtensionManager`; cgroupfs là file giả (đi qua đúng bộ lọc đường dẫn thật \
         nhưng không có counter của kernel, không đo độ trễ `inspect` thật); `oom_kill_background`/`pids_max` gọi tick trực tiếp nên độ trễ không gồm chờ interval;`CrunDirect` không chạy monitor nên không phát `disk_over`. \
         G1r (runtime thật) nằm ở `usage-stats-real.md`, chỉ sinh khi có `CTNODE_IT_SOCKET`.\n",
        if cfg!(debug_assertions) { "debug" } else { "release" },
        perf_on,
        verdicts
            .iter()
            .map(|(g, v)| format!("{g}: {v}"))
            .collect::<Vec<_>>()
            .join(", "),
        t.md
    );
    let report = json!({
        "detection": detection,
        "overhead": {"exec_p50_us_off": perf.off_us.0, "exec_p50_us_on": perf.on_us.0,
            "exec_p95_us_off": perf.off_us.1, "exec_p95_us_on": perf.on_us.1,
            "overhead_p95_pct": perf.overhead_p95_pct, "emit_p50_ns": perf.emit_ns.0,
            "emit_p95_ns": perf.emit_ns.1, "cpu_us_per_event": perf.cpu_us_per_event},
        "size": {"events": size.emitted, "bytes_total": size.bytes_total,
            "bytes_per_event": done.bytes_per_event, "files": size.files},
        "completeness": {"ops": done.ops, "logged": done.logged, "dropped": done.dropped,
            "join_rate": done.joined as f64 / done.outcomes.max(1) as f64},
        "privacy": {"marker_hits": hits},
        "verdict": verdicts.iter().map(|(g, v)| (g.to_string(), json!(v))).collect::<serde_json::Map<_, _>>(),
        "overall": overall,
    });
    write_report("usage-stats", &report, &md);

    assert!(supported_ok, "G1 (supported classes)");
    for g in ["G3", "G4", "G5"] {
        assert!(!t.failed.contains(g), "{g}");
    }
    if perf_on {
        assert!(!t.failed.contains("G2"), "G2");
    }
}

/// `CTNODE_IT_DRIVER=crun-direct` runs the real tests on the core driver (no podman socket); default is podman.
fn it_crun() -> bool {
    std::env::var("CTNODE_IT_DRIVER").as_deref() == Ok("crun-direct")
}

/// crun-direct with every path under `tmp` and an egress proxy on an ephemeral loopback port.
async fn crun_rt(tmp: &Path) -> (Arc<dyn Runtime>, Arc<monitor::WorkMeter>) {
    println!("{}", crate::crun_direct::doctor_lines().join("\n"));
    assert!(crate::crun_direct::detect_crun_bin().is_some(), "crun missing");
    assert!(crate::crun_direct::detect_pasta_bin().is_some(), "pasta missing");
    let table = Arc::new(crate::wire::SandboxTable::default());
    let pc = crate::egress::proxy::ProxyCfg::new(([127, 0, 0, 1], 0).into());
    let (addr, _proxy) = crate::egress::proxy::serve_bound(pc, table.clone())
        .await
        .expect("egress proxy");
    let mut cfg = crate::crun_direct::CrunDirectCfg::new(tmp.join("crun"), tmp.join("rootfs"));
    cfg.layout = Some(crate::layout::HomeLayout {
        home_dir: tmp.join("home"),
        cache_dir: tmp.join("home/cache"),
        runtime_dir: tmp.join("run"),
    });
    cfg.secrets_dir = Some(tmp.join("secrets"));
    cfg.egress_table = Some(table);
    cfg.proxy_port = addr.port();
    let work = Arc::new(monitor::WorkMeter::new(
        tmp.join("volumes"),
        MonitorCfg::default().interval,
    ));
    let rt: Arc<dyn Runtime> = Arc::new(crate::crun_direct::CrunDirectDriver::new(cfg));
    (rt, work)
}

/// Mounts, processes and bundles still pointing into `tmp`.
fn crun_leftovers(tmp: &Path) -> Vec<String> {
    let mark = tmp.to_string_lossy().into_owned();
    let mut left: Vec<String> = std::fs::read_to_string("/proc/self/mounts")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&mark))
        .map(|l| format!("mount: {l}"))
        .collect();
    for p in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let cmd = std::fs::read(p.path().join("cmdline")).unwrap_or_default();
        let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ");
        if cmd.contains(&mark) && p.file_name().to_string_lossy() != std::process::id().to_string() {
            left.push(format!("proc: {cmd}"));
        }
    }
    for dir in ["crun/bundles", "crun/root"] {
        for e in std::fs::read_dir(tmp.join(dir)).into_iter().flatten().flatten() {
            left.push(format!("{dir}: {:?}", e.file_name()));
        }
    }
    left
}

/// The limits the kernel actually holds for this sandbox (rootless cgroups can be silently absent).
async fn cgroup_limits(rt: &dyn Runtime, id: &str) -> String {
    let Some(dir) = rt.cgroup_dir(id).await else {
        return "no cgroup dir".into();
    };
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default().trim().to_string();
    format!(
        "{} memory.max={} pids.max={} cpu.max={}",
        dir.display(),
        read("memory.max"),
        read("pids.max"),
        read("cpu.max")
    )
}

#[cfg(feature = "runtime-podman")]
/// Node recipe + LocalPodman on the test socket; every container carries `ct.test.run=<tag>`.
async fn real_rt(sock: &str, tmp: &Path, tag: &str) -> (Arc<dyn Runtime>, Arc<monitor::WorkMeter>) {
    if it_crun() {
        return crun_rt(tmp).await;
    }
    let env = |k| std::env::var(k).unwrap_or_default();
    let mut recipe = crate::recipe::NodeRecipe {
        userns: String::new(),
        allow_shared_userns_for_tests: true,
        allow_crun_for_tests: true,
        direct_egress_ready: true,
        ..Default::default()
    };
    recipe.oci_runtime = Some(if env("CTNODE_IT_GVISOR") == "1" {
        crate::recipe::GVISOR_RUNTIME.into()
    } else {
        "crun".into()
    });
    recipe.pkg_cache.enabled = false;
    // the node-owned etc dir lives next to the pkg cache; the default is root-only
    recipe.pkg_cache.dir = tmp.join("pkg").to_string_lossy().into_owned();
    recipe
        .extra_labels
        .insert("ct.test.run".into(), tag.to_string());
    // /work is measured with `du` on the volume dir; the recipe default is the rootful one
    let info = std::process::Command::new("podman")
        .args(["--url", &format!("unix://{sock}"), "info", "--format", "{{.Store.VolumePath}}"])
        .output()
        .expect("podman info");
    recipe.volumes_dir = String::from_utf8_lossy(&info.stdout).trim().into();
    assert!(recipe.volumes_dir.is_dir(), "volume dir not visible: {:?}", recipe.volumes_dir);
    let work = Arc::new(monitor::WorkMeter::new(
        recipe.volumes_dir.clone(),
        MonitorCfg::default().interval,
    ));
    let rt: Arc<dyn Runtime> = Arc::new(
        crate::local::LocalPodman::new(PathBuf::from(sock), recipe).with_work_meter(work.clone()),
    );
    (rt, work)
}

/// Sandbox with an allowlist, one request to a host outside it through the node's proxy.
async fn crun_egress_blocked(be: &Arc<Be>, log: &Log, tag: &str) -> bool {
    let _guard = super::test_global_lock();
    super::set_global(log.sink.clone());
    let spec: SandboxSpec = serde_json::from_value(json!({"key": format!("l-{tag}-eg"),
        "image": "docker.io/library/alpine:3.22.8", "cpus": 0.5, "cpu_weight": 50,
        "memory_bytes": 64u64 << 20, "swap_bytes": 0, "pids": 32, "nofile": 1024, "disk_bytes": 1u64 << 30,
        "egress": "proxy_allowlist", "egress_allow": ["allowed.stats-suite.invalid"], "labels": {"ct.test.run": tag}}))
    .unwrap();
    let id = match run_local(be.clone(), RpcOp::Create { spec }).await {
        Ok(RpcOk::Id { id }) => id,
        other => {
            let why = match other {
                Err(LocalErr::Rt(e)) => e.to_string(),
                Err(LocalErr::NotReady(e)) => format!("{e:#}"),
                Ok(_) => "unexpected answer".into(),
            };
            println!("egress: create failed: {why}");
            super::set_global(Arc::new(NoopSink));
            return false;
        }
    };
    let res = run_local(
        be.clone(),
        RpcOp::Exec {
            id: id.clone(),
            req: ExecReq {
                argv: ["/bin/sh", "-c", "wget -T 5 -O- http://blocked.stats-suite.invalid/ 2>&1"]
                    .map(String::from)
                    .to_vec(),
                workdir: None,
                env: vec![],
                timeout_secs: 15,
                cap: 4096,
            },
        },
    )
    .await;
    if let Ok(RpcOk::Exec { out }) = &res {
        println!("egress exec: {:?} {}", out.exit_code, String::from_utf8_lossy(&out.stdout));
    }
    let ev = log
        .wait_for(Duration::from_secs(5), |e| {
            e.kind == EventKind::EgressBlocked && e.data["host"] == "blocked.stats-suite.invalid"
        })
        .await;
    run(be, RpcOp::Remove { id, purge_work: true }).await;
    super::set_global(Arc::new(NoopSink));
    ev.is_some()
}

#[cfg(feature = "runtime-podman")]
/// Real podman: exec timeout, OOM, pids, disk over, and `true` x 200 with/without the sink.
/// Egress needs the node's proxy bring-up (root nft applier; under rootless podman an internal network cannot
/// reach a listener of this host process), so it is reported as not run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_runtime_faults() {
    let env = |k| std::env::var(k).unwrap_or_default();
    let sock = env("CTNODE_IT_SOCKET");
    if sock.is_empty() && !it_crun() {
        assert_ne!(
            env("CTNODE_IT_REQUIRE"),
            "1",
            "CTNODE_IT_REQUIRE=1 but CTNODE_IT_SOCKET not set"
        );
        println!("skip: CTNODE_IT_SOCKET not set");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let log = Log::open(tmp.path(), "real", 4 << 20, 4096);
    let tag = format!("ut6{:x}{:x}", std::process::id(), now_ms());
    let (rt, work) = real_rt(&sock, tmp.path(), &tag).await;
    let be = Arc::new(Be {
        rt: rt.clone(),
        sink: log.sink.clone(),
    });
    let off = Arc::new(Be {
        rt: rt.clone(),
        sink: Arc::new(NoopSink),
    });
    let key = format!("l-{tag}");
    let spec: SandboxSpec = serde_json::from_value(json!({"key": key, "image": "docker.io/library/alpine:3.22.8",
        "cpus": 0.5, "cpu_weight": 50, "memory_bytes": 64u64 << 20, "swap_bytes": 0, "pids": 32, "nofile": 1024,
        "disk_bytes": 1u64 << 30, "egress": "direct", "labels": {"ct.test.run": tag}}))
    .unwrap();
    let id = match run_local(be.clone(), RpcOp::Create { spec }).await {
        Ok(RpcOk::Id { id }) => id,
        Err(LocalErr::Rt(e)) => panic!("create failed: {e}"),
        Err(LocalErr::NotReady(e)) => panic!("create failed: {e:#}"),
        Ok(_) => panic!("create failed: unexpected answer"),
    };
    // nothing may panic between create and remove
    let _ = run_local(be.clone(), RpcOp::Start { id: id.clone() }).await;
    let sh = |c: &str, secs| RpcOp::Exec {
        id: id.clone(),
        req: ExecReq {
            argv: vec!["/bin/sh".into(), "-c".into(), c.into()],
            workdir: None,
            env: vec![],
            timeout_secs: secs,
            cap: 4096,
        },
    };
    let stop = tokio_util::sync::CancellationToken::new();
    let probe = Arc::new(Probe {
        rt: Some(rt.clone()),
        ..Default::default()
    });
    let cfg = HealthCfg {
        runtime_timeout: Duration::from_secs(5),
        ..health_cfg()
    };
    let health = health::spawn(probe, log.sink.clone(), cfg, stop.clone());
    println!("limits: {}", cgroup_limits(&*rt, &id).await);
    // let the first tick take the baseline
    tokio::time::sleep(HEALTH_INTERVAL * 2).await;
    let mut results: Vec<(&str, Option<bool>)> = Vec::new();
    for (name, cmd, secs) in [
        ("exec_timeout", "sleep 10", 1),
        ("oom", "x=$(head -c 200000000 /dev/zero | tr '\\0' a); echo ${#x}", 30),
        ("pids", "for i in $(seq 200); do sleep 3 & done; wait", 30),
    ] {
        let before = log::tail(&log.dir, 0, 500, &[]).map_or(0, |t| t.next_seq);
        run(&be, sh(cmd, secs)).await;
        let ev = log
            .wait_for(Duration::from_secs(5), |e| {
                e.seq > before
                    && match name {
                        "exec_timeout" => e.data["timed_out"] == true,
                        "oom" => e.kind == EventKind::OomKill,
                        _ => e.kind == EventKind::PidsMax,
                    }
            })
            .await;
        let found = ev.is_some();
        results.push((name, Some(found)));
    }
    stop.cancel();
    let _ = health.await;
    // /work, not /tmp: /tmp is a tmpfs charged to memory, not to the disk limit
    let _ = run_local(be.clone(), RpcOp::Start { id: id.clone() }).await; // OOM/pids may have stopped it
    run(&be, sh("head -c 50000000 /dev/zero > /work/f", 30)).await;
    let limits = HashMap::from([(key.clone(), (1u64 << 20, false))]);
    // the daemon's disk task: measure /work, then check the limits
    let mut evs = monitor::refresh(&*rt, &work, &limits, 1, u32::MAX).await;
    evs.extend(monitor::tick(&*rt, &limits, &mut HashMap::new(), &MonitorCfg::default()).await);
    for ev in evs {
        log.sink.emit(from_node_event(&ev));
    }
    let disk = log
        .wait_for(Duration::from_secs(5), |e| e.kind == EventKind::DiskOver)
        .await;
    results.push(("disk_over", Some(disk.is_some())));
    let egress = if it_crun() {
        Some(crun_egress_blocked(&be, &log, &tag).await)
    } else {
        None
    };
    results.push(("egress_blocked", egress));

    // a stopped crun container cannot be started again: restart it
    if it_crun() {
        rt.restart(&id).await.expect("restart");
    } else {
        let _ = run_local(be.clone(), RpcOp::Start { id: id.clone() }).await;
    }
    let (mut t_off, mut t_on) = (Vec::new(), Vec::new());
    for i in 0..400 {
        let (b, times) = if i % 2 == 0 {
            (&off, &mut t_off)
        } else {
            (&be, &mut t_on)
        };
        let t = Instant::now();
        run(b, sh("true", 10)).await;
        times.push(t.elapsed().as_micros() as u64);
    }
    run(
        &be,
        RpcOp::Remove {
            id: id.clone(),
            purge_work: true,
        },
    )
    .await;
    if it_crun() {
        let left = crun_leftovers(tmp.path());
        println!("leftovers: {left:?}");
        assert!(left.is_empty(), "{left:?}");
    } else {
        let podman = crate::podman::Podman::new(PathBuf::from(&sock));
        let (net, vol) = crate::net::names(&key);
        let _ = podman.network_remove(&net).await;
        let _ = podman.volume_remove(&vol).await;
    }

    let (off95, on95) = (pct(&mut t_off, 95), pct(&mut t_on, 95));
    let overhead = (on95 as f64 - off95 as f64) * 100.0 / off95.max(1) as f64;
    let detected = results.iter().filter(|r| r.1 == Some(true)).count();
    let mut t = Table::default();
    for (name, r) in &results {
        let value = match r {
            Some(true) => "phát hiện",
            Some(false) => "không phát hiện (không có tín hiệu)",
            None => "chưa chạy (cần proxy của node)",
        };
        t.row("G1r", name, value.into(), "phát hiện", *r, 1);
    }
    let perf_on = !cfg!(debug_assertions) && env("CTNODE_STATS_PERF") == "1";
    t.row(
        "G2",
        "overhead exec p95 (`true`)",
        format!("{overhead:.2}% (tắt {off95} us, bật {on95} us)"),
        "<= 3%",
        perf_on.then_some(overhead <= 3.0),
        200,
    );
    let md = format!(
        "# Usage telemetry: runtime thật\n\nG1r: {detected}/{} lớp (ngưỡng >= 4)\n\n\
         | Nhóm | Chỉ tiêu | Giá trị | Ngưỡng | Kết quả | n |\n| --- | --- | --- | --- | --- | ---: |\n{}",
        results.len(),
        t.md
    );
    let report = json!({
        "detection": results.iter().map(|(n, r)| (n.to_string(), json!(r))).collect::<serde_json::Map<_, _>>(),
        "overhead": {"exec_p95_us_off": off95, "exec_p95_us_on": on95, "overhead_p95_pct": overhead},
    });
    write_report("usage-stats-real", &report, &md);
    // the verdict is the report's; the run itself only insists on the synchronous exec signal
    assert_eq!(results[0].1, Some(true), "exec timeout not recorded");
}

// ---- G2 re-measure: interleaved A/B on the real runtime ----

const G2_SEED: u64 = 0x5eed_2026_1223;
const G2_ROUNDS: usize = 3;
const G2_PAIRS: usize = 500;
const G2_WARMUP: usize = 20;

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn load1() -> f64 {
    let s = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    s.split(' ').next().and_then(|v| v.parse().ok()).unwrap_or(0.0)
}

/// Samples of one round (or pooled), us; `tel_ns` = telemetry code time of each sink-on exec.
#[derive(Default)]
struct Ab {
    off: Vec<u64>,
    on: Vec<u64>,
    tel_ns: Vec<u64>,
}

impl Ab {
    fn stats(&self) -> Value {
        let (mut off, mut on, mut tel) = (self.off.clone(), self.on.clone(), self.tel_ns.clone());
        let diff: Vec<i64> = on.iter().zip(&off).map(|(&a, &b)| a as i64 - b as i64).collect();
        // `pct` is unsigned: shift by the minimum and back
        let min = diff.iter().copied().min().unwrap_or(0);
        let mut shifted: Vec<u64> = diff.iter().map(|d| (d - min) as u64).collect();
        let (off95, on95) = (pct(&mut off, 95), pct(&mut on, 95));
        json!({"n": self.off.len(), "off_p50_us": pct(&mut off, 50), "off_p95_us": off95,
            "on_p50_us": pct(&mut on, 50), "on_p95_us": on95,
            "overhead_p95_pct": overhead_pct(off95, on95),
            "diff_p50_us": pct(&mut shifted, 50) as i64 + min,
            "diff_p95_us": pct(&mut shifted, 95) as i64 + min,
            "telemetry_p50_us": pct(&mut tel, 50) as f64 / 1e3,
            "telemetry_p95_us": pct(&mut tel, 95) as f64 / 1e3})
    }
}

#[cfg(feature = "runtime-podman")]
/// Spec G2 on real podman: every pair runs one exec with the sink off and one with it on, order drawn from a fixed
/// seed. Needs `--release`, `CTNODE_IT_SOCKET`, `CTNODE_STATS_PERF=1`; run alone (the telemetry probe is global).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_g2_interleaved() {
    let env = |k| std::env::var(k).unwrap_or_default();
    let sock = env("CTNODE_IT_SOCKET");
    if (sock.is_empty() && !it_crun()) || env("CTNODE_STATS_PERF") != "1" || cfg!(debug_assertions) {
        println!("skip: needs --release, CTNODE_IT_SOCKET and CTNODE_STATS_PERF=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let log = Log::open(tmp.path(), "g2", 4 << 20, 4096);
    let tag = format!("utg2{:x}{:x}", std::process::id(), now_ms());
    let (rt, _work) = real_rt(&sock, tmp.path(), &tag).await;
    let be = |sink: Arc<dyn EventSink>| {
        Arc::new(Be {
            rt: rt.clone(),
            sink,
        })
    };
    let off = be(Arc::new(NoopSink));
    let on = be(log.sink.clone());
    let key = format!("l-{tag}");
    let spec: SandboxSpec = serde_json::from_value(json!({"key": key, "image": "docker.io/library/alpine:3.22.8",
        "cpus": 0.5, "cpu_weight": 50, "memory_bytes": 64u64 << 20, "swap_bytes": 0, "pids": 32, "nofile": 1024,
        "disk_bytes": 1u64 << 30, "egress": "direct", "labels": {"ct.test.run": tag}}))
    .unwrap();
    let id = match run_local(on.clone(), RpcOp::Create { spec }).await {
        Ok(RpcOk::Id { id }) => id,
        Err(LocalErr::Rt(e)) => panic!("create failed: {e}"),
        Err(LocalErr::NotReady(e)) => panic!("create failed: {e:#}"),
        Ok(_) => panic!("create failed: unexpected answer"),
    };
    // nothing may panic between create and remove
    let _ = run_local(on.clone(), RpcOp::Start { id: id.clone() }).await;
    let exec_true = || RpcOp::Exec {
        id: id.clone(),
        req: ExecReq {
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            workdir: None,
            env: vec![],
            timeout_secs: 10,
            cap: 4096,
        },
    };
    let (mut rng, mut failed) = (G2_SEED, 0usize);
    let mut all = Ab::default();
    let mut rounds = Vec::new();
    for round in 1..=G2_ROUNDS {
        let load_before = load1();
        let waited = Instant::now();
        while load1() > 3.0 && waited.elapsed() < Duration::from_secs(120) {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let (load_start, wait_s) = (load1(), waited.elapsed().as_secs());
        let mut ab = Ab::default();
        for pair in 0..G2_WARMUP + G2_PAIRS {
            // a broken sandbox would otherwise burn 10 s per exec
            if failed > 5 {
                break;
            }
            let on_first = xorshift(&mut rng) >> 63 == 1;
            for with in [on_first, !on_first] {
                TELEMETRY_NS.store(0, Ordering::Relaxed);
                let be = if with { on.clone() } else { off.clone() };
                let t = Instant::now();
                let res = run_local(be, exec_true()).await;
                let us = t.elapsed().as_micros() as u64;
                let tel = TELEMETRY_NS.load(Ordering::Relaxed);
                if !matches!(&res, Ok(RpcOk::Exec { out }) if out.exit_code == Some(0) && !out.timed_out) {
                    failed += 1;
                }
                if pair < G2_WARMUP {
                    continue;
                }
                if with {
                    ab.on.push(us);
                    ab.tel_ns.push(tel);
                } else {
                    ab.off.push(us);
                }
            }
        }
        let mut s = ab.stats();
        s["round"] = json!(round);
        s["load_before"] = json!(load_before);
        s["load_start"] = json!(load_start);
        s["load_after"] = json!(load1());
        s["waited_s"] = json!(wait_s);
        println!("{s}");
        rounds.push(s);
        all.off.extend(&ab.off);
        all.on.extend(&ab.on);
        all.tel_ns.extend(&ab.tel_ns);
    }
    let removed = run_local(
        on.clone(),
        RpcOp::Remove {
            id: id.clone(),
            purge_work: true,
        },
    )
    .await
    .is_ok();
    if it_crun() {
        let left = crun_leftovers(tmp.path());
        println!("leftovers: {left:?}");
        assert!(left.is_empty(), "{left:?}");
    } else {
        let podman = crate::podman::Podman::new(PathBuf::from(&sock));
        let (net, vol) = crate::net::names(&key);
        let _ = podman.network_remove(&net).await;
        let _ = podman.volume_remove(&vol).await;
    }

    let report = json!({"seed": format!("{G2_SEED:#x}"), "tag": tag, "warmup_pairs": G2_WARMUP,
        "pooled": all.stats(), "rounds": rounds, "failed_execs": failed, "removed": removed,
        "dropped": log.sink.dropped(),
        "samples": {"off_us": all.off, "on_us": all.on, "telemetry_ns": all.tel_ns}});
    let md = format!(
        "pooled: {}\nrounds: {}\nfailed={failed} removed={removed}\n",
        report["pooled"], report["rounds"]
    );
    write_report("usage-stats-g2-raw", &report, &md);
    let n = G2_ROUNDS * G2_PAIRS;
    assert_eq!((failed, all.off.len(), all.on.len()), (0, n, n));
}
