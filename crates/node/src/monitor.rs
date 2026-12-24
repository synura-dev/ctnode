//! Node monitor: measures each running sandbox's writable layer + /work volume and stops (and
//! reports) sandboxes that stay over `disk_bytes` for `disk_fails_stop` consecutive ticks.
use crate::crun_direct::userns::setns_pre_exec;
use std::os::fd::{AsRawFd, OwnedFd};
use ctcommon::proto::NodeEvent;
use ctcommon::Runtime;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct MonitorCfg {
    pub interval: Duration,
    /// consecutive over-limit ticks before the sandbox is stopped; used > 1.25 x limit stops at the first tick
    pub disk_fails_stop: u32,
    /// consecutive failed /work measurements before the sandbox is stopped as `disk_unmeasurable` (6 x 10s ~ 1 min)
    pub measure_fails_stop: u32,
    /// reserved: CpuHot events are not produced in P1
    pub cpu_hot_secs: u64,
}
impl Default for MonitorCfg {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(10),
            disk_fails_stop: 2,
            measure_fails_stop: 6,
            cpu_hot_secs: 60,
        }
    }
}

/// Writable layer + /work volume: everything a sandbox can write.
pub fn total_used(rw: u64, work: Option<u64>) -> u64 {
    rw.saturating_add(work.unwrap_or(0))
}

/// `du -sB1 <path>` (allocated blocks, so sparse files and many small files count as on disk), niced
/// (cpu + io idle). Any failure (spawn, timeout, exit != 0 such as permission denied, empty output)
/// is an Err carrying status + stderr: a partial total is never returned.
pub async fn du_bytes(p: &std::path::Path, timeout: Duration) -> Result<u64, String> {
    let mut cmd = tokio::process::Command::new("du");
    cmd.arg("-sB1").arg(p).kill_on_drop(true);
    background(&mut cmd);
    let o = tokio::time::timeout(timeout, cmd.output())
    .await
    .map_err(|_| format!("du {} timed out after {timeout:?}", p.display()))?
    .map_err(|e| format!("du {}: {e}", p.display()))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        return Err(format!(
            "du {}: {} {}",
            p.display(),
            o.status,
            err.lines().next().unwrap_or("")
        ));
    }
    String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("du {}: empty output", p.display()))
}

/// `usage_usec` of `<cgroup>/cpu.stat`.
pub fn usage_usec(cgroup: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(cgroup.join("cpu.stat"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("usage_usec "))?
        .trim()
        .parse()
        .ok()
}

/// cpu nice 19 and io class idle, set in the child itself (no `nice` / `ionice` processes; `du` behind
/// `nsenter` inherits both). Best effort: a refusal leaves the child at normal priority.
fn background(cmd: &mut tokio::process::Command) {
    // SAFETY: the closure makes only async-signal-safe system calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::setpriority(libc::PRIO_PROCESS, 0, 19);
            // IOPRIO_WHO_PROCESS, this process, IOPRIO_CLASS_IDLE
            #[cfg(target_os = "linux")]
            libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13);
            Ok(())
        });
    }
}

/// The `total` line of `du -c`.
fn parse_du_total(stdout: &str) -> Option<u64> {
    let (n, label) = stdout.lines().last()?.split_once('\t')?;
    if label != "total" {
        return None;
    }
    n.parse().ok()
}

/// One `du -c` over `paths` (no shell; `--` ends the options), behind the command `prefix` (empty =
/// plain), in the background (see `background`).
async fn du_run(paths: &[&PathBuf], prefix: &[OsString]) -> std::io::Result<Output> {
    du_run_in(paths, prefix, None).await
}

/// `du_run` that first joins the user namespace `userns`.
async fn du_run_in(
    paths: &[&PathBuf],
    prefix: &[OsString],
    userns: Option<&Arc<OwnedFd>>,
) -> std::io::Result<Output> {
    let mut argv: Vec<&OsStr> = prefix.iter().map(OsString::as_os_str).collect();
    argv.extend(["du", "-sB1", "-c", "-x", "-P", "--"].map(OsStr::new));
    argv.extend(paths.iter().map(|p| p.as_os_str()));
    let mut cmd = tokio::process::Command::new(argv[0]);
    cmd.args(&argv[1..]).env("LC_ALL", "C").kill_on_drop(true);
    background(&mut cmd);
    if let Some(fd) = userns {
        let mut join = setns_pre_exec(fd.as_raw_fd(), None);
        // SAFETY: the hook only calls `setns`; `userns` outlives the spawn.
        unsafe { cmd.pre_exec(move || join()) };
    }
    cmd.output().await
}

/// The first "Permission denied" line of du's stderr.
fn denied(stderr: &[u8]) -> Option<String> {
    String::from_utf8_lossy(stderr)
        .lines()
        .find(|l| l.contains("Permission denied"))
        .map(Into::into)
}

/// Allocated bytes of all `paths` together (a hardlink counts once, symlinks are not followed, other
/// filesystems are not entered). Missing paths are skipped. On "Permission denied" it runs once more
/// behind the `enter` command prefix (`nsenter` into the sandbox's user namespace). Any remaining failure
/// is an Err: a partial total is never returned. `timeout` covers both runs.
pub async fn du_bytes_multi(
    paths: &[PathBuf],
    timeout: Duration,
    enter: Option<&[OsString]>,
) -> Result<u64, String> {
    du_bytes_in(paths, timeout, enter, None).await
}

async fn du_bytes_in(
    paths: &[PathBuf],
    timeout: Duration,
    enter: Option<&[OsString]>,
    userns: Option<&Arc<OwnedFd>>,
) -> Result<u64, String> {
    // only NotFound is skipped: a path we may not stat must reach du and fail there
    let paths: Vec<&PathBuf> = paths
        .iter()
        .filter(|p| {
            !matches!(p.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
        .collect();
    let Some(first) = paths.first().map(|p| p.display()) else {
        return Ok(0);
    };
    let run = async {
        let o = du_run_in(&paths, &[], userns).await?;
        match enter {
            Some(pre) if !o.status.success() && denied(&o.stderr).is_some() => {
                du_run(&paths, pre).await
            }
            _ => Ok(o),
        }
    };
    let o = tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| format!("du {first} timed out after {timeout:?}"))?
        .map_err(|e: std::io::Error| format!("du {first}: {e}"))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        let line = denied(&o.stderr).unwrap_or_else(|| err.lines().next().unwrap_or("").into());
        return Err(format!("du {first}: {} {line}", o.status));
    }
    parse_du_total(&String::from_utf8_lossy(&o.stdout))
        .ok_or_else(|| format!("du {first}: no total"))
}

/// Where a key's bytes live.
pub enum MeterPaths {
    /// `<volumes_dir>/ctv-<key>/_data` (the Podman /work volume).
    PodmanVolume(PathBuf),
    /// Any set of directories per key, summed by `du_bytes_multi`.
    Dirs(Arc<dyn Fn(&str) -> Vec<PathBuf> + Send + Sync>),
}

/// How the bytes of one key can be measured right now.
pub enum DuAccess {
    /// Running: `du`, run once more behind this command prefix on "Permission denied".
    Run(Vec<OsString>),
    /// Stopped: `du` inside this user namespace, which reads what its sub-uids own.
    InUserns(Arc<OwnedFd>),
    /// Not running, so it cannot grow: no `du`. The last measured value stands, else `ceiling`.
    Stopped { ceiling: u64 },
}

/// Asks the runtime for the `DuAccess` of a key; Err counts as a failed measurement.
pub type AccessFn = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<DuAccess, String>> + Send>> + Send + Sync,
>;

/// CPU time (us) used so far by the cgroup of a key; None = unknown (the key is then measured).
///
/// A key whose reading has not moved since its last good measurement keeps that value (no `du`): a
/// sandbox cannot write without running. `write` and `mmap` page faults are charged to its cgroup,
/// overlayfs runs in the kernel on behalf of the calling process, and delayed allocation is already
/// in `st_blocks`. The reading is taken before `du`, so writes during `du` are seen by the next pass.
/// Writes the daemon makes itself cost the sandbox nothing: they must call `bump`.
///
/// What can slip past: bytes that reach the measured dirs later than the CPU that caused them (page
/// writeback, async I/O completing in kernel threads), a process migrated out of the cgroup, or a
/// write too small to move the microsecond counter. All of it is bounded by `max_age` of `with_idle`:
/// a value that old is measured again whatever the reading says.
pub type IdleFn = Arc<dyn Fn(&str) -> Option<u64> + Send + Sync>;

#[derive(Default)]
struct MeterState {
    last: HashMap<String, (u64, Instant)>,
    /// when the last measurement (successful or not) finished
    attempt: HashMap<String, Instant>,
    inflight: HashSet<String>,
    errs: HashMap<String, u32>,
    alerted: HashSet<String>,
    /// `IdleFn` reading taken before the last good measurement
    cpu: HashMap<String, u64>,
    /// bumped since the last measurement started
    dirty: HashSet<String>,
    /// last good measurement was taken stopped: nothing can have written since
    stopped: HashSet<String>,
    /// the cached value must not be served as fresh
    expired: HashSet<String>,
}

/// Clears the key's in-flight mark when a measurement ends, also when the future is cancelled.
struct Inflight<'a>(&'a WorkMeter, String);
impl Drop for Inflight<'_> {
    fn drop(&mut self) {
        self.0.st().inflight.remove(&self.1);
    }
}

/// Size per sandbox key (see `MeterPaths`), cached (fresh for `ttl`), one
/// measurement per key at a time. Owned by the node agent and shared with `LocalPodman` (no global state).
pub struct WorkMeter {
    paths: MeterPaths,
    /// Only for `MeterPaths::Dirs`; unset = always a plain `du`.
    access: Option<AccessFn>,
    ttl: Duration,
    timeout: Duration,
    /// Set by `with_idle`: the reader and the oldest a skipped value may get.
    idle: Option<(IdleFn, Duration)>,
    st: Mutex<MeterState>,
}
impl WorkMeter {
    /// ttl = 2 x interval; du timeout just under the interval, floor 5s, max 20s.
    pub fn new(volumes_dir: PathBuf, interval: Duration) -> Self {
        Self::with_paths(MeterPaths::PodmanVolume(volumes_dir), interval)
    }
    pub fn with_paths(paths: MeterPaths, interval: Duration) -> Self {
        if interval < Duration::from_secs(6) {
            tracing::warn!("monitor interval {interval:?} is below the 5s du timeout floor: measurement passes may overlap");
        }
        Self::build(
            paths,
            interval * 2,
            (interval * 9 / 10).clamp(Duration::from_secs(5), Duration::from_secs(20)),
        )
    }
    pub fn with(volumes_dir: PathBuf, ttl: Duration, timeout: Duration) -> Self {
        Self::build(MeterPaths::PodmanVolume(volumes_dir), ttl, timeout)
    }
    fn build(paths: MeterPaths, ttl: Duration, timeout: Duration) -> Self {
        Self {
            paths,
            access: None,
            ttl,
            timeout,
            idle: None,
            st: Default::default(),
        }
    }
    /// Ask `access` how to measure each key of `Dirs`.
    pub fn with_access(mut self, access: AccessFn) -> Self {
        self.access = Some(access);
        self
    }
    pub fn with_idle(mut self, usage: IdleFn, max_age: Duration) -> Self {
        self.idle = Some((usage, max_age));
        self
    }
    fn st(&self) -> std::sync::MutexGuard<'_, MeterState> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// Size from the cache. A measurement is only started when none ran within `ttl` (RPC path before the
    /// first pass); after a failed one the last known value (or Err) is returned without running du again.
    pub async fn work(&self, key: &str) -> Result<u64, String> {
        {
            let s = self.st();
            let last = s.last.get(key);
            if let Some((v, t)) = last {
                if t.elapsed() <= self.ttl && !s.expired.contains(key) {
                    return Ok(*v);
                }
            }
            if s.attempt.get(key).is_some_and(|t| t.elapsed() <= self.ttl) {
                return last
                    .map(|l| l.0)
                    .ok_or_else(|| "work size not measurable".into());
            }
        }
        self.measure(key).await
    }
    /// Forces a measurement. On failure the last known value is used (errors are counted and logged,
    /// never turned into 0); no last value -> Err. A measurement already running for the key is not duplicated.
    pub async fn measure(&self, key: &str) -> Result<u64, String> {
        crate::net::valid_key(key).map_err(|e| e.to_string())?;
        if !self.st().inflight.insert(key.to_string()) {
            return self
                .st()
                .last
                .get(key)
                .map(|l| l.0)
                .ok_or_else(|| "measurement already running".into());
        }
        let _guard = Inflight(self, key.to_string()); // declared before `s`: `s` is released first on drop
        let sample = self.idle.as_ref().and_then(|(f, _)| f(key));
        let settled;
        {
            let mut s = self.st();
            if let Some((_, max_age)) = &self.idle {
                let same = sample.is_some()
                    && s.cpu.get(key) == sample.as_ref()
                    && !s.dirty.contains(key)
                    && !s.errs.contains_key(key);
                if let Some((v, t)) = s.last.get(key) {
                    if same && t.elapsed() < *max_age {
                        return Ok(*v);
                    }
                }
            }
            // kept only by a measurement that completes: a failed or cancelled one is not skipped next time
            s.cpu.remove(key);
            settled = s.stopped.remove(key)
                && !s.dirty.contains(key)
                && !s.errs.contains_key(key);
            s.dirty.remove(key);
            s.expired.remove(key);
        }
        let mut in_userns = false;
        let r = match &self.paths {
            MeterPaths::PodmanVolume(dir) => {
                let p = dir.join(crate::net::names(key).1).join("_data");
                du_bytes(&p, self.timeout).await
            }
            MeterPaths::Dirs(dirs) => {
                let access = match &self.access {
                    Some(f) => tokio::time::timeout(self.timeout, f(key.to_string()))
                        .await
                        .unwrap_or_else(|_| Err(format!("state of {key} timed out"))),
                    None => Ok(DuAccess::Run(vec![])),
                };
                match access {
                    Ok(DuAccess::Run(pre)) => {
                        let enter = (!pre.is_empty()).then_some(pre.as_slice());
                        du_bytes_multi(&dirs(key), self.timeout, enter).await
                    }
                    Ok(DuAccess::InUserns(userns)) => {
                        in_userns = true;
                        if let Some((_, max_age)) = &self.idle {
                            let mut s = self.st();
                            if let Some((v, t)) = s.last.get(key).copied() {
                                if settled && t.elapsed() < *max_age {
                                    s.stopped.insert(key.to_string());
                                    return Ok(v);
                                }
                            }
                        }
                        du_bytes_in(&dirs(key), self.timeout, None, Some(&userns)).await
                    }
                    Ok(DuAccess::Stopped { ceiling }) => {
                        let mut s = self.st();
                        s.errs.remove(key);
                        s.alerted.remove(key);
                        // `ceiling` is a reservation, not a measurement: never cached.
                        // shortcut: bytes written between the last pass and the stop stay uncounted;
                        // a `du` helper for stopped sandboxes can come if that ever matters
                        return Ok(s.last.get(key).map_or(ceiling, |l| l.0));
                    }
                    Err(e) => Err(e),
                }
            }
        };
        let mut s = self.st();
        s.attempt.insert(key.to_string(), Instant::now());
        match r {
            Ok(v) => {
                s.last.insert(key.to_string(), (v, Instant::now()));
                if let Some(u) = sample {
                    s.cpu.insert(key.to_string(), u);
                }
                if in_userns {
                    s.stopped.insert(key.to_string());
                }
                s.errs.remove(key);
                s.alerted.remove(key);
                Ok(v)
            }
            Err(e) => {
                let n = s.errs.entry(key.to_string()).or_insert(0);
                *n += 1;
                match *n {
                    1 => tracing::warn!("work size of {key}: {e}"),
                    3 => tracing::error!("work size of {key} failed 3 times in a row: {e}"),
                    _ => {}
                }
                s.last.get(key).map(|l| l.0).ok_or(e)
            }
        }
    }
    /// Adds bytes just written through the API to the cached size (corrected by the next measurement),
    /// which is then not skipped as idle. `bytes` = 0 only asks for that measurement.
    pub fn bump(&self, key: &str, bytes: u64) {
        let mut s = self.st();
        s.dirty.insert(key.to_string());
        if let Some(l) = s.last.get_mut(key) {
            l.0 = l.0.saturating_add(bytes);
        }
    }
    /// The sandbox changed state: the next read measures again (the value stays as fallback).
    pub fn expire(&self, key: &str) {
        let mut s = self.st();
        s.attempt.remove(key);
        s.cpu.remove(key);
        s.stopped.remove(key);
        s.expired.insert(key.to_string());
    }
    #[cfg(test)]
    pub(crate) fn is_dirty(&self, key: &str) -> bool {
        self.st().dirty.contains(key)
    }
    /// Consecutive failed measurements of a key.
    pub fn fail_count(&self, key: &str) -> u32 {
        self.st().errs.get(key).copied().unwrap_or(0)
    }
    /// Keys whose measurement has now failed >= 3 times in a row; each key is reported once until it recovers.
    pub fn newly_failing(&self) -> Vec<String> {
        let mut s = self.st();
        let bad: Vec<String> = s
            .errs
            .iter()
            .filter(|(_, n)| **n >= 3)
            .map(|(k, _)| k.clone())
            .collect();
        bad.into_iter()
            .filter(|k| s.alerted.insert(k.clone()))
            .collect()
    }
    pub fn forget(&self, key: &str) {
        let mut s = self.st();
        s.last.remove(key);
        s.attempt.remove(key);
        s.errs.remove(key);
        s.alerted.remove(key);
        s.cpu.remove(key);
        s.dirty.remove(key);
        s.stopped.remove(key);
        s.expired.remove(key);
    }
    /// Forget sandboxes that are gone.
    pub fn retain(&self, keys: &HashSet<String>) {
        let mut s = self.st();
        s.last.retain(|k, _| keys.contains(k));
        s.attempt.retain(|k, _| keys.contains(k));
        s.errs.retain(|k, _| keys.contains(k));
        s.alerted.retain(|k| keys.contains(k));
        s.cpu.retain(|k, _| keys.contains(k));
        s.dirty.retain(|k| keys.contains(k));
        s.stopped.retain(|k| keys.contains(k));
        s.expired.retain(|k| keys.contains(k));
    }
    #[cfg(test)]
    fn seed(&self, key: &str, v: u64) {
        self.st().last.insert(key.into(), (v, Instant::now()));
    }
}

/// Disk-measurement pass (own task, not the egress loop): `du` of /work for every running sandbox that
/// has a limit, at most `par` at a time. A sandbox whose size could not be measured `unmeasurable_after`
/// times in a row is stopped (DiskUnmeasurable + Stopped): otherwise a tree too big to `du` escapes the cap.
/// MeasureFailed is a warning event after 3 failures.
pub async fn refresh(
    rt: &dyn Runtime,
    meter: &WorkMeter,
    limits: &HashMap<String, (u64, bool)>,
    par: usize,
    unmeasurable_after: u32,
) -> Vec<NodeEvent> {
    refresh_except(rt, meter, limits, par, unmeasurable_after, &HashSet::new()).await
}

/// `refresh`, but keys in `hard_capped` (kernel-enforced disk cap) are measured for reporting and never stopped as unmeasurable.
pub async fn refresh_except(
    rt: &dyn Runtime,
    meter: &WorkMeter,
    limits: &HashMap<String, (u64, bool)>,
    par: usize,
    unmeasurable_after: u32,
    hard_capped: &HashSet<String>,
) -> Vec<NodeEvent> {
    use futures_util::stream::{self, StreamExt};
    let Ok(list) = rt.list().await else {
        return vec![];
    };
    let run: Vec<_> = list
        .iter()
        .filter(|s| s.state == "running" && limits.contains_key(&s.key))
        .collect();
    meter.retain(&run.iter().map(|s| s.key.clone()).collect());
    stream::iter(run.iter().map(|s| s.key.clone()))
        .for_each_concurrent(par.max(1), |k| async move {
            let _ = meter.measure(&k).await;
        })
        .await;
    let mut ev = vec![];
    for s in run {
        if meter.fail_count(&s.key) >= unmeasurable_after.max(1) && !hard_capped.contains(&s.key) {
            stop_unmeasurable(rt, meter, &s.key, &s.id, &mut ev).await;
        }
    }
    ev.extend(
        meter
            .newly_failing()
            .into_iter()
            .map(|key| NodeEvent::MeasureFailed { key }),
    );
    ev
}

async fn stop_unmeasurable(
    rt: &dyn Runtime,
    meter: &WorkMeter,
    key: &str,
    id: &str,
    ev: &mut Vec<NodeEvent>,
) {
    ev.push(NodeEvent::DiskUnmeasurable { key: key.into() });
    match rt.stop(id, 5).await {
        Ok(()) => ev.push(NodeEvent::Stopped { key: key.into() }),
        Err(e) => tracing::warn!("monitor: stop {key} (disk unmeasurable): {e}"),
    }
    meter.forget(key); // a restarted sandbox starts clean
}

/// `refresh` + `tick` in one, per sandbox: each is judged (and stopped) as soon as its own measurement
/// returns, so a slow `du` elsewhere does not delay it.
pub async fn refresh_and_tick(
    rt: &dyn Runtime,
    meter: &WorkMeter,
    limits: &HashMap<String, (u64, bool)>,
    par: usize,
    fails: &mut HashMap<String, u32>,
    cfg: &MonitorCfg,
) -> Vec<NodeEvent> {
    use futures_util::stream::{self, StreamExt};
    let Ok(list) = rt.list().await else {
        return vec![];
    };
    fails.retain(|k, _| list.iter().any(|s| &s.key == k));
    let run: Vec<(String, String, u64, u32)> = list
        .into_iter()
        .filter(|s| s.state == "running")
        .filter_map(|s| {
            let disk = limits.get(&s.key)?.0;
            let n = fails.remove(&s.key).unwrap_or(0);
            Some((s.key, s.id, disk, n))
        })
        .collect();
    meter.retain(&run.iter().map(|s| s.0.clone()).collect());
    let done: Vec<(String, u32, Vec<NodeEvent>)> = stream::iter(run)
        .map(|(key, id, disk, mut n)| async move {
            let _ = meter.measure(&key).await;
            let mut ev = vec![];
            if meter.fail_count(&key) >= cfg.measure_fails_stop.max(1) {
                stop_unmeasurable(rt, meter, &key, &id, &mut ev).await;
            } else {
                judge(rt, &key, &id, disk, &mut n, cfg, &mut ev).await;
            }
            (key, n, ev)
        })
        .buffer_unordered(par.max(1))
        .collect()
        .await;
    let mut ev = vec![];
    for (key, n, e) in done {
        if n > 0 {
            fails.insert(key, n);
        }
        ev.extend(e);
    }
    ev.extend(
        meter
            .newly_failing()
            .into_iter()
            .map(|key| NodeEvent::MeasureFailed { key }),
    );
    ev
}

/// Stops one running sandbox that is over `disk`; `n` counts its consecutive over-limit passes.
async fn judge(
    rt: &dyn Runtime,
    key: &str,
    id: &str,
    disk: u64,
    n: &mut u32,
    cfg: &MonitorCfg,
    ev: &mut Vec<NodeEvent>,
) {
    let Ok(Some(rw)) = rt.disk_used(id).await else {
        return;
    };
    let used = rw; // Runtime::disk_used = rw layer + /work (cached WorkMeter)
    if used <= disk {
        *n = 0;
        return;
    }
    *n += 1;
    if *n >= cfg.disk_fails_stop.max(1) || used.saturating_mul(4) > disk.saturating_mul(5) {
        *n = 0;
        ev.push(NodeEvent::DiskOver { key: key.into() });
        match rt.stop(id, 5).await {
            Ok(()) => ev.push(NodeEvent::Stopped { key: key.into() }),
            Err(e) => tracing::warn!("monitor: stop {key} over disk: {e}"),
        }
    }
}

/// key -> (disk_bytes, free plan). Persisted so limits survive an agent restart.
pub struct LimitStore {
    path: PathBuf,
    map: Mutex<HashMap<String, (u64, bool)>>,
}
impl LimitStore {
    pub fn open(path: PathBuf) -> Self {
        let map = match std::fs::read_to_string(&path) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                tracing::warn!(
                    "limits file {} unreadable ({e}); limits are rebuilt from container labels",
                    path.display()
                );
                Default::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => {
                tracing::warn!(
                    "limits file {}: {e}; limits are rebuilt from container labels",
                    path.display()
                );
                Default::default()
            }
        };
        Self {
            path,
            map: Mutex::new(map),
        }
    }
    fn flush(&self, m: &HashMap<String, (u64, bool)>) {
        let r = (|| -> std::io::Result<()> {
            let tmp = self.path.with_extension("tmp");
            let mut f = std::fs::File::create(&tmp)?;
            std::io::Write::write_all(&mut f, serde_json::to_string(m)?.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        if let Err(e) = r {
            tracing::warn!("limits file {}: write failed: {e}", self.path.display());
        }
    }
    pub fn set(&self, key: &str, disk: u64, free: bool) {
        let mut m = self.map.lock().unwrap();
        m.insert(key.into(), (disk, free));
        self.flush(&m);
    }
    pub fn remove(&self, key: &str) {
        let mut m = self.map.lock().unwrap();
        if m.remove(key).is_some() {
            self.flush(&m);
        }
    }
    pub fn snapshot(&self) -> HashMap<String, (u64, bool)> {
        self.map.lock().unwrap().clone()
    }
}

/// One monitor pass. `fails` carries the consecutive over-limit counters between ticks.
pub async fn tick(
    rt: &dyn Runtime,
    limits: &HashMap<String, (u64, bool)>,
    fails: &mut HashMap<String, u32>,
    cfg: &MonitorCfg,
) -> Vec<NodeEvent> {
    let mut ev = vec![];
    let Ok(list) = rt.list().await else { return ev };
    fails.retain(|k, _| list.iter().any(|s| &s.key == k));
    for s in list.iter().filter(|s| s.state == "running") {
        let Some(&(disk, _free)) = limits.get(&s.key) else {
            continue;
        };
        let mut n = fails.remove(&s.key).unwrap_or(0);
        judge(rt, &s.key, &s.id, disk, &mut n, cfg, &mut ev).await;
        if n > 0 {
            fails.insert(s.key.clone(), n);
        }
    }
    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_persist_and_corrupt_file_is_empty() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("limits.json");
        LimitStore::open(p.clone()).set("k", 5, true);
        assert_eq!(LimitStore::open(p.clone()).snapshot()["k"], (5, true));
        std::fs::write(&p, "{not json").unwrap();
        assert!(LimitStore::open(p).snapshot().is_empty());
    }

    #[test]
    fn total_used_counts_work_volume() {
        assert_eq!(total_used(40, Some(2_500)), 2_540);
        assert_eq!(total_used(40, None), 40);
        assert_eq!(total_used(u64::MAX, Some(1)), u64::MAX);
    }

    const T: Duration = Duration::from_secs(10);

    /// Cost of one pass over a big tree: `cargo test -p ctnode --lib du_cost -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn du_cost_of_100k_files() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..100 {
            let sub = d.path().join(i.to_string());
            std::fs::create_dir(&sub).unwrap();
            for j in 0..1000 {
                std::fs::write(sub.join(j.to_string()), b"x").unwrap();
            }
        }
        for run in 1..=3 {
            let t = Instant::now();
            let n = du_bytes_multi(&[d.path().to_path_buf()], Duration::from_secs(60), None)
                .await
                .unwrap();
            println!("du_bytes_multi run {run}: {}ms, {n} bytes", t.elapsed().as_millis());
        }
    }

    #[tokio::test]
    async fn du_bytes_measures_written_data() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), vec![7u8; 100_000]).unwrap();
        assert!(du_bytes(d.path(), T).await.unwrap() >= 100_000);
    }

    #[tokio::test]
    async fn du_counts_allocated_blocks_not_apparent_size() {
        let d = tempfile::tempdir().unwrap();
        std::fs::File::create(d.path().join("sparse"))
            .unwrap()
            .set_len(200 << 20)
            .unwrap();
        assert!(
            du_bytes(d.path(), T).await.unwrap() < (1 << 20),
            "sparse 200MB file must not count as 200MB"
        );
    }

    #[tokio::test]
    async fn du_failure_is_an_error_not_a_total() {
        let e = du_bytes(&PathBuf::from("/nonexistent/ctnode-du-test"), T)
            .await
            .unwrap_err();
        assert!(e.contains("du /nonexistent"), "{e}");
    }

    #[tokio::test]
    async fn meter_uses_fresh_cache_without_running_du() {
        let m = WorkMeter::with("/nonexistent".into(), Duration::from_secs(60), T);
        m.seed("k1", 123);
        assert_eq!(m.work("k1").await, Ok(123));
        assert!(m.st().errs.is_empty(), "cache hit must not run du");
    }

    #[tokio::test]
    async fn meter_failure_keeps_last_value_and_never_reports_zero() {
        let m = WorkMeter::with("/nonexistent".into(), Duration::ZERO, T);
        assert!(m.work("k1").await.is_err(), "no last value: error, not 0");
        m.seed("k1", 777);
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(
            m.work("k1").await,
            Ok(777),
            "stale value is used when du fails"
        );
        assert_eq!(m.st().errs["k1"], 2);
    }

    #[tokio::test]
    async fn meter_reports_failing_key_once_after_three_failures() {
        let m = WorkMeter::with("/nonexistent".into(), Duration::ZERO, T);
        for _ in 0..2 {
            let _ = m.measure("k1").await;
        }
        assert!(m.newly_failing().is_empty());
        let _ = m.measure("k1").await;
        assert_eq!(m.newly_failing(), vec!["k1".to_string()]);
        assert!(m.newly_failing().is_empty(), "reported once");
    }

    #[tokio::test]
    async fn meter_rejects_bad_key() {
        let m = WorkMeter::with("/".into(), Duration::ZERO, T);
        assert!(m.measure("../etc").await.is_err());
    }

    #[tokio::test]
    async fn rpc_read_after_failed_measure_does_not_measure_again() {
        let m = WorkMeter::with("/nonexistent".into(), Duration::from_secs(60), T);
        let _ = m.measure("k1").await;
        assert_eq!(m.st().errs["k1"], 1);
        let _ = m.work("k1").await; // tick / quota path: cache only while an attempt is fresh
        assert_eq!(
            m.st().errs["k1"],
            1,
            "no second du, no double-counted failure"
        );
    }

    #[tokio::test]
    async fn expire_measures_again_within_ttl() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let m = WorkMeter::with_paths(
            MeterPaths::Dirs(Arc::new(move |_| vec![dir.clone()])),
            Duration::from_secs(60),
        );
        let before = m.work("k1").await.unwrap();
        std::fs::write(d.path().join("big"), vec![1u8; 1 << 20]).unwrap();
        assert_eq!(m.work("k1").await, Ok(before), "cached");
        m.expire("k1");
        assert!(m.work("k1").await.unwrap() >= before + (1 << 20));
    }

    #[tokio::test]
    async fn bump_adds_written_bytes_to_cache() {
        let m = WorkMeter::with("/nonexistent".into(), Duration::from_secs(60), T);
        m.seed("k1", 100);
        m.bump("k1", 50);
        assert_eq!(m.work("k1").await, Ok(150));
    }

    /// Fake runtime: one running local sandbox `l-a` using `used` bytes; records stops.
    struct FakeRt {
        used: u64,
        stopped: Mutex<Vec<String>>,
    }
    #[async_trait::async_trait]
    impl Runtime for FakeRt {
        async fn create(&self, _: &ctcommon::SandboxSpec) -> ctcommon::RtResult<String> {
            unimplemented!()
        }
        async fn start(&self, _: &str) -> ctcommon::RtResult<()> {
            unimplemented!()
        }
        async fn stop(&self, id: &str, _: u64) -> ctcommon::RtResult<()> {
            self.stopped.lock().unwrap().push(id.into());
            Ok(())
        }
        async fn restart(&self, _: &str) -> ctcommon::RtResult<()> {
            unimplemented!()
        }
        async fn remove(&self, _: &str, _: bool) -> ctcommon::RtResult<()> {
            unimplemented!()
        }
        async fn find(&self, _: &str) -> ctcommon::RtResult<Option<String>> {
            unimplemented!()
        }
        async fn list(&self) -> ctcommon::RtResult<Vec<ctcommon::runtime::SandboxState>> {
            Ok(vec![ctcommon::runtime::SandboxState {
                key: "l-a".into(),
                id: "id1".into(),
                state: "running".into(),
                ports: vec![],
            }])
        }
        async fn inspect(&self, _: &str) -> ctcommon::RtResult<ctcommon::runtime::SandboxInfo> {
            unimplemented!()
        }
        async fn logs(&self, _: &str, _: u32) -> ctcommon::RtResult<Vec<u8>> {
            unimplemented!()
        }
        async fn stats(&self, _: &str) -> ctcommon::RtResult<serde_json::Value> {
            unimplemented!()
        }
        async fn disk_used(&self, _: &str) -> ctcommon::RtResult<Option<u64>> {
            Ok(Some(self.used))
        }
        async fn exec(
            &self,
            _: &str,
            _: ctcommon::runtime::ExecReq,
        ) -> ctcommon::RtResult<ctcommon::runtime::ExecOut> {
            unimplemented!()
        }
        async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> ctcommon::RtResult<()> {
            unimplemented!()
        }
        async fn capacity(&self) -> ctcommon::RtResult<ctcommon::runtime::NodeCapacity> {
            unimplemented!()
        }
    }

    #[tokio::test]
    async fn local_sandbox_over_disk_cap_is_stopped_by_soft_monitor() {
        let cfg = MonitorCfg::default();
        let limits: HashMap<String, (u64, bool)> = [("l-a".to_string(), (1000u64, true))].into();
        let mut fails = HashMap::new();
        // within the cap: nothing
        let rt = FakeRt {
            used: 900,
            stopped: Default::default(),
        };
        assert!(tick(&rt, &limits, &mut fails, &cfg).await.is_empty());
        // far over (> 125%): stopped on the first tick with DiskOver + Stopped
        let rt = FakeRt {
            used: 2000,
            stopped: Default::default(),
        };
        let ev = tick(&rt, &limits, &mut fails, &cfg).await;
        assert_eq!(*rt.stopped.lock().unwrap(), vec!["id1".to_string()]);
        assert!(
            ev.iter().any(|e| matches!(e, NodeEvent::DiskOver { .. }))
                && ev.iter().any(|e| matches!(e, NodeEvent::Stopped { .. }))
        );
        // slightly over: stopped after disk_fails_stop consecutive ticks
        let rt = FakeRt {
            used: 1100,
            stopped: Default::default(),
        };
        assert!(tick(&rt, &limits, &mut fails, &cfg).await.is_empty());
        assert!(!tick(&rt, &limits, &mut fails, &cfg).await.is_empty());
    }

    #[test]
    fn inflight_cleared_even_if_measure_is_cancelled() {
        let m = WorkMeter::with("/nonexistent".into(), Duration::ZERO, T);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let _ = tokio::time::timeout(Duration::ZERO, m.measure("k1")).await;
            // cancelled mid-flight
        });
        assert!(m.st().inflight.is_empty());
    }

    #[tokio::test]
    async fn du_multi_sums_dirs_and_skips_missing_paths() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a b"), d.path().join("-b"));
        for p in [&a, &b] {
            std::fs::create_dir(p).unwrap();
            std::fs::write(p.join("f"), vec![7u8; 100_000]).unwrap();
        }
        let paths = [a, b, d.path().join("missing")];
        assert!(du_bytes_multi(&paths, T, None).await.unwrap() >= 200_000);
        assert_eq!(du_bytes_multi(&paths[2..], T, None).await, Ok(0));
        assert_eq!(du_bytes_multi(&[], T, None).await, Ok(0));
    }

    #[tokio::test]
    async fn du_multi_counts_blocks_not_apparent_size() {
        let d = tempfile::tempdir().unwrap();
        std::fs::File::create(d.path().join("sparse"))
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        let n = du_bytes_multi(&[d.path().into()], T, None).await.unwrap();
        assert!(n < (1 << 20), "{n}");
    }

    #[tokio::test]
    async fn du_multi_counts_a_hardlink_once() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        std::fs::write(a.join("f"), vec![7u8; 4 << 20]).unwrap();
        std::fs::hard_link(a.join("f"), b.join("f")).unwrap();
        let n = du_bytes_multi(&[a, b], T, None).await.unwrap();
        assert!((4 << 20..6 << 20).contains(&n), "{n}");
    }

    /// Fake `nsenter` that logs its args and runs `body`. Written by a child process so this
    /// process never holds it open for writing (ETXTBSY).
    fn fake_enter(bin: &std::path::Path, body: &str) {
        let ok = std::process::Command::new("sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\necho "$@" > "$0.args"\n%s\n' "$2" > "$1" && chmod 755 "$1""#,
                "sh",
            ])
            .arg(bin)
            .arg(body)
            .status()
            .unwrap();
        assert!(ok.success());
    }

    fn chmod(p: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[tokio::test]
    async fn du_multi_unreadable_dir_is_an_error_unless_the_enter_retry_succeeds() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let d = tempfile::tempdir().unwrap();
        let locked = d.path().join("tree/locked");
        std::fs::create_dir_all(&locked).unwrap();
        let (good, bad) = (d.path().join("good"), d.path().join("bad"));
        fake_enter(&good, "printf '4096\\ttotal\\n'");
        // a retry that fails with a total on stdout is still an error
        fake_enter(&bad, "printf '1\\ttotal\\n'; exit 1");
        chmod(&locked, 0);
        let paths = [d.path().join("tree")];
        let denied = du_bytes_multi(&paths, T, None).await;
        let pre = |b: &PathBuf| vec![b.clone().into_os_string(), "-t".into(), "7".into()];
        let retried = du_bytes_multi(&paths, T, Some(&pre(&good))).await;
        let failed = du_bytes_multi(&paths, T, Some(&pre(&bad))).await;
        chmod(&locked, 0o700);
        let e = denied.unwrap_err();
        assert!(e.contains("Permission denied"), "{e}");
        assert_eq!(retried, Ok(4096));
        let args = std::fs::read_to_string(d.path().join("good.args")).unwrap();
        assert!(args.starts_with("-t 7 "), "{args}");
        assert!(args.contains(" du -sB1 -c -x -P -- "), "{args}");
        assert!(failed.is_err(), "{failed:?}");
    }

    #[tokio::test]
    async fn meter_does_not_measure_a_stopped_key_and_fails_when_state_is_unknown() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), vec![7u8; 100_000]).unwrap();
        let state = Arc::new(Mutex::new(Some(false))); // Some(running) | None = unknown
        let st = state.clone();
        let access: AccessFn = Arc::new(move |_| {
            let st = *st.lock().unwrap();
            Box::pin(async move {
                match st {
                    Some(true) => Ok(DuAccess::Run(vec![])),
                    Some(false) => Ok(DuAccess::Stopped { ceiling: 77 }),
                    None => Err("no state".into()),
                }
            })
        });
        let dir = d.path().to_path_buf();
        let m = WorkMeter::with_paths(
            MeterPaths::Dirs(Arc::new(move |_| vec![dir.clone()])),
            Duration::ZERO,
        )
        .with_access(access);
        assert_eq!(m.work("k1").await, Ok(77), "never measured: the ceiling");
        *state.lock().unwrap() = Some(true);
        let n = m.work("k1").await.unwrap();
        assert!(n >= 100_000, "{n}");
        *state.lock().unwrap() = Some(false);
        std::fs::write(d.path().join("g"), vec![7u8; 100_000]).unwrap();
        assert_eq!(m.work("k1").await, Ok(n), "stopped: last value, no du");
        *state.lock().unwrap() = None;
        assert_eq!(m.work("k2").await, Err("no state".into()));
        assert_eq!(m.fail_count("k2"), 1);
    }

    /// A meter over one dir whose CPU reading is `cpu`.
    fn idle_meter(dir: PathBuf, cpu: &Arc<Mutex<Option<u64>>>, max_age: Duration) -> WorkMeter {
        let cpu = cpu.clone();
        WorkMeter::with_paths(MeterPaths::Dirs(Arc::new(move |_| vec![dir.clone()])), T)
            .with_idle(Arc::new(move |_| *cpu.lock().unwrap()), max_age)
    }

    fn grow(d: &std::path::Path, name: &str) {
        std::fs::write(d.join(name), vec![7u8; 100_000]).unwrap();
    }

    #[tokio::test]
    async fn an_idle_key_is_not_measured_again() {
        let d = tempfile::tempdir().unwrap();
        let cpu = Arc::new(Mutex::new(Some(5)));
        let m = idle_meter(d.path().into(), &cpu, Duration::from_secs(60));
        grow(d.path(), "a");
        let n = m.measure("k1").await.unwrap();
        grow(d.path(), "b");
        assert_eq!(m.measure("k1").await, Ok(n), "same cpu time: no du");
    }

    #[tokio::test]
    async fn a_key_is_measured_after_cpu_a_bump_old_age_or_an_unreadable_cpu() {
        let d = tempfile::tempdir().unwrap();
        let cpu = Arc::new(Mutex::new(Some(5)));
        let m = idle_meter(d.path().into(), &cpu, Duration::from_millis(500));
        let mut n = m.measure("k1").await.unwrap();
        let mut expect_more = |name: &'static str, v: u64| {
            assert!(v > n, "{name}: {v} <= {n}");
            n = v;
        };
        grow(d.path(), "cpu");
        *cpu.lock().unwrap() = Some(6);
        expect_more("cpu changed", m.measure("k1").await.unwrap());
        grow(d.path(), "bump");
        m.bump("k1", 0);
        expect_more("bump", m.measure("k1").await.unwrap());
        grow(d.path(), "age");
        std::thread::sleep(Duration::from_millis(600));
        expect_more("older than max_age", m.measure("k1").await.unwrap());
        grow(d.path(), "unreadable");
        *cpu.lock().unwrap() = None;
        expect_more("cpu unreadable", m.measure("k1").await.unwrap());
        // no sample from that run: the next readable one measures
        grow(d.path(), "again");
        *cpu.lock().unwrap() = Some(6);
        expect_more("no previous sample", m.measure("k1").await.unwrap());
    }

    #[tokio::test]
    async fn a_failed_measurement_is_never_skipped() {
        let d = tempfile::tempdir().unwrap();
        grow(d.path(), "f");
        let cpu = Arc::new(Mutex::new(Some(5)));
        let m = idle_meter(d.path().join("f").join("x"), &cpu, Duration::from_secs(60));
        assert!(m.measure("k1").await.is_err());
        assert!(m.measure("k1").await.is_err());
        assert_eq!(m.fail_count("k1"), 2);
    }

    #[tokio::test]
    async fn du_runs_niced_without_wrapper_processes() {
        let d = tempfile::tempdir().unwrap();
        let fake = d.path().join("enter");
        fake_enter(&fake, "cut -d' ' -f19 /proc/$$/stat > \"$0.nice\"");
        let pre = [fake.into_os_string()];
        du_run(&[&d.path().to_path_buf()], &pre).await.unwrap();
        let read = |f: &str| std::fs::read_to_string(d.path().join(f)).unwrap();
        assert_eq!(read("enter.nice").trim(), "19");
        assert!(read("enter.args").starts_with("du -sB1 "), "{}", read("enter.args"));
    }

    #[test]
    fn cpu_usage_comes_from_cpu_stat_or_is_unknown() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(usage_usec(d.path()), None);
        std::fs::write(d.path().join("cpu.stat"), "usage_usec 42\nuser_usec 40\n").unwrap();
        assert_eq!(usage_usec(d.path()), Some(42));
        std::fs::write(d.path().join("cpu.stat"), "usage_usec x\n").unwrap();
        assert_eq!(usage_usec(d.path()), None);
    }

    #[test]
    fn parse_du_total_takes_the_total_line() {
        let out = "4096\t/a\n8192\t/b\n12288\ttotal\n";
        assert_eq!(parse_du_total(out), Some(12288));
        assert_eq!(parse_du_total("4096\t/a\n"), None);
        assert_eq!(parse_du_total("x\ttotal\n"), None);
        assert_eq!(parse_du_total(""), None);
    }

    #[tokio::test]
    async fn meter_with_paths_caches_the_sum_and_counts_failures() {
        fn meter(dirs: Vec<PathBuf>, interval: Duration) -> WorkMeter {
            let f = std::sync::Arc::new(move |_: &str| dirs.clone());
            WorkMeter::with_paths(MeterPaths::Dirs(f), interval)
        }
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        for p in [&a, &b] {
            std::fs::create_dir(p).unwrap();
            std::fs::write(p.join("f"), vec![7u8; 100_000]).unwrap();
        }
        let m = meter(vec![a.clone(), b], Duration::from_secs(60));
        let n = m.work("k1").await.unwrap();
        assert!(n >= 200_000, "{n}");
        std::fs::write(a.join("g"), vec![7u8; 100_000]).unwrap();
        assert_eq!(m.work("k1").await, Ok(n), "cached");
        // ENOTDIR: du fails, also when running as root
        let m = meter(vec![a.join("f").join("x")], Duration::ZERO);
        assert!(m.work("k1").await.is_err());
        assert_eq!(m.fail_count("k1"), 1);
    }
}
