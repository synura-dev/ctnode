//! Standalone limits for owner=Local sandboxes (cli + mcp): `<state>/standalone.toml`, image allowlist, per-sandbox
//! ceilings and a reservation counter shared by both frontends (one chokepoint: `front::cli::run_local`).
//! Missing file = defaults; a corrupt file is an error (fail closed). Non-`l-` sandboxes are never touched.
//! shortcut: sandboxes that already existed when the counter initialised are charged at the per-sandbox ceilings
//! (their real size is not read back): conservative, never charged less than their real size.
use ctcommon::{RtError, Runtime, SandboxSpec};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
pub(crate) const MAX_CPUS: f64 = 4.0;
pub(crate) const MAX_MEM: u64 = 8 * GIB;
pub(crate) const MAX_DISK: u64 = 64 * GIB;
pub(crate) use ctcommon::{MIN_DISK, MIN_MEMORY as MIN_MEM};
pub(crate) const MAX_PIDS: u32 = 4096;
pub(crate) const MAX_NOFILE: u32 = 65536;

/// What this node can really use (before the host share is taken off).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Machine {
    pub mem: u64,
    pub cpus: f64,
    pub disk: u64,
    pub pids: u64,
}

/// pids kept for the host and the node's own processes: max(4096, 25%)
pub(crate) fn pid_reserve(pids: u64) -> u64 {
    4096.max(pids / 4)
}

/// Doctor warning when the node's pid space cannot hold the host reserve plus one sandbox.
pub(crate) fn pids_warning(node_pids: u64) -> Option<String> {
    let need = pid_reserve(node_pids) + MIN_SANDBOX_PIDS as u64;
    (node_pids < need).then(|| format!("pids.max {node_pids} is below the reserved {} plus one sandbox ({MIN_SANDBOX_PIDS}): every sandbox create will be rejected; run the node container with --pids-limit 16384", pid_reserve(node_pids)))
}

/// `pids_warning` for this machine (tightest of kernel and cgroup pid limits).
pub fn doctor_pids_warning(state_dir: &Path) -> Option<String> {
    pids_warning(Machine::detect(state_dir).pids)
}

/// Doctor warnings for state the removed server link left under `<state>`. Read-only: nothing is stopped or
/// removed, `creds.json` is never opened, and only the `owner` field of a bundle's meta.json is looked at.
pub fn legacy_state_lines(state: &Path) -> Vec<String> {
    #[derive(Deserialize)]
    struct Meta {
        owner: Option<String>,
    }
    let mut out = Vec::new();
    let creds = state.join("creds.json");
    if creds.symlink_metadata().is_ok() {
        out.push(format!(
            "legacy: {} from server link is ignored (remove by hand if unused)",
            creds.display()
        ));
    }
    let (mut foreign, mut server) = (BTreeSet::new(), BTreeSet::new());
    for driver in ["crun", "runsc"] {
        let bundles = state.join(driver).join("bundles");
        for e in std::fs::read_dir(bundles).into_iter().flatten().flatten() {
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let id = e.file_name().to_string_lossy().escape_debug().to_string();
            if !id.starts_with("l-") {
                foreign.insert(id);
            } else if std::fs::read(e.path().join("meta.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Meta>(&b).ok())
                .is_some_and(|m| m.owner.as_deref() == Some("server"))
            {
                server.insert(id);
            }
        }
    }
    let list = |ids: &BTreeSet<String>| {
        let head = ids.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        match ids.len().saturating_sub(5) {
            0 => head,
            n => format!("{head} +{n}"),
        }
    };
    if !foreign.is_empty() {
        out.push(format!(
            "legacy: {} non-local sandbox(es) on disk are ignored: {} (nothing is stopped or removed; stop them, then remove {}/{{crun,runsc}}/bundles/<id> by hand)",
            foreign.len(),
            list(&foreign),
            state.display()
        ));
    }
    if !server.is_empty() {
        out.push(format!(
            "legacy: {} l- sandbox(es) still say owner=server and now run as local sandboxes: {}",
            server.len(),
            list(&server)
        ));
    }
    out
}

/// `memory.max`: a number, or `max` (= no limit -> None).
pub(crate) fn parse_mem_max(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok().filter(|n| *n > 0)
}

/// `cpu.max`: `<quota|max> <period>` -> cpus; `max` = no limit.
pub(crate) fn parse_cpu_max(s: &str) -> Option<f64> {
    let mut it = s.split_whitespace();
    let (q, p) = (
        it.next()?.parse::<f64>().ok()?,
        it.next()?.parse::<f64>().ok()?,
    );
    (q > 0.0 && p > 0.0).then(|| q / p)
}

/// `MemTotal` of /proc/meminfo in bytes.
pub(crate) fn parse_meminfo(s: &str) -> Option<u64> {
    field(s, "MemTotal:")?.checked_mul(1024)
}

/// The number after `key` at the start of a line (`MemTotal: 5 kB`, `inactive_file 5`).
fn field(s: &str, key: &str) -> Option<u64> {
    let v = s.lines().find_map(|l| l.strip_prefix(key))?;
    v.split_whitespace().next()?.parse().ok()
}

impl Machine {
    /// Real machine: file reads + CPU count + statvfs of `state_dir`.
    pub(crate) fn detect(state_dir: &Path) -> Machine {
        let cpus = std::thread::available_parallelism().map_or(1.0, |n| n.get() as f64);
        Self::from_sources(
            |p| std::fs::read_to_string(p).ok(),
            cpus,
            free_disk(state_dir),
        )
    }

    /// All file input comes through `read` so tests can feed fake content. The node's own cgroup and every ancestor
    /// are consulted (the tightest limit wins); `MemTotal` always bounds memory.
    pub(crate) fn from_sources(
        read: impl Fn(&str) -> Option<String>,
        avail_cpus: f64,
        disk: u64,
    ) -> Machine {
        let mut mem = read("/proc/meminfo").as_deref().and_then(parse_meminfo);
        let mut cpus = avail_cpus;
        let num = |p: &str| {
            read(p)
                .as_deref()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|n| *n > 0)
        };
        // kernel-wide pid space (`pid_max`, `threads-max`) and every cgroup `pids.max` on the way up: the tightest wins
        let mut pids = [
            num("/proc/sys/kernel/pid_max"),
            num("/proc/sys/kernel/threads-max"),
        ]
        .into_iter()
        .flatten()
        .min();
        let rel = read("/proc/self/cgroup").and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_string()))
        });
        let mut dir = rel.map(|p| p.trim_end_matches('/').to_string());
        while let Some(d) = dir {
            let base = format!("/sys/fs/cgroup{d}");
            if let Some(n) = read(&format!("{base}/memory.max"))
                .as_deref()
                .and_then(parse_mem_max)
            {
                mem = Some(mem.map_or(n, |m| m.min(n)));
            }
            if let Some(c) = read(&format!("{base}/cpu.max"))
                .as_deref()
                .and_then(parse_cpu_max)
            {
                cpus = cpus.min(c);
            }
            if let Some(n) = num(&format!("{base}/pids.max")) {
                pids = Some(pids.map_or(n, |p| p.min(n)));
            }
            dir = d.rsplit_once('/').map(|(h, _)| h.to_string());
        }
        // shortcut: when neither meminfo nor cgroup is readable assume 1 GiB (one small sandbox) and 32768 pids instead of failing
        Machine {
            mem: mem.unwrap_or(GIB),
            cpus,
            disk,
            pids: pids.unwrap_or(32768),
        }
    }

    /// Machine minus the host's share, never below zero. Reserve: memory max(512 MiB, 15%) (kernel, podman, the node
    /// itself), disk max(2 GiB, 10%) (images, logs, headroom), 0.5 CPU when there is more than one (host stays responsive).
    pub(crate) fn usable(&self) -> Machine {
        Machine {
            mem: self
                .mem
                .saturating_sub((512 * MIB).max(self.mem / 100 * 15)),
            cpus: if self.cpus > 1.0 {
                self.cpus - 0.5
            } else {
                self.cpus
            },
            disk: self.disk.saturating_sub((2 * GIB).max(self.disk / 10)),
            // pids: max(4096, 25%) stay for the host and the node's own processes
            pids: self.pids.saturating_sub(pid_reserve(self.pids)),
        }
    }

    /// Auto-computed per-sandbox defaults and safe count ceiling for dogfooding on this machine.
    /// Also bounds disk and pids by `self.usable()` so totals never exceed usable machine resources.
    pub(crate) fn auto_limits(&self) -> AutoLimits {
        let mut a = compute_auto_limits(self.mem / MIB, self.cpus);
        let u = self.usable();
        let usable_disk_mb = u.disk / MIB;
        if a.max_sandboxes == 0
            || usable_disk_mb < MIN_SANDBOX_DISK_MB
            || u.pids < MIN_SANDBOX_PIDS as u64
        {
            a.max_sandboxes = 0;
            return a;
        }
        a.per_sandbox_disk_mb = a
            .per_sandbox_disk_mb
            .min(usable_disk_mb)
            .max(MIN_SANDBOX_DISK_MB);
        a.per_sandbox_pids = (a.per_sandbox_pids as u64)
            .min(u.pids)
            .max(MIN_SANDBOX_PIDS as u64) as u32;
        let by_disk = (usable_disk_mb / a.per_sandbox_disk_mb) as usize;
        let by_pids = (u.pids / a.per_sandbox_pids as u64) as usize;
        a.max_sandboxes = a.max_sandboxes.min(by_disk).min(by_pids);
        a
    }
}

/// Auto-computed default limits for standalone dogfooding (no user/plan config needed).
/// Reserves 25% RAM headroom (min 512 MiB) for the host and enforces usable floors/ceilings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AutoLimits {
    pub usable_ram_mb: u64,
    pub usable_cpus: f64,
    pub max_sandboxes: usize,
    pub per_sandbox_ram_mb: u64,
    pub per_sandbox_cpus: f64,
    pub per_sandbox_pids: u32,
    pub per_sandbox_disk_mb: u64,
}

const MIN_SANDBOX_RAM_MB: u64 = MIN_MEM / MIB;
const MAX_AUTO_SANDBOX_RAM_MB: u64 = 2048;
const MIN_SANDBOX_CPUS: f64 = 0.25;
const MAX_AUTO_SANDBOX_CPUS: f64 = 2.0;
const MIN_SANDBOX_PIDS: u32 = 128;
const MIN_SANDBOX_DISK_MB: u64 = MIN_DISK / MIB;
const MAX_AUTO_SANDBOX_DISK_MB: u64 = 16 * 1024;

/// Pure helper: derive safe standalone per-sandbox defaults and max sandbox count from `(host_ram_mb, host_cpus)`.
pub fn compute_auto_limits(host_ram_mb: u64, host_cpus: f64) -> AutoLimits {
    let cpus = if host_cpus.is_finite() && host_cpus > 0.0 {
        host_cpus
    } else {
        1.0
    };
    let reserve_ram_mb = (host_ram_mb / 4).max(512);
    let usable_ram_mb = host_ram_mb.saturating_sub(reserve_ram_mb);
    let usable_cpus = if cpus > 1.0 {
        (cpus - 0.5).max(0.5)
    } else {
        cpus
    };

    if usable_ram_mb < MIN_SANDBOX_RAM_MB || usable_cpus < MIN_SANDBOX_CPUS {
        return AutoLimits {
            usable_ram_mb,
            usable_cpus,
            max_sandboxes: 0,
            per_sandbox_ram_mb: MIN_SANDBOX_RAM_MB,
            per_sandbox_cpus: MIN_SANDBOX_CPUS,
            per_sandbox_pids: MIN_SANDBOX_PIDS,
            per_sandbox_disk_mb: MIN_SANDBOX_DISK_MB,
        };
    }

    let per_sandbox_ram_mb = (usable_ram_mb / 4)
        .clamp(256, MAX_AUTO_SANDBOX_RAM_MB)
        .min(usable_ram_mb)
        .max(MIN_SANDBOX_RAM_MB);
    let per_sandbox_cpus = (usable_cpus / 4.0)
        .clamp(MIN_SANDBOX_CPUS, MAX_AUTO_SANDBOX_CPUS)
        .min(usable_cpus)
        .max(MIN_SANDBOX_CPUS);
    let by_ram = usable_ram_mb / per_sandbox_ram_mb;
    let by_cpu = (usable_cpus / per_sandbox_cpus).floor().max(1.0) as u64;
    let max_sandboxes = by_ram.min(by_cpu).max(1) as usize;
    let per_sandbox_pids =
        (per_sandbox_ram_mb / 2).clamp(MIN_SANDBOX_PIDS as u64, MAX_PIDS as u64) as u32;
    let per_sandbox_disk_mb =
        (per_sandbox_ram_mb * 4).clamp(MIN_SANDBOX_DISK_MB, MAX_AUTO_SANDBOX_DISK_MB);

    AutoLimits {
        usable_ram_mb,
        usable_cpus,
        max_sandboxes,
        per_sandbox_ram_mb,
        per_sandbox_cpus,
        per_sandbox_pids,
        per_sandbox_disk_mb,
    }
}

/// CPUs as integer milli-CPUs: sums and comparisons must not drift like f64 does.
fn milli(cpus: f64) -> u64 {
    (cpus * 1000.0).round() as u64
}

fn read_file(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// Real RAM nearly gone, whatever the declared limits allow: free memory below min(256 MiB, 10%) of the host
/// (`MemAvailable`) or of any capped ancestor cgroup (inactive page cache counts as free). Unreadable = no verdict.
fn ram_low(read: impl Fn(&str) -> Option<String>) -> Option<String> {
    let low = |avail: u64, total: u64, what: &str| {
        let floor = (256 * MIB).min(total / 10);
        (avail < floor).then(|| {
            format!(
                "{what} has {} MiB free, floor {} MiB",
                avail / MIB,
                floor / MIB
            )
        })
    };
    if let Some(s) = read("/proc/meminfo") {
        if let (Some(t), Some(a)) = (field(&s, "MemTotal:"), field(&s, "MemAvailable:")) {
            if let Some(e) = low(a << 10, t << 10, "host") {
                return Some(e);
            }
        }
    }
    let rel = read("/proc/self/cgroup").and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_string()))
    });
    let mut dir = rel.map(|p| p.trim_end_matches('/').to_string());
    while let Some(d) = dir {
        let base = format!("/sys/fs/cgroup{d}");
        let max = read(&format!("{base}/memory.max")).and_then(|s| parse_mem_max(&s));
        let cur =
            read(&format!("{base}/memory.current")).and_then(|s| s.trim().parse::<u64>().ok());
        if let (Some(max), Some(cur)) = (max, cur) {
            let cache = read(&format!("{base}/memory.stat"))
                .and_then(|s| field(&s, "inactive_file "))
                .unwrap_or(0);
            let avail = max.saturating_sub(cur.saturating_sub(cache));
            if let Some(e) = low(avail, max, "the node's cgroup") {
                return Some(e);
            }
        }
        dir = d.rsplit_once('/').map(|(h, _)| h.to_string());
    }
    None
}

fn free_disk(dir: &Path) -> u64 {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return 0;
    };
    // SAFETY: zeroed statvfs is a valid out-parameter; `c` is a NUL-terminated path
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return 0;
    }
    (s.f_bavail as u64).saturating_mul(s.f_frsize as u64)
}

/// `standalone.toml` as written by the owner: every key optional, unset = derived from the machine.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct StandaloneFile {
    max_sandboxes: Option<usize>,
    max_cpus: Option<f64>,
    max_memory_bytes: Option<u64>,
    max_disk_bytes: Option<u64>,
    max_total_pids: Option<u64>,
    images: Option<Vec<String>>,
    /// MiB of host RAM each sandbox costs beyond its own limit (network helpers), per egress; 0..=256
    overhead_mib_direct: Option<i64>,
    overhead_mib_allowlist: Option<i64>,
    overhead_mib_none: Option<i64>,
    /// sum of sandbox memory limits may reach this times the usable RAM (each keeps its own memory.max); 1.0..=8.0
    overcommit_ratio: Option<f64>,
    /// same for cpu limits; 1.0..=8.0
    cpu_overcommit_ratio: Option<f64>,
}

#[derive(Debug, Clone)]
pub(crate) struct StandaloneCfg {
    /// None = no count ceiling (hardware-bound); the owner may set one
    pub max_sandboxes: Option<usize>,
    /// per-sandbox ceilings
    pub max_cpus: f64,
    pub max_memory_bytes: u64,
    pub max_disk_bytes: u64,
    /// all local sandboxes together (usable machine); `reserve` never goes above it
    pub total_cpus: f64,
    pub total_memory_bytes: u64,
    pub total_disk_bytes: u64,
    /// pids of all local sandboxes together (kernel pid space minus a host share)
    pub total_pids: u64,
    /// the node's whole pid space (before the host share), for diagnostics
    pub node_pids: u64,
    pub images: Vec<String>,
    /// bytes charged per sandbox on top of its memory limit, indexed by `EgressPolicy as usize`
    pub overhead: [u64; 3],
    /// how far the summed limits may exceed `total_memory_bytes` / `total_cpus`
    pub overcommit_ratio: f64,
    pub cpu_overcommit_ratio: f64,
}

/// Old fixed values, kept only so unit tests of the other modules keep their numbers.
#[cfg(test)]
impl Default for StandaloneCfg {
    fn default() -> Self {
        StandaloneCfg {
            max_sandboxes: Some(4),
            max_cpus: MAX_CPUS,
            max_memory_bytes: MAX_MEM,
            max_disk_bytes: MAX_DISK,
            total_cpus: f64::MAX,
            total_memory_bytes: u64::MAX,
            total_disk_bytes: u64::MAX,
            total_pids: u64::MAX,
            node_pids: u64::MAX,
            images: vec!["docker.io/library/*".into()],
            overhead: [0; 3],
            overcommit_ratio: 1.0,
            cpu_overcommit_ratio: 1.0,
        }
    }
}

impl StandaloneCfg {
    /// Effective limits: owner's values clamped to the usable machine; unset values derived from it. Returns warnings for clamps.
    fn resolve(f: StandaloneFile, m: &Machine) -> (Self, Vec<String>) {
        let u = m.usable();
        let mut w = Vec::new();
        let mut clamp = |name: &str, set: Option<f64>, max: f64| match set {
            Some(v) if v > max => {
                w.push(format!(
                    "standalone.toml: {name} {v} exceeds this machine's usable {max}; using {max}"
                ));
                max
            }
            Some(v) => v,
            None => max,
        };
        let max_cpus = clamp("max_cpus", f.max_cpus, u.cpus);
        let max_mem = clamp(
            "max_memory_bytes",
            f.max_memory_bytes.map(|v| v as f64),
            u.mem as f64,
        ) as u64;
        let max_disk = clamp(
            "max_disk_bytes",
            f.max_disk_bytes.map(|v| v as f64),
            u.disk as f64,
        ) as u64;
        let total_pids = clamp(
            "max_total_pids",
            f.max_total_pids.map(|v| v as f64),
            u.pids as f64,
        ) as u64;
        if total_pids < crate::spec::MIN_PIDS as u64 {
            w.push(format!("total pids {total_pids} is below the {} one sandbox needs (max_total_pids / this machine's pid space): every create will be rejected", crate::spec::MIN_PIDS));
        }
        // defaults from the measured RSS per sandbox (scripts/bench/small-hw/budget.toml), in EgressPolicy order
        let overhead = [
            ("allowlist", f.overhead_mib_allowlist, 3),
            ("direct", f.overhead_mib_direct, 24),
            ("none", f.overhead_mib_none, 3),
        ]
        .map(|(name, set, default)| {
            let v: i64 = set.unwrap_or(default);
            let ok = v.clamp(0, 256);
            if ok != v {
                w.push(format!(
                    "standalone.toml: overhead_mib_{name} {v} is outside 0..=256; using {ok}"
                ));
            }
            ok as u64 * MIB
        });
        let mut ratio = |name: &str, set: Option<f64>, default: f64| {
            let v = set.unwrap_or(default);
            let ok = if v.is_nan() {
                default
            } else {
                v.clamp(1.0, 8.0)
            };
            if ok != v {
                w.push(format!(
                    "standalone.toml: {name} {v} is outside 1.0..=8.0; using {ok}"
                ));
            }
            ok
        };
        let overcommit_ratio = ratio("overcommit_ratio", f.overcommit_ratio, 3.0);
        let cpu_overcommit_ratio = ratio("cpu_overcommit_ratio", f.cpu_overcommit_ratio, 4.0);
        let cfg = StandaloneCfg {
            overcommit_ratio,
            cpu_overcommit_ratio,
            overhead,
            max_sandboxes: f.max_sandboxes,
            max_cpus,
            max_memory_bytes: max_mem.min(u.mem),
            max_disk_bytes: max_disk.min(u.disk),
            total_cpus: u.cpus,
            total_memory_bytes: u.mem,
            total_disk_bytes: u.disk,
            total_pids,
            node_pids: m.pids,
            images: f
                .images
                .unwrap_or_else(|| vec!["docker.io/library/*".into()]),
        };
        (cfg, w)
    }

    /// None = the totals fit; else a create-rejection that names the first resource that does not (old prefix kept for clients).
    /// Limits are the node's capacity and the owner-visible usable machine, whichever is smaller; `need_*` are all sandboxes incl. the new one (None = overflow).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn capacity_shortfall(
        &self,
        cap_cpus: f64,
        cap_mem: u64,
        cap_disk: u64,
        need_cpus: f64,
        need_mem: Option<u64>,
        need_disk: Option<u64>,
        need_pids: Option<u64>,
    ) -> Option<String> {
        const P: &str = "not enough node capacity for another sandbox";
        let lim_cpus = cap_cpus.min(self.total_cpus);
        if milli(need_cpus) > milli(lim_cpus) {
            return Some(format!(
                "{P}: cpus (limit {lim_cpus:.1}, need {need_cpus:.1})"
            ));
        }
        let mib = |v: Option<u64>| v.map_or("overflow".into(), |v| format!("{} MiB", v / MIB));
        let lim_mem = cap_mem.min(self.total_memory_bytes);
        if need_mem.is_none_or(|m| m > lim_mem) {
            return Some(format!(
                "{P}: memory (limit {} MiB, need {})",
                lim_mem / MIB,
                mib(need_mem)
            ));
        }
        let lim_disk = cap_disk.min(self.total_disk_bytes);
        if need_disk.is_none_or(|d| d > lim_disk) {
            return Some(format!(
                "{P}: disk (limit {} MiB, need {})",
                lim_disk / MIB,
                mib(need_disk)
            ));
        }
        if need_pids.is_none_or(|p| p > self.total_pids) {
            let need = need_pids.map_or("overflow".into(), |p| p.to_string());
            let mut s = format!(
                "{P}: pids (node limit {}, reserved {}, need {need})",
                self.node_pids,
                pid_reserve(self.node_pids)
            );
            if self.total_pids == 0 {
                s += "; the node container's pid limit is too low, run it with --pids-limit 16384";
            }
            return Some(s);
        }
        None
    }

    /// The config and the node's capacity with cpu/memory scaled by the overcommit ratios (disk and pids are not).
    fn overcommitted(&self, cpus: f64, mem: u64) -> (Self, f64, u64) {
        let mut c = self.clone();
        let scale = |b: u64| (b as f64 * self.overcommit_ratio) as u64;
        c.total_cpus *= self.cpu_overcommit_ratio;
        c.total_memory_bytes = scale(c.total_memory_bytes);
        (c, cpus * self.cpu_overcommit_ratio, scale(mem))
    }

    pub(crate) fn load(state_dir: &Path) -> Result<Self, String> {
        let (c, warns) = Self::load_with(state_dir, &Machine::detect(state_dir))?;
        for w in warns {
            tracing::warn!("{w}");
        }
        Ok(c)
    }

    pub(crate) fn load_with(state_dir: &Path, m: &Machine) -> Result<(Self, Vec<String>), String> {
        let p = state_dir.join("standalone.toml");
        let f = match std::fs::read_to_string(&p) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StandaloneFile::default(),
            Err(e) => return Err(format!("read {}: {e}", p.display())),
        };
        if f.max_cpus.is_some_and(|c| !(c.is_finite() && c > 0.0)) {
            return Err(format!("{}: max_cpus must be > 0", p.display()));
        }
        Ok(Self::resolve(f, m))
    }

    /// One line for the startup log.
    pub(crate) fn summary(&self) -> String {
        let count = self
            .max_sandboxes
            .map_or("none (hardware-bound)".to_string(), |n| n.to_string());
        format!(
            "standalone limits: max_sandboxes: {}; per-sandbox cpus<={:.1} mem<={}MiB disk<={}MiB; total cpus={:.1} (limits may sum to {}x) mem={}MiB (limits may sum to {}x) disk={}MiB pids={}; memory overhead per sandbox allowlist/direct/none={:?}MiB; images={:?}",
            count, self.max_cpus, self.max_memory_bytes / MIB, self.max_disk_bytes / MIB, self.total_cpus, self.cpu_overcommit_ratio, self.total_memory_bytes / MIB, self.overcommit_ratio, self.total_disk_bytes / MIB, self.total_pids, self.overhead.map(|b| b / MIB), self.images
        )
    }
}

/// Legacy `<state>/standalone.toml` -> Policy (limits and images only). None = no such file. Err = unreadable/invalid.
pub(crate) fn legacy_policy(state_dir: &Path) -> Result<Option<ctcommon::sbspec::Policy>, String> {
    let p = state_dir.join("standalone.toml");
    let f: StandaloneFile = match std::fs::read_to_string(&p) {
        Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", p.display())),
    };
    if f.max_cpus.is_some_and(|c| !(c.is_finite() && c > 0.0)) {
        return Err(format!("{}: max_cpus must be > 0", p.display()));
    }
    let mut pol = ctcommon::sbspec::Policy::default();
    pol.max_resources.cpus = f.max_cpus;
    pol.max_resources.memory = f
        .max_memory_bytes
        .map(|b| format!("{}MiB", (b / MIB).max(1)));
    pol.max_resources.disk = f.max_disk_bytes.map(|b| format!("{}MiB", (b / MIB).max(1)));
    pol.image_allowlist = f.images.unwrap_or_default();
    Ok(Some(pol))
}

/// Unset caps -> the per-sandbox values `AutoLimits` computes for this machine (the owner's values are never touched).
pub(crate) fn fill_auto_caps(r: &mut ctcommon::sbspec::Resources, m: &Machine) {
    let a = m.auto_limits();
    r.cpus.get_or_insert(a.per_sandbox_cpus);
    r.memory
        .get_or_insert_with(|| format!("{}MiB", a.per_sandbox_ram_mb));
    r.disk
        .get_or_insert_with(|| format!("{}MiB", a.per_sandbox_disk_mb));
}

/// Key prefix of every sandbox this core creates; anything else on disk or in Podman is not ours.
pub(crate) const LOCAL_PREFIX: &str = "l-";

pub(crate) fn is_local_key(key: &str) -> bool {
    key.starts_with(LOCAL_PREFIX)
}

/// One name rule for every local frontend: optional `l-`, then a non-empty valid name; returns the `l-` key.
pub(crate) fn local_key(name: &str) -> Option<String> {
    let rest = name.strip_prefix("l-").unwrap_or(name);
    let ok = !rest.is_empty()
        && rest.len() <= 24
        && !rest.starts_with('-')
        && !rest.starts_with("ct-probe-") // gVisor canary namespace
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then(|| format!("l-{rest}"))
}

pub(crate) fn valid_image(i: &str) -> bool {
    !i.is_empty()
        && i.len() <= 200
        && !i.starts_with('-')
        && i.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/:@-".contains(&b))
}

/// Fully qualified form (`alpine` -> `docker.io/library/alpine`). The first path segment is a registry only if it has
/// a `.` or `:` or is `localhost`; otherwise the image lives on docker.io. Err = unusable reference.
pub(crate) fn normalize_image(i: &str) -> Result<String, String> {
    if !valid_image(i) || i.split('/').any(str::is_empty) || i.split('/').any(|s| s == "..") {
        return Err("invalid image reference".into());
    }
    let (first, rest) = match i.split_once('/') {
        Some((f, r)) if f.contains('.') || f.contains(':') || f == "localhost" => (Some(f), r),
        Some(_) => (None, i),
        None => (None, i),
    };
    Ok(match first {
        Some(h) => format!("{h}/{rest}"),
        None if rest.contains('/') => format!("docker.io/{rest}"),
        None => format!("docker.io/library/{rest}"),
    })
}

/// Registry host of a normalized reference must be a public-looking DNS name (anti-SSRF to LAN/loopback), whatever the allowlist says.
fn registry_ok(norm: &str) -> bool {
    let host_port = norm.split('/').next().unwrap_or("");
    let host = host_port.rsplit_once(':').map_or(host_port, |(h, _)| h);
    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host.to_ascii_lowercase().ends_with(".localhost")
        || !host.contains('.')
    {
        return false;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return false;
    }
    // `127.1` / `0x7f.1` style numeric forms: the last label of a real name is never all digits
    if host
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    // private-network suffixes and wildcard-DNS services that resolve to any IP
    let h = host.to_ascii_lowercase();
    const PRIVATE: [&str; 5] = [".lan", ".local", ".internal", ".home.arpa", ".localdomain"];
    const WILDCARD_DNS: [&str; 5] = ["nip.io", "sslip.io", "xip.io", "lvh.me", "localtest.me"];
    !(PRIVATE.iter().any(|s| h.ends_with(s))
        || WILDCARD_DNS
            .iter()
            .any(|d| h == *d || h.ends_with(&format!(".{d}"))))
}

/// A trailing `*` only matches after `/` or `:` (or alone = everything), so `docker.io/lib*` is never a prefix of `docker.io/libx`.
fn pattern_ok(pat: &str, norm: &str) -> bool {
    match pat.strip_suffix('*') {
        Some(prefix) => {
            (prefix.is_empty() || prefix.ends_with('/') || prefix.ends_with(':'))
                && norm.starts_with(prefix)
        }
        None => {
            let no_digest = norm.split('@').next().unwrap_or(norm);
            let repo = match no_digest.rsplit_once(':') {
                Some((r, t)) if !t.contains('/') => r,
                _ => no_digest,
            };
            pat == norm || pat == repo
        }
    }
}

struct Entry {
    cpus: f64,
    mem: u64,
    disk: u64,
    pids: u64,
    overhead: u64,
    pending: bool,
}

#[derive(Default)]
struct St {
    map: HashMap<String, Entry>,
    /// bumped on every commit: a recount whose `list` started before a commit must not drop entries
    epoch: u64,
}

pub(crate) struct Standalone {
    cfg: StandaloneCfg,
    st: Mutex<St>,
    init: OnceCell<()>,
    /// file reader of the free-RAM check
    pub(crate) read: fn(&str) -> Option<String>,
}

fn rej(m: impl Into<String>) -> RtError {
    RtError::Rejected(m.into())
}

impl Standalone {
    pub(crate) fn new(cfg: StandaloneCfg) -> Arc<Self> {
        Arc::new(Standalone {
            cfg,
            st: Mutex::new(St::default()),
            init: OnceCell::new(),
            // unit tests must not depend on how full the test host is
            read: if cfg!(test) { |_| None } else { read_file },
        })
    }

    pub(crate) fn cfg(&self) -> &StandaloneCfg {
        &self.cfg
    }

    /// Image policy; returns the normalized reference the node must use (never the caller's short name).
    pub(crate) fn check_image(&self, image: &str) -> Result<String, RtError> {
        let norm = normalize_image(image).map_err(rej)?;
        if !registry_ok(&norm) {
            return Err(rej("image registry not allowed"));
        }
        if !self.cfg.images.iter().any(|p| pattern_ok(p, &norm)) {
            return Err(rej("image not in the allowlist"));
        }
        Ok(norm)
    }

    /// Per-sandbox bounds on both sides (0 memory/disk would mean unlimited). Local sandboxes never get swap: forced to 0.
    pub(crate) fn check_caps(&self, s: &mut SandboxSpec) -> Result<(), RtError> {
        let c = &self.cfg;
        if !(s.cpus.is_finite() && s.cpus > 0.0 && s.cpus <= c.max_cpus)
            || !(MIN_MEM..=c.max_memory_bytes.max(MIN_MEM)).contains(&s.memory_bytes)
            || !(MIN_DISK..=c.max_disk_bytes.max(MIN_DISK)).contains(&s.disk_bytes)
        {
            return Err(rej("cpus/memory/disk outside the per-sandbox limits"));
        }
        // shortcut: admission does not know the driver, so pids 1..3 pass here and crun-direct rejects them at create
        // ("pids must be >= 4"). Reject early once the driver is part of this config.
        if !(1..=MAX_PIDS).contains(&s.pids) || !(1..=MAX_NOFILE).contains(&s.nofile) {
            return Err(rej("pids/nofile outside the per-sandbox limits"));
        }
        s.swap_bytes = 0;
        Ok(())
    }

    /// Node-written `ct.cap.*` labels (cpus in milli-cpu, bytes, pids): each value counts only if a plain positive
    /// integer. No upper bound from the current config: the node wrote it, so a larger value (config lowered since)
    /// must still be charged in full, never dropped to "unreadable". Sums use `checked_add` and fail closed.
    fn granted(cap: &serde_json::Value) -> (Option<f64>, Option<u64>, Option<u64>, Option<u64>) {
        let num = |k: &str| {
            cap[k]
                .as_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|n| *n > 0)
        };
        (
            num("cpus").map(|m| m as f64 / 1000.0),
            num("mem"),
            num("disk"),
            num("pids"),
        )
    }

    /// First use: charge sandboxes that already exist at their real memory/cpu (from inspect); what cannot be read
    /// (disk always, or a failed inspect) is charged the per-sandbox ceiling (fail closed: the total never goes over the
    /// machine; lower `max_disk_bytes` in standalone.toml if restarts leave too little room). A warning names each one.
    async fn seed(&self, rt: &dyn Runtime) -> Result<(), RtError> {
        let list = rt.list().await?;
        let (fc, fm, fd, fp) = (
            self.cfg.max_cpus,
            self.cfg.max_memory_bytes,
            self.cfg.max_disk_bytes,
            MAX_PIDS as u64,
        );
        let mut found = Vec::new();
        for s in list {
            if s.id.starts_with("ext:") {
                continue;
            }
            let (mut c, mut m) = (fc, fm);
            let (mut d, mut p) = (fd, fp);
            let (mut missing, mut invalid) = (Vec::new(), Vec::new());
            // unknown egress (podman inspect carries none) is charged the largest overhead
            let mut o = self.cfg.overhead.into_iter().max().unwrap_or(0);
            match rt.inspect(&s.id).await {
                Ok(i) => {
                    let stopped = matches!(
                        i.state.to_ascii_lowercase().as_str(),
                        "stopped" | "exited"
                    );
                    if let Some(e) = i.limits["egress"]
                        .as_str()
                        .and_then(ctcommon::EgressPolicy::parse)
                    {
                        o = self.cfg.overhead[e as usize];
                    } else if stopped {
                        o = 0;
                    }
                    // 1) the ceilings the node recorded in labels at create, 2) podman's real memory/cpu, 3) the ceiling
                    let (lc, lm, ld, lp) = Self::granted(&i.limits["cap"]);
                    // crun-direct has no labels: its meta.json records the same values flat
                    let flat = |k: &str| i.limits[k].as_u64().filter(|x| *x > 0 && i.limits["cap"].is_null());
                    let (ld, lp) = (ld.or_else(|| flat("disk_bytes")), lp.or_else(|| flat("pids")));
                    // label absent = old sandbox; present but not a positive integer = forged/broken
                    let mut why = |k: &str, v: Option<u64>| match (v, i.limits["cap"][k].is_null())
                    {
                        (Some(_), _) => (),
                        (None, true) => missing.push(format!("ct.cap.{k}")),
                        (None, false) => invalid.push(format!("ct.cap.{k}")),
                    };
                    why("disk", ld);
                    why("pids", lp);
                    if let Some(x) = ld {
                        d = x;
                    }
                    if let Some(x) = lp {
                        p = x;
                    } else if stopped {
                        p = fp.min(MIN_SANDBOX_PIDS as u64);
                    }
                    // crun-direct has no labels (see `flat`)
                    let memory = || i.limits["memory"].as_u64().or(i.limits["memory_bytes"].as_u64());
                    match lm.or_else(|| memory().filter(|x| *x > 0)) {
                        Some(x) => m = x,
                        None if stopped => m = fm.min(MIN_MEM),
                        None => invalid.push("memory limit".into()),
                    }
                    match lc.or_else(|| {
                        match (
                            i.limits["cpu_quota"].as_f64(),
                            i.limits["cpu_period"].as_f64(),
                        ) {
                            (Some(q), Some(p)) if q > 0.0 && p > 0.0 => Some(q / p),
                            _ => i.limits["cpus"].as_f64().filter(|c| *c > 0.0),
                        }
                    }) {
                        Some(x) => c = x,
                        None if stopped => c = fc.min(1.0),
                        None => invalid.push("cpu limit".into()),
                    }
                }
                Err(e) => tracing::warn!(
                    "existing sandbox {}: inspect failed: {e}; charged at the per-sandbox ceiling",
                    s.key
                ),
            }
            if !missing.is_empty() {
                tracing::warn!("existing sandbox {}: label(s) missing ({}), created before limits were recorded; charged at the per-sandbox ceiling (recreate it to free the room)", s.key, missing.join(", "));
            }
            if !invalid.is_empty() {
                tracing::warn!("existing sandbox {}: value(s) invalid or unreadable ({}); charged at the per-sandbox ceiling", s.key, invalid.join(", "));
            }
            found.push((
                s.key,
                Entry {
                    cpus: c,
                    mem: m,
                    disk: d,
                    pids: p,
                    overhead: o,
                    pending: false,
                },
            ));
        }
        let mut g = self.st.lock().unwrap();
        for (k, e) in found {
            g.map.entry(k).or_insert(e);
        }
        Ok(())
    }

    /// Reserve a slot for `spec` (count + cpus/memory/disk against the node capacity). Released on drop unless committed,
    /// so an error or a cancelled future frees it. `rt` must be the Local-scoped runtime.
    pub(crate) async fn reserve(
        self: &Arc<Self>,
        rt: &dyn Runtime,
        spec: &SandboxSpec,
    ) -> Result<Reservation, RtError> {
        let cap = rt.capacity().await?;
        self.init.get_or_try_init(|| self.seed(rt)).await?;
        if let Some(why) = ram_low(self.read) {
            return Err(rej(format!(
                "not enough node capacity for another sandbox: memory nearly exhausted ({why})"
            )));
        }
        let mut g = self.st.lock().unwrap();
        if g.map.contains_key(&spec.key) {
            return Err(rej("sandbox already exists"));
        }
        if let Some(max) = self.cfg.max_sandboxes.filter(|m| g.map.len() >= *m) {
            return Err(rej(format!("sandbox limit reached ({max})")));
        }
        let pids = crate::spec::effective_pids(spec.pids) as u64;
        let overhead = self.cfg.overhead[spec.egress as usize];
        let mem = spec.memory_bytes.checked_add(overhead);
        let mut tot = (mem, Some(spec.disk_bytes), Some(pids));
        let (mut cpus, mut extra) = (milli(spec.cpus), overhead);
        for e in g.map.values() {
            extra = extra.saturating_add(e.overhead);
            tot = (
                tot.0
                    .and_then(|t| t.checked_add(e.mem))
                    .and_then(|t| t.checked_add(e.overhead)),
                tot.1.and_then(|t| t.checked_add(e.disk)),
                tot.2.and_then(|t| t.checked_add(e.pids)),
            );
            cpus = cpus.saturating_add(milli(e.cpus));
        }
        let (cfg, cap_cpus, cap_mem) = self.cfg.overcommitted(cap.cpus, cap.memory_bytes);
        if let Some(mut e) = cfg.capacity_shortfall(
            cap_cpus,
            cap_mem,
            cap.disk_bytes,
            cpus as f64 / 1000.0,
            tot.0,
            tot.1,
            tot.2,
        ) {
            let mem = e.contains(": memory (");
            let r = if mem {
                self.cfg.overcommit_ratio
            } else if e.contains(": cpus (") {
                self.cfg.cpu_overcommit_ratio
            } else {
                1.0
            };
            if r > 1.0 {
                e += &format!("; limit includes {r}x overcommit");
            }
            if mem {
                let extra = extra / MIB;
                e += &format!("; need includes {extra} MiB per-sandbox network overhead");
            }
            return Err(rej(e));
        }
        g.map.insert(
            spec.key.clone(),
            Entry {
                cpus: spec.cpus,
                mem: spec.memory_bytes,
                disk: spec.disk_bytes,
                pids,
                overhead,
                pending: true,
            },
        );
        Ok(Reservation {
            sa: self.clone(),
            key: spec.key.clone(),
            done: false,
        })
    }

    /// After a remove (even of an id that no longer exists): forget committed entries whose sandbox is gone
    /// (in-flight reservations stay; a recount overtaken by a commit is skipped, the next one fixes it).
    pub(crate) async fn resync(&self, rt: &dyn Runtime) {
        if self.init.get().is_none() {
            return;
        }
        let epoch = self.st.lock().unwrap().epoch;
        match rt.list().await {
            Ok(l) => {
                let live: std::collections::HashSet<_> = l
                    .into_iter()
                    .filter(|s| !s.id.starts_with("ext:"))
                    .map(|s| s.key)
                    .collect();
                let mut g = self.st.lock().unwrap();
                if g.epoch == epoch {
                    g.map.retain(|k, e| e.pending || live.contains(k));
                }
            }
            Err(e) => tracing::warn!("standalone resync after remove: {e}"),
        }
    }
}

pub(crate) struct Reservation {
    sa: Arc<Standalone>,
    key: String,
    done: bool,
}

impl Reservation {
    /// The sandbox exists now: keep the charge.
    pub(crate) fn commit(mut self) {
        let mut g = self.sa.st.lock().unwrap();
        if let Some(e) = g.map.get_mut(&self.key) {
            e.pending = false;
        }
        g.epoch += 1;
        drop(g);
        self.done = true;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.done {
            self.sa.st.lock().unwrap().map.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa() -> Arc<Standalone> {
        Standalone::new(StandaloneCfg::default())
    }

    #[test]
    fn images_are_normalized_and_filtered() {
        let s = sa();
        assert_eq!(s.check_image("alpine").unwrap(), "docker.io/library/alpine");
        assert_eq!(
            s.check_image("docker.io/library/alpine:3.22").unwrap(),
            "docker.io/library/alpine:3.22"
        );
        for bad in [
            "10.0.0.5:5000/x",
            "localhost/x",
            "localhost:5000/x",
            "myreg/x",
            "myreg:5000/x",
            "quay.io/x",
            "127.1/x",
            "[::1]/x",
            "docker.io/library/../x",
            "a@b.com/x",
        ] {
            assert!(
                matches!(s.check_image(bad), Err(RtError::Rejected(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn ssrf_hosts_are_refused_even_when_allowlisted() {
        let s = Standalone::new(StandaloneCfg {
            images: vec!["*".into()],
            ..Default::default()
        });
        for bad in [
            "10.0.0.5:5000/x",
            "localhost/x",
            "intranet:5000/x",
            "192.168.1.1/x",
            "x.localhost/y",
        ] {
            assert!(s.check_image(bad).is_err(), "{bad}");
        }
        assert!(s.check_image("quay.io/x").is_ok());
    }

    #[test]
    fn local_key_rules() {
        assert_eq!(local_key("a").as_deref(), Some("l-a"));
        assert_eq!(local_key("l-a").as_deref(), Some("l-a"));
        assert!(
            local_key("").is_none()
                && local_key("l-").is_none()
                && local_key("A").is_none()
                && local_key("-x").is_none()
        );
    }

    /// `l-ct-probe-*` is the gVisor canary's namespace: no user name may land in it.
    #[test]
    fn local_key_refuses_the_canary_prefix() {
        assert_eq!(local_key("ct-probe-0"), None);
        assert_eq!(local_key("l-ct-probe-0123456789abcdef"), None);
        assert_eq!(local_key("ct-probes").as_deref(), Some("l-ct-probes"));
    }

    #[test]
    fn config_missing_ok_corrupt_fails_unknown_field_fails() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            StandaloneCfg::load(d.path()).unwrap().max_sandboxes,
            None,
            "no count ceiling unless the owner sets one"
        );
        std::fs::write(
            d.path().join("standalone.toml"),
            "max_sandboxes = 2\nimages = [\"quay.io/*\"]\n",
        )
        .unwrap();
        let c = StandaloneCfg::load(d.path()).unwrap();
        assert_eq!((c.max_sandboxes, c.images.len()), (Some(2), 1));
        std::fs::write(d.path().join("standalone.toml"), "max_sandboxes = [").unwrap();
        assert!(StandaloneCfg::load(d.path()).is_err());
        std::fs::write(d.path().join("standalone.toml"), "max_sandbox = 1").unwrap();
        assert!(StandaloneCfg::load(d.path()).is_err());
    }

    #[test]
    fn caps_are_enforced() {
        let s = sa();
        let mut sp = ctcommon::SandboxSpec {
            ports: vec![],
            key: "l-a".into(),
            image: "i".into(),
            cpus: 1.0,
            cpu_weight: 1,
            memory_bytes: MIN_MEM,
            swap_bytes: 5,
            pids: 1,
            nofile: 1,
            disk_bytes: MIN_DISK,
            egress: ctcommon::EgressPolicy::ProxyAllowlist,
            egress_allow: vec![],
            labels: Default::default(),
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
            volumes: vec![],
            entrypoint: None,
        };
        assert!(s.check_caps(&mut sp).is_ok());
        assert_eq!(sp.swap_bytes, 0, "swap forced to 0");
        for f in [
            (|p: &mut SandboxSpec| p.memory_bytes = MAX_MEM + 1) as fn(&mut SandboxSpec),
            |p| p.memory_bytes = 0,
            |p| p.disk_bytes = 0,
            |p| p.disk_bytes = MIN_DISK - 1,
            |p| p.cpus = f64::NAN,
            |p| p.pids = 0,
            |p| p.pids = MAX_PIDS + 1,
            |p| p.nofile = MAX_NOFILE + 1,
        ] {
            let mut q = sp.clone();
            f(&mut q);
            assert!(s.check_caps(&mut q).is_err());
        }
    }

    #[test]
    fn private_suffixes_wildcard_dns_and_loose_globs_are_refused() {
        let s = Standalone::new(StandaloneCfg {
            images: vec!["*".into()],
            ..Default::default()
        });
        for bad in [
            "x.lan/a",
            "reg.local/a",
            "a.internal/b",
            "a.home.arpa/b",
            "a.localdomain/b",
            "10.0.0.1.nip.io/a",
            "a.sslip.io/a",
            "lvh.me/a",
            "x.localtest.me/a",
            "a.xip.io/b",
        ] {
            assert!(s.check_image(bad).is_err(), "{bad}");
        }
        assert!(pattern_ok(
            "docker.io/library/*",
            "docker.io/library/alpine"
        ));
        assert!(pattern_ok("quay.io/*", "quay.io/x"));
        assert!(!pattern_ok("docker.io/lib*", "docker.io/libx"));
        assert!(!pattern_ok("quay.io*", "quay.io.evil.com/x"));
    }

    fn fake(files: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = files
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |p| m.get(p).cloned()
    }
    const MEMINFO: &str = "MemTotal:       16384000 kB\nMemFree: 1 kB\n";
    const CG: &str = "0::/user.slice/node.service\n";

    #[test]
    fn summary_says_hardware_bound_when_no_count_is_set() {
        let m = Machine {
            pids: 100_000,
            mem: 4 * GIB,
            cpus: 2.0,
            disk: 20 * GIB,
        };
        assert!(loaded(None, m)
            .0
            .summary()
            .contains("max_sandboxes: none (hardware-bound)"));
        assert!(loaded(Some("max_sandboxes = 3\n"), m)
            .0
            .summary()
            .contains("max_sandboxes: 3;"));
    }

    #[test]
    fn parsers() {
        assert_eq!(parse_mem_max("max\n"), None);
        assert_eq!(parse_mem_max("1073741824\n"), Some(GIB));
        assert_eq!(parse_cpu_max("max 100000"), None);
        assert_eq!(parse_cpu_max("150000 100000\n"), Some(1.5));
        assert_eq!(parse_meminfo(MEMINFO), Some(16384000 * 1024));
        assert_eq!(parse_meminfo("junk"), None);
    }

    #[test]
    fn machine_reads_cgroup_max_number_missing_and_meminfo_fallback() {
        // number: tightest of own cgroup and ancestor; cpu.max quota
        let r = fake(&[
            ("/proc/meminfo", MEMINFO),
            ("/proc/self/cgroup", CG),
            (
                "/sys/fs/cgroup/user.slice/node.service/memory.max",
                "2147483648",
            ),
            ("/sys/fs/cgroup/user.slice/memory.max", "1073741824"),
            (
                "/sys/fs/cgroup/user.slice/node.service/cpu.max",
                "200000 100000",
            ),
        ]);
        assert_eq!(
            Machine::from_sources(r, 8.0, 5 * GIB),
            Machine {
                pids: 32768,
                mem: GIB,
                cpus: 2.0,
                disk: 5 * GIB
            }
        );
        // "max" everywhere: MemTotal and the CPU count
        let r = fake(&[
            ("/proc/meminfo", MEMINFO),
            ("/proc/self/cgroup", CG),
            ("/sys/fs/cgroup/user.slice/node.service/memory.max", "max"),
            (
                "/sys/fs/cgroup/user.slice/node.service/cpu.max",
                "max 100000",
            ),
        ]);
        assert_eq!(
            Machine::from_sources(r, 8.0, 0),
            Machine {
                pids: 32768,
                mem: 16384000 * 1024,
                cpus: 8.0,
                disk: 0
            }
        );
        // cgroup file larger than RAM does not raise it; no cgroup files at all: meminfo
        let r = fake(&[
            ("/proc/meminfo", MEMINFO),
            ("/proc/self/cgroup", CG),
            (
                "/sys/fs/cgroup/user.slice/node.service/memory.max",
                "999999999999999",
            ),
        ]);
        assert_eq!(Machine::from_sources(r, 4.0, 0).mem, 16384000 * 1024);
        assert_eq!(
            Machine::from_sources(fake(&[("/proc/meminfo", MEMINFO)]), 4.0, 0).mem,
            16384000 * 1024
        );
        // nothing readable: 1 GiB
        assert_eq!(Machine::from_sources(fake(&[]), 1.0, 0).mem, GIB);
    }

    #[test]
    fn machine_pids_are_the_tightest_of_kernel_limits_and_cgroup_pids_max() {
        let k = [
            ("/proc/sys/kernel/pid_max", "4194304\n"),
            ("/proc/sys/kernel/threads-max", "250000\n"),
        ];
        assert_eq!(Machine::from_sources(fake(&k), 1.0, 0).pids, 250_000);
        let mut f = k.to_vec();
        f.extend([
            ("/proc/self/cgroup", CG),
            ("/sys/fs/cgroup/user.slice/node.service/pids.max", "max"),
            ("/sys/fs/cgroup/user.slice/pids.max", "9000\n"),
        ]);
        assert_eq!(
            Machine::from_sources(fake(&f), 1.0, 0).pids,
            9000,
            "ancestor cgroup limit wins; `max` is ignored"
        );
        f.push(("/proc/sys/kernel/pid_max", "5000"));
        assert_eq!(Machine::from_sources(fake(&f), 1.0, 0).pids, 5000);
        assert_eq!(
            Machine::from_sources(fake(&[("/proc/sys/kernel/pid_max", "junk")]), 1.0, 0).pids,
            32768,
            "unreadable: fallback"
        );
    }

    #[test]
    fn usable_pids_keep_a_host_share_and_the_owner_can_only_lower_them() {
        let m = |p| Machine {
            pids: p,
            mem: 16 * GIB,
            cpus: 8.0,
            disk: 100 * GIB,
        };
        assert_eq!(m(100_000).usable().pids, 75_000, "25% host share");
        assert_eq!(m(8_000).usable().pids, 3_904, "4096 minimum host share");
        assert_eq!(m(1_000).usable().pids, 0);
        let (c, w) = loaded(Some("max_total_pids = 1000\n"), m(100_000));
        assert_eq!((c.total_pids, w.len()), (1000, 0));
        let (c, w) = loaded(Some("max_total_pids = 999999\n"), m(100_000));
        assert_eq!(c.total_pids, 75_000);
        assert!(w.iter().any(|x| x.contains("max_total_pids")), "{w:?}");
        for v in ["0", "127"] {
            let (c, w) = loaded(Some(&format!("max_total_pids = {v}\n")), m(100_000));
            assert!(
                w.iter()
                    .any(|x| x.contains("every create will be rejected")),
                "{v}: {w:?}"
            );
            assert!(c.total_pids < 128);
        }
        assert!(!loaded(Some("max_total_pids = 128\n"), m(100_000))
            .1
            .iter()
            .any(|x| x.contains("rejected")));
        assert!(loaded(None, m(100_000)).0.summary().contains("pids=75000"));
    }

    #[test]
    fn usable_subtracts_the_host_share() {
        let big = Machine {
            pids: 100_000,
            mem: 16 * GIB,
            cpus: 8.0,
            disk: 100 * GIB,
        }
        .usable();
        assert_eq!(
            (big.mem, big.cpus, big.disk),
            (16 * GIB - 16 * GIB / 100 * 15, 7.5, 90 * GIB)
        );
        let small = Machine {
            pids: 100_000,
            mem: GIB,
            cpus: 1.0,
            disk: 10 * GIB,
        }
        .usable();
        assert_eq!(
            (small.mem, small.cpus, small.disk),
            (GIB - 512 * MIB, 1.0, 8 * GIB)
        );
        let tiny = Machine {
            pids: 100_000,
            mem: 100 * MIB,
            cpus: 1.0,
            disk: GIB,
        }
        .usable();
        assert_eq!((tiny.mem, tiny.disk), (0, 0));
    }

    #[test]
    fn pids_warning_only_when_reserve_plus_one_sandbox_does_not_fit() {
        assert!(pids_warning(2048).unwrap().contains("--pids-limit 16384"));
        assert!(pids_warning(4096 + MIN_SANDBOX_PIDS as u64 - 1).is_some());
        assert_eq!(pids_warning(4096 + MIN_SANDBOX_PIDS as u64), None);
        assert_eq!(pids_warning(32768), None);
    }

    #[test]
    fn capacity_shortfall_names_the_resource_with_numbers() {
        let m = Machine {
            pids: 2048,
            mem: 16 * GIB,
            cpus: 8.0,
            disk: 100 * GIB,
        };
        let (c, _) = loaded(None, m);
        assert_eq!((c.total_pids, c.node_pids), (0, 2048));
        let e = c
            .capacity_shortfall(8.0, u64::MAX, u64::MAX, 1.0, Some(1), Some(1), Some(512))
            .unwrap();
        assert!(
            e.starts_with("not enough node capacity for another sandbox"),
            "{e}"
        );
        assert!(
            e.contains("pids (node limit 2048, reserved 4096, need 512)"),
            "{e}"
        );
        assert!(e.contains("--pids-limit 16384"), "{e}");
        let big = Machine { pids: 100_000, ..m };
        let (c, _) = loaded(None, big);
        assert_eq!(
            c.capacity_shortfall(8.0, u64::MAX, u64::MAX, 1.0, Some(1), Some(1), Some(512)),
            None
        );
        let e = c
            .capacity_shortfall(8.0, u64::MAX, u64::MAX, 1.0, Some(1), Some(1), Some(80_000))
            .unwrap();
        assert!(
            e.contains("pids (node limit 100000, reserved 25000, need 80000)"),
            "{e}"
        );
        assert!(!e.contains("--pids-limit"), "{e}");
        let e = c
            .capacity_shortfall(0.5, u64::MAX, u64::MAX, 1.0, Some(1), Some(1), Some(1))
            .unwrap();
        assert!(e.contains("cpus"), "{e}");
        let e = c
            .capacity_shortfall(
                8.0,
                u64::MAX,
                u64::MAX,
                1.0,
                Some(u64::MAX),
                Some(1),
                Some(1),
            )
            .unwrap();
        assert!(e.contains(": memory (limit "), "{e}");
        let e = c
            .capacity_shortfall(
                8.0,
                u64::MAX,
                u64::MAX,
                1.0,
                Some(1),
                Some(u64::MAX),
                Some(1),
            )
            .unwrap();
        assert!(e.contains(": disk (limit "), "{e}");
        let e = c
            .capacity_shortfall(8.0, u64::MAX, u64::MAX, 1.0, Some(1), Some(1), None)
            .unwrap();
        assert!(e.contains("need overflow"), "{e}");
        let e = c
            .capacity_shortfall(8.0, u64::MAX, u64::MAX, 1.0, None, Some(1), Some(1))
            .unwrap();
        assert!(e.contains("memory") && e.contains("need overflow"), "{e}");
    }

    #[test]
    fn overcommit_ratios_default_and_are_clamped_with_a_warning() {
        let m = Machine {
            pids: 100_000,
            mem: 16 * GIB,
            cpus: 8.0,
            disk: 100 * GIB,
        };
        let ratios = |t| {
            let (c, w) = loaded(t, m);
            (c.overcommit_ratio, c.cpu_overcommit_ratio, w.len())
        };
        assert_eq!(ratios(None), (3.0, 4.0, 0));
        let t = "overcommit_ratio = 1.5\ncpu_overcommit_ratio = 8.0\n";
        assert_eq!(ratios(Some(t)), (1.5, 8.0, 0));
        let t = "overcommit_ratio = 0.5\ncpu_overcommit_ratio = 100.0\n";
        assert_eq!(ratios(Some(t)), (1.0, 8.0, 2));
        let t = "overcommit_ratio = nan\ncpu_overcommit_ratio = -1.0\n";
        assert_eq!(ratios(Some(t)), (3.0, 1.0, 2));
    }

    #[test]
    fn ram_low_looks_at_host_and_capped_cgroups_and_ignores_page_cache() {
        let run = |avail: u64, cur: u64, cache: u64| {
            ram_low(|p| match p {
                "/proc/meminfo" => Some(format!(
                    "MemTotal: 8388608 kB\nMemAvailable: {} kB\n",
                    avail << 10
                )),
                "/proc/self/cgroup" => Some("0::/s.slice/d.service\n".into()),
                "/sys/fs/cgroup/s.slice/memory.max" => Some((1000 * MIB).to_string()),
                "/sys/fs/cgroup/s.slice/memory.current" => Some((cur * MIB).to_string()),
                "/sys/fs/cgroup/s.slice/memory.stat" => {
                    Some(format!("anon 1\ninactive_file {}\n", cache * MIB))
                }
                _ => None,
            })
        };
        assert_eq!(run(4096, 500, 0), None);
        assert!(run(200, 500, 0).unwrap().starts_with("host has 200 MiB"));
        assert!(run(4096, 950, 0).unwrap().contains("cgroup has 50 MiB"));
        assert_eq!(run(4096, 950, 200), None);
        assert_eq!(ram_low(|_| None), None);
    }

    fn loaded(toml: Option<&str>, m: Machine) -> (StandaloneCfg, Vec<String>) {
        let d = tempfile::tempdir().unwrap();
        if let Some(t) = toml {
            std::fs::write(d.path().join("standalone.toml"), t).unwrap();
        }
        StandaloneCfg::load_with(d.path(), &m).unwrap()
    }

    #[test]
    fn defaults_come_from_the_machine_with_no_count_ceiling() {
        let (c, w) = loaded(
            None,
            Machine {
                pids: 100_000,
                mem: 16 * GIB,
                cpus: 8.0,
                disk: 100 * GIB,
            },
        );
        let u = Machine {
            pids: 100_000,
            mem: 16 * GIB,
            cpus: 8.0,
            disk: 100 * GIB,
        }
        .usable();
        assert!(w.is_empty());
        assert_eq!(c.max_sandboxes, None);
        assert_eq!(
            (c.max_memory_bytes, c.max_disk_bytes, c.max_cpus),
            (u.mem, u.disk, 7.5)
        );
        assert_eq!(
            (c.total_memory_bytes, c.total_disk_bytes, c.total_cpus),
            (u.mem, u.disk, 7.5)
        );
        assert_eq!(c.images, ["docker.io/library/*"]);
        let (c, _) = loaded(
            None,
            Machine {
                pids: 100_000,
                mem: GIB,
                cpus: 1.0,
                disk: 3 * GIB,
            },
        );
        assert_eq!(c.max_sandboxes, None);
        let (c, _) = loaded(
            None,
            Machine {
                pids: 100_000,
                mem: 100 * MIB,
                cpus: 1.0,
                disk: GIB,
            },
        );
        assert_eq!(
            c.max_sandboxes, None,
            "tiny machine: no count ceiling, memory/disk floors decide"
        );
    }

    #[test]
    fn explicit_values_are_kept_and_oversized_ones_clamped_with_a_warning() {
        let m = Machine {
            pids: 100_000,
            mem: 16 * GIB,
            cpus: 8.0,
            disk: 100 * GIB,
        };
        let u = m.usable();
        let (c, w) = loaded(Some("max_sandboxes = 2\nmax_cpus = 1.5\nmax_memory_bytes = 1073741824\nmax_disk_bytes = 5368709120\n"), m);
        assert_eq!(
            (
                c.max_sandboxes,
                c.max_cpus,
                c.max_memory_bytes,
                c.max_disk_bytes
            ),
            (Some(2), 1.5, GIB, 5 * GIB)
        );
        assert!(w.is_empty());
        let (c, w) = loaded(Some("max_cpus = 64.0\nmax_memory_bytes = 1099511627776\nmax_disk_bytes = 1099511627776\n"), m);
        assert_eq!(
            (c.max_cpus, c.max_memory_bytes, c.max_disk_bytes),
            (7.5, u.mem, u.disk)
        );
        assert_eq!(w.len(), 3);
    }

    #[test]
    fn star_allows_any_image_but_not_ssrf_and_short_names_normalize() {
        let (c, _) = loaded(
            Some("images = [\"*\"]\n"),
            Machine {
                pids: 100_000,
                mem: 4 * GIB,
                cpus: 2.0,
                disk: 20 * GIB,
            },
        );
        let s = Standalone::new(c);
        for (i, want) in [
            ("alpine", "docker.io/library/alpine"),
            ("alpine:3.20", "docker.io/library/alpine:3.20"),
            ("library/alpine", "docker.io/library/alpine"),
            ("user/repo", "docker.io/user/repo"),
            ("ghcr.io/o/r:1", "ghcr.io/o/r:1"),
        ] {
            assert_eq!(s.check_image(i).unwrap(), want);
        }
        for bad in [
            "10.0.0.5/x",
            "localhost:5000/x",
            "a.nip.io/x",
            "x.internal/y",
        ] {
            assert!(s.check_image(bad).is_err(), "{bad}");
        }
        // default allowlist: short official names pass, other users do not
        let d = sa();
        assert!(
            d.check_image("alpine:3.20").is_ok()
                && d.check_image("library/alpine").is_ok()
                && d.check_image("user/repo").is_err()
        );
    }

    #[test]
    fn auto_limits_scales_safely_across_machine_sizes() {
        // 2 GB / 2 core (weak machine): 512 MiB host reserve -> 1536 MiB usable, 1.5 usable CPUs
        let w2 = compute_auto_limits(2048, 2.0);
        assert_eq!(w2.usable_ram_mb, 1536);
        assert_eq!(w2.usable_cpus, 1.5);
        assert_eq!(w2.per_sandbox_ram_mb, 384);
        assert_eq!(w2.per_sandbox_cpus, 0.375);
        assert_eq!(w2.max_sandboxes, 4);
        assert_eq!(w2.per_sandbox_pids, 192);
        assert_eq!(w2.per_sandbox_disk_mb, 1536);

        // 4 GB / 4 core: 25% host reserve (1024 MiB) -> 3072 MiB usable, 3.5 usable CPUs
        let w4 = compute_auto_limits(4096, 4.0);
        assert_eq!(w4.usable_ram_mb, 3072);
        assert_eq!(w4.usable_cpus, 3.5);
        assert_eq!(w4.per_sandbox_ram_mb, 768);
        assert_eq!(w4.per_sandbox_cpus, 0.875);
        assert_eq!(w4.max_sandboxes, 4);
        assert_eq!(w4.per_sandbox_pids, 384);
        assert_eq!(w4.per_sandbox_disk_mb, 3072);

        // 16 GB / 8 core: 25% host reserve (4096 MiB) -> 12288 MiB usable, per-sandbox capped at 2048 MiB
        let w16 = compute_auto_limits(16384, 8.0);
        assert_eq!(w16.usable_ram_mb, 12288);
        assert_eq!(w16.usable_cpus, 7.5);
        assert_eq!(w16.per_sandbox_ram_mb, 2048);
        assert_eq!(w16.per_sandbox_cpus, 1.875);
        assert_eq!(w16.max_sandboxes, 4);
        assert_eq!(w16.per_sandbox_pids, 1024);
        assert_eq!(w16.per_sandbox_disk_mb, 8192);

        // Machine::auto_limits delegates to compute_auto_limits
        let m = Machine {
            mem: 4 * GIB,
            cpus: 4.0,
            disk: 40 * GIB,
            pids: 65536,
        };
        assert_eq!(m.auto_limits(), w4);
    }

    #[test]
    fn auto_limits_handles_tiny_and_degenerate_edges() {
        // 1 GB / 1 core: 512 MiB usable -> 2 sandboxes x 256 MiB
        let w1 = compute_auto_limits(1024, 1.0);
        assert_eq!(
            (w1.usable_ram_mb, w1.per_sandbox_ram_mb, w1.max_sandboxes),
            (512, 256, 2)
        );
        assert_eq!(w1.per_sandbox_cpus, 0.25);

        // 600 MB / 1 core: 88 MiB usable (>= 64 MiB floor) -> 1 sandbox x 88 MiB
        let tight = compute_auto_limits(600, 1.0);
        assert_eq!(
            (
                tight.usable_ram_mb,
                tight.per_sandbox_ram_mb,
                tight.max_sandboxes
            ),
            (88, 88, 1)
        );

        // 512 MB / 1 core: 0 usable (< 64 MiB floor) -> 0 sandboxes, floors preserved
        let tiny = compute_auto_limits(512, 1.0);
        assert_eq!(
            (
                tiny.usable_ram_mb,
                tiny.max_sandboxes,
                tiny.per_sandbox_ram_mb
            ),
            (0, 0, MIN_SANDBOX_RAM_MB)
        );

        // Degenerate inputs (0 RAM, NaN/negative/0 CPUs): never panic, never NaN
        for bad_cpu in [0.0, -2.0, f64::NAN, f64::INFINITY] {
            let z = compute_auto_limits(0, bad_cpu);
            assert_eq!(z.max_sandboxes, 0);
            assert!(z.usable_cpus.is_finite() && z.usable_cpus > 0.0);
            assert!(z.per_sandbox_cpus.is_finite() && z.per_sandbox_cpus >= MIN_SANDBOX_CPUS);
        }

        // Sub-floor CPU (< 0.25) with plenty of RAM -> max_sandboxes = 0
        let low_cpu = compute_auto_limits(4096, 0.1);
        assert_eq!(low_cpu.max_sandboxes, 0);
        assert_eq!(low_cpu.usable_cpus, 0.1);

        // NaN / negative CPU with 4096 MiB RAM falls back to 1.0 CPU safely
        for bad_cpu in [f64::NAN, -1.0] {
            let r = compute_auto_limits(4096, bad_cpu);
            assert!(r.usable_cpus.is_finite() && r.usable_cpus == 1.0);
            assert!(r.per_sandbox_cpus * (r.max_sandboxes as f64) <= r.usable_cpus + 1e-9);
        }

        // Machine::auto_limits caps by usable disk and pids
        let low_disk = Machine {
            mem: 4 * GIB,
            cpus: 4.0,
            disk: 2 * GIB + 100 * MIB,
            pids: 65536,
        }
        .auto_limits();
        assert_eq!(
            low_disk.max_sandboxes, 0,
            "usable disk 100 MiB < 256 MiB floor"
        );

        let tight_disk_m = Machine {
            mem: 4 * GIB,
            cpus: 4.0,
            disk: 3 * GIB,
            pids: 65536,
        }; // usable disk = 1 GiB (1024 MiB)
        let tight_disk = tight_disk_m.auto_limits();
        assert_eq!(tight_disk.max_sandboxes, 1);
        assert!(
            tight_disk.per_sandbox_disk_mb * (tight_disk.max_sandboxes as u64)
                <= tight_disk_m.usable().disk / MIB
        );

        let low_pids = Machine {
            mem: 4 * GIB,
            cpus: 4.0,
            disk: 40 * GIB,
            pids: 4096 + 50,
        }
        .auto_limits();
        assert_eq!(low_pids.max_sandboxes, 0, "usable pids 50 < 128 floor");

        let tight_pids_m = Machine {
            mem: 4 * GIB,
            cpus: 4.0,
            disk: 40 * GIB,
            pids: 4096 + 500,
        }; // usable pids = 500
        let tight_pids = tight_pids_m.auto_limits();
        assert_eq!(tight_pids.max_sandboxes, 1);
        assert!(
            (tight_pids.per_sandbox_pids as u64) * (tight_pids.max_sandboxes as u64)
                <= tight_pids_m.usable().pids
        );

        // Invariant check across a sweep: total auto-allocated never exceeds usable host resources
        for (ram, cpus) in [
            (600, 1.0),
            (1024, 1.0),
            (2048, 2.0),
            (4096, 4.0),
            (8192, 4.0),
            (16384, 8.0),
            (65536, 32.0),
        ] {
            let a = compute_auto_limits(ram, cpus);
            assert!(
                a.per_sandbox_ram_mb * (a.max_sandboxes as u64) <= a.usable_ram_mb,
                "{ram}MiB/{cpus}c: {a:?}"
            );
            assert!(
                a.per_sandbox_cpus * (a.max_sandboxes as f64) <= a.usable_cpus + 1e-9,
                "{ram}MiB/{cpus}c: {a:?}"
            );
            assert!(
                a.per_sandbox_ram_mb >= MIN_SANDBOX_RAM_MB && a.per_sandbox_ram_mb <= MAX_MEM / MIB
            );
            assert!(a.per_sandbox_cpus >= MIN_SANDBOX_CPUS && a.per_sandbox_cpus <= MAX_CPUS);
            assert!(a.per_sandbox_pids >= MIN_SANDBOX_PIDS && a.per_sandbox_pids <= MAX_PIDS);
            assert!(
                a.per_sandbox_disk_mb >= MIN_SANDBOX_DISK_MB
                    && a.per_sandbox_disk_mb <= MAX_DISK / MIB
            );
        }
    }

    fn bundle(state: &Path, driver: &str, id: &str, meta: &str) {
        let b = state.join(driver).join("bundles").join(id);
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("meta.json"), meta).unwrap();
    }

    #[test]
    fn legacy_creds_and_non_local_bundles_are_flagged_and_kept() {
        let d = tempfile::tempdir().unwrap();
        let s = d.path();
        std::fs::write(s.join("creds.json"), "SECRET123").unwrap();
        bundle(s, "crun", "l-a", r#"{"owner":"local"}"#);
        bundle(s, "crun", "u1-b", r#"{"owner":"server","secret":"SECRET123"}"#);
        bundle(s, "runsc", "u1-c", "not json");
        let lines = legacy_state_lines(s);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("legacy: ") && lines[0].contains("creds.json"), "{lines:?}");
        assert!(lines[1].starts_with("legacy: 2 non-local sandbox(es)"), "{lines:?}");
        assert!(lines[1].contains("u1-b, u1-c"), "{lines:?}");
        assert!(!lines.join("\n").contains("SECRET123"), "{lines:?}");
        for p in ["creds.json", "crun/bundles/u1-b/meta.json", "runsc/bundles/u1-c/meta.json"] {
            assert!(s.join(p).is_file(), "{p}");
        }
    }

    #[test]
    fn legacy_server_owner_on_local_key_is_flagged() {
        let d = tempfile::tempdir().unwrap();
        bundle(d.path(), "crun", "l-old", r#"{"owner":"server","image":"SECRET123"}"#);
        bundle(d.path(), "crun", "l-new", r#"{"owner":"local"}"#);
        bundle(d.path(), "crun", "l-bad", "not json");
        let lines = legacy_state_lines(d.path());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("legacy: 1 l- sandbox(es)") && lines[0].contains("l-old"), "{lines:?}");
        assert!(!lines[0].contains("l-new") && !lines[0].contains("SECRET123"), "{lines:?}");
    }

    #[test]
    fn legacy_lines_list_five_ids_then_count_and_clean_state_is_silent() {
        let d = tempfile::tempdir().unwrap();
        assert!(legacy_state_lines(d.path()).is_empty());
        bundle(d.path(), "crun", "l-a", r#"{"owner":"local"}"#);
        assert!(legacy_state_lines(d.path()).is_empty());
        for i in 1..=7 {
            bundle(d.path(), "crun", &format!("u{i}"), "{}");
        }
        let lines = legacy_state_lines(d.path());
        assert!(lines[0].contains("u1, u2, u3, u4, u5 +2"), "{lines:?}");
        assert!(!lines[0].contains("u6"), "{lines:?}");
    }

    #[test]
    fn overhead_outside_0_256_is_clamped_with_one_warning_each() {
        let m = Machine {
            mem: GIB,
            cpus: 1.0,
            disk: 100 * GIB,
            pids: 32768,
        };
        let (c, w) = loaded(None, m);
        assert_eq!((c.overhead, w.len()), ([3 * MIB, 24 * MIB, 3 * MIB], 0));
        let t = "overhead_mib_direct = 999\noverhead_mib_allowlist = -5\noverhead_mib_none = 7";
        let (c, w) = loaded(Some(t), m);
        assert_eq!((c.overhead, w.len()), ([0, 256 * MIB, 7 * MIB], 2), "{w:?}");
    }

    #[tokio::test]
    async fn stopped_sandbox_without_cap_labels_does_not_charge_running_cpu_or_ram() {
        struct FakeRt;
        #[async_trait::async_trait]
        impl Runtime for FakeRt {
            async fn create(&self, _: &SandboxSpec) -> Result<String, RtError> {
                unimplemented!()
            }
            async fn start(&self, _: &str) -> Result<(), RtError> {
                unimplemented!()
            }
            async fn stop(&self, _: &str, _: u64) -> Result<(), RtError> {
                unimplemented!()
            }
            async fn restart(&self, _: &str) -> Result<(), RtError> {
                unimplemented!()
            }
            async fn remove(&self, _: &str, _: bool) -> Result<(), RtError> {
                unimplemented!()
            }
            async fn find(&self, _: &str) -> Result<Option<String>, RtError> {
                unimplemented!()
            }
            async fn list(&self) -> Result<Vec<ctcommon::SandboxState>, RtError> {
                Ok(vec![ctcommon::SandboxState {
                    key: "old-stopped".into(),
                    id: "l-old-stopped".into(),
                    state: "exited".into(),
                    ports: Vec::new(),
                }])
            }
            async fn inspect(&self, _: &str) -> Result<ctcommon::SandboxInfo, RtError> {
                Ok(ctcommon::SandboxInfo {
                    key: "old-stopped".into(),
                    image: "alpine".into(),
                    state: "exited".into(),
                    started_at: None,
                    limits: serde_json::json!({}),
                })
            }
            async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
                unimplemented!()
            }
            async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
                unimplemented!()
            }
            async fn exec(
                &self,
                _: &str,
                _: ctcommon::ExecReq,
            ) -> Result<ctcommon::ExecOut, RtError> {
                unimplemented!()
            }
            async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
                unimplemented!()
            }
            async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> Result<(), RtError> {
                unimplemented!()
            }
            async fn capacity(&self) -> Result<ctcommon::NodeCapacity, RtError> {
                Ok(ctcommon::NodeCapacity {
                    cpus: 2.0,
                    memory_bytes: 512 * MIB,
                    disk_bytes: 100 * GIB,
                    ram_used_pct: None,
                })
            }
        }

        let cfg = StandaloneCfg {
            max_cpus: 4.0,
            max_memory_bytes: 8 * GIB,
            max_disk_bytes: 10 * GIB,
            ..Default::default()
        };
        let s = Standalone::new(cfg);
        let spec = SandboxSpec {
            ports: vec![],
            key: "new-sb".into(),
            image: "alpine".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 128 * MIB,
            swap_bytes: 0,
            pids: 64,
            nofile: 256,
            disk_bytes: 1 * GIB,
            egress: ctcommon::EgressPolicy::None,
            egress_allow: vec![],
            labels: Default::default(),
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
            volumes: vec![],
            entrypoint: None,
        };
        let res = s.reserve(&FakeRt, &spec).await;
        assert!(
            res.is_ok(),
            "stopped sandbox without ct.cap.* must not charge full max_cpus: {:?}",
            res.err()
        );
        let _held = res.unwrap();
        // A second 1.0-CPU sandbox must still be rejected: stopped sandbox keeps 1.0 CPU reserved
        // (fail-closed if Start/Restart runs later) so 1.0 + 1.0 + 1.0 > 2.0.
        let mut spec2 = spec.clone();
        spec2.key = "new-sb-2".into();
        assert!(
            s.reserve(&FakeRt, &spec2).await.is_err(),
            "second sandbox must be rejected to keep fail-closed capacity invariant"
        );
    }

    #[tokio::test]
    async fn seed_ignores_ext_sandboxes() {
        struct ExtRt;
        #[async_trait::async_trait]
        impl Runtime for ExtRt {
            async fn create(&self, _: &SandboxSpec) -> Result<String, RtError> { unimplemented!() }
            async fn start(&self, _: &str) -> Result<(), RtError> { unimplemented!() }
            async fn stop(&self, _: &str, _: u64) -> Result<(), RtError> { unimplemented!() }
            async fn restart(&self, _: &str) -> Result<(), RtError> { unimplemented!() }
            async fn remove(&self, _: &str, _: bool) -> Result<(), RtError> { unimplemented!() }
            async fn find(&self, _: &str) -> Result<Option<String>, RtError> { unimplemented!() }
            async fn list(&self) -> Result<Vec<ctcommon::SandboxState>, RtError> {
                Ok(vec![
                    ctcommon::SandboxState {
                        key: "desktop-1".into(),
                        id: "ext:desktop:desktop-1".into(),
                        state: "running".into(),
                        ports: Vec::new(),
                    },
                    ctcommon::SandboxState {
                        key: "desktop-2".into(),
                        id: "ext:desktop:desktop-2".into(),
                        state: "running".into(),
                        ports: Vec::new(),
                    },
                ])
            }
            async fn inspect(&self, _: &str) -> Result<ctcommon::SandboxInfo, RtError> {
                panic!("seed must not inspect ext: sandboxes");
            }
            async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> { unimplemented!() }
            async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> { unimplemented!() }
            async fn exec(&self, _: &str, _: ctcommon::ExecReq) -> Result<ctcommon::ExecOut, RtError> { unimplemented!() }
            async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> { unimplemented!() }
            async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> Result<(), RtError> { unimplemented!() }
            async fn capacity(&self) -> Result<ctcommon::NodeCapacity, RtError> {
                Ok(ctcommon::NodeCapacity {
                    cpus: 2.0,
                    memory_bytes: 512 * MIB,
                    disk_bytes: 100 * GIB,
                    ram_used_pct: None,
                })
            }
        }

        let cfg = StandaloneCfg {
            max_sandboxes: Some(1),
            max_cpus: 2.0,
            max_memory_bytes: 512 * MIB,
            max_disk_bytes: 10 * GIB,
            ..Default::default()
        };
        let s = Standalone::new(cfg);
        let spec = SandboxSpec {
            ports: vec![],
            key: "l-oci-1".into(),
            image: "alpine".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 128 * MIB,
            swap_bytes: 0,
            pids: 64,
            nofile: 256,
            disk_bytes: 1 * GIB,
            egress: ctcommon::EgressPolicy::None,
            egress_allow: vec![],
            labels: Default::default(),
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
            volumes: vec![],
            entrypoint: None,
        };
        assert!(
            s.reserve(&ExtRt, &spec).await.is_ok(),
            "ext: sandboxes must not consume OCI standalone quota"
        );
    }
}
