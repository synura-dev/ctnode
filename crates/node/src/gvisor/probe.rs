//! gVisor readiness probe (fail closed): cgroup controllers, runsc, platform, canary sandboxes.
//! Codes are a fixed short set (no paths, no raw output) so they can go in Hello features.
use crate::recipe::{GvisorCfg, GvisorPlatform, NodeRecipe};
use std::sync::Arc;

/// Canary criteria (confirmed by the G0 spike). Single place for all of them.
pub mod criteria {
    pub const MEM_LIMIT: u64 = 64 << 20;
    /// Hog allocates this much; must be OOM-killed (exit 137).
    pub const MEM_HOG_BYTES: u64 = 200_000_000;
    pub const MEM_EXPECT_EXIT: i64 = 137;
    /// C2 (G0): hog under `MEM_LIMIT` must be killed within this many seconds (measured 21s).
    pub const MEM_HOG_SECS: u64 = 30;
    /// Guest MemTotal may exceed the canary limit by this much (kernel/sentry overhead).
    pub const LEAK_MEM_MARGIN: u64 = 16 << 20;
    /// CPU quota of the canary sandbox; the guest must see at most ceil(this) cpus.
    pub const CANARY_CPUS: f64 = 1.0;
    /// Canary pids cap = the node-wide floor (`spec::effective_pids` clamps to it; G0c: <= 32 never starts).
    pub const PIDS_LIMIT: u32 = crate::spec::MIN_PIDS;
    /// Fork loop size, clearly above `PIDS_LIMIT`.
    pub const FORK_COUNT: u32 = 300;
    /// Pinned by the multi-arch index digest of busybox:1.36 (the binaries in it make the evidence); never a tag.
    pub const DEFAULT_IMAGE: &str =
        "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";
    /// Per-canary-run deadlines (each run, and the kvm->systrap retry, gets a fresh one).
    /// Worst case per platform: HOG 30 + FORK 30 + LEAK 15 = 75s; with the one kvm retry <= 150s total,
    /// plus a one-time image pull (<= PULL_SECS) and <= 10s per container removal.
    /// The probe runs once at node start / `ctnode doctor`, never on a request path.
    pub const FORK_SECS: u64 = 30;
    pub const LEAK_SECS: u64 = 15;
    pub const PULL_SECS: u64 = 60;
}

pub const CODES: [&str; 14] = [
    "not-embedded",
    "hash",
    "runsc-exec",
    "cgroup-cpuset",
    "cgroup-memory",
    "cgroup-pids",
    "cgroup-cpu",
    "swap",
    "canary-image",
    "canary-mem",
    "canary-pids",
    "leak-meminfo",
    "leak-cpu",
    "leak-dmi",
];

/// Shell script of the leak canary (one container). Prints parseable `KEY=value` lines read by `parse_leaks`.
pub const LEAK_SCRIPT: &str = "echo MEMTOTAL_KB=$(awk '/^MemTotal:/{print $2}' /proc/meminfo); \
echo NPROC=$(nproc 2>/dev/null); echo CPUINFO=$(grep -c '^processor' /proc/cpuinfo); \
echo DMI=$(cat /sys/class/dmi/id/product_name 2>/dev/null)";

fn kv<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
}

/// gVisor never shows a guest fewer cpus than this (G0c: `--cpus 0.25/0.5/1/2` all give nproc=2).
const GVISOR_MIN_CPUS: u64 = 2;

/// Pure check of the leak script output. Missing/unparsable mem or cpu value counts as a leak (fail closed).
/// DMI: gVisor has no DMI of its own, so ANY non-empty guest product_name is a host leak (host value not needed).
pub fn parse_leaks(out: &str, mem_limit: u64, cpus: f64) -> Vec<&'static str> {
    let mut v = vec![];
    let mem_ok = kv(out, "MEMTOTAL_KB")
        .and_then(|x| x.trim().parse::<u64>().ok())
        .is_some_and(|kb| kb <= (mem_limit + criteria::LEAK_MEM_MARGIN) / 1024);
    if !mem_ok {
        v.push("leak-meminfo");
    }
    // gVisor floor (G0c): a guest never sees fewer than 2 cpus, so quota 1 still shows 2. A host with more
    // cpus is still exposed when the guest shows them all (> bound); a host with <= 2 cannot leak above it.
    let max = GVISOR_MIN_CPUS.max(cpus.ceil() as u64);
    let cpu_ok = ["NPROC", "CPUINFO"].iter().all(|k| {
        kv(out, k)
            .and_then(|x| x.trim().parse::<u64>().ok())
            .is_some_and(|n| n <= max)
    });
    if !cpu_ok {
        v.push("leak-cpu");
    }
    if !kv(out, "DMI").map(str::trim).unwrap_or("").is_empty() {
        v.push("leak-dmi");
    }
    v
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    pub platform: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    /// Operator detail for logs only; never sent to the server.
    pub detail: String,
}

/// Host facts the probe needs (fake in tests).
pub trait CgroupView: Send + Sync {
    /// Controllers enabled for the cgroup where podman puts tenants (`cgroup.subtree_control` of that parent).
    fn controllers(&self) -> Vec<String>;
    /// Make the wrapper use `platform` (writes flags.json) so the canary proves exactly that platform.
    fn apply_platform(&self, platform: &str) -> Result<(), String>;
    /// `memory.swap.max` exists.
    fn has_swap_max(&self) -> bool;
    /// `/dev/kvm` opens read-write.
    fn kvm_rw(&self) -> bool;
    /// runsc extracted, hash ok, `--version` runs: Err(code) in {not-embedded, hash, runsc-exec}.
    fn runsc(&self) -> Result<(), &'static str>;
}

/// Canary sandboxes run through libpod with ct-runsc. Err = could not run (image/create/start).
#[async_trait::async_trait]
pub trait Canary: Send + Sync {
    /// Exit code of the memory hog run under `criteria::MEM_LIMIT`.
    async fn mem_hog(&self) -> Result<i64, String>;
    /// Processes seen in the guest after a fork bomb under `criteria::PIDS_LIMIT`: 0 when the sandbox was
    /// killed by the cap (native cgroups kill it, G0c: PASS), `u32::MAX` when unmeasurable.
    async fn fork_bomb(&self) -> Result<u32, String>;
    /// Raw output of `LEAK_SCRIPT` run in one canary container (limit `MEM_LIMIT`, `CANARY_CPUS` cpus).
    async fn leaks(&self) -> Result<String, String>;
}

pub async fn probe(
    v: Arc<dyn CgroupView>,
    c: &dyn Canary,
    cfg: &GvisorCfg,
) -> Result<Ready, Vec<Refusal>> {
    let mut bad: Vec<Refusal> = vec![];
    let mut warnings = vec![];
    fn add(bad: &mut Vec<Refusal>, code: &'static str, detail: &str) {
        bad.push(Refusal {
            code,
            detail: detail.into(),
        });
    }
    let v2 = v.clone();
    // extraction/hash/exec are sync + slow: keep them off the async worker
    let rc = tokio::task::spawn_blocking(move || v2.runsc())
        .await
        .unwrap_or(Err("runsc-exec"));
    if let Err(code) = rc {
        add(&mut bad, code, "runsc check failed");
    }
    let have = v.controllers();
    for (ctl, code) in [
        ("cpu", "cgroup-cpu"),
        ("cpuset", "cgroup-cpuset"),
        ("memory", "cgroup-memory"),
        ("pids", "cgroup-pids"),
    ] {
        if !have.iter().any(|h| h == ctl) {
            add(&mut bad, code, &format!("controller {ctl} missing"));
        }
    }
    if !have.iter().any(|h| h == "io") {
        warnings.push("cgroup io controller missing (no io limits are set; ignored)".to_string());
    }
    if !v.has_swap_max() {
        add(&mut bad, "swap", "memory.swap.max missing");
    }
    if !bad.is_empty() {
        return Err(bad); // canary is meaningless without cgroup limits / runsc
    }
    // The platform the canary proves is the one written for the wrapper (flags.json); kvm falls back to systrap once.
    let kvm = matches!(cfg.platform, GvisorPlatform::Auto | GvisorPlatform::Kvm) && v.kvm_rw();
    let mut platform = if kvm { "kvm" } else { "systrap" };
    loop {
        if let Err(e) = v.apply_platform(platform) {
            return Err(vec![Refusal {
                code: "runsc-exec",
                detail: e,
            }]);
        }
        match run_canaries(c).await {
            Ok(()) => {
                return Ok(Ready {
                    platform: platform.into(),
                    warnings,
                })
            }
            Err(_) if platform == "kvm" => platform = "systrap",
            Err(e) => return Err(e),
        }
    }
}

/// A canary that cannot run is `canary-image`; keep the codes collected so far and stop (the next runs would fail too).
fn cannot_run(mut bad: Vec<Refusal>, e: String) -> Result<(), Vec<Refusal>> {
    bad.push(Refusal {
        code: "canary-image",
        detail: e,
    });
    Err(bad)
}

async fn run_canaries(c: &dyn Canary) -> Result<(), Vec<Refusal>> {
    let mut bad = vec![];
    match c.mem_hog().await {
        Err(e) => return cannot_run(bad, e),
        Ok(x) if x != criteria::MEM_EXPECT_EXIT => bad.push(Refusal {
            code: "canary-mem",
            detail: format!("hog exit {x}, expected {}", criteria::MEM_EXPECT_EXIT),
        }),
        Ok(_) => {}
    }
    match c.fork_bomb().await {
        Err(e) => return cannot_run(bad, e),
        Ok(n) if n > criteria::PIDS_LIMIT => bad.push(Refusal {
            code: "canary-pids",
            detail: format!(
                "{n} procs > {} (u32::MAX = not measurable)",
                criteria::PIDS_LIMIT
            ),
        }),
        Ok(_) => {}
    }
    match c.leaks().await {
        Err(e) => return cannot_run(bad, e),
        Ok(out) => {
            for code in parse_leaks(&out, criteria::MEM_LIMIT, criteria::CANARY_CPUS) {
                bad.push(Refusal {
                    code,
                    detail: "guest sees host resources".into(),
                });
            }
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad)
    }
}

/// Apply a probe result to the recipe. Runtime stays `ct-runsc` (spec::tenant_runtime); oci_runtime is untouched.
/// One-line conclusion shared by `ctnode doctor`, the serve log and the create error.
pub fn verdict(res: &Result<Ready, Vec<Refusal>>) -> String {
    match res {
        Ok(_) => "gvisor: ready".into(),
        Err(e) => format!("gvisor: not ready ({})", reason(e)),
    }
}

/// `code: detail; code: detail` of a refusal set.
pub fn reason(e: &[Refusal]) -> String {
    let all = e
        .iter()
        .map(|x| format!("{}: {}", x.code, x.detail))
        .collect::<Vec<_>>()
        .join("; ");
    // details can be long podman errors: cap the whole reason so the prefix + "run `ctnode doctor`" tail still fit
    // the 200-char cut in mcp.rs
    const MAX: usize = 130;
    if all.chars().count() > MAX {
        let mut s: String = all.chars().take(MAX - 1).collect();
        s.push('…');
        s
    } else {
        all
    }
}

pub fn gate_gvisor(r: &mut NodeRecipe, res: &Result<Ready, Vec<Refusal>>) {
    r.gvisor_ready = res.is_ok();
    r.gvisor_reason = match res {
        Ok(_) => String::new(),
        Err(e) => reason(e),
    };
    r.probe_unsupported = match res {
        Ok(_) => vec![],
        Err(e) => e
            .iter()
            .filter_map(|x| x.code.strip_prefix("cgroup-"))
            .map(str::to_string)
            .collect(),
    };
}

/// Hello features for the result.
pub fn features_for(res: &Result<Ready, Vec<Refusal>>) -> Vec<String> {
    match res {
        Ok(_) => vec!["gvisor".into()],
        Err(e) => e.iter().map(|x| format!("gvisor-err:{}", x.code)).collect(),
    }
}

pub const SUDO_HINT: &str = "# preferred: ./ctnode install (asks for sudo once). Manual equivalent:\n\
sudo mkdir -p /etc/systemd/system/user@$(id -u).service.d\n\
printf '# ctnode-managed: ctnode install\\n[Service]\\nDelegate=cpu cpuset io memory pids\\n' | sudo tee /etc/systemd/system/user@$(id -u).service.d/ctnode-delegate.conf\n\
sudo systemctl daemon-reload\n\
# if a controller is still missing: log out and back in (preferred); `sudo systemctl restart user@$(id -u).service` also works but kills ALL your processes\n\
# re-run `ctnode doctor` to confirm\n\
# undo: ./ctnode uninstall, or sudo rm /etc/systemd/system/user@$(id -u).service.d/ctnode-delegate.conf && sudo systemctl daemon-reload";

/// Swap alone (controllers present) is not a delegation problem: the kernel exposes no memory.swap.max.
pub const SWAP_HINT: &str = "memory.swap.max is missing although delegation may be fine (Delegate=cpu cpuset io memory pids); usually swap accounting is off: boot with swapaccount=1 or a kernel with CONFIG_MEMCG_SWAP, then re-run `ctnode doctor`";

pub const KVM_HINT: &str = "to use the kvm platform pass `--device /dev/kvm` to the node container (otherwise systrap is used)";

/// Per-code hint for non-cgroup codes (cgroup/swap codes get SUDO_HINT).
pub fn code_hint(code: &str) -> Option<&'static str> {
    Some(match code {
        "not-embedded" => "this ctnode was built without --features embed-gvisor; use the release build or set gvisor.runsc_dir",
        "hash" => "embedded runsc does not match its pin; reinstall ctnode",
        "runsc-exec" => "runsc could not be extracted or run; check the state dir is writable and `ctnode gvisor install` was run",
        "canary-image" => "canary sandbox could not start: check podman, the ct-runsc runtime drop-in and gvisor.canary_image (pull access)",
        "canary-mem" => "memory limit was not enforced inside gVisor (cgroup memory/swap delegation)",
        "canary-pids" => "pids limit was not enforced (or not measurable) inside gVisor",
        "leak-meminfo" => "guest /proc/meminfo shows more memory than its limit (host RAM leak)",
        "leak-cpu" => "guest sees more cpus than its quota (host CPU leak)",
        "leak-dmi" => "guest /sys/class/dmi/id/product_name shows the host model (host hardware leak)",
        _ => return None,
    })
}

/// Exit code of `ctnode doctor` when the doctor itself could not run (bad recipe etc.).
pub const DOCTOR_FAILED_EXIT: i32 = 2;

/// Disk cap level reported by `doctor`: hard = kernel project quota, soft = the daemon's monitor stops the sandbox
/// (default, OSS D4; the monitor always runs).
pub fn disk_cap_level(hard_quota: bool) -> &'static str {
    if hard_quota {
        "hard"
    } else {
        "soft"
    }
}

/// `swap-enforced` / `disk-cap` lines appended to the doctor output. Swap is enforced unless the probe refused
/// with code `swap` (memory.swap.max missing).
pub fn enforcement_lines(res: &Result<Ready, Vec<Refusal>>, hard_quota: bool) -> String {
    let swap = !matches!(res, Err(e) if e.iter().any(|x| x.code == "swap"));
    format!(
        "swap-enforced: {}\ndisk-cap: {}\n",
        if swap { "yes" } else { "no" },
        disk_cap_level(hard_quota)
    )
}

/// Text printed by `ctnode doctor` and the exit code to use (0 ok, 1 not ready).
pub fn doctor_report(res: &Result<Ready, Vec<Refusal>>) -> (String, i32) {
    match res {
        Ok(r) => {
            let mut s = format!("ok platform={}\n", r.platform);
            for w in &r.warnings {
                s += &format!("warning: {w}\n");
            }
            if r.platform != "kvm" {
                s += &format!("hint: {KVM_HINT}\n");
            }
            (s, 0)
        }
        Err(e) => {
            let mut s = String::new();
            for x in e {
                s += &format!("{}: {}\n", x.code, x.detail);
            }
            if e.iter().any(|x| x.code == "swap") {
                s += &format!("hint (swap): {SWAP_HINT}\n");
            }
            // only a missing controller is a delegation problem; swap has its own hint
            if e.iter().any(|x| x.code.starts_with("cgroup-")) {
                s += &format!("\nfix cgroup delegation:\n{SUDO_HINT}\n");
            }
            for x in e {
                if let Some(h) = code_hint(x.code) {
                    s += &format!("hint ({}): {h}\n", x.code);
                }
            }
            s += &format!("hint: {KVM_HINT}\n");
            (s, 1)
        }
    }
}

/// Real host view: root of the node container's cgroup ns (where tenants live), /dev/kvm, extracted runsc.
pub struct HostView {
    pub state: std::path::PathBuf,
    pub cfg: GvisorCfg,
    /// cgroup2 mount (`/sys/fs/cgroup`).
    pub root: std::path::PathBuf,
    /// `/dev/kvm`.
    pub kvm: std::path::PathBuf,
    /// runsc version dir (holds `flags.json`), set by `runsc()`.
    dir: std::sync::Mutex<Option<std::path::PathBuf>>,
}

impl HostView {
    pub fn new(state: std::path::PathBuf, cfg: GvisorCfg) -> Self {
        Self {
            state,
            cfg,
            root: "/sys/fs/cgroup".into(),
            kvm: "/dev/kvm".into(),
            dir: Default::default(),
        }
    }

    /// Parent cgroup where podman puts tenants: the root of the node container's cgroup ns (G10: podman creates
    /// sandbox cgroups there, not under the node's own leaf `/init`, whose subtree_control stays empty).
    /// `node-entrypoint.sh` enables the controllers on this root.
    pub fn tenant_parent(&self) -> std::path::PathBuf {
        self.root.clone()
    }
}

impl CgroupView for HostView {
    fn controllers(&self) -> Vec<String> {
        std::fs::read_to_string(self.tenant_parent().join("cgroup.subtree_control"))
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default()
    }
    fn has_swap_max(&self) -> bool {
        self.tenant_parent().join("memory.swap.max").exists()
    }
    fn kvm_rw(&self) -> bool {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.kvm)
            .is_ok()
    }
    fn apply_platform(&self, platform: &str) -> Result<(), String> {
        let dir = self
            .dir
            .lock()
            .map_err(|e| e.to_string())?
            .clone()
            .ok_or("runsc dir unknown")?;
        let f = dir.join("flags.json");
        let mut cfg: super::wrap::Cfg = std::fs::read(&f)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        cfg.platform = platform.into();
        let bytes = serde_json::to_vec(&cfg).map_err(|e| e.to_string())?;
        super::write_atomic(&f, &bytes, 0o444).map_err(|e| e.to_string())
    }
    fn runsc(&self) -> Result<(), &'static str> {
        let dir = match &self.cfg.runsc_dir {
            Some(d) => d.clone(),
            None => {
                let e = super::embed::embedded().ok_or("not-embedded")?;
                // only a pin mismatch is `hash`; IO errors (extract, disk, perms) are `runsc-exec`
                super::embed::ensure_extracted(&self.state, e.bytes, e.version, e.sha512).map_err(
                    |e| {
                        if e.to_string().starts_with("hash") {
                            "hash"
                        } else {
                            "runsc-exec"
                        }
                    },
                )?
            }
        };
        *self.dir.lock().map_err(|_| "runsc-exec")? = Some(dir.clone());
        let mut child = std::process::Command::new(dir.join("runsc"))
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|_| "runsc-exec")?;
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(s)) if s.success() => return Ok(()),
                Ok(Some(_)) | Err(_) => return Err("runsc-exec"),
                Ok(None) if std::time::Instant::now() > end => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("runsc-exec");
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
    }
}

/// Path podman will run for `ct-runsc`, from a containers.conf drop-in (`[engine.runtimes] ct-runsc = ["<path>", ...]`).
pub fn dropin_runtime(toml: &str) -> Option<std::path::PathBuf> {
    let v: toml::Value = toml::from_str(toml).ok()?;
    let p = v
        .get("engine")?
        .get("runtimes")?
        .get(super::RUNTIME_NAME)?
        .as_array()?
        .first()?
        .as_str()?;
    Some(p.into())
}

/// Why the registered `ct-runsc` cannot run (None = fine). `version` runs `runsc --version` for the given binary.
/// The `runsc-ct` wrapper is a multicall of ctnode that only takes podman's runtime args, so its sibling `runsc` is what gets run.
pub fn runtime_problem(
    path: &std::path::Path,
    version: impl Fn(&std::path::Path) -> Result<(), String>,
) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let Ok(md) = std::fs::metadata(path) else {
        return Some(format!("ct-runsc missing: {}", path.display()));
    };
    if !md.is_file() || md.permissions().mode() & 0o111 == 0 {
        return Some(format!("ct-runsc not executable: {}", path.display()));
    }
    let bin = if path.file_name().is_some_and(|n| n == "runsc-ct") {
        path.with_file_name("runsc")
    } else {
        path.to_path_buf()
    };
    version(&bin)
        .err()
        .map(|e| format!("ct-runsc not runnable: {}: {e}", bin.display()))
}

/// `<bin> --version` with a 10s cap.
pub fn run_version(bin: &std::path::Path) -> Result<(), String> {
    run_version_within(bin, std::time::Duration::from_secs(10))
}

fn run_version_within(bin: &std::path::Path, cap: std::time::Duration) -> Result<(), String> {
    let mut child = std::process::Command::new(bin)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let end = std::time::Instant::now() + cap;
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(s)) => return Err(format!("--version exited {s}")),
            Err(e) => return Err(e.to_string()),
            Ok(None) if std::time::Instant::now() > end => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("--version timed out".into());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

/// Problem with the ct-runsc runtime of the installed drop-in (user drop-in wins over the system one, as in podman).
/// None when no drop-in is installed (dev `runsc_dir`) or it works.
pub fn installed_runtime_problem() -> Option<String> {
    let user = std::env::var_os("HOME").map(|h| {
        std::path::PathBuf::from(h)
            .join(".config/containers/containers.conf.d/60-ctnode-ct-runsc.conf")
    });
    let s = user
        .into_iter()
        .chain([super::DEFAULT_DROPIN.into()])
        .find_map(|p| std::fs::read_to_string(p).ok())?;
    runtime_problem(&dropin_runtime(&s)?, run_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct V {
        ctl: Vec<&'static str>,
        swap: bool,
        kvm: bool,
        runsc: Result<(), &'static str>,
        applied: std::sync::Mutex<Vec<String>>,
    }
    impl CgroupView for V {
        fn controllers(&self) -> Vec<String> {
            self.ctl.iter().map(|s| s.to_string()).collect()
        }
        fn apply_platform(&self, p: &str) -> Result<(), String> {
            self.applied.lock().unwrap().push(p.into());
            Ok(())
        }
        fn has_swap_max(&self) -> bool {
            self.swap
        }
        fn kvm_rw(&self) -> bool {
            self.kvm
        }
        fn runsc(&self) -> Result<(), &'static str> {
            self.runsc
        }
    }
    fn av(v: V) -> Arc<dyn CgroupView> {
        Arc::new(v)
    }
    const GOOD_LEAKS: &str = "MEMTOTAL_KB=65536\nNPROC=1\nCPUINFO=1\nDMI=\n";
    struct C {
        mem: Result<i64, String>,
        pids: Result<u32, String>,
        first_fails: bool,
        n: std::sync::atomic::AtomicU32,
        leaks: Result<String, String>,
    }
    #[async_trait::async_trait]
    impl Canary for C {
        async fn mem_hog(&self) -> Result<i64, String> {
            let n = self.n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.first_fails && n == 0 {
                return Ok(0);
            }
            self.mem.clone()
        }
        async fn fork_bomb(&self) -> Result<u32, String> {
            self.pids.clone()
        }
        async fn leaks(&self) -> Result<String, String> {
            self.leaks.clone()
        }
    }
    fn good_v() -> V {
        V {
            ctl: vec!["cpu", "cpuset", "io", "memory", "pids"],
            swap: true,
            kvm: false,
            runsc: Ok(()),
            applied: Default::default(),
        }
    }
    fn good_c() -> C {
        C {
            mem: Ok(137),
            pids: Ok(20),
            first_fails: false,
            n: Default::default(),
            leaks: Ok(GOOD_LEAKS.into()),
        }
    }
    fn codes(r: &Result<Ready, Vec<Refusal>>) -> Vec<&'static str> {
        r.as_ref()
            .err()
            .map(|e| e.iter().map(|x| x.code).collect())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn all_ok_is_ready_systrap() {
        let r = probe(av(good_v()), &good_c(), &GvisorCfg::default()).await;
        assert_eq!(
            r,
            Ok(Ready {
                platform: "systrap".into(),
                warnings: vec![]
            })
        );
    }

    #[tokio::test]
    async fn missing_cpuset_refused() {
        let v = V {
            ctl: vec!["cpu", "io", "memory", "pids"],
            ..good_v()
        };
        assert_eq!(
            codes(&probe(av(v), &good_c(), &GvisorCfg::default()).await),
            vec!["cgroup-cpuset"]
        );
    }

    #[tokio::test]
    async fn missing_io_is_warning_only() {
        let v = V {
            ctl: vec!["cpu", "cpuset", "memory", "pids"],
            ..good_v()
        };
        let r = probe(av(v), &good_c(), &GvisorCfg::default())
            .await
            .unwrap();
        assert_eq!(r.warnings.len(), 1);
    }

    #[tokio::test]
    async fn swap_and_runsc_codes() {
        let v = V {
            swap: false,
            runsc: Err("hash"),
            ..good_v()
        };
        assert_eq!(
            codes(&probe(av(v), &good_c(), &GvisorCfg::default()).await),
            vec!["hash", "swap"]
        );
    }

    #[tokio::test]
    async fn canary_mem_not_137() {
        let c = C {
            mem: Ok(0),
            ..good_c()
        };
        assert_eq!(
            codes(&probe(av(good_v()), &c, &GvisorCfg::default()).await),
            vec!["canary-mem"]
        );
    }

    #[tokio::test]
    async fn canary_pids_boundaries() {
        for (n, ok) in [(0u32, true), (128, true), (129, false), (u32::MAX, false)] {
            let c = C {
                pids: Ok(n),
                ..good_c()
            };
            let got = codes(&probe(av(good_v()), &c, &GvisorCfg::default()).await);
            assert_eq!(got.is_empty(), ok, "count {n}: {got:?}");
        }
    }

    #[tokio::test]
    async fn canary_pids_exceeded() {
        let c = C {
            pids: Ok(300),
            ..good_c()
        };
        assert_eq!(
            codes(&probe(av(good_v()), &c, &GvisorCfg::default()).await),
            vec!["canary-pids"]
        );
    }

    #[test]
    fn parse_leaks_cases() {
        let l = |o: &str| parse_leaks(o, 64 << 20, 1.0);
        assert!(l(GOOD_LEAKS).is_empty());
        // G0 C5/C6 shapes: host RAM, 8 cpus, host DMI
        assert_eq!(
            l("MEMTOTAL_KB=23496588\nNPROC=1\nCPUINFO=1\nDMI=\n"),
            vec!["leak-meminfo"]
        );
        assert_eq!(
            l("MEMTOTAL_KB=65536\nNPROC=8\nCPUINFO=1\nDMI=\n"),
            vec!["leak-cpu"]
        );
        assert_eq!(
            l("MEMTOTAL_KB=65536\nNPROC=1\nCPUINFO=8\nDMI=\n"),
            vec!["leak-cpu"]
        );
        // any non-empty product_name is a leak, whatever the host says
        assert_eq!(
            l("MEMTOTAL_KB=65536\nNPROC=1\nCPUINFO=1\nDMI=TUF Gaming FX505\n"),
            vec!["leak-dmi"]
        );
        assert_eq!(
            l("MEMTOTAL_KB=65536\nNPROC=1\nCPUINFO=1\nDMI=gVisor\n"),
            vec!["leak-dmi"]
        );
        // limit + margin boundary (no overflow); fractional quota rounds up; garbage fails closed
        assert!(l("MEMTOTAL_KB=81920\nNPROC=1\nCPUINFO=1\n").is_empty());
        assert_eq!(
            l("MEMTOTAL_KB=81921\nNPROC=1\nCPUINFO=1\n"),
            vec!["leak-meminfo"]
        );
        assert_eq!(
            l("MEMTOTAL_KB=18446744073709551615\nNPROC=1\nCPUINFO=1\n"),
            vec!["leak-meminfo"]
        );
        assert!(parse_leaks("MEMTOTAL_KB=65536\nNPROC=2\nCPUINFO=2\n", 64 << 20, 1.5).is_empty());
        assert_eq!(l("garbage"), vec!["leak-meminfo", "leak-cpu"]);
    }

    /// G0c/G10: gVisor guests never see fewer than 2 cpus (`--cpus 1` still gives nproc=2).
    #[test]
    fn leak_cpu_floor_is_two() {
        let l = |o: &str| parse_leaks(o, 64 << 20, criteria::CANARY_CPUS);
        assert!(l("MEMTOTAL_KB=65536\nNPROC=2\nCPUINFO=2\n").is_empty());
        assert_eq!(
            l("MEMTOTAL_KB=65536\nNPROC=3\nCPUINFO=2\n"),
            vec!["leak-cpu"]
        );
        assert_eq!(
            l("MEMTOTAL_KB=65536\nNPROC=8\nCPUINFO=8\n"),
            vec!["leak-cpu"]
        );
        // quota above the floor still bounds by ceil(quota)
        assert!(parse_leaks("MEMTOTAL_KB=65536\nNPROC=4\nCPUINFO=4\n", 64 << 20, 3.5).is_empty());
        assert_eq!(
            parse_leaks("MEMTOTAL_KB=65536\nNPROC=5\nCPUINFO=5\n", 64 << 20, 3.5),
            vec!["leak-cpu"]
        );
    }

    /// The real script, run by the test host's sh: the KEY=value format must parse.
    #[test]
    fn leak_script_output_parses() {
        let Ok(o) = std::process::Command::new("sh")
            .arg("-c")
            .arg(LEAK_SCRIPT)
            .output()
        else {
            return;
        };
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(
            kv(&out, "MEMTOTAL_KB").is_some_and(|x| x.trim().parse::<u64>().is_ok()),
            "{out}"
        );
        assert!(
            kv(&out, "NPROC").is_some()
                && kv(&out, "CPUINFO").is_some()
                && kv(&out, "DMI").is_some(),
            "{out}"
        );
    }

    #[tokio::test]
    async fn leaks_refuse_with_fixed_codes() {
        let c = C {
            leaks: Ok("MEMTOTAL_KB=23496588\nNPROC=8\nCPUINFO=8\nDMI=TUF\n".into()),
            ..good_c()
        };
        let r = probe(av(good_v()), &c, &GvisorCfg::default()).await;
        assert_eq!(codes(&r), vec!["leak-meminfo", "leak-cpu", "leak-dmi"]);
        assert!(codes(&r).iter().all(|x| CODES.contains(x)));
        let mut rec = NodeRecipe::default();
        gate_gvisor(&mut rec, &r);
        assert!(!rec.gvisor_ready);
        assert_eq!(features_for(&r)[0], "gvisor-err:leak-meminfo");
        let c = C {
            leaks: Err("boom".into()),
            ..good_c()
        };
        assert_eq!(
            codes(&probe(av(good_v()), &c, &GvisorCfg::default()).await),
            vec!["canary-image"]
        );
        // a canary that cannot run must not drop codes already collected
        let c = C {
            mem: Ok(0),
            leaks: Err("boom".into()),
            ..good_c()
        };
        assert_eq!(
            codes(&probe(av(good_v()), &c, &GvisorCfg::default()).await),
            vec!["canary-mem", "canary-image"]
        );
        let c = C {
            mem: Ok(0),
            pids: Err("boom".into()),
            ..good_c()
        };
        assert_eq!(
            codes(&probe(av(good_v()), &c, &GvisorCfg::default()).await),
            vec!["canary-mem", "canary-image"]
        );
    }

    #[tokio::test]
    async fn canary_cannot_run_is_image_code() {
        let c = C {
            mem: Err("/secret/path: boom".into()),
            ..good_c()
        };
        assert_eq!(
            codes(&probe(av(good_v()), &c, &GvisorCfg::default()).await),
            vec!["canary-image"]
        );
    }

    #[tokio::test]
    async fn kvm_rw_selects_kvm_unless_systrap_forced() {
        let v = V {
            kvm: true,
            ..good_v()
        };
        assert_eq!(
            probe(av(v), &good_c(), &GvisorCfg::default())
                .await
                .unwrap()
                .platform,
            "kvm"
        );
        let v = V {
            kvm: true,
            ..good_v()
        };
        let cfg = GvisorCfg {
            platform: GvisorPlatform::Systrap,
            ..GvisorCfg::default()
        };
        assert_eq!(
            probe(av(v), &good_c(), &cfg).await.unwrap().platform,
            "systrap"
        );
    }

    #[tokio::test]
    async fn platform_is_applied_and_kvm_falls_back_once() {
        let v = Arc::new(V {
            kvm: true,
            ..good_v()
        });
        let r = probe(v.clone(), &good_c(), &GvisorCfg::default())
            .await
            .unwrap();
        assert_eq!(
            (r.platform.as_str(), v.applied.lock().unwrap().clone()),
            ("kvm", vec!["kvm".to_string()])
        );
        let v = Arc::new(V {
            kvm: true,
            ..good_v()
        });
        let c = C {
            first_fails: true,
            ..good_c()
        };
        let r = probe(v.clone(), &c, &GvisorCfg::default()).await.unwrap();
        assert_eq!(r.platform, "systrap");
        assert_eq!(*v.applied.lock().unwrap(), vec!["kvm", "systrap"]);
        // systrap that fails is final (no further retry)
        let c = C {
            mem: Ok(0),
            ..good_c()
        };
        assert_eq!(
            codes(
                &probe(
                    av(V {
                        kvm: true,
                        ..good_v()
                    }),
                    &c,
                    &GvisorCfg::default()
                )
                .await
            ),
            vec!["canary-mem"]
        );
    }

    #[test]
    fn host_view_reads_subtree_control_of_tenant_parent() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("cg");
        std::fs::create_dir_all(&d).unwrap();
        // subtree_control (what tenants get) lacks cpuset
        std::fs::write(d.join("cgroup.subtree_control"), "cpu memory pids\n").unwrap();
        let mut h = HostView::new(t.path().join("state"), GvisorCfg::default());
        h.root = d.clone();
        assert_eq!(h.tenant_parent(), d);
        assert_eq!(h.controllers(), vec!["cpu", "memory", "pids"]);
        assert!(!h.has_swap_max());
        std::fs::write(d.join("memory.swap.max"), "max\n").unwrap();
        assert!(h.has_swap_max());
    }

    /// G10: in a private cgroup ns the node sits in `/init` (a leaf with processes); tenants and the delegated
    /// controllers live at the ns root, so the probe must read the root, not `/proc/self/cgroup`.
    #[test]
    fn host_view_reads_ns_root_not_own_cgroup() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("cg");
        std::fs::create_dir_all(root.join("init")).unwrap();
        std::fs::write(root.join("init/cgroup.subtree_control"), "").unwrap();
        std::fs::write(
            root.join("cgroup.subtree_control"),
            "cpu cpuset io memory pids\n",
        )
        .unwrap();
        std::fs::write(root.join("memory.swap.max"), "max\n").unwrap();
        let mut h = HostView::new(t.path().join("state"), GvisorCfg::default());
        h.root = root.clone();
        assert_eq!(h.tenant_parent(), root);
        assert_eq!(
            h.controllers(),
            vec!["cpu", "cpuset", "io", "memory", "pids"]
        );
    }

    /// HostView over a tempdir: `controllers` = cgroup.controllers, `subtree` = cgroup.subtree_control of the tenant parent.
    fn host_fixture(t: &std::path::Path, controllers: &str, subtree: &str) -> Arc<HostView> {
        use std::os::unix::fs::PermissionsExt;
        let d = t.join("cg");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("cgroup.controllers"), controllers).unwrap();
        std::fs::write(d.join("cgroup.subtree_control"), subtree).unwrap();
        std::fs::write(d.join("memory.swap.max"), "max\n").unwrap();
        let rd = t.join("runsc");
        std::fs::create_dir_all(&rd).unwrap();
        std::fs::write(rd.join("runsc"), "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(rd.join("runsc"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut h = HostView::new(
            t.join("state"),
            GvisorCfg {
                runsc_dir: Some(rd),
                ..GvisorCfg::default()
            },
        );
        h.root = t.join("cg");
        h.kvm = t.join("nokvm");
        Arc::new(h)
    }

    #[tokio::test]
    async fn probe_uses_subtree_control_not_controllers() {
        let all = "cpu cpuset io memory pids\n";
        let no_cpuset = "cpu io memory pids\n";
        let t = tempfile::tempdir().unwrap();
        // own controllers have cpuset, what tenants get does not -> refuse
        let h = host_fixture(t.path(), all, no_cpuset);
        assert_eq!(
            codes(&probe(h, &good_c(), &GvisorCfg::default()).await),
            vec!["cgroup-cpuset"]
        );
        // reverse: subtree has it, own controllers do not -> ready
        let t = tempfile::tempdir().unwrap();
        let h = host_fixture(t.path(), no_cpuset, all);
        assert!(probe(h, &good_c(), &GvisorCfg::default()).await.is_ok());
    }

    #[tokio::test]
    async fn missing_subtree_controller_is_refused() {
        let v = V {
            ctl: vec!["cpu", "memory", "pids"],
            ..good_v()
        };
        assert_eq!(
            codes(&probe(av(v), &good_c(), &GvisorCfg::default()).await),
            vec!["cgroup-cpuset"]
        );
    }

    #[test]
    fn host_view_apply_platform_rewrites_flags() {
        let t = tempfile::tempdir().unwrap();
        let mut h = HostView::new(
            t.path().join("state"),
            GvisorCfg {
                runsc_dir: Some(t.path().into()),
                ..GvisorCfg::default()
            },
        );
        h.kvm = t.path().join("nokvm");
        assert!(
            h.apply_platform("kvm").is_err(),
            "dir unknown before runsc()"
        );
        let _ = h.runsc(); // runsc binary absent: Err, but the dir is recorded first
        h.apply_platform("kvm").unwrap();
        let c: super::super::wrap::Cfg =
            serde_json::from_slice(&std::fs::read(t.path().join("flags.json")).unwrap()).unwrap();
        assert_eq!(c.platform, "kvm");
        h.apply_platform("systrap").unwrap();
        let c: super::super::wrap::Cfg =
            serde_json::from_slice(&std::fs::read(t.path().join("flags.json")).unwrap()).unwrap();
        assert_eq!(c.platform, "systrap");
    }

    #[test]
    fn doctor_sudo_hint_only_for_cgroup_codes() {
        let (s, _) = doctor_report(&Err(vec![Refusal {
            code: "hash",
            detail: "x".into(),
        }]));
        assert!(!s.contains("Delegate=") && s.contains("hint (hash)"));
        let (s, _) = doctor_report(&Err(vec![Refusal {
            code: "cgroup-pids",
            detail: "x".into(),
        }]));
        assert!(s.contains("Delegate="));
    }

    #[tokio::test]
    async fn codes_are_fixed_set_without_slash() {
        let v = V {
            ctl: vec![],
            swap: false,
            kvm: false,
            runsc: Err("not-embedded"),
            applied: Default::default(),
        };
        for x in probe(av(v), &good_c(), &GvisorCfg::default())
            .await
            .unwrap_err()
        {
            assert!(
                CODES.contains(&x.code) && !x.code.contains('/'),
                "{}",
                x.code
            );
        }
    }

    #[tokio::test]
    async fn gate_and_features() {
        let mut r = NodeRecipe::default();
        let ok = probe(av(good_v()), &good_c(), &GvisorCfg::default()).await;
        gate_gvisor(&mut r, &ok);
        assert!(r.gvisor_ready && r.oci_runtime.is_none());
        assert_eq!(
            crate::spec::tenant_runtime(&r).as_deref(),
            Some(super::super::RUNTIME_NAME)
        );
        assert_eq!(features_for(&ok), vec!["gvisor"]);
        let v = V {
            ctl: vec!["cpu", "io", "memory", "pids"],
            ..good_v()
        };
        let err = probe(av(v), &good_c(), &GvisorCfg::default()).await;
        gate_gvisor(&mut r, &err);
        assert!(!r.gvisor_ready && r.oci_runtime.is_none());
        assert_eq!(r.probe_unsupported, vec!["cpuset"]);
        assert_eq!(features_for(&err), vec!["gvisor-err:cgroup-cpuset"]);
    }

    #[test]
    fn doctor_enforcement_lines() {
        let ok: Result<Ready, Vec<Refusal>> = Ok(Ready {
            platform: "systrap".into(),
            warnings: vec![],
        });
        assert_eq!(
            enforcement_lines(&ok, false),
            "swap-enforced: yes\ndisk-cap: soft\n"
        );
        assert!(enforcement_lines(&ok, true).contains("disk-cap: hard"));
        let bad = Err(vec![Refusal {
            code: "swap",
            detail: "x".into(),
        }]);
        assert!(enforcement_lines(&bad, false).contains("swap-enforced: no"));
    }

    #[test]
    fn doctor_report_exit_codes_and_hints() {
        let ok: Result<Ready, Vec<Refusal>> = Ok(Ready {
            platform: "systrap".into(),
            warnings: vec![],
        });
        let (s, c) = doctor_report(&ok);
        assert_eq!(c, 0);
        assert!(s.starts_with("ok") && s.contains("/dev/kvm"));
        let (s, c) = doctor_report(&Err(vec![Refusal {
            code: "swap",
            detail: "x".into(),
        }]));
        assert_eq!(c, 1);
        assert!(s.contains("swap") && s.contains("Delegate=cpu cpuset io memory pids"));
    }

    #[test]
    fn verdict_line_ready_and_not_ready_reasons() {
        let ok: Result<Ready, Vec<Refusal>> = Ok(Ready {
            platform: "systrap".into(),
            warnings: vec![],
        });
        assert_eq!(verdict(&ok), "gvisor: ready");
        let bad: Result<Ready, Vec<Refusal>> = Err(vec![
            Refusal {
                code: "hash",
                detail: "mismatch".into(),
            },
            Refusal {
                code: "swap",
                detail: "memory.swap.max missing".into(),
            },
        ]);
        assert_eq!(
            verdict(&bad),
            "gvisor: not ready (hash: mismatch; swap: memory.swap.max missing)"
        );
    }

    #[test]
    fn swap_alone_gets_own_message_not_delegation_block() {
        let (s, c) = doctor_report(&Err(vec![Refusal {
            code: "swap",
            detail: "memory.swap.max missing".into(),
        }]));
        assert_eq!(c, 1);
        assert!(!s.contains("fix cgroup delegation"), "{s}");
        assert!(!s.contains("sudo tee"), "{s}");
        assert!(s.contains("swap accounting"), "{s}");
        // a missing controller still prints the delegation block
        let (s, _) = doctor_report(&Err(vec![
            Refusal {
                code: "swap",
                detail: "x".into(),
            },
            Refusal {
                code: "cgroup-memory",
                detail: "controller memory missing".into(),
            },
        ]));
        assert!(s.contains("fix cgroup delegation"), "{s}");
    }

    #[test]
    fn gate_records_reason_for_create_error() {
        let mut r = NodeRecipe::default();
        let bad: Result<Ready, Vec<Refusal>> = Err(vec![Refusal {
            code: "hash",
            detail: "mismatch".into(),
        }]);
        gate_gvisor(&mut r, &bad);
        assert_eq!(r.gvisor_reason, "hash: mismatch");
        let ok: Result<Ready, Vec<Refusal>> = Ok(Ready {
            platform: "systrap".into(),
            warnings: vec![],
        });
        gate_gvisor(&mut r, &ok);
        assert_eq!(r.gvisor_reason, "");
    }

    #[test]
    fn run_version_reports_bad_exit_and_hang() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let script = |name: &str, body: &str| {
            let p = t.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let cap = std::time::Duration::from_millis(300);
        assert_eq!(run_version_within(&script("ok", "exit 0"), cap), Ok(()));
        let e = run_version_within(&script("bad", "exit 3"), cap).unwrap_err();
        assert!(e.contains("exited"), "{e}");
        let e = run_version_within(&script("hang", "exec sleep 30"), cap).unwrap_err();
        assert!(e.contains("timed out"), "{e}");
    }

    #[test]
    fn dropin_runtime_path_is_read_from_toml() {
        let t = "[engine.runtimes]\nct-runsc = [\"/s/gvisor/1/runsc-ct\"]\n";
        assert_eq!(
            dropin_runtime(t),
            Some(std::path::PathBuf::from("/s/gvisor/1/runsc-ct"))
        );
        assert_eq!(
            dropin_runtime("[engine.runtimes]\nother = [\"/x\"]\n"),
            None
        );
        assert_eq!(dropin_runtime("junk ["), None);
    }

    #[test]
    fn runtime_problem_reports_missing_unexecutable_and_bad_version() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let ok = |_: &std::path::Path| Ok(());
        let missing = t.path().join("nope/runsc-ct");
        let e = runtime_problem(&missing, ok).unwrap();
        assert_eq!(e, format!("ct-runsc missing: {}", missing.display()));
        let f = t.path().join("runsc-ct");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = runtime_problem(&f, ok).unwrap();
        assert!(e.starts_with("ct-runsc not executable:"), "{e}");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        // wrapper: the sibling runsc is what must run
        let e = runtime_problem(&f, |p| {
            assert_eq!(p, t.path().join("runsc"));
            Err("timeout".into())
        })
        .unwrap();
        assert!(
            e.starts_with("ct-runsc not runnable:") && e.contains("timeout"),
            "{e}"
        );
        assert_eq!(runtime_problem(&f, ok), None);
    }

    #[test]
    fn reason_truncates_long_detail_on_char_boundary() {
        let long = "é".repeat(400);
        let out = reason(&[Refusal {
            code: "canary-image",
            detail: long,
        }]);
        assert!(out.chars().count() <= 130, "{}", out.chars().count());
        assert!(out.ends_with('…'));
        let short = reason(&[Refusal {
            code: "a",
            detail: "b".into(),
        }]);
        assert_eq!(short, "a: b");
    }
}
