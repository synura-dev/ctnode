//! Direct OCI sandbox driver calling `crun` without Podman or `conmon`.
//! Manages OCI bundles under `<state_root>/<id>` with optional rootless userns and `pasta` networking.
pub mod image_store;
pub mod net;
pub mod ops;
pub mod seccomp;
pub mod storage;
pub mod uidmap;
pub mod userns;

use crate::driver::{DriverKind, SandboxDriver};
use crate::hostmem;
use crate::layout::HomeLayout;
use crate::monitor::{self, WorkMeter};
use crate::wire::SandboxTable;
use ctcommon::limits::{EgressPolicy, SandboxSpec};
use ctcommon::runtime::{
    ExecOut, ExecReq, NodeCapacity, ResourceUpdate, RtError, RtResult, Runtime, SandboxInfo,
    SandboxState,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const DEFAULT_CMD_TIMEOUT_SECS: u64 = 30;
const TMPFS_MAX_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_RAM_UPPER_MAX_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_EXEC_CAP: usize = 1024 * 1024;
const MAX_EXEC_CAP: usize = 4 * 1024 * 1024;
/// Lowest pids limit a sandbox is usable with (measured, `real_low_pids`: below 3 every `exec` fails to fork, at 3 it does so intermittently).
/// A lower request is rejected, never raised: the requested limit is a security bound.
const MIN_PIDS_LIMIT: u32 = 4;

#[derive(Clone)]
pub struct CrunDirectCfg {
    pub crun_bin: PathBuf,
    pub pasta_bin: Option<PathBuf>,
    pub state_root: PathBuf,
    pub rootfs_dir: PathBuf,
    pub rootless: bool,
    pub cmd_timeout: Duration,
    pub layout: Option<HomeLayout>,
    pub upper_mode: storage::UpperMode,
    pub egress_table: Option<Arc<SandboxTable>>,
    pub proxy_port: u16,
    pub pkgcache_port: Option<u16>,
    pub pkgcache_routes: Vec<String>,
    pub pkgcache_cfg_dir: Option<PathBuf>,
    pub pkgcache_ready: Arc<AtomicBool>,
    pub egress_override: Option<net::CrunEgressMode>,
    pub secrets_dir: Option<PathBuf>,
    pub port_policy: ctcommon::PortPolicy,
    /// `nsenter` used to read, inside a running sandbox's user namespace, what `du` is denied.
    pub nsenter_bin: PathBuf,
    /// Binary run as `__userns <op>` inside the maintenance user namespace (this executable).
    pub helper_bin: PathBuf,
    /// This process's own namespace links; a netns holder must never resolve to one of them.
    pub own_ns_dir: PathBuf,
    /// `(total, available)` bytes of the filesystem holding a path; None = unreadable (create is refused).
    pub host_disk: fn(&Path) -> Option<(u64, u64)>,
    /// Monitor interval: freshness and `du` timeout of the disk meters.
    pub monitor_interval: Duration,
}

impl std::fmt::Debug for CrunDirectCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrunDirectCfg")
            .field("crun_bin", &self.crun_bin)
            .field("pasta_bin", &self.pasta_bin)
            .field("state_root", &self.state_root)
            .field("rootfs_dir", &self.rootfs_dir)
            .field("rootless", &self.rootless)
            .field("cmd_timeout", &self.cmd_timeout)
            .field("layout", &self.layout)
            .field("upper_mode", &self.upper_mode)
            .field("has_egress_table", &self.egress_table.is_some())
            .field("proxy_port", &self.proxy_port)
            .field("pkgcache_port", &self.pkgcache_port)
            .field("pkgcache_routes", &self.pkgcache_routes)
            .field("pkgcache_cfg_dir", &self.pkgcache_cfg_dir)
            .field("pkgcache_ready", &self.pkgcache_ready.load(Ordering::Relaxed))
            .field("egress_override", &self.egress_override)
            .field("secrets_dir", &self.secrets_dir)
            .field("port_policy", &self.port_policy)
            .finish()
    }
}

/// Package cache mount and env configuration passed into `build_oci_spec`.
#[derive(Debug, Clone)]
pub struct PkgCacheMountCfg {
    pub port: u16,
    pub routes: Vec<String>,
    pub cfg_dir: PathBuf,
}

/// Networking context passed into `build_oci_spec` for proxy/pkgcache env, `/etc/hosts`,
/// and optional pre-created `pasta` namespace paths.
#[derive(Debug, Clone)]
pub struct CrunDirectNetSpec {
    pub egress_mode: net::CrunEgressMode,
    pub proxy_port: u16,
    pub pkg_cache: Option<PkgCacheMountCfg>,
    pub etc_hosts_path: Option<PathBuf>,
    pub netns_path: Option<PathBuf>,
    pub userns_path: Option<PathBuf>,
}

/// `CTNODE_CRUN_UPPER_MODE=ram` puts rootfs writes in a tmpfs that is lost when the sandbox stops
/// (cap: `CTNODE_CRUN_RAM_UPPER_MAX_BYTES`, then [`ram_upper_cap`]).
fn detect_upper_mode_from_env() -> storage::UpperMode {
    let is_ram = std::env::var("CTNODE_CRUN_UPPER_MODE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "ram" | "ram_ephemeral" | "tmpfs"))
        .unwrap_or(false);
    if is_ram {
        let max_bytes = std::env::var("CTNODE_CRUN_RAM_UPPER_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&b| b > 0)
            .unwrap_or(DEFAULT_RAM_UPPER_MAX_BYTES);
        storage::UpperMode::RamEphemeral { max_bytes }
    } else {
        storage::UpperMode::Disk
    }
}

impl CrunDirectCfg {
    pub fn new(state_root: PathBuf, rootfs_dir: PathBuf) -> Self {
        let rootless = unsafe { libc::geteuid() } != 0;
        Self {
            crun_bin: detect_crun_bin().unwrap_or_else(|| PathBuf::from("crun")),
            pasta_bin: detect_pasta_bin(),
            nsenter_bin: PathBuf::from("nsenter"),
            own_ns_dir: PathBuf::from("/proc/self/ns"),
            // resolved by the forked child at exec time, so it survives a replaced binary
            helper_bin: PathBuf::from("/proc/self/exe"),
            state_root,
            rootfs_dir,
            rootless,
            cmd_timeout: Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS),
            layout: None,
            upper_mode: detect_upper_mode_from_env(),
            egress_table: None,
            proxy_port: 3128,
            pkgcache_port: None,
            pkgcache_routes: Vec::new(),
            pkgcache_cfg_dir: None,
            pkgcache_ready: Arc::new(AtomicBool::new(false)),
            egress_override: None,
            secrets_dir: None,
            port_policy: ctcommon::PortPolicy::default(),
            monitor_interval: monitor::MonitorCfg::default().interval,
            host_disk: statvfs_total_avail,
        }
    }
}

fn find_binary(env_var: &str, fallbacks: &[&str], name: &str) -> Option<PathBuf> {
    if let Some(v) = std::env::var_os(env_var) {
        let p = PathBuf::from(v);
        if !p.as_os_str().is_empty() && p.is_file() {
            return Some(p);
        }
    }
    for fb in fallbacks {
        let p = PathBuf::from(fb);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// `crun start` returns before the container init has execve'd; until then it is non-dumpable.
const INIT_EXEC_WAIT: Duration = Duration::from_secs(2);
const INIT_EXEC_POLL: Duration = Duration::from_millis(5);
/// PID 1 of a sandbox. A shell defers a trap until its foreground command ends, so the sleep runs in
/// the background and TERM interrupts `wait`.
const INIT_SCRIPT: &str = "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done";

fn is_same_file(open: &std::fs::File, other: &Path) -> std::io::Result<bool> {
    let (a, b) = (open.metadata()?, std::fs::metadata(other)?);
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}

/// Replace `<bundle>/config.json` atomically: `crun` must never see a previous run's namespace paths.
fn write_config(bundle: &Path, cfg: &Value) -> RtResult<()> {
    let tmp = bundle.join("config.json.tmp");
    serde_json::to_vec_pretty(cfg)
        .map_err(std::io::Error::from)
        .and_then(|bytes| std::fs::write(&tmp, bytes))
        .and_then(|()| std::fs::rename(&tmp, bundle.join("config.json")))
        .map_err(|e| RtError::Other(format!("write config.json: {e}")))
}

/// Point the bundle's network namespace at `netns`, or make it a fresh one. Rootless sandboxes
/// join their user and network namespaces in `pre_exec`, so config.json names neither.
fn rewrite_namespaces(bundle: &Path, netns: Option<&Path>, rootless: bool) -> RtResult<()> {
    let bad = || RtError::Other("crun-direct: read bundle config.json for recreate".into());
    let mut cfg: Value = std::fs::read(bundle.join("config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(bad)?;
    let linux = cfg.get_mut("linux").and_then(Value::as_object_mut).ok_or_else(bad)?;
    let entries = linux.get_mut("namespaces").and_then(Value::as_array_mut).ok_or_else(bad)?;
    entries.retain(|e| {
        let kind = e.get("type").and_then(Value::as_str);
        kind != Some("network") && !(rootless && kind == Some("user"))
    });
    match netns {
        None => entries.push(json!({ "type": "network" })),
        Some(p) if !rootless => {
            entries.push(json!({ "type": "network", "path": p.to_string_lossy() }))
        }
        Some(_) => {}
    }
    if rootless {
        linux.remove("uidMappings");
        linux.remove("gidMappings");
    }
    write_config(bundle, &cfg)
}

/// Delete netns holders and `netholder` dirs a killed daemon or a cancelled create left behind.
/// Only call while holding the state-dir lock, before any sandbox is created.
pub async fn sweep_netns_holders(state_root: &Path, crun_bin: &Path) {
    let root = state_root.join("netns-root");
    for entry in std::fs::read_dir(&root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().ends_with("-netns") {
            continue;
        }
        let mut cmd = Command::new(crun_bin);
        cmd.kill_on_drop(true)
            .arg("--root")
            .arg(&root)
            .args(["delete", "--force"])
            .arg(&name)
            .stdin(Stdio::null());
        let done = tokio::time::timeout(Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS), cmd.output()).await;
        if !matches!(done, Ok(Ok(ref out)) if out.status.success()) {
            tracing::warn!("crun-direct: stale netns holder {name:?} not deleted");
        }
    }
    for entry in std::fs::read_dir(state_root.join("bundles")).into_iter().flatten().flatten() {
        let dir = entry.path().join("netholder");
        if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            if let Err(e) = std::fs::remove_dir_all(&dir) {
                tracing::warn!("crun-direct: remove {}: {e}", dir.display());
            }
        }
    }
}

/// Poll `probe` while it fails with `PermissionDenied`, at most `limit`.
/// Any other outcome (including a gone process) ends the wait: it is not this race.
async fn wait_init_exec(
    mut probe: impl FnMut() -> std::io::Result<()>,
    limit: Duration,
    interval: Duration,
) -> std::io::Result<()> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        match probe() {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(e);
                }
                tokio::time::sleep(interval).await;
            }
            _ => return Ok(()),
        }
    }
}

/// Detect `crun` binary via `CTNODE_CRUN_BIN`, standard paths, or `PATH`.
pub fn detect_crun_bin() -> Option<PathBuf> {
    find_binary(
        "CTNODE_CRUN_BIN",
        &["/usr/bin/crun", "/usr/local/bin/crun"],
        "crun",
    )
}

/// Detect `pasta` binary via `CTNODE_PASTA_BIN`, standard paths, or `PATH`.
pub fn detect_pasta_bin() -> Option<PathBuf> {
    find_binary(
        "CTNODE_PASTA_BIN",
        &["/usr/bin/pasta", "/usr/local/bin/pasta"],
        "pasta",
    )
}

/// Detect portable `runsc` installed by `ext-runtime-gvisor`.
/// Prefers `HomeLayout` (`$CTNODE_HOME/store/runtimes/gvisor/{current,<ver>}/runsc`,
/// then the migrated flat `store/runtimes/gvisor/runsc`) and falls back to legacy `<home_dir>/runtimes/gvisor/runsc`.
pub fn portable_runsc_bin() -> Option<PathBuf> {
    portable_runsc_in(&crate::layout::HomeLayout::from_env())
}

fn portable_runsc_in(layout: &crate::layout::HomeLayout) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let is_exec = |p: &Path| {
        std::fs::metadata(p)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    };

    let gvisor_store = layout.home_dir().join("store/runtimes/gvisor");
    let current = gvisor_store.join("current/runsc");
    if is_exec(&current) {
        return Some(current);
    }
    if let Ok(rd) = std::fs::read_dir(&gvisor_store) {
        let mut versions: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let bin = e.path().join("runsc");
                if is_exec(&bin) {
                    Some((name, bin))
                } else {
                    None
                }
            })
            .collect();
        versions.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, bin)) = versions.into_iter().next() {
            return Some(bin);
        }
    }

    // v1 -> v2 layout migration moves a flat `runtimes/gvisor/runsc` here
    let flat = gvisor_store.join("runsc");
    if is_exec(&flat) {
        return Some(flat);
    }

    let legacy = layout.home_dir().join("runtimes/gvisor/runsc");
    if is_exec(&legacy) {
        return Some(legacy);
    }
    None
}

/// Detect `podman` binary via `PATH` or standard paths.
pub fn detect_podman_bin() -> Option<PathBuf> {
    find_binary(
        "CTNODE_PODMAN_BIN",
        &["/usr/bin/podman", "/usr/local/bin/podman"],
        "podman",
    )
}

/// Diagnostic lines for `ctnode doctor` reporting core (`crun`, `pasta`) and extension (`podman`, `gvisor` portable) runtimes.
pub fn doctor_lines() -> Vec<String> {
    let runsc = portable_runsc_bin().or_else(|| {
        find_binary(
            "CTNODE_RUNSC_BIN",
            &["/usr/bin/runsc", "/usr/local/bin/runsc"],
            "runsc",
        )
    });
    let mut lines = format_runtime_doctor_lines(
        detect_crun_bin().as_deref(),
        detect_pasta_bin().as_deref(),
        detect_podman_bin().as_deref(),
        runsc.as_deref(),
    );
    lines.push(overlayfs_line(storage::kernel_supports_userxattr_overlay()).to_string());
    lines.push(uidmap::detect_id_map_plan().doctor_line());
    lines.push(disk_cap_line(detect_upper_mode_from_env()));
    lines.push(seccomp_line(detect_crun_bin().as_deref(), Duration::from_secs(3)));
    lines
}

pub fn format_doctor_lines(crun: Option<&Path>, pasta: Option<&Path>) -> Vec<String> {
    let crun_line = match crun {
        Some(p) => format!("crun: ok ({})", p.display()),
        None => "crun: not found (--runtime crun unavailable)".to_string(),
    };
    let pasta_line = match pasta {
        Some(p) => format!("pasta: ok ({})", p.display()),
        None => "pasta: not found (Direct egress has no network; allowlist sandboxes do not need it)".to_string(),
    };
    vec![crun_line, pasta_line]
}

pub fn format_runtime_doctor_lines(
    crun: Option<&Path>,
    pasta: Option<&Path>,
    podman: Option<&Path>,
    runsc: Option<&Path>,
) -> Vec<String> {
    let mut lines = format_doctor_lines(crun, pasta);
    lines.push(match podman {
        Some(p) => format!("runtime-ext podman: ok ({})", p.display()),
        None => "runtime-ext podman: not found".to_string(),
    });
    lines.push(match runsc {
        Some(p) => format!("runtime-ext gvisor (runsc): ok ({})", p.display()),
        None => "runtime-ext gvisor (runsc): not installed (run exts/ext-runtime-gvisor/ctnode-runtime-gvisor install)".to_string(),
    });
    lines
}

/// Strict identifier validation: starts with ASCII alphanumeric (`[a-zA-Z0-9]`),
/// body `[a-zA-Z0-9._-]`, 1..=128 chars, no `..` or path separators.
pub fn validate_name(s: &str) -> RtResult<()> {
    if s.is_empty() || s.len() > 128 {
        return Err(RtError::Rejected(format!(
            "crun-direct: invalid name length: {s:?}"
        )));
    }
    if !s.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(RtError::Rejected(format!(
            "crun-direct: name must start with alphanumeric: {s:?}"
        )));
    }
    if s.contains("..") || s.contains('/') || s.contains('\\') {
        return Err(RtError::Rejected(format!(
            "crun-direct: path traversal in name: {s:?}"
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RtError::Rejected(format!(
            "crun-direct: invalid character in name: {s:?}"
        )));
    }
    Ok(())
}

fn resolve_rootfs_path(rootfs_dir: &Path, image: &str) -> RtResult<PathBuf> {
    if image.is_empty() || image.contains('\0') {
        return Err(RtError::Rejected(format!(
            "crun-direct: invalid image name: {image:?}"
        )));
    }
    if Path::new(image).is_absolute() {
        return Err(RtError::Rejected(format!(
            "crun-direct: absolute image path rejected: {image:?}"
        )));
    }
    if image.split('/').any(|seg| seg == "..") {
        return Err(RtError::Rejected(format!(
            "crun-direct: invalid image path: {image:?}"
        )));
    }
    let candidate = if validate_name(image).is_ok() {
        image.to_string()
    } else {
        let last = image.rsplit('/').next().unwrap_or(image);
        let no_digest = last.split('@').next().unwrap_or(last);
        if let Some((name, tag)) = no_digest.split_once(':') {
            let tagged = format!("{name}-{tag}");
            if validate_name(&tagged).is_ok() && rootfs_dir.join(&tagged).is_dir() {
                tagged
            } else {
                validate_name(name)?;
                name.to_string()
            }
        } else {
            validate_name(no_digest)?;
            no_digest.to_string()
        }
    };
    let canon_root = std::fs::canonicalize(rootfs_dir).map_err(|e| {
        RtError::Rejected(format!(
            "crun-direct: rootfs_dir unavailable ({}): {e}",
            rootfs_dir.display()
        ))
    })?;
    let path = rootfs_dir.join(&candidate);
    let canon_path = std::fs::canonicalize(&path).map_err(|_| {
        RtError::Rejected(format!("crun-direct: rootfs not found: {}", path.display()))
    })?;
    if !canon_path.starts_with(&canon_root) || !canon_path.is_dir() {
        return Err(RtError::Rejected(format!(
            "crun-direct: rootfs escapes rootfs_dir: {}",
            path.display()
        )));
    }
    Ok(canon_path)
}

fn sanitize_hostname(key: &str) -> String {
    let raw: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    let trimmed = raw.trim_matches('-');
    if trimmed.is_empty() {
        "sandbox".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Pure helper: builds a hardened OCI runtime spec v1.0.2 `config.json` for `crun`.
#[allow(clippy::too_many_arguments)]
pub fn build_oci_spec(
    spec: &SandboxSpec,
    rootfs: &Path,
    workdir: &Path,
    rootless: bool,
    net_spec: Option<&CrunDirectNetSpec>,
    staged_secrets: &[(String, PathBuf)],
) -> RtResult<Value> {
    validate_name(&spec.key)?;
    if spec.memory_bytes == 0 {
        return Err(RtError::Rejected(
            "crun-direct: memory_bytes must be > 0".into(),
        ));
    }
    if spec.pids < MIN_PIDS_LIMIT {
        return Err(RtError::Rejected(format!(
            "crun-direct: pids must be >= {MIN_PIDS_LIMIT} (requested {})",
            spec.pids
        )));
    }
    if !spec.cpus.is_finite() || spec.cpus <= 0.0 {
        return Err(RtError::Rejected(
            "crun-direct: cpus must be finite and > 0".into(),
        ));
    }
    if let Some(ref cs) = spec.cpuset_cpus {
        ctcommon::validate_cpuset_cpus(cs).map_err(RtError::Rejected)?;
    }
    if let Some(w) = spec.io_weight {
        ctcommon::validate_io_weight(w).map_err(RtError::Rejected)?;
    }
    if let Some(n) = spec.nice {
        ctcommon::validate_nice(n).map_err(RtError::Rejected)?;
    }

    let mut rlimits = Vec::new();
    if spec.nofile > 0 {
        rlimits.push(json!({
            "type": "RLIMIT_NOFILE",
            "hard": spec.nofile,
            "soft": spec.nofile,
        }));
    }

    let tmp_size = if spec.disk_bytes > 0 {
        spec.disk_bytes.min(TMPFS_MAX_BYTES)
    } else {
        TMPFS_MAX_BYTES
    };

    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
        json!({ "type": "cgroup" }),
    ];
    // Rootless: `crun create` already runs in the sandbox's user namespace (and in its network
    // namespace when there is one to join, then none is listed here).
    match net_spec.and_then(|ns| ns.netns_path.as_ref()) {
        None => namespaces.push(json!({ "type": "network" })),
        Some(p) if !rootless => {
            namespaces.push(json!({ "type": "network", "path": p.to_string_lossy() }))
        }
        Some(_) => {}
    }
    let mut linux = serde_json::Map::new();
    // Without a user namespace a capability is a real host capability on every bind mount: grant none.
    let caps: &[&str] = if rootless { &seccomp::DEFAULT_CAPS } else { &[] };
    linux.insert("namespaces".into(), Value::Array(namespaces));

    let period: u64 = 100_000;
    let quota = (spec.cpus * period as f64).round().max(1.0) as i64;
    let mut cpu = serde_json::Map::new();
    cpu.insert("quota".into(), json!(quota));
    cpu.insert("period".into(), json!(period));
    if let Some(ref cs) = spec.cpuset_cpus {
        cpu.insert("cpus".into(), json!(cs));
    }

    let mut resources = serde_json::Map::new();
    resources.insert(
        "memory".into(),
        json!({
            "limit": spec.memory_bytes,
            "swap": spec.memory_bytes.saturating_add(spec.swap_bytes),
        }),
    );
    resources.insert(
        "pids".into(),
        json!({ "limit": spec.pids }),
    );
    resources.insert("cpu".into(), Value::Object(cpu));
    linux.insert("resources".into(), Value::Object(resources));
    linux.insert(
        "maskedPaths".into(),
        json!([
            "/proc/acpi",
            "/proc/kcore",
            "/proc/keys",
            "/proc/latency_stats",
            "/proc/timer_list",
            "/proc/timer_stats",
            "/proc/sched_debug",
            "/sys/firmware"
        ]),
    );
    linux.insert(
        "readonlyPaths".into(),
        json!([
            "/proc/asound",
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger"
        ]),
    );

    let mut mounts = vec![
        json!({
            "destination": "/proc",
            "type": "proc",
            "source": "proc",
            "options": ["nosuid", "noexec", "nodev"]
        }),
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
        json!({
            "destination": "/dev/pts",
            "type": "devpts",
            "source": "devpts",
            "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]
        }),
        json!({
            "destination": "/dev/shm",
            "type": "tmpfs",
            "source": "shm",
            "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]
        }),
        json!({
            "destination": "/tmp",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "noexec", "nodev", format!("size={tmp_size}")]
        }),
        json!({
            "destination": "/work",
            "type": "bind",
            "source": workdir.to_string_lossy(),
            "options": ["rbind", "rw", "nosuid", "nodev"]
        }),
    ];
    for (name, host_path) in staged_secrets {
        mounts.push(json!({
            "destination": format!("{}/{name}", crate::secrets::SANDBOX_SECRETS_MOUNT),
            "type": "bind",
            "source": host_path.to_string_lossy(),
            "options": ["rbind", "ro", "nosuid", "nodev", "noexec"]
        }));
    }
    if !spec.volumes.is_empty() {
        let canonical_hosts = ctcommon::validate_volumes(&spec.volumes)
            .map_err(|e| RtError::Rejected(format!("crun-direct: invalid volume: {e}")))?;
        for (vol, host_path) in spec.volumes.iter().zip(canonical_hosts.iter()) {
            let mode = if vol.readonly { "ro" } else { "rw" };
            mounts.push(json!({
                "destination": vol.container_path,
                "type": "bind",
                "source": host_path.to_string_lossy(),
                "options": ["rbind", mode, "nosuid", "nodev"]
            }));
        }
    }

    let mut env = vec![
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        "TERM=xterm".to_string(),
    ];

    if let Some(ns) = net_spec {
        if ns.egress_mode == net::CrunEgressMode::ProxyAllowlist {
            let proxy_url = format!("http://127.0.0.1:{}", ns.proxy_port);
            let no_proxy = if ns.pkg_cache.is_some() {
                "localhost,127.0.0.1,ctcache"
            } else {
                "localhost,127.0.0.1"
            };
            for (k, v) in [
                ("HTTP_PROXY", proxy_url.as_str()),
                ("HTTPS_PROXY", proxy_url.as_str()),
                ("http_proxy", proxy_url.as_str()),
                ("https_proxy", proxy_url.as_str()),
                ("NO_PROXY", no_proxy),
                ("no_proxy", no_proxy),
            ] {
                env.push(format!("{k}={v}"));
            }
            if let Some(ref pk) = ns.pkg_cache {
                let base = format!("http://ctcache:{}", pk.port);
                let on = |name: &str| pk.routes.iter().any(|r| r == name);
                if on("npm") {
                    env.push(format!("npm_config_registry={base}/npm/"));
                }
                if on("pypi") {
                    env.push(format!("PIP_INDEX_URL={base}/pypi/simple/"));
                    env.push(format!("PIP_TRUSTED_HOST=ctcache:{}", pk.port));
                    env.push(format!("UV_DEFAULT_INDEX={base}/pypi/simple/"));
                    env.push(format!("UV_INDEX_URL={base}/pypi/simple/"));
                }
                if on("pbs") {
                    env.push(format!("UV_PYTHON_INSTALL_MIRROR={base}/pbs"));
                }
                if on("node") {
                    for k in [
                        "NVM_NODEJS_ORG_MIRROR",
                        "FNM_NODE_DIST_MIRROR",
                        "MISE_NODE_MIRROR_URL",
                    ] {
                        env.push(format!("{k}={base}/node/dist"));
                    }
                }
                if on("apt") {
                    env.push("APT_CONFIG=/etc/ctcache/apt.conf".to_string());
                }
                if on("go") {
                    env.push(format!("GOPROXY={base}/go,direct"));
                }
                mounts.push(json!({
                    "destination": "/etc/ctcache",
                    "type": "bind",
                    "source": pk.cfg_dir.to_string_lossy(),
                    "options": ["rbind", "ro", "nosuid", "nodev"]
                }));
                if on("crates") {
                    mounts.push(json!({
                        "destination": "/.cargo/config.toml",
                        "type": "bind",
                        "source": pk.cfg_dir.join("cargo.toml").to_string_lossy(),
                        "options": ["rbind", "ro", "nosuid", "nodev"]
                    }));
                }
            }
        }
        // policy None has no network but still a node-owned hosts file (localhost only)
        if ns.egress_mode != net::CrunEgressMode::None || spec.egress == EgressPolicy::None {
            if let Some(ref hosts_path) = ns.etc_hosts_path {
                mounts.push(json!({
                    "destination": "/etc/hosts",
                    "type": "bind",
                    "source": hosts_path.to_string_lossy(),
                    "options": ["rbind", "ro", "nosuid", "nodev"]
                }));
                // Direct only: the image may ship no resolv.conf, and the host stub (127.0.0.53) is unreachable
                // under `--no-map-gw`. Allowlist gets no resolver: names are resolved by the proxy.
                if ns.egress_mode == net::CrunEgressMode::Direct {
                    mounts.push(json!({
                        "destination": "/etc/resolv.conf",
                        "type": "bind",
                        "source": hosts_path.with_file_name("resolv.conf").to_string_lossy(),
                        "options": ["rbind", "ro", "nosuid", "nodev"]
                    }));
                }
            }
        }
    }

    let profile = seccomp::oci_profile(&seccomp::DEFAULT_CAPS, std::env::consts::ARCH)
        .map_err(|e| RtError::Unavailable(format!("crun-direct: {e}")))?;
    linux.insert("seccomp".into(), profile);

    let process_args: Value = match spec.entrypoint.as_deref() {
        Some(cmd) if !cmd.is_empty() => {
            if cmd.iter().any(|a| a.contains('\0')) {
                return Err(RtError::Rejected(
                    "crun-direct: entrypoint args must not contain NUL".into(),
                ));
            }
            json!(cmd)
        }
        _ => json!(["/bin/sh", "-c", INIT_SCRIPT]),
    };

    Ok(json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": process_args,
            "env": env,
            "cwd": "/work",
            "noNewPrivileges": true,
            "rlimits": rlimits,
            "capabilities": {
                "bounding": caps,
                "effective": caps,
                "inheritable": [],
                "permitted": caps,
                "ambient": []
            }
        },
        "root": {
            "path": rootfs.to_string_lossy(),
            "readonly": false
        },
        "hostname": sanitize_hostname(&spec.key),
        "mounts": mounts,
        "linux": Value::Object(linux)
    }))
}

/// Free space `create` leaves on the host: max(2 GiB, 5% of the filesystem), for every owner.
fn disk_reserve(total: u64) -> u64 {
    (total / 20).max(2 << 30)
}

fn disk_reserve_ok(total: u64, avail: u64) -> bool {
    avail >= disk_reserve(total)
}

/// `<bin> --version`, killed after `limit`; None when it cannot be run or does not succeed in time.
fn version_within(bin: &Path, limit: Duration) -> Option<String> {
    let mut child = std::process::Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take()?, &mut out).ok()?;
    Some(out)
}

fn seccomp_line(crun: Option<&Path>, limit: Duration) -> String {
    let version = crun.map(|bin| version_within(bin, limit));
    if version == Some(None) {
        return "seccomp: unknown (crun --version failed or timed out)".to_string();
    }
    if version.flatten().is_some_and(|v| seccomp::crun_has_seccomp(&v)) {
        "seccomp: ok (podman default profile and capabilities; no-new-privileges: su/sudo from a non-root user cannot gain root)".to_string()
    } else {
        "seccomp: unavailable (crun built without seccomp; crun sandboxes are refused)".to_string()
    }
}

fn overlayfs_line(supported: bool) -> &'static str {
    if supported {
        "overlayfs: userxattr ok (in sandbox userns)"
    } else {
        "overlayfs: missing (kernel < 5.11): crun-direct disabled"
    }
}

/// tmpfs pages are charged to the sandbox's memory cgroup: stay within half of it, so a full upper
/// answers ENOSPC rather than waking the OOM killer, and never above `disk_bytes` (0 = unset).
fn ram_upper_cap(max_bytes: u64, disk_bytes: u64, memory_bytes: u64) -> u64 {
    let cap = max_bytes.min(memory_bytes / 2);
    if disk_bytes > 0 {
        cap.min(disk_bytes)
    } else {
        cap
    }
}

fn disk_cap_line(upper: storage::UpperMode) -> String {
    let ram = match upper {
        storage::UpperMode::RamEphemeral { .. } => ", ram upper: lost on stop (tmpfs, at most min(disk_bytes, memory/2); needs Linux >= 6.6)",
        storage::UpperMode::Disk => "",
    };
    format!(
        "disk cap: soft (measured every {} s, stop on exceed: disk_bytes per sandbox; may overshoot within one interval); disk cap enforced only while daemon runs; hard: /tmp tmpfs only{ram}",
        monitor::MonitorCfg::default().interval.as_secs()
    )
}

fn statvfs_avail(path: &Path) -> Option<u64> {
    statvfs_total_avail(path).map(|(_, avail)| avail)
}

fn statvfs_total_avail(path: &Path) -> Option<(u64, u64)> {
    let mut cur = Some(path);
    let probe = loop {
        match cur {
            Some(p) if p.exists() => break p,
            Some(p) => cur = p.parent(),
            None => break Path::new("/"),
        }
    };
    let cpath = std::ffi::CString::new(probe.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let bytes = |blocks: u64| blocks.saturating_mul(st.f_frsize as u64);
    Some((bytes(st.f_blocks as u64), bytes(st.f_bavail as u64)))
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    mut r: R,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() < cap {
            let take = (cap - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((buf, truncated))
}

#[cfg(test)]
type TestBind = Arc<dyn Fn(&[u16]) -> std::io::Result<Vec<std::net::TcpListener>> + Send + Sync>;

/// `meta.json` keys: `[dev, ino]` of the namespaces the sandbox was created in.
const USERNS_ID: &str = "userns_id";
const NETNS_ID: &str = "netns_id";
const REBIND_BACKOFF: Duration = Duration::from_millis(500);

fn record_ns_ids(meta: &mut Value, net_guard: Option<&net::NetGuard>) {
    let Some((net_ns, user_ns)) = net_guard.and_then(net::NetGuard::ns_paths) else {
        return;
    };
    for (key, path) in [(USERNS_ID, user_ns), (NETNS_ID, net_ns)] {
        if let Ok(m) = std::fs::metadata(path) {
            meta[key] = json!([m.dev(), m.ino()]);
        }
    }
}

fn pidfd_open(pid: u64) -> std::io::Result<std::os::fd::OwnedFd> {
    // SAFETY: a plain syscall; the descriptor it returns is owned by nobody else.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid descriptor.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd as std::os::fd::RawFd) })
}

/// A pidfd becomes readable when its process exits.
fn pidfd_exited(fd: &std::os::fd::OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: std::os::fd::AsRawFd::as_raw_fd(fd),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`, no wait.
    unsafe { libc::poll(&mut p, 1, 0) != 0 }
}

struct ActiveSandboxGuards {
    /// Keeps the image layers locked against GC; the mount itself lives in the container.
    rootfs: Option<storage::LayerUseLock>,
    net_guard: Option<net::NetGuard>,
}

fn meta_strings(meta: &Value, key: &str) -> Vec<String> {
    meta.get(key)
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_default()
}

async fn rollback_create(
    drv: &CrunDirectDriver,
    net_guard: Option<net::NetGuard>,
    bundle: PathBuf,
) {
    if let Some(mut ng) = net_guard {
        ng.shutdown().await;
    }
    crate::secrets::clean_sandbox_dir(&bundle);
    let _ = drv.remove_tree(&bundle).await;
}

fn resolve_archive_dest(work_dir: &Path, dir: &str) -> RtResult<PathBuf> {
    let trimmed = if dir == "/work" || dir == "/work/" {
        ""
    } else if let Some(rest) = dir.strip_prefix("/work/") {
        rest
    } else {
        dir.trim_start_matches('/')
    };
    let mut clean = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RtError::Rejected(format!(
                    "crun-direct: path traversal in archive_put dest: {dir:?}"
                )));
            }
        }
    }
    std::fs::create_dir_all(work_dir)
        .map_err(|e| RtError::Other(format!("crun-direct: create work_dir: {e}")))?;
    let canon_work = std::fs::canonicalize(work_dir)
        .map_err(|e| RtError::Other(format!("crun-direct: canonicalize work_dir: {e}")))?;
    let mut cur = canon_work.clone();
    for comp in clean.components() {
        if let Component::Normal(c) = comp {
            cur.push(c);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(RtError::Rejected(format!(
                        "crun-direct: symlink in archive_put dest: {}",
                        cur.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(RtError::Other(format!(
                        "crun-direct: stat archive_put dest: {e}"
                    )));
                }
            }
        }
    }
    let dest = if clean.as_os_str().is_empty() {
        canon_work.clone()
    } else {
        canon_work.join(&clean)
    };
    if dest.exists() {
        let canon_dest = std::fs::canonicalize(&dest)
            .map_err(|e| RtError::Other(format!("crun-direct: canonicalize dest: {e}")))?;
        if !canon_dest.starts_with(&canon_work) {
            return Err(RtError::Rejected(format!(
                "crun-direct: archive_put dest escapes work_dir: {dir:?}"
            )));
        }
    }
    Ok(dest)
}

/// Largest `console.log` (and largest rotated copy) kept per sandbox.
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

/// Disk ceiling of a sandbox that names none (missing or 0).
const DEFAULT_DISK: u64 = ctcommon::sbspec::DEFAULT_DISK_BYTES as u64;

fn disk_ceiling(v: &Value, field: &str) -> u64 {
    v.get(field)
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_DISK)
}

/// `meta.json` of a bundle; `{}` when missing or unreadable. It names secrets: never log it.
fn read_meta(bundle: &Path) -> Value {
    std::fs::read(bundle.join("meta.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| json!({}))
}

/// Contents of `meta.json`: what recreate, inspect and the disk limits read back.
fn bundle_meta(spec: &SandboxSpec) -> Value {
    let meta = json!({
        "key": spec.key,
        "image": spec.image,
        "cpus": spec.cpus,
        "memory_bytes": spec.memory_bytes,
        "disk_bytes": spec.disk_bytes,
        "pids": spec.pids,
        "egress": spec.egress.as_str(),
        "egress_allow": spec.egress_allow,
        "secrets": spec.secrets,
        "ports": spec.ports,
    });
    meta
}

/// `meta.json` for a read-modify-write: what cannot be read is an error, never replaced by `{}`.
fn meta_to_rewrite(bundle: &Path) -> RtResult<Value> {
    let bad = |e: String| RtError::Other(format!("read meta.json: {e}"));
    let bytes = std::fs::read(bundle.join("meta.json")).map_err(|e| bad(e.to_string()))?;
    let meta: Value = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    meta.is_object().then_some(meta).ok_or_else(|| bad("not an object".into()))
}

/// Atomic replace of `meta.json`, through a temporary name of its own.
fn write_meta(bundle: &Path, meta: &Value) -> RtResult<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = bundle.join(format!("meta.json.{}.{n}.tmp", std::process::id()));
    std::fs::write(&tmp, meta.to_string())
        .and_then(|()| std::fs::rename(&tmp, bundle.join("meta.json")))
        .map_err(|e| RtError::Other(format!("write meta.json: {e}")))
}

/// What admission charges after a daemon restart. Raise only: a restarted sandbox gets the limits
/// of its `config.json` again, which `crun update` does not rewrite.
fn raise_meta_limits(bundle: &Path, patch: &ResourceUpdate) -> RtResult<()> {
    let mut meta = meta_to_rewrite(bundle)?;
    let cpus = patch.cpus.filter(|c| meta["cpus"].as_f64().is_some_and(|old| *c > old));
    let memory = patch.memory_bytes.filter(|m| meta["memory_bytes"].as_u64().is_some_and(|old| *m > old));
    if cpus.is_none() && memory.is_none() {
        return Ok(());
    }
    if let Some(c) = cpus {
        meta["cpus"] = json!(c);
    }
    if let Some(m) = memory {
        meta["memory_bytes"] = json!(m);
    }
    write_meta(bundle, &meta)
}

/// Published ports recorded in `meta.json`, held to the same rules as at create.
fn meta_ports(meta: &Value, policy: &ctcommon::PortPolicy) -> RtResult<Vec<ctcommon::PortMap>> {
    let Some(v) = meta.get("ports") else {
        return Ok(Vec::new());
    };
    serde_json::from_value::<Vec<ctcommon::PortMap>>(v.clone())
        .ok()
        .filter(|p| ctcommon::validate_ports_with_policy(p, policy).is_ok())
        .ok_or_else(|| RtError::Rejected("crun-direct: bad ports in meta.json".into()))
}

/// The egress policy recorded in `meta.json`. Old bundles record none (allowlist); a value this
/// ctnode does not know is an error, never a looser or different network.
fn meta_egress(meta: &Value) -> RtResult<EgressPolicy> {
    let Some(v) = meta.get("egress") else {
        return Ok(EgressPolicy::ProxyAllowlist);
    };
    v.as_str()
        .and_then(EgressPolicy::parse)
        .ok_or_else(|| RtError::Rejected(format!("crun-direct: unknown egress {v} in meta.json")))
}

/// Rootfs layout whose mount is made inside the sandbox's user namespace.
const ROOTFS_LAYOUT: u64 = 2;

/// What `restart` needs to mount the rootfs again; `layers` (top -> base) is empty for a local dir.
fn add_rootfs_meta(meta: &mut Value, layers: &[String], upper: storage::UpperMode) {
    meta["rootfs_layout"] = json!(ROOTFS_LAYOUT);
    meta["layers"] = json!(layers);
    match upper {
        storage::UpperMode::Disk => meta["upper_mode"] = json!("disk"),
        storage::UpperMode::RamEphemeral { max_bytes } => {
            meta["upper_mode"] = json!("ram");
            meta["ram_max_bytes"] = json!(max_bytes);
        }
    }
}

fn secure_store(layout: &crate::layout::HomeLayout) -> RtResult<()> {
    image_store::secure_layer_store(layout)
        .map_err(|e| RtError::Rejected(format!("crun-direct: {e:#}")))
}

/// `(layers, upper mode)` of a layout 2 bundle.
fn rootfs_meta(meta: &Value) -> RtResult<(Vec<String>, storage::UpperMode)> {
    if meta.get("rootfs_layout").and_then(Value::as_u64) != Some(ROOTFS_LAYOUT) {
        return Err(RtError::Rejected(
            "crun-direct: sandbox created by older ctnode; restart unsupported until migrate".into(),
        ));
    }
    let bad = || RtError::Other("crun-direct: bundle meta.json: bad rootfs fields".into());
    let layers = meta
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(bad)?
        .iter()
        .map(|v| v.as_str().map(String::from).ok_or_else(bad))
        .collect::<RtResult<Vec<_>>>()?;
    let upper = match meta.get("upper_mode").and_then(Value::as_str) {
        Some("disk") => storage::UpperMode::Disk,
        Some("ram") => storage::UpperMode::RamEphemeral {
            max_bytes: meta.get("ram_max_bytes").and_then(Value::as_u64).ok_or_else(bad)?,
        },
        _ => return Err(bad()),
    };
    Ok((layers, upper))
}

fn migrate_failed(e: RtError) -> RtError {
    RtError::Other(format!(
        "crun-direct: sandbox created by older ctnode: rootfs migrate failed: {e}; recreate it"
    ))
}

/// Arguments of `crun exec`. crun does not carry `noNewPrivileges` of config.json into an exec,
/// so the flag is mandatory; capabilities and seccomp are inherited.
fn exec_args(root: &Path, id: &str, req: &ExecReq) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> =
        vec!["--root".into(), root.into(), "exec".into(), "--no-new-privs".into()];
    if let Some(ref wd) = req.workdir {
        args.extend(["--cwd".into(), wd.into()]);
    }
    for (k, v) in &req.env {
        args.extend(["--env".into(), format!("{k}={v}").into()]);
    }
    args.push(id.into());
    args.extend(req.argv.iter().map(Into::into));
    args
}

/// Login shell of the sandbox user from `/etc/passwd`, else `/bin/sh`.
const LOGIN_SHELL: &str = r#"u=$(id -u); while IFS=: read -r _ _ i _ _ _ s; do [ "$i" = "$u" ] && break; s=; done </etc/passwd; case $s in ''|*/nologin|*/false) s=/bin/sh;; esac; [ -x "$s" ] || s=/bin/sh; exec "$s" -l"#;

/// [`CrunDirectDriver::exec_tty`] refuses a frozen sandbox with this: the caller unpauses through the op path.
pub(crate) const SHELL_PAUSED: &str = "crun-direct: sandbox is paused";

impl CrunDirectDriver {
    /// `crun exec --env` replaces the whole environment: the sandbox's own (PATH, proxy) with `over` on top, by key.
    fn exec_env(&self, id: &str, over: &[(String, String)]) -> RtResult<Vec<(String, String)>> {
        let config = std::fs::read(self.bundle_dir(id).join("config.json"));
        let config: Value = config
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| RtError::Other("crun-direct: exec: unreadable config.json".into()))?;
        let mut env: Vec<(String, String)> = config["process"]["env"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str()?.split_once('='))
            .filter(|(k, _)| !over.iter().any(|(o, _)| o == k))
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        env.extend_from_slice(over);
        Ok(env)
    }

    /// `crun exec --tty` (same flags as [`exec_args`]): the PTY master, the crun process whose exit code
    /// is the shell's, and the pid file of the shell.
    pub(crate) async fn exec_tty(
        &self,
        id: &str,
        argv: Vec<String>,
        term: &str,
        (rows, cols): (u16, u16),
    ) -> RtResult<(std::os::fd::OwnedFd, tokio::process::Child, crate::front::fdpass::TmpFile)> {
        self.check(id)?;
        let state = self.state_json(id).await?.ok_or(RtError::NotFound)?;
        match state.get("status").and_then(Value::as_str) {
            Some("running") => {}
            Some("paused") => return Err(RtError::Rejected(SHELL_PAUSED.into())),
            _ => return Err(RtError::Rejected("crun-direct: sandbox is not running".into())),
        }
        let term_ok = |b: u8| b.is_ascii_alphanumeric() || b"-_+.".contains(&b);
        let term = if !term.is_empty() && term.len() <= 64 && term.bytes().all(term_ok) {
            term
        } else {
            "xterm"
        };
        let env = self.exec_env(id, &[("TERM".into(), term.into())])?;
        let req = ExecReq {
            argv: if argv.is_empty() {
                vec!["/bin/sh".into(), "-c".into(), LOGIN_SHELL.into()]
            } else {
                argv
            },
            workdir: None,
            env,
            timeout_secs: 0,
            cap: 0,
        };
        // [--root, <root>, exec] --tty --console-socket <sock> [--no-new-privs, .., id, argv..]
        let mut args = exec_args(&self.crun_root(), id, &req);
        let tail = args.split_off(3);
        let dir = self.cfg.state_root.join("tty");
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let fail = |e: std::io::Error| RtError::Other(format!("crun-direct: shell: {e}"));
        let name = format!("{id}.{}.{seq}.pid", std::process::id());
        let pid = crate::front::fdpass::TmpFile::fresh(dir.join(name)).map_err(fail)?;
        let mut cmd = Command::new(&self.cfg.crun_bin);
        cmd.args(args).arg("--tty").arg("--pid-file").arg(&pid.0);
        let (master, child) =
            crate::front::fdpass::spawn_with_console(cmd, &tail, &dir, self.cfg.cmd_timeout)
                .await
                .map_err(fail)?;
        crate::front::fdpass::set_size(&master, rows, cols).map_err(fail)?;
        Ok((master, child, pid))
    }
}

/// A crun built without seccomp would start the sandbox unfiltered: refuse (fail closed).
async fn require_seccomp(cfg: &CrunDirectCfg) -> RtResult<()> {
    let out = crun_output(cfg, &["--version"], cfg.cmd_timeout).await?;
    if out.status.success() && seccomp::crun_has_seccomp(&String::from_utf8_lossy(&out.stdout)) {
        Ok(())
    } else {
        Err(RtError::Unavailable("crun built without seccomp".into()))
    }
}

/// `crun --root <state_root>/root <args>`, killed on timeout.
async fn crun_output(
    cfg: &CrunDirectCfg,
    args: &[&str],
    timeout: Duration,
) -> RtResult<std::process::Output> {
    let root = cfg.state_root.join("root");
    let _ = std::fs::create_dir_all(&root);
    let mut cmd = Command::new(&cfg.crun_bin);
    cmd.kill_on_drop(true)
        .arg("--root")
        .arg(&root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd
        .spawn()
        .map_err(|e| RtError::Unavailable(format!("spawn crun: {e}")))?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(e)) => Err(RtError::Other(format!("crun wait: {e}"))),
        Err(_) => Err(RtError::Other(format!(
            "crun timed out after {}s",
            timeout.as_secs()
        ))),
    }
}

/// How to `du` sandbox `id`, from crun's own state (never from anything the sandbox reports). A
/// running one is entered through the user namespace of its init, which reads what its sub-uids own
/// (a userns ctnode unshares itself is blocked by AppArmor on some hosts). Unknown state is an Err.
async fn du_access(drv: Arc<CrunDirectDriver>, id: String) -> Result<monitor::DuAccess, String> {
    let cfg = &drv.cfg;
    let out = crun_output(cfg, &["state", &id], cfg.cmd_timeout)
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        // no container at all = stopped; a container crun cannot describe = unknown
        let status = cfg.state_root.join("root").join(&id).join("status");
        return match status.try_exists() {
            Ok(false) => du_stopped(&drv, &id).await,
            _ => Err(format!("crun state {id}: {}", out.status)),
        };
    }
    let v: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("crun state {id}: {e}"))?;
    if v.get("status").and_then(Value::as_str) == Some("stopped") {
        return du_stopped(&drv, &id).await;
    }
    let pid = v
        .get("pid")
        .and_then(Value::as_u64)
        .filter(|&p| p > 0 && p <= i32::MAX as u64)
        .ok_or_else(|| format!("crun state {id}: no init pid"))?
        .to_string();
    let mut pre: Vec<std::ffi::OsString> = vec![cfg.nsenter_bin.clone().into()];
    // no -S/-G: setgroups is EPERM in a rootless user namespace
    pre.extend(["-U", "--preserve-credentials", "-t", &pid, "--"].map(Into::into));
    Ok(monitor::DuAccess::Run(pre))
}

/// A stopped sandbox has no init to enter: its sub-uid files are read from the maintenance userns.
/// A root daemon reads them as it is.
async fn du_stopped(drv: &CrunDirectDriver, id: &str) -> Result<monitor::DuAccess, String> {
    if !drv.cfg.rootless {
        return Ok(monitor::DuAccess::Run(vec![]));
    }
    let userns = drv
        .maint
        .get(drv)
        .await
        .map_err(|e| e.to_string())
        .and_then(|ns| ns.user.try_clone().map_err(|e| e.to_string()));
    match userns {
        Ok(fd) => Ok(monitor::DuAccess::InUserns(Arc::new(fd))),
        // never a `du` from the host, which would under-count: the last value, else the ceiling
        Err(e) => {
            tracing::warn!("crun-direct: cannot measure stopped {id}: {e}");
            let meta = read_meta(&drv.bundle_dir(id));
            Ok(monitor::DuAccess::Stopped {
                ceiling: disk_ceiling(&meta, "disk_bytes"),
            })
        }
    }
}

/// The sandbox's own cgroup, from the status file `crun create` writes under `crun_root` and keeps
/// until `crun delete` (independent of the init pid).
fn status_cgroup_dir(crun_root: &Path, id: &str) -> Option<PathBuf> {
    let status = std::fs::read(crun_root.join(id).join("status")).ok()?;
    let status: Value = serde_json::from_slice(&status).ok()?;
    crate::events::health::sandbox_cgroup_dir(status.get("cgroup-path")?.as_str()?, id)
}

/// Meter over everything a sandbox writes in its bundle. Paths are built here from the validated key.
fn disk_meter(drv: &CrunDirectDriver) -> Arc<WorkMeter> {
    let cfg = &drv.cfg;
    let cfg_interval = cfg.monitor_interval;
    // shares the maintenance userns; its own meter is the unused placeholder
    let drv = Arc::new(drv.clone());
    let bundles = cfg.state_root.join("bundles");
    let crun_root = cfg.state_root.join("root");
    let dirs = monitor::MeterPaths::Dirs(Arc::new(move |key: &str| {
        let bundle = bundles.join(key);
        ["upper", "ovl_work", "work", "ram", "console.log", "console.log.1"]
            .map(|d| bundle.join(d))
            .to_vec()
    }));
    let access: monitor::AccessFn = Arc::new(move |id| Box::pin(du_access(drv.clone(), id)));
    let interval = cfg_interval;
    // an idle sandbox (cgroup CPU time unchanged) is not walked again for up to 6 passes
    let idle: monitor::IdleFn = Arc::new(move |key| {
        monitor::usage_usec(&status_cgroup_dir(&crun_root, key)?)
    });
    Arc::new(
        WorkMeter::with_paths(dirs, interval)
            .with_access(access)
            .with_idle(idle, interval * 6),
    )
}

#[derive(Clone)]
pub struct CrunDirectDriver {
    cfg: CrunDirectCfg,
    /// Disk use per sandbox, cached and shared by all handles.
    pub(crate) disk_meter: Arc<WorkMeter>,
    loopback_pool: Arc<net::LoopbackPool>,
    active_guards: Arc<Mutex<HashMap<String, ActiveSandboxGuards>>>,
    id_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Stands in for the `__userns bind` helper, which needs a real user namespace.
    #[cfg(test)]
    test_bind: Option<TestBind>,
    xfer: Arc<ops::XferStore>,
    /// Shared maintenance user namespace, made on first use.
    maint: Arc<userns::MaintUserns>,
    /// Set once `crun --version` has reported seccomp support.
    seccomp_ok: Arc<AtomicBool>,
    /// Node safety state (local-sandbox accounting); None = nothing local is accounted.
    guards: Option<crate::guards::NodeGuards>,
}

impl CrunDirectDriver {
    pub fn new(cfg: CrunDirectCfg) -> Self {
        // shortcut: the pre-`xfer-local` dir is removed only when empty; leftovers stay for the owner.
        let _ = std::fs::remove_dir(cfg.state_root.join("xfer"));
        let xfer = Arc::new(ops::XferStore::new(cfg.state_root.join("xfer-local")));
        let mut driver = Self {
            disk_meter: Arc::new(WorkMeter::new(PathBuf::new(), Duration::from_secs(6))),
            cfg,
            loopback_pool: Arc::new(net::LoopbackPool::new()),
            active_guards: Default::default(),
            id_locks: Default::default(),
            #[cfg(test)]
            test_bind: None,
            xfer,
            maint: Arc::default(),
            seccomp_ok: Arc::default(),
            guards: None,
        };
        driver.disk_meter = disk_meter(&driver);
        driver
    }

    pub(crate) fn with_guards(mut self, g: crate::guards::NodeGuards) -> Self {
        self.guards = Some(g);
        self
    }

    /// Gate of every per-sandbox operation: valid name and one of ours (`l-*`).
    fn check(&self, id: &str) -> RtResult<()> {
        validate_name(id)?;
        if crate::standalone::is_local_key(id) {
            Ok(())
        } else {
            Err(RtError::NotFound)
        }
    }

    /// Unpacks `image` from its local blobs, else pulls it; layers keep their owners when
    /// this user has sub-ID ranges.
    async fn fetch_image(
        &self,
        mut store: image_store::ImageStore,
        image: &str,
    ) -> RtResult<image_store::ImageMeta> {
        if uidmap::detect_id_map_plan().is_multi_uid() {
            let userns = self.maint.get(self).await?.user.try_clone().map_err(|e| {
                RtError::Other(format!("crun-direct: maintenance userns: {e}"))
            })?;
            store = store.with_userns(userns, self.cfg.helper_bin.clone());
        }
        let failed = |what: &str, e| {
            RtError::Other(format!("crun-direct: {what} image {image:?}: {e:#}"))
        };
        match store.restore(image).await.map_err(|e| failed("unpack", e))? {
            Some(meta) => Ok(meta),
            None => store.pull(image).await.map_err(|e| failed("pull", e)),
        }
    }

    fn secrets_store_dir(&self) -> PathBuf {
        self.cfg
            .secrets_dir
            .clone()
            .unwrap_or_else(|| crate::secrets::store_dir(&crate::paths::Paths::current().data))
    }

    pub fn loopback_pool(&self) -> &Arc<net::LoopbackPool> {
        &self.loopback_pool
    }

    pub fn cfg(&self) -> &CrunDirectCfg {
        &self.cfg
    }

    fn crun_root(&self) -> PathBuf {
        self.cfg.state_root.join("root")
    }

    fn bundle_dir(&self, id: &str) -> PathBuf {
        self.cfg.state_root.join("bundles").join(id)
    }

    async fn run_crun(&self, args: &[&str], timeout: Duration) -> RtResult<std::process::Output> {
        crun_output(&self.cfg, args, timeout).await
    }

    async fn run_crun_with_stdin(
        &self,
        args: &[&str],
        stdin_bytes: &[u8],
        timeout: Duration,
    ) -> RtResult<std::process::Output> {
        let root = self.crun_root();
        let _ = std::fs::create_dir_all(&root);
        let mut cmd = Command::new(&self.cfg.crun_bin);
        cmd.kill_on_drop(true)
            .arg("--root")
            .arg(&root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| RtError::Unavailable(format!("spawn crun: {e}")))?;
        let run = async {
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(stdin_bytes)
                    .await
                    .map_err(|e| RtError::Other(format!("crun stdin write: {e}")))?;
                let _ = stdin.shutdown().await;
            }
            child
                .wait_with_output()
                .await
                .map_err(|e| RtError::Other(format!("crun wait: {e}")))
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(res) => res,
            Err(_) => Err(RtError::Other(format!(
                "crun timed out after {}s",
                timeout.as_secs()
            ))),
        }
    }

    async fn stop_locked(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        let _ = self
            .run_crun(&["kill", id, "TERM"], self.cfg.cmd_timeout)
            .await;
        let wait_secs = timeout_secs.min(10);
        let mut stopped = false;
        if wait_secs > 0 {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
            // init exits within milliseconds of TERM: look soon, then back off
            let mut poll = Duration::from_millis(20);
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(poll).await;
                poll = Duration::from_millis(100);
                if let Ok(Some(st)) = self.state_json(id).await {
                    if st.get("status").and_then(Value::as_str) != Some("running") {
                        stopped = true;
                        break;
                    }
                } else {
                    stopped = true;
                    break;
                }
            }
        }
        if !stopped {
            let _ = self
                .run_crun(&["kill", id, "KILL"], self.cfg.cmd_timeout)
                .await;
        }
        let net_guard = self
            .active_guards
            .lock()
            .unwrap()
            .get_mut(id)
            .and_then(|g| g.net_guard.take());
        if let Some(mut ng) = net_guard {
            ng.shutdown().await;
        } else if let Some(ref table) = self.cfg.egress_table {
            table.forget(id);
        }
        // a daemon that did not start this `pasta` has no handle on it
        net::kill_recorded(&self.bundle_dir(id), self.cfg.pasta_bin.as_deref()).await;
        // what it wrote last is counted by the next read
        self.disk_meter.expire(id);
        Ok(())
    }

    /// Holds the loopback IP lease and egress table entry so that any failure or cancellation
    /// before the network is attached releases the IP and forgets the sandbox.
    fn early_guard(&self, id: &str, ip: Option<std::net::Ipv4Addr>) -> Option<net::NetGuard> {
        let (pool, table) = (self.loopback_pool.clone(), self.cfg.egress_table.clone());
        ip.map(|ip| net::NetGuard::new(id.into(), None, Vec::new(), Some(ip), Some(pool), table))
    }

    /// Namespaces `crun create` runs in: those pinned for `pasta`, else a user namespace from a
    /// short-lived holder (`crun` then makes the network namespace itself).
    async fn sandbox_ns(
        &self,
        id: &str,
        bundle: &Path,
        net_guard: Option<&net::NetGuard>,
    ) -> RtResult<userns::NsFds> {
        if let Some((net, user)) = net_guard.and_then(net::NetGuard::ns_paths) {
            let open = |p: PathBuf| {
                std::fs::File::open(&p)
                    .map(std::os::fd::OwnedFd::from)
                    .map_err(|e| RtError::Other(format!("crun-direct: open {}: {e}", p.display())))
            };
            return Ok(userns::NsFds {
                user: open(user)?,
                net: Some(open(net)?),
            });
        }
        let plan = uidmap::detect_id_map_plan();
        let name = format!("{id}-netns");
        userns::holder_fds(self, &bundle.join("netholder"), &name, &plan, false).await
    }

    /// `(layers, lower directories)` of `image`, both top -> base; `layers` is empty for a local
    /// rootfs dir. Unpacks or pulls what is missing.
    async fn resolve_lowerdirs(&self, image: &str) -> RtResult<(Vec<String>, Vec<PathBuf>)> {
        let local_err = match resolve_rootfs_path(&self.cfg.rootfs_dir, image) {
            Ok(dir) => return Ok((Vec::new(), vec![dir])),
            Err(e) => e,
        };
        let Some(ref layout) = self.cfg.layout else {
            return Err(local_err);
        };
        let store = image_store::ImageStore::new(layout.clone());
        let meta = match store.get_cached(image) {
            Ok(Some(cached)) => cached,
            Ok(None) | Err(_) => self.fetch_image(store.clone(), image).await?,
        };
        let (mut layers, mut dirs) = (Vec::new(), Vec::new());
        // ImageMeta.layers is base -> top; overlayfs lowerdir is top -> base.
        for hex in meta.layers.iter().rev() {
            let d = store
                .layer_dir(hex)
                .map_err(|e| RtError::Other(format!("crun-direct: layer dir {hex}: {e}")))?;
            dirs.push(d);
            layers.push(hex.clone());
        }
        if dirs.is_empty() {
            return Err(RtError::Rejected(format!(
                "crun-direct: image {image:?} has no layers"
            )));
        }
        secure_store(layout)?;
        Ok((layers, dirs))
    }

    /// Layers of a bundle made by an older ctnode. Changes nothing in the bundle.
    async fn legacy_layers(
        &self,
        bundle: &Path,
        meta: &Value,
    ) -> RtResult<(Vec<String>, Vec<PathBuf>)> {
        if bundle.join("ram/upper").exists() {
            return Err(RtError::Other("its files are in a RAM upper".into()));
        }
        let image = meta.get("image").and_then(Value::as_str).unwrap_or_default();
        if image.is_empty() {
            return Err(RtError::Other("meta.json names no image".into()));
        }
        // shortcut: layout 1 kept no layer digests; a tag pulled again since gives newer layers.
        self.resolve_lowerdirs(image).await
    }

    /// Layout 1 -> 2 for a sandbox that is no longer running. `meta.json` is rewritten last, so a
    /// failure leaves a layout 1 bundle that the next restart tries again.
    async fn migrate_bundle(
        &self,
        bundle: &Path,
        mut meta: Value,
        layers: &[String],
    ) -> RtResult<()> {
        let old = bundle.to_path_buf();
        tokio::task::spawn_blocking(move || storage::unmount_and_cleanup(&old))
            .await
            .map_err(|e| RtError::Other(format!("unmount task: {e}")))?
            .map_err(|e| RtError::Other(format!("unmount old rootfs: {e}")))?;
        self.migrate_whiteouts(bundle).await?;
        // scratch of fuse-overlayfs: the kernel mount starts with an empty one
        let work = bundle.join("ovl_work");
        if work.exists() {
            self.remove_tree(&work)
                .await
                .map_err(|e| RtError::Other(format!("remove old ovl_work: {e}")))?;
        }
        add_rootfs_meta(&mut meta, layers, storage::UpperMode::Disk);
        write_meta(bundle, &meta)
    }

    /// Lower directories (top -> base) a restart mounts again.
    fn restart_lowerdirs(&self, meta: &Value, layers: &[String]) -> RtResult<Vec<PathBuf>> {
        if layers.is_empty() {
            let image = meta.get("image").and_then(Value::as_str).unwrap_or_default();
            return Ok(vec![resolve_rootfs_path(&self.cfg.rootfs_dir, image)?]);
        }
        let Some(ref layout) = self.cfg.layout else {
            return Err(RtError::Other("crun-direct: no image store for this sandbox".into()));
        };
        secure_store(layout)?;
        let store = image_store::ImageStore::new(layout.clone());
        layers
            .iter()
            .map(|hex| {
                store
                    .layer_dir(hex)
                    .map_err(|e| RtError::Other(format!("crun-direct: layer dir {hex}: {e}")))
            })
            .collect()
    }

    /// `rootfs`: join these namespaces and mount the rootfs there before `crun` runs. A failure
    /// fails the create; nothing is mounted on the host instead.
    async fn run_crun_create(
        &self,
        bundle: &Path,
        id: &str,
        rootfs: Option<(userns::NsFds, storage::OverlayPlan)>,
    ) -> RtResult<std::process::ExitStatus> {
        let root = self.crun_root();
        let _ = std::fs::create_dir_all(&root);
        let log_path = bundle.join("console.log");
        let log_out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| RtError::Other(format!("open console.log: {e}")))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| RtError::Other(format!("clone console.log fd: {e}")))?;
        let bundle_str = bundle.to_string_lossy().to_string();
        let mut cmd = Command::new(&self.cfg.crun_bin);
        cmd.kill_on_drop(true)
            .arg("--root")
            .arg(&root)
            .args(["create", "--bundle", &bundle_str, id])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err));
        // the descriptors stay open until `spawn` has returned
        let _ns = rootfs.map(|(ns, overlay)| {
            let mut enter = userns::setns_pre_exec(
                ns.user.as_raw_fd(),
                ns.net.as_ref().map(|fd| fd.as_raw_fd()),
            );
            // SAFETY: both steps only make syscalls; everything they read is built above.
            unsafe {
                cmd.pre_exec(move || {
                    enter()?;
                    storage::apply_in_child(&overlay)
                })
            };
            ns
        });
        let mut child = cmd.spawn().map_err(|e| {
            RtError::Unavailable(format!("spawn crun create (sandbox namespaces/rootfs): {e}"))
        })?;
        match tokio::time::timeout(self.cfg.cmd_timeout, child.wait()).await {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(e)) => Err(RtError::Other(format!("crun create wait: {e}"))),
            Err(_) => Err(RtError::Other(format!(
                "crun create timed out after {}s",
                self.cfg.cmd_timeout.as_secs()
            ))),
        }
    }

    /// `crun start` on a freshly created container, then wait until `exec` can enter it.
    async fn start_created(&self, id: &str) -> RtResult<()> {
        let out = self.run_crun(&["start", id], self.cfg.cmd_timeout).await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun start failed: {msg}")));
        }
        let deadline = tokio::time::Instant::now() + INIT_EXEC_WAIT;
        let pid = loop {
            let why = match tokio::time::timeout_at(deadline, self.state_json(id)).await {
                Ok(Ok(Some(st))) => break st.get("pid").and_then(Value::as_u64).unwrap_or(0),
                Ok(Ok(None)) => "crun state failed".to_string(),
                Ok(Err(e)) => e.to_string(),
                Err(_) => "crun state timed out".to_string(),
            };
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!("crun start {id}: init exec wait skipped: {why}");
                break 0;
            }
            tokio::time::sleep(INIT_EXEC_POLL).await;
        };
        if pid > 0 {
            // same ptrace access check `crun exec` hits when it opens the init's namespaces
            let ns = format!("/proc/{pid}/ns/mnt");
            wait_init_exec(
                || std::fs::read_link(&ns).map(drop),
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                INIT_EXEC_POLL,
            )
            .await
            .map_err(|e| {
                RtError::Other(format!(
                    "crun start: init not exec-ready after {}s ({ns}: {e})",
                    INIT_EXEC_WAIT.as_secs()
                ))
            })?;
        }
        Ok(())
    }

    async fn state_json(&self, id: &str) -> RtResult<Option<Value>> {
        let out = self.run_crun(&["state", id], self.cfg.cmd_timeout).await?;
        if !out.status.success() {
            return Ok(None);
        }
        let v: Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| RtError::Other(format!("parse crun state: {e}")))?;
        Ok(Some(v))
    }

    /// Network of a sandbox on a user+network namespace pair that `crun create` then joins:
    /// `pasta` for `Direct` (see [`Self::spawn_network`]; it cannot attach to the sandbox itself,
    /// whose init is non-dumpable until `crun start`), listeners inside it for `ProxyAllowlist`.
    async fn start_network_holder(
        &self,
        id: &str,
        egress_allow: &[String],
        ports: &[ctcommon::PortMap],
        bundle: &Path,
        egress_mode: net::CrunEgressMode,
        sandbox_ip: Option<std::net::Ipv4Addr>,
        id_map: Option<&uidmap::IdMapPlan>,
    ) -> RtResult<Option<net::NetGuard>> {
        match egress_mode {
            net::CrunEgressMode::None => Ok(None),
            net::CrunEgressMode::Direct => {
                let Some(ref pasta_bin) = self.cfg.pasta_bin else {
                    return Err(RtError::Unavailable(
                        "crun-direct: pasta binary not found for requested egress mode".into(),
                    ));
                };
                let pid_file = bundle.join("pasta.pid");
                net::check_ports_free(ports)?;
                let mut args = net::build_pasta_args_direct_holder(&pid_file);
                net::publish_ports(&mut args, ports);
                let pasta = self
                    .spawn_network(id, bundle, pasta_bin, &args, pid_file, id_map)
                    .await?;
                Ok(Some(net::NetGuard::new(
                    id.to_string(),
                    Some(pasta),
                    Vec::new(),
                    None,
                    None,
                    None,
                )))
            }
            net::CrunEgressMode::ProxyAllowlist => {
                let ip = sandbox_ip.ok_or_else(|| {
                    RtError::Other("crun-direct: missing loopback IP for ProxyAllowlist".into())
                })?;
                let plan = id_map.cloned().unwrap_or_else(uidmap::detect_id_map_plan);
                let name = format!("{id}-netns");
                let dir = bundle.join("netholder");
                let ns = userns::holder_fds(self, &dir, &name, &plan, true).await?;
                self.allowlist_guard(id, egress_allow, ip, ns).await.map(Some)
            }
        }
    }

    /// Serve proxy (and pkgcache) from inside `ns` and register `id` in the egress table.
    async fn allowlist_guard(
        &self,
        id: &str,
        egress_allow: &[String],
        ip: std::net::Ipv4Addr,
        ns: userns::NsFds,
    ) -> RtResult<net::NetGuard> {
        let mut ports = vec![self.cfg.proxy_port];
        if self.cfg.pkgcache_ready.load(Ordering::Acquire) {
            ports.extend(self.cfg.pkgcache_port);
        }
        let listeners = self
            .bind_in_netns(&ns, &ports)
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: listen in sandbox netns: {e}")))?;
        let net_ns = ns
            .net
            .ok_or_else(|| RtError::Other("crun-direct: netns holder: no net fd".into()))?;
        // registered before the first accept
        if let Some(ref table) = self.cfg.egress_table {
            table.set(id, EgressPolicy::ProxyAllowlist, egress_allow);
            table.bind(id, IpAddr::V4(ip));
        }
        // from here on, dropping the guard forgets the table entry; the address stays the
        // caller's until everything is up, so that it is released exactly once
        let mut guard = net::NetGuard::new(
            id.to_string(),
            None,
            Vec::new(),
            Some(ip),
            None,
            self.cfg.egress_table.clone(),
        );
        for (listener, port) in listeners.into_iter().zip(ports) {
            guard.add_forwarder(net::LoopbackForwarder::from_listener(listener, ip, port)?);
        }
        guard.pin_namespaces(ns.user.into(), net_ns.into());
        guard.own_ip(self.loopback_pool.clone());
        Ok(guard)
    }

    /// The listeners of an earlier daemon died with it: bind them again for the allowlist
    /// sandboxes that are still up. A failure leaves that sandbox without network.
    pub async fn rebind_allowlist(&self) {
        let up = match self.list().await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("crun-direct: proxy listeners not restored: {e}");
                return;
            }
        };
        for sb in up {
            if !matches!(sb.state.as_str(), "running" | "paused" | "created") {
                continue;
            }
            if self.rebind_one(&sb.id).await.is_ok() {
                continue;
            }
            tokio::time::sleep(REBIND_BACKOFF).await;
            if let Err(e) = self.rebind_one(&sb.id).await {
                tracing::warn!("crun-direct: {}: proxy listeners not restored: {e}", sb.id);
            }
        }
    }

    async fn rebind_one(&self, id: &str) -> RtResult<()> {
        // a restart or remove in flight must not have its guard replaced under it
        let _lifecycle = self.lock_id(id).await;
        let meta = read_meta(&self.bundle_dir(id));
        let attached = |g: &ActiveSandboxGuards| g.net_guard.is_some();
        // only an allowlist sandbox has listeners to bind
        if meta_egress(&meta)? != EgressPolicy::ProxyAllowlist
            || self.cfg.egress_override.is_some_and(|m| m != net::CrunEgressMode::ProxyAllowlist)
            || self.active_guards.lock().unwrap().get(id).is_some_and(attached)
        {
            return Ok(());
        }
        let Some(pid) = self.init_pid(id).await? else {
            return Ok(()); // stopped or removed since it was listed
        };
        // the pid may be reused at any time: hold it, ask `crun` (which checks the start time)
        // again, and require it to be alive after its namespaces are open
        let pidfd = pidfd_open(pid)
            .map_err(|e| RtError::Other(format!("crun-direct: pidfd_open {pid}: {e}")))?;
        if self.init_pid(id).await? != Some(pid) {
            return Err(RtError::Other("init changed while rebinding".into()));
        }
        let user = self.open_ns(pid, "user")?;
        let net_ns = self.open_ns(pid, "net")?;
        if pidfd_exited(&pidfd) {
            return Err(RtError::Other("init exited while rebinding".into()));
        }
        // bundles of an older ctnode record no identity: the checks above are all they get
        for (key, ns) in [(USERNS_ID, &user), (NETNS_ID, &net_ns)] {
            let wrong = meta.get(key).is_some_and(|want| {
                ns.metadata().map(|m| json!([m.dev(), m.ino()])).ok().as_ref() != Some(want)
            });
            if wrong {
                return Err(RtError::Other(format!(
                    "init is not in the namespaces of this sandbox ({key} differs)"
                )));
            }
        }
        let ns = userns::NsFds {
            user: user.into(),
            net: Some(net_ns.into()),
        };
        let ip = self.loopback_pool.alloc()?;
        let allow = meta_strings(&meta, "egress_allow");
        let guard = self
            .allowlist_guard(id, &allow, ip, ns)
            .await
            .inspect_err(|_| self.loopback_pool.release(ip))?;
        self.active_guards
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_insert(ActiveSandboxGuards {
                rootfs: None,
                net_guard: None,
            })
            .net_guard = Some(guard);
        Ok(())
    }

    /// Pid of the sandbox's init; `None` once it has stopped.
    async fn init_pid(&self, id: &str) -> RtResult<Option<u64>> {
        let Some(st) = self.state_json(id).await? else {
            return Ok(None);
        };
        if st.get("status").and_then(Value::as_str) == Some("stopped") {
            return Ok(None);
        }
        Ok(st.get("pid").and_then(Value::as_u64).filter(|&pid| pid > 0))
    }

    /// Serialises the operations that replace a sandbox's network guard.
    async fn lock_id(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.id_locks.lock().unwrap();
            locks.retain(|_, l| Arc::strong_count(l) > 1);
            locks.entry(id.to_string()).or_default().clone()
        };
        lock.lock_owned().await
    }

    /// Open a namespace of `pid`, refusing the daemon's own.
    fn open_ns(&self, pid: u64, kind: &str) -> RtResult<std::fs::File> {
        let path = format!("/proc/{pid}/ns/{kind}");
        let ns = std::fs::File::open(&path)
            .map_err(|e| RtError::Other(format!("crun-direct: open {path}: {e}")))?;
        if is_same_file(&ns, &self.cfg.own_ns_dir.join(kind)).unwrap_or(true) {
            return Err(RtError::Other(format!(
                "crun-direct: netns holder did not get its own {kind} namespace"
            )));
        }
        Ok(ns)
    }

    /// Rootless: the user namespace must come from `crun` (only it maps the sub-uid range and may
    /// mount in it): a transient holder container creates it, `pasta` attaches, the descriptors are
    /// pinned and the holder is deleted. Without a plan (rootful) `pasta` creates them itself.
    async fn spawn_network(
        &self,
        id: &str,
        bundle: &Path,
        pasta_bin: &Path,
        holder_args: &[String],
        pid_file: PathBuf,
        id_map: Option<&uidmap::IdMapPlan>,
    ) -> RtResult<net::PastaHandle> {
        let ready = net::DEFAULT_PASTA_READY_TIMEOUT;
        let Some(plan) = id_map else {
            return net::PastaHandle::spawn_holder(pasta_bin, holder_args, pid_file, ready).await;
        };
        let dir = bundle.join("netholder");
        // its own crun root: the holder must never show up as a sandbox
        let root = self.cfg.state_root.join("netns-root");
        let name = format!("{id}-netns");
        let attached = async {
            let (pid, user_ns, net_ns) = self.open_holder(&dir, &root, &name, plan, true).await?;
            let net_ns = net_ns
                .ok_or_else(|| RtError::Other("crun-direct: netns holder: no net fd".into()))?;
            let user_path = PathBuf::from(format!("/proc/{pid}/ns/user"));
            let net_path = PathBuf::from(format!("/proc/{pid}/ns/net"));
            let args = net::build_pasta_args_attach(holder_args, &user_path, &net_path)?;
            let mut pasta = net::PastaHandle::spawn(pasta_bin, &args, pid_file, ready).await?;
            pasta.pin_namespaces(user_ns, net_ns);
            Ok(pasta)
        }
        .await;
        self.delete_ns_holder(&root, &name).await;
        let _ = std::fs::remove_dir_all(&dir);
        attached
    }

    /// Start a holder and open its user (and, with `with_net`, network) namespace; checks that
    /// neither is the daemon's own. The caller deletes the holder.
    async fn open_holder(
        &self,
        dir: &Path,
        root: &Path,
        name: &str,
        plan: &uidmap::IdMapPlan,
        with_net: bool,
    ) -> RtResult<(u64, std::fs::File, Option<std::fs::File>)> {
        let pid = self.start_ns_holder(dir, root, name, plan).await?;
        let user_path = PathBuf::from(format!("/proc/{pid}/ns/user"));
        wait_init_exec(
            || std::fs::File::open(&user_path).map(drop),
            INIT_EXEC_WAIT,
            INIT_EXEC_POLL,
        )
        .await
        .map_err(|e| RtError::Other(format!("crun-direct: netns holder not ready: {e}")))?;
        // a holder that died early can leave its pid to an unrelated process
        let user_ns = self.open_ns(pid, "user")?;
        let net_ns = if with_net { Some(self.open_ns(pid, "net")?) } else { None };
        Ok((pid, user_ns, net_ns))
    }

    /// `crun create` + `start` a `sleep` container owning fresh user+network namespaces; its pid.
    async fn start_ns_holder(
        &self,
        dir: &Path,
        root: &Path,
        name: &str,
        plan: &uidmap::IdMapPlan,
    ) -> RtResult<u64> {
        let fail = |what: &str, e: String| {
            RtError::Other(format!("crun-direct: netns holder {what}: {e}"))
        };
        std::fs::create_dir_all(dir.join("rootfs/dev"))
            .and_then(|()| std::fs::create_dir_all(root))
            .map_err(|e| fail("dirs", e.to_string()))?;
        // host binaries, read-only: the image may not ship a `sleep`
        let mounts: Vec<Value> = ["/usr", "/bin", "/lib", "/lib64"]
            .iter()
            .filter(|d| Path::new(d).exists())
            .map(|d| {
                json!({ "destination": d, "type": "bind", "source": d, "options": ["rbind", "ro"] })
            })
            .collect();
        let spec = json!({
            "ociVersion": "1.0.0",
            "root": { "path": "rootfs" },
            "process": {
                "terminal": false,
                "user": { "uid": 0, "gid": 0 },
                "args": ["/bin/sleep", "60"],
                "cwd": "/",
                "noNewPrivileges": true,
            },
            "mounts": mounts,
            "linux": {
                "namespaces": [
                    { "type": "user" }, { "type": "network" }, { "type": "mount" }, { "type": "pid" },
                ],
                "uidMappings": plan.oci_uid_mappings_json(),
                "gidMappings": plan.oci_gid_mappings_json(),
            },
        });
        std::fs::write(dir.join("config.json"), spec.to_string())
            .map_err(|e| fail("config", e.to_string()))?;
        // a leftover from a killed daemon would make `create` fail
        self.delete_ns_holder(root, name).await;
        // a file, not a pipe: the container init inherits these descriptors
        let log_path = dir.join("crun.log");
        let log = std::fs::File::create(&log_path).map_err(|e| fail("log", e.to_string()))?;
        let mut create = Command::new(&self.cfg.crun_bin);
        create
            .kill_on_drop(true)
            .arg("--root")
            .arg(root)
            .args(["create", "--bundle"])
            .arg(dir)
            .arg(name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log);
        let status = tokio::time::timeout(self.cfg.cmd_timeout, create.status())
            .await
            .map_err(|_| fail("create", "timed out".into()))?
            .map_err(|e| fail("create", e.to_string()))?;
        if !status.success() {
            let msg = std::fs::read_to_string(&log_path).unwrap_or_default();
            return Err(fail("create", msg.trim().to_string()));
        }
        let start = self.crun_at(root, &["start", name]).await?;
        if !start.status.success() {
            return Err(fail("start", String::from_utf8_lossy(&start.stderr).trim().to_string()));
        }
        let state = self.crun_at(root, &["state", name]).await?;
        serde_json::from_slice::<Value>(&state.stdout)
            .ok()
            .and_then(|v| v.get("pid").and_then(Value::as_u64))
            .filter(|&pid| pid > 0)
            .ok_or_else(|| fail("state", "no pid".into()))
    }

    async fn crun_at(&self, root: &Path, args: &[&str]) -> RtResult<std::process::Output> {
        let mut cmd = Command::new(&self.cfg.crun_bin);
        cmd.kill_on_drop(true)
            .arg("--root")
            .arg(root)
            .args(args)
            .stdin(Stdio::null());
        tokio::time::timeout(self.cfg.cmd_timeout, cmd.output())
            .await
            .map_err(|_| RtError::Other("crun timed out".into()))?
            .map_err(|e| RtError::Unavailable(format!("spawn crun: {e}")))
    }

    async fn delete_ns_holder(&self, root: &Path, name: &str) {
        let _ = self.crun_at(root, &["delete", "--force", name]).await;
    }

    /// Freeze an idle sandbox via `crun pause` (cgroup.freeze).
    pub async fn freeze_sandbox(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        let out = self.run_crun(&["pause", id], self.cfg.cmd_timeout).await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun pause failed: {msg}")));
        }
        Ok(())
    }

    /// Disk limit per sandbox visible to this handle: `(ceiling bytes, egress is the allowlist proxy)`.
    pub(crate) fn disk_limits(&self) -> HashMap<String, (u64, bool)> {
        let Ok(rd) = std::fs::read_dir(self.cfg.state_root.join("bundles")) else {
            return HashMap::new();
        };
        rd.flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|id| self.check(id).is_ok())
            .map(|id| {
                let meta = read_meta(&self.bundle_dir(&id));
                let proxy = !matches!(meta_egress(&meta), Ok(EgressPolicy::Direct));
                let limit = (disk_ceiling(&meta, "disk_bytes"), proxy);
                (id, limit)
            })
            .collect()
    }

    /// Rotates the `console.log` of every sandbox in `limits`: the log counts against `disk_bytes`, so it
    /// is held to min(64 MiB, a quarter of it) per copy and a chatty sandbox is not stopped for it.
    pub(crate) async fn rotate_logs(&self, limits: &HashMap<String, (u64, bool)>) {
        let logs: Vec<(String, PathBuf, u64)> = limits
            .iter()
            .filter(|(id, _)| self.check(id).is_ok())
            .map(|(id, &(disk, _))| {
                let log = self.bundle_dir(id).join("console.log");
                (id.clone(), log, (disk / 4).min(MAX_LOG_BYTES))
            })
            .collect();
        let meter = self.disk_meter.clone();
        let _ = tokio::task::spawn_blocking(move || {
            for (id, log, cap) in logs {
                // a rotation shrinks what counts without the sandbox running: measure again
                if std::fs::metadata(&log).is_ok_and(|m| m.len() > cap) {
                    meter.bump(&id, 0);
                }
                if let Err(e) = ops::rotate_log(&log, cap) {
                    tracing::warn!("rotate {}: {e}", log.display());
                }
            }
        })
        .await;
    }

    /// Thaw a frozen sandbox via `crun resume`.
    pub async fn thaw_sandbox(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        let out = self.run_crun(&["resume", id], self.cfg.cmd_timeout).await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun resume failed: {msg}")));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl SandboxDriver for CrunDirectDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::CrunDirect
    }

    fn name(&self) -> &'static str {
        "crun"
    }

    fn supports_fast_lane(&self) -> bool {
        true
    }

    fn crun_handle(&self) -> Option<Arc<CrunDirectDriver>> {
        Some(Arc::new(self.clone()))
    }
}

#[async_trait::async_trait]
impl Runtime for CrunDirectDriver {
    fn isolated_ready(&self) -> bool {
        false
    }

    fn supports(&self, feature: &str) -> bool {
        matches!(feature, "xfer1" | "egress_none" | "ports")
    }

    async fn pause(&self, id: &str) -> RtResult<()> {
        self.freeze_sandbox(id).await
    }

    async fn unpause(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        self.thaw_sandbox(id).await
    }

    async fn update(&self, id: &str, patch: ResourceUpdate) -> RtResult<()> {
        self.check(id)?;
        let _lifecycle = self.lock_id(id).await; // one read-modify-write of meta.json at a time
        if !self.bundle_dir(id).is_dir() {
            return Err(RtError::NotFound);
        }
        patch.validate().map_err(RtError::Rejected)?;
        if patch.is_empty() {
            return Ok(());
        }
        let mut resources = serde_json::Map::new();
        if let Some(mem) = patch.memory_bytes {
            resources.insert("memory".into(), json!({ "limit": mem }));
        }
        let mut cpu = serde_json::Map::new();
        if let Some(cpus) = patch.cpus {
            let period: u64 = 100_000;
            let quota = (cpus * period as f64).round().max(1.0) as i64;
            cpu.insert("quota".into(), json!(quota));
            cpu.insert("period".into(), json!(period));
        }
        if let Some(ref cs) = patch.cpuset_cpus {
            cpu.insert("cpus".into(), json!(cs));
        }
        let mut unified = serde_json::Map::new();
        if let Some(w) = patch.cpu_weight {
            let shares = 2u64 + ((w as u64 - 1) * 262_142) / 9_999;
            cpu.insert("shares".into(), json!(shares));
            unified.insert("cpu.weight".into(), json!(w.to_string()));
        }
        if !cpu.is_empty() {
            resources.insert("cpu".into(), Value::Object(cpu));
        }
        if let Some(io_w) = patch.io_weight {
            resources.insert("blockIO".into(), json!({ "weight": io_w }));
            unified.insert("io.weight".into(), json!(format!("default {io_w}")));
        }
        if !unified.is_empty() {
            resources.insert("unified".into(), Value::Object(unified));
        }
        let payload = serde_json::to_vec(&Value::Object(resources))
            .map_err(|e| RtError::Other(format!("serialize crun update resources: {e}")))?;
        // recorded first: a failed update only over-charges
        raise_meta_limits(&self.bundle_dir(id), &patch)?;
        let out = self
            .run_crun_with_stdin(&["update", "--resources", "-", id], &payload, self.cfg.cmd_timeout)
            .await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun update failed: {msg}")));
        }
        Ok(())
    }

    async fn create(&self, spec: &SandboxSpec) -> RtResult<String> {
        validate_name(&spec.key)?;
        if !crate::standalone::is_local_key(&spec.key) {
            return Err(RtError::Rejected("sandbox key must start with l-".into()));
        }
        ctcommon::validate_ports_with_policy(&spec.ports, &self.cfg.port_policy)
            .map_err(RtError::Rejected)?;
        ctcommon::validate_egress_allow(&spec.egress_allow).map_err(RtError::Rejected)?;
        let (pasta, wide) = (self.cfg.pasta_bin.as_deref(), self.cfg.egress_override);
        let egress_mode = net::resolve_egress_mode(spec.egress, pasta, wide)?;
        if !spec.ports.is_empty() && egress_mode != net::CrunEgressMode::Direct {
            return Err(RtError::Rejected(
                "crun-direct: ports need direct egress (allowlist/none not supported yet)".into(),
            ));
        }
        // shortcut: a rootful daemon is refused instead of mapping the sandbox to a sub-uid range.
        if !self.cfg.rootless {
            return Err(RtError::Rejected(
                "crun-direct: refused as root (no user namespace for the sandbox); run ctnode as a normal user".into(),
            ));
        }
        // before anything is written (image pull, bundle, rootfs)
        let Some((total, avail)) = (self.cfg.host_disk)(&self.cfg.state_root) else {
            return Err(RtError::Rejected(
                "crun-direct: host disk low (free space unreadable)".into(),
            ));
        };
        if !disk_reserve_ok(total, avail) {
            return Err(RtError::Rejected(format!(
                "crun-direct: host disk low ({} MiB free, reserve {} MiB)",
                avail >> 20,
                disk_reserve(total) >> 20
            )));
        }
        let (layers, lowerdirs) = self.resolve_lowerdirs(&spec.image).await?;

        let id = spec.key.clone();
        let bundles_parent = self.cfg.state_root.join("bundles");
        std::fs::create_dir_all(&bundles_parent)
            .map_err(|e| RtError::Other(format!("create bundles dir: {e}")))?;
        let bundle = self.bundle_dir(&id);
        match std::fs::create_dir(&bundle) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(RtError::Rejected(format!(
                    "crun-direct: sandbox already exists: {id}"
                )));
            }
            Err(e) => return Err(RtError::Other(format!("create bundle dir: {e}"))),
        }
        if !self.seccomp_ok.load(Ordering::Relaxed) {
            if let Err(e) = require_seccomp(&self.cfg).await {
                let _ = std::fs::remove_dir(&bundle);
                return Err(e);
            }
            self.seccomp_ok.store(true, Ordering::Relaxed);
        }
        let workdir = bundle.join("work");
        if let Err(e) = std::fs::create_dir(&workdir) {
            let _ = self.remove_tree(&bundle).await;
            return Err(RtError::Other(format!("create bundle workdir: {e}")));
        }

        let upper_mode = match self.cfg.upper_mode {
            storage::UpperMode::RamEphemeral { max_bytes } => storage::UpperMode::RamEphemeral {
                max_bytes: ram_upper_cap(max_bytes, spec.disk_bytes, spec.memory_bytes),
            },
            disk => disk,
        };
        let planned = storage::OverlayPlan::new(&bundle, &lowerdirs, upper_mode).and_then(|plan| {
            Ok((plan, storage::LayerUseLock::acquire_shared(&lowerdirs)?))
        });
        let (overlay, layer_lock) = match planned {
            Ok(v) => v,
            Err(e) => {
                let _ = self.remove_tree(&bundle).await;
                return Err(RtError::Other(format!("crun-direct: mount rootfs: {e}")));
            }
        };
        let rootfs = bundle.join("rootfs");

        let sandbox_ip = if egress_mode == net::CrunEgressMode::ProxyAllowlist {
            match self.loopback_pool.alloc() {
                Ok(ip) => Some(ip),
                Err(e) => {
                    rollback_create(self, None, bundle).await;
                    return Err(e);
                }
            }
        } else {
            None
        };
        let mut net_guard = self.early_guard(&id, sandbox_ip);

        let isolated = spec.egress == EgressPolicy::None;
        let etc_hosts_path = if egress_mode != net::CrunEgressMode::None || isolated {
            let etc_dir = bundle.join("etc");
            if let Err(e) = std::fs::create_dir_all(&etc_dir) {
                rollback_create(self, net_guard, bundle).await;
                return Err(RtError::Other(format!("create bundle etc dir: {e}")));
            }
            let hosts_path = etc_dir.join("hosts");
            let hostname = sanitize_hostname(&spec.key);
            let extra = match egress_mode {
                net::CrunEgressMode::ProxyAllowlist => format!("127.0.0.1 ctcache\n127.0.1.1 {hostname}\n"),
                net::CrunEgressMode::Direct => format!("127.0.1.1 {hostname}\n"),
                net::CrunEgressMode::None => String::new(),
            };
            let hosts_content = format!("127.0.0.1 localhost\n::1 localhost\n{extra}");
            if let Err(e) = std::fs::write(&hosts_path, hosts_content) {
                rollback_create(self, net_guard, bundle).await;
                return Err(RtError::Other(format!("write bundle etc/hosts: {e}")));
            }
            if egress_mode == net::CrunEgressMode::Direct {
                // same resolvers the podman/gVisor drivers give Direct sandboxes
                for (name, _, content) in crate::spec::etc_files(&spec.key, &[], EgressPolicy::Direct) {
                    if name != "resolv.conf" {
                        continue;
                    }
                    if let Err(e) = std::fs::write(etc_dir.join(name), content) {
                        rollback_create(self, net_guard, bundle).await;
                        return Err(RtError::Other(format!("write bundle etc/resolv.conf: {e}")));
                    }
                }
            }
            Some(hosts_path)
        } else {
            None
        };

        let pkg_cache = if egress_mode == net::CrunEgressMode::ProxyAllowlist
            && self.cfg.pkgcache_ready.load(Ordering::Acquire)
        {
            match (self.cfg.pkgcache_port, self.cfg.pkgcache_cfg_dir.as_ref()) {
                (Some(port), Some(cfg_dir)) if cfg_dir.is_dir() => Some(PkgCacheMountCfg {
                    port,
                    routes: self.cfg.pkgcache_routes.clone(),
                    cfg_dir: cfg_dir.clone(),
                }),
                _ => None,
            }
        } else {
            None
        };
        let id_map = self.cfg.rootless.then(uidmap::detect_id_map_plan);
        if egress_mode != net::CrunEgressMode::None {
            match self
                .start_network_holder(
                    &id,
                    &spec.egress_allow,
                    &spec.ports,
                    &bundle,
                    egress_mode,
                    sandbox_ip,
                    id_map.as_ref(),
                )
                .await
            {
                Ok(attached) => {
                    if let Some(mut early) = net_guard.take() {
                        early.disarm();
                    }
                    net_guard = attached;
                }
                Err(e) => {
                    rollback_create(self, net_guard, bundle).await;
                    return Err(e);
                }
            }
        }

        let (netns_path, userns_path) = match net_guard.as_ref().and_then(net::NetGuard::ns_paths) {
            Some((n, u)) => (Some(n), Some(u)),
            None => (None, None),
        };
        let net_spec = CrunDirectNetSpec {
            egress_mode,
            proxy_port: self.cfg.proxy_port,
            pkg_cache,
            etc_hosts_path,
            netns_path,
            userns_path,
        };

        let staged_secrets = if !spec.secrets.is_empty() {
            let store_dir = self.secrets_store_dir();
            match crate::secrets::stage_for_sandbox(&store_dir, &bundle, &spec.secrets) {
                Ok(staged) => {
                    if self.cfg.rootless {
                        let euid = unsafe { libc::geteuid() };
                        let egid = unsafe { libc::getegid() };
                        if let Err(e) = crate::secrets::shift_sandbox_dir(&bundle, euid, egid) {
                            rollback_create(self, net_guard, bundle).await;
                            return Err(RtError::Other(format!(
                                "crun-direct: shift secrets dir: {e}"
                            )));
                        }
                    }
                    staged
                }
                Err(e) => {
                    rollback_create(self, net_guard, bundle).await;
                    return Err(RtError::Rejected(format!("crun-direct: stage secrets: {e:?}")));
                }
            }
        } else {
            Vec::new()
        };

        let oci = match build_oci_spec(
            spec,
            &rootfs,
            &workdir,
            self.cfg.rootless,
            Some(&net_spec),
            &staged_secrets,
        ) {
            Ok(v) => v,
            Err(e) => {
                rollback_create(self, net_guard, bundle).await;
                return Err(e);
            }
        };
        if let Err(e) = write_config(&bundle, &oci) {
            rollback_create(self, net_guard, bundle).await;
            return Err(e);
        }

        let mut meta = bundle_meta(spec);
        add_rootfs_meta(&mut meta, &layers, upper_mode);
        record_ns_ids(&mut meta, net_guard.as_ref());
        if let Err(e) = write_meta(&bundle, &meta) {
            rollback_create(self, net_guard, bundle).await;
            return Err(e);
        }

        let ns = match self.sandbox_ns(&id, &bundle, net_guard.as_ref()).await {
            Ok(ns) => ns,
            Err(e) => {
                rollback_create(self, net_guard, bundle).await;
                return Err(e);
            }
        };
        let up = async {
            let status = self
                .run_crun_create(&bundle, &id, Some((ns, overlay)))
                .await?;
            if !status.success() {
                let msg = ops::tail_log_bytes(&bundle.join("console.log"), Some(20))
                    .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                    .unwrap_or_default();
                return Err(RtError::Other(format!("crun create failed: {msg}")));
            }
            self.start_created(&id).await
        }
        .await;
        if let Err(e) = up {
            let _ = self
                .run_crun(&["delete", "--force", &id], self.cfg.cmd_timeout)
                .await;
            rollback_create(self, net_guard, bundle).await;
            return Err(e);
        }

        net_guard.iter_mut().for_each(net::NetGuard::keep_running);
        self.active_guards.lock().unwrap().insert(
            id.clone(),
            ActiveSandboxGuards {
                rootfs: Some(layer_lock),
                net_guard,
            },
        );
        Ok(id)
    }

    async fn start(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        // `crun start` only works on a freshly created container: a stopped one (or one whose crun
        // state is gone after a reboot) is created again, rootfs mount included.
        if self.bundle_dir(id).is_dir() {
            let state = self.state_json(id).await?;
            let status = state.as_ref().map(|st| st.get("status").and_then(Value::as_str));
            if matches!(status, None | Some(Some("stopped"))) {
                return self.restart(id).await;
            }
        }
        self.start_created(id).await
    }

    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        self.check(id)?;
        let _lifecycle = self.lock_id(id).await;
        self.stop_locked(id, timeout_secs).await
    }

    async fn restart(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        let _lifecycle = self.lock_id(id).await;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let meta = read_meta(&bundle);
        // checked before the stop: a sandbox that cannot come back is left running
        let egress_policy = meta_egress(&meta)?;
        let ports = meta_ports(&meta, &self.cfg.port_policy)?;
        // no layout field = layout 1, mounted on the host by an older ctnode
        let legacy = self.cfg.rootless && meta.get("rootfs_layout").is_none();
        let mut legacy_layers = Vec::new();
        let rootfs = if legacy {
            let (layers, lowerdirs) = self
                .legacy_layers(&bundle, &meta)
                .await
                .map_err(migrate_failed)?;
            legacy_layers = layers;
            Some((lowerdirs, storage::UpperMode::Disk))
        } else if self.cfg.rootless {
            let (layers, upper_mode) = rootfs_meta(&meta)?;
            let lowerdirs = self.restart_lowerdirs(&meta, &layers)?;
            Some((lowerdirs, upper_mode))
        } else {
            None
        };
        self.stop_locked(id, 5).await?;
        let _ = self
            .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
            .await;
        if legacy {
            self.migrate_bundle(&bundle, meta.clone(), &legacy_layers)
                .await
                .map_err(migrate_failed)?;
        }

        let egress_allow = meta_strings(&meta, "egress_allow");
        let egress_mode = net::resolve_egress_mode(
            egress_policy,
            self.cfg.pasta_bin.as_deref(),
            self.cfg.egress_override,
        )?;

        let sandbox_ip = if egress_mode == net::CrunEgressMode::ProxyAllowlist {
            Some(self.loopback_pool.alloc()?)
        } else {
            None
        };
        let mut net_guard = self.early_guard(id, sandbox_ip);

        let secret_names = meta_strings(&meta, "secrets");
        if !secret_names.is_empty() {
            let store_dir = self.secrets_store_dir();
            crate::secrets::ensure_staged_for_sandbox(&store_dir, &bundle, &secret_names)
                .map_err(|e| RtError::Rejected(format!("crun-direct: ensure secrets: {e:?}")))?;
        }

        let created = async {
            if egress_mode != net::CrunEgressMode::None {
                let id_map = self.cfg.rootless.then(uidmap::detect_id_map_plan);
                let attached = self
                    .start_network_holder(
                        id,
                        &egress_allow,
                        &ports,
                        &bundle,
                        egress_mode,
                        sandbox_ip,
                        id_map.as_ref(),
                    )
                    .await?;
                if let Some(mut early) = net_guard.take() {
                    early.disarm();
                }
                net_guard = attached;
            }
            let netns = net_guard
                .as_ref()
                .and_then(net::NetGuard::ns_paths)
                .map(|(net, _)| net);
            let mut now = meta_to_rewrite(&bundle)?; // the migration may have rewritten it
            record_ns_ids(&mut now, net_guard.as_ref());
            rewrite_namespaces(&bundle, netns.as_deref(), self.cfg.rootless)?;
            write_meta(&bundle, &now)?;

            // only rootful has none; `crun` without the overlay would start on an empty rootfs
            let Some((lowerdirs, upper_mode)) = rootfs else {
                return Err(RtError::Rejected(
                    "crun-direct: restart refused as root (no user namespace for the sandbox); run ctnode as a normal user".into(),
                ));
            };
            let failed = |e| RtError::Other(format!("crun-direct: mount rootfs: {e}"));
            let overlay =
                storage::OverlayPlan::new(&bundle, &lowerdirs, upper_mode).map_err(failed)?;
            let layer_lock = storage::LayerUseLock::acquire_shared(&lowerdirs).map_err(failed)?;
            let ns = self.sandbox_ns(id, &bundle, net_guard.as_ref()).await?;
            let status = self
                .run_crun_create(&bundle, id, Some((ns, overlay)))
                .await?;
            if !status.success() {
                let msg = ops::tail_log_bytes(&bundle.join("console.log"), Some(20))
                    .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                    .unwrap_or_default();
                return Err(RtError::Other(format!("crun recreate failed: {msg}")));
            }
            if let Err(e) = self.start_created(id).await {
                let _ = self
                    .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
                    .await;
                return Err(e);
            }
            Ok::<_, RtError>(layer_lock)
        }
        .await;
        let layer_lock = match created {
            Ok(lock) => Some(lock),
            Err(e) => {
                if let Some(mut ng) = net_guard {
                    ng.shutdown().await;
                }
                return Err(e);
            }
        };

        net_guard.iter_mut().for_each(net::NetGuard::keep_running);
        self.active_guards.lock().unwrap().insert(
            id.to_string(),
            ActiveSandboxGuards {
                rootfs: layer_lock,
                net_guard,
            },
        );
        self.disk_meter.expire(id);
        Ok(())
    }

    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()> {
        self.check(id)?;
        let _lifecycle = self.lock_id(id).await;
        let _ = self
            .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
            .await;
        // a later sandbox with this key must not inherit the cached size
        self.disk_meter.forget(id);
        let bundle = self.bundle_dir(id);
        // Always zero and remove staged secrets before unmount so unmount failures cannot leave secrets behind.
        crate::secrets::clean_sandbox_dir(&bundle);
        let guard = self.active_guards.lock().unwrap().remove(id);
        // the layer lock is released with `_rootfs`, after the bundle is gone
        let (_rootfs, net_guard) = match guard {
            Some(g) => (g.rootfs, g.net_guard),
            None => (None, None),
        };
        if let Some(mut ng) = net_guard {
            ng.shutdown().await;
        } else if let Some(ref table) = self.cfg.egress_table {
            table.forget(id);
        }
        net::kill_recorded(&bundle, self.cfg.pasta_bin.as_deref()).await;
        net::remove_own_pasta_cgroup(); // refused while another sandbox's pasta is in it
        // only bundles of an older ctnode have mounts on the host
        let bundle_for_unmount = bundle.clone();
        tokio::task::spawn_blocking(move || storage::unmount_and_cleanup(&bundle_for_unmount))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: unmount task for {id}: {e}")))?
            .map_err(|e| RtError::Other(format!("crun-direct: unmount rootfs for {id}: {e}")))?;
        if bundle.exists() {
            crate::secrets::clean_sandbox_dir(&bundle);
            if purge_work {
                self.remove_tree(&bundle)
                    .await
                    .map_err(|e| RtError::Other(format!("remove bundle: {e}")))?;
            } else {
                for file in ["config.json", "meta.json", "console.log", "console.log.1", "pasta.log"] {
                    let p = bundle.join(file);
                    if p.exists() {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
        }
        Ok(())
    }

    async fn find(&self, key: &str) -> RtResult<Option<String>> {
        if self.check(key).is_err() {
            return Ok(None);
        }
        if self.bundle_dir(key).is_dir() {
            return Ok(Some(key.to_string()));
        }
        Ok(None)
    }

    async fn list(&self) -> RtResult<Vec<SandboxState>> {
        let bundles = self.cfg.state_root.join("bundles");
        let entries = match std::fs::read_dir(&bundles) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(RtError::Other(format!("read bundles dir: {e}"))),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            if self.check(&name).is_err() {
                continue;
            }
            let state = match self.state_json(&name).await {
                Ok(Some(v)) => v
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                _ => "stopped".to_string(),
            };
            out.push(SandboxState {
                ports: meta_ports(&read_meta(&self.bundle_dir(&name)), &self.cfg.port_policy)
                    .unwrap_or_default(),
                key: name.clone(),
                id: name,
                state,
            });
        }
        Ok(out)
    }

    async fn inspect(&self, id: &str) -> RtResult<SandboxInfo> {
        self.check(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let state = match self.state_json(id).await? {
            Some(v) => v
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            None => "stopped".to_string(),
        };
        let meta = read_meta(&bundle);
        let image = meta
            .get("image")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        Ok(SandboxInfo {
            key: id.to_string(),
            image,
            state,
            started_at: None,
            limits: meta,
        })
    }

    async fn logs(&self, id: &str, tail: u32) -> RtResult<Vec<u8>> {
        self.check(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let log_path = bundle.join("console.log");
        let tail_opt = if tail == 0 {
            None
        } else {
            Some(tail as usize)
        };
        tokio::task::spawn_blocking(move || match ops::tail_rotated_log(&log_path, tail_opt) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(RtError::Other(format!("crun-direct: read console.log: {e}"))),
        })
        .await
        .map_err(|e| RtError::Other(format!("crun-direct: logs task: {e}")))?
    }

    async fn stats(&self, id: &str) -> RtResult<Value> {
        self.check(id)?;
        if !self.bundle_dir(id).is_dir() {
            return Err(RtError::NotFound);
        }
        let pid = match self.state_json(id).await {
            Ok(Some(st)) => st.get("pid").and_then(Value::as_u64).map(|p| p as u32),
            _ => None,
        };
        if let Some(p) = pid.filter(|&p| p > 0) {
            Ok(ops::read_cgroup_stats(p, id))
        } else {
            Ok(json!({
                "driver": "crun",
                "id": id,
                "state": "stopped",
                "available": false
            }))
        }
    }

    async fn cgroup_dir(&self, id: &str) -> Option<PathBuf> {
        self.check(id).ok()?;
        status_cgroup_dir(&self.crun_root(), id)
    }

    async fn disk_used(&self, id: &str) -> RtResult<Option<u64>> {
        self.check(id)?;
        if !self.bundle_dir(id).is_dir() {
            return Err(RtError::NotFound);
        }
        let used = self.disk_meter.work(id).await;
        used.map(Some)
            .map_err(|e| RtError::Other(format!("crun-direct: disk_used: {e}")))
    }

    async fn exec(&self, id: &str, mut req: ExecReq) -> RtResult<ExecOut> {
        self.check(id)?;
        if req.argv.is_empty() {
            return Err(RtError::Rejected("crun-direct: empty argv".into()));
        }
        if !req.env.is_empty() {
            req.env = self.exec_env(id, &req.env)?;
        }
        let mut cmd = Command::new(&self.cfg.crun_bin);
        cmd.args(exec_args(&self.crun_root(), id, &req));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| RtError::Unavailable(format!("spawn crun exec: {e}")))?;
        let stdout_pipe = child.stdout.take().expect("piped stdout");
        let stderr_pipe = child.stderr.take().expect("piped stderr");

        let cap = if req.cap == 0 {
            DEFAULT_EXEC_CAP
        } else {
            req.cap.min(MAX_EXEC_CAP)
        };
        let timeout = Duration::from_secs(req.timeout_secs.max(1));

        let out_fut = async {
            let (out_res, err_res, status_res) = tokio::join!(
                read_capped(stdout_pipe, cap),
                read_capped(stderr_pipe, cap),
                child.wait()
            );
            let (stdout, t1) = out_res.unwrap_or_default();
            let (stderr, t2) = err_res.unwrap_or_default();
            let exit_code = status_res.ok().and_then(|s| s.code()).map(i64::from);
            ExecOut {
                stdout,
                stderr,
                exit_code,
                truncated: t1 || t2,
                timed_out: false,
            }
        };

        match tokio::time::timeout(timeout, out_fut).await {
            Ok(out) => Ok(out),
            Err(_) => {
                let _ = child.kill().await;
                Ok(ExecOut {
                    stdout: vec![],
                    stderr: b"exec timed out\n".to_vec(),
                    exit_code: None,
                    truncated: false,
                    timed_out: true,
                })
            }
        }
    }

    async fn archive_put(&self, id: &str, dir: &str, tar: Vec<u8>) -> RtResult<()> {
        self.check(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let dest = resolve_archive_dest(&bundle.join("work"), dir)?;
        let (meter, key) = (self.disk_meter.clone(), id.to_string());
        tokio::task::spawn_blocking(move || {
            let r = ops::archive_put_tar(&dest, &tar);
            meter.bump(&key, 0);
            r
        })
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: archive_put task: {e}")))??;
        Ok(())
    }

    async fn xfer_put_open(&self, xfer: &str, max: u64) -> RtResult<()> {
        self.xfer.put_open(xfer, max)
    }

    async fn xfer_put_chunk(&self, xfer: &str, seq: u32, data: Vec<u8>) -> RtResult<()> {
        self.xfer.put_chunk(xfer, seq, &data)
    }

    async fn xfer_put_commit(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        unpacked_max: u64,
    ) -> RtResult<(u64, u64)> {
        self.check(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let store = self.xfer.clone();
        let xfer = xfer.to_string();
        let work = bundle.join("work");
        let path = path.to_string();
        let (meter, key) = (self.disk_meter.clone(), id.to_string());
        tokio::task::spawn_blocking(move || {
            let r = store.put_commit(&xfer, &work, &path, archive, unpacked_max);
            meter.bump(&key, 0);
            r
        })
        .await
        .map_err(|e| RtError::Other(format!("crun-direct: xfer_put_commit task: {e}")))?
    }

    async fn xfer_get_open(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        max: u64,
    ) -> RtResult<u64> {
        self.check(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let store = self.xfer.clone();
        let xfer = xfer.to_string();
        let work = bundle.join("work");
        let path = path.to_string();
        tokio::task::spawn_blocking(move || store.get_open(&xfer, &work, &path, archive, max))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: xfer_get_open task: {e}")))?
    }

    async fn xfer_get_read(&self, xfer: &str, offset: u64, len: u32) -> RtResult<Vec<u8>> {
        let store = self.xfer.clone();
        let xfer = xfer.to_string();
        tokio::task::spawn_blocking(move || store.get_read(&xfer, offset, len))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: xfer_get_read task: {e}")))?
    }

    async fn xfer_close(&self, xfer: &str) -> RtResult<()> {
        self.xfer.close(xfer)
    }

    async fn capacity(&self) -> RtResult<NodeCapacity> {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        let memory_bytes = hostmem::mem_total_kib(Path::new("/proc")).unwrap_or(0) << 10;
        let disk_bytes = statvfs_avail(&self.cfg.state_root).unwrap_or(0);
        let total = NodeCapacity {
            cpus,
            memory_bytes,
            disk_bytes,
            ram_used_pct: hostmem::ram_used_pct(),
        };
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::DriverRegistry;
    use ctcommon::EgressPolicy;
    use std::sync::Arc;

    fn sample_spec() -> SandboxSpec {
        SandboxSpec {
            ports: vec![],
            key: "l-sb-crun-1".into(),
            image: "alpine".into(),
            cpus: 1.5,
            cpu_weight: 100,
            memory_bytes: 256 << 20,
            swap_bytes: 0,
            pids: 256,
            nofile: 2048,
            disk_bytes: 512 << 20,
            egress: EgressPolicy::ProxyAllowlist,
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
        }
    }

    fn probe_denied(times: usize, calls: &mut usize) -> std::io::Result<()> {
        *calls += 1;
        if *calls <= times {
            Err(std::io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(())
        }
    }

    #[test]
    fn init_script_handles_term_while_sleeping() {
        assert!(INIT_SCRIPT.starts_with("trap 'exit 0' TERM INT;"), "{INIT_SCRIPT}");
        assert!(INIT_SCRIPT.contains("& wait $!"), "{INIT_SCRIPT}");
        assert!(!INIT_SCRIPT.contains("sleep 60; done"), "{INIT_SCRIPT}");
    }

    #[tokio::test]
    async fn init_exec_wait_retries_while_denied() {
        let mut n = 0;
        let ms = Duration::from_millis;
        wait_init_exec(|| probe_denied(3, &mut n), ms(2000), ms(1))
            .await
            .unwrap();
        assert_eq!(n, 4);
    }

    #[tokio::test]
    async fn init_exec_wait_is_bounded() {
        let mut n = 0;
        let ms = Duration::from_millis;
        let err = wait_init_exec(|| probe_denied(usize::MAX, &mut n), ms(30), ms(1))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(n > 1);
    }

    #[tokio::test]
    async fn init_exec_wait_ignores_gone_process() {
        let mut n = 0;
        let ms = Duration::from_millis;
        let gone = || {
            n += 1;
            Err(std::io::ErrorKind::NotFound.into())
        };
        wait_init_exec(gone, ms(2000), ms(1)).await.unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn portable_runsc_order_includes_migrated_flat_file() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let layout = crate::layout::HomeLayout::new(home.clone(), home.join("cache"), home.join("run"));
        let put = |rel: &str| {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        assert_eq!(portable_runsc_in(&layout), None);
        let legacy = put("runtimes/gvisor/runsc");
        assert_eq!(portable_runsc_in(&layout), Some(legacy));
        let flat = put("store/runtimes/gvisor/runsc");
        assert_eq!(portable_runsc_in(&layout), Some(flat));
        let ver = put("store/runtimes/gvisor/20260101/runsc");
        assert_eq!(portable_runsc_in(&layout), Some(ver));
        let cur = put("store/runtimes/gvisor/current/runsc");
        assert_eq!(portable_runsc_in(&layout), Some(cur));
    }

    #[test]
    fn build_oci_spec_generates_valid_rootless_config() {
        let spec = sample_spec();
        let plan = uidmap::build_id_map_plan(
            1000,
            1000,
            "alice",
            Some("alice:100000:65536\n"),
            Some("alice:100000:65536\n"),
            Some(PathBuf::from("/usr/bin/newuidmap")),
            Some(PathBuf::from("/usr/bin/newgidmap")),
        );
        let oci = build_oci_spec(
            &spec,
            Path::new("/var/lib/ctnode/rootfs/alpine"),
            Path::new("/var/lib/ctnode/crun/bundles/l-sb-crun-1/work"),
            true,
            None,
            &[],
        )
        .expect("valid oci spec");

        assert_eq!(oci["ociVersion"], "1.0.2");
        assert_eq!(oci["process"]["cwd"], "/work");
        assert_eq!(oci["process"]["noNewPrivileges"], true);
        let caps = &oci["process"]["capabilities"];
        for set in ["bounding", "effective", "permitted"] {
            assert_eq!(caps[set], json!(seccomp::DEFAULT_CAPS), "{set}");
        }
        for set in ["inheritable", "ambient"] {
            assert_eq!(caps[set], json!([]), "{set}");
        }
        assert_eq!(oci["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO");
        assert_eq!(oci["root"]["path"], "/var/lib/ctnode/rootfs/alpine");
        assert_eq!(oci["root"]["readonly"], false);
        assert_eq!(oci["hostname"], "l-sb-crun-1");

        let rlimits = oci["process"]["rlimits"].as_array().unwrap();
        assert_eq!(rlimits.len(), 1);
        assert_eq!(rlimits[0]["type"], "RLIMIT_NOFILE");
        assert_eq!(rlimits[0]["hard"], 2048);

        let ns: Vec<&str> = oci["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["type"].as_str())
            .collect();
        for required in ["pid", "ipc", "uts", "mount", "network", "cgroup"] {
            assert!(ns.contains(&required), "missing namespace {required}");
        }
        // joined before `crun` runs: the config must not ask for another user namespace
        assert!(!ns.contains(&"user"));
        assert!(oci["linux"].get("uidMappings").is_none());
        assert!(oci["linux"].get("gidMappings").is_none());
        let uid_maps = plan.oci_uid_mappings_json();
        assert_eq!(uid_maps.as_array().unwrap().len(), 2);
        assert_eq!(uid_maps[0]["containerID"], 0);
        assert_eq!(uid_maps[0]["hostID"], 1000);
        assert_eq!(uid_maps[0]["size"], 1);
        assert_eq!(uid_maps[1]["containerID"], 1);
        assert_eq!(uid_maps[1]["hostID"], 100000);
        assert_eq!(uid_maps[1]["size"], 65536);
        assert_eq!(plan.oci_gid_mappings_json().as_array().unwrap().len(), 2);

        let mounts = oci["mounts"].as_array().unwrap();
        let proc_m = mounts.iter().find(|m| m["destination"] == "/proc").unwrap();
        let proc_opts: Vec<&str> = proc_m["options"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for opt in ["nosuid", "noexec", "nodev"] {
            assert!(proc_opts.contains(&opt), "missing /proc option {opt}");
        }
        let tmp_m = mounts.iter().find(|m| m["destination"] == "/tmp").unwrap();
        let tmp_opts: Vec<&str> = tmp_m["options"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(tmp_opts.contains(&"noexec"), "missing /tmp noexec");
        assert!(mounts.iter().any(|m| m["destination"] == "/work"
            && m["source"] == "/var/lib/ctnode/crun/bundles/l-sb-crun-1/work"));

        assert_eq!(oci["linux"]["resources"]["memory"]["limit"], 256 << 20);
        assert_eq!(oci["linux"]["resources"]["pids"]["limit"], 256);
        assert_eq!(oci["linux"]["resources"]["cpu"]["quota"], 150_000);
    }

    #[test]
    fn build_oci_spec_never_loosens_requested_pids() {
        for pids in [8u32, 32, 127, 128, 512] {
            let mut spec = sample_spec();
            spec.pids = pids;
            let oci = build_oci_spec(&spec, Path::new("/r"), Path::new("/w"), true, None, &[]).unwrap();
            assert_eq!(oci["linux"]["resources"]["pids"]["limit"], pids, "pids {pids}");
        }
        for pids in [1u32, 2, 3] {
            let mut spec = sample_spec();
            spec.pids = pids;
            let err = build_oci_spec(&spec, Path::new("/r"), Path::new("/w"), true, None, &[]).unwrap_err();
            assert!(format!("{err}").contains(">= 4"), "{err}");
        }
    }

    /// Host only: `<test bin> real_low_pids --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs real crun, cgroup delegation and network (image pull)"]
    async fn real_low_pids() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        cfg.layout = Some(HomeLayout {
            home_dir: tmp.path().join("home"),
            cache_dir: tmp.path().join("home/cache"),
            runtime_dir: tmp.path().join("run"),
        });
        cfg.egress_override = Some(net::CrunEgressMode::None);
        let drv = CrunDirectDriver::new(cfg);
        for pids in [1u32, 2, 3, 4, 4, 4, 4, 4, 8, 32] {
            let mut spec = sample_spec();
            spec.key = format!("l-pids-{}-{pids}", std::process::id());
            spec.pids = pids;
            let id = match drv.create(&spec).await {
                Ok(id) => id,
                Err(e) => {
                    println!("pids={pids} create ERR {e}");
                    continue;
                }
            };
            let max = match drv.cgroup_dir(&id).await {
                Some(d) => std::fs::read_to_string(d.join("pids.max")).unwrap_or_default(),
                None => "no-cgroup".into(),
            };
            let req = ExecReq {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
                env: Default::default(),
                workdir: None,
                timeout_secs: 10,
                cap: 0,
            };
            let out = drv.exec(&id, req).await.map(|o| (o.exit_code, String::from_utf8_lossy(&o.stderr).to_string()));
            println!("pids={pids} create ok, pids.max={} exec={out:?}", max.trim());
            let _ = drv.stop(&id, 2).await;
            drv.remove(&id, true).await.unwrap();
        }
    }

    #[test]
    fn build_oci_spec_rejects_invalid_limits_and_keys() {
        let mut bad_mem = sample_spec();
        bad_mem.memory_bytes = 0;
        assert!(build_oci_spec(&bad_mem, Path::new("/r"), Path::new("/w"), true, None, &[]).is_err());

        let mut bad_pids = sample_spec();
        bad_pids.pids = 0;
        assert!(build_oci_spec(&bad_pids, Path::new("/r"), Path::new("/w"), true, None, &[]).is_err());

        let mut bad_key = sample_spec();
        bad_key.key = "../escape".into();
        assert!(build_oci_spec(&bad_key, Path::new("/r"), Path::new("/w"), true, None, &[]).is_err());
    }

    #[test]
    fn build_oci_spec_mounts_node_resolv_conf_only_for_direct_egress() {
        let resolv = |egress_mode| {
            let ns = CrunDirectNetSpec {
                egress_mode,
                proxy_port: 3128,
                pkg_cache: None,
                etc_hosts_path: Some(PathBuf::from("/tmp/bundle/etc/hosts")),
                netns_path: None,
                userns_path: None,
            };
            let oci = build_oci_spec(&sample_spec(), Path::new("/r"), Path::new("/w"), true, Some(&ns), &[]).unwrap();
            oci["mounts"].as_array().unwrap().iter().find(|m| m["destination"] == "/etc/resolv.conf").cloned()
        };
        let direct = resolv(net::CrunEgressMode::Direct).expect("Direct egress needs /etc/resolv.conf");
        assert_eq!(direct["source"], "/tmp/bundle/etc/resolv.conf");
        assert!(direct["options"].as_array().unwrap().iter().any(|o| o == "ro"));
        assert!(resolv(net::CrunEgressMode::ProxyAllowlist).is_none());
        assert!(resolv(net::CrunEgressMode::None).is_none());
    }

    #[test]
    fn build_oci_spec_egress_modes_inject_proxy_pkgcache_and_hosts() {
        let spec = sample_spec();
        // None mode: no proxy env, no /etc/ctcache, no /etc/hosts
        let none_net = CrunDirectNetSpec {
            egress_mode: net::CrunEgressMode::None,
            proxy_port: 3128,
            pkg_cache: Some(PkgCacheMountCfg {
                port: 3129,
                routes: vec!["npm".into()],
                cfg_dir: PathBuf::from("/var/lib/ctnode/pkgcache-cfg"),
            }),
            etc_hosts_path: Some(PathBuf::from("/tmp/bundle/etc/hosts")),
            netns_path: None,
            userns_path: None,
        };
        let oci_none = build_oci_spec(
            &spec,
            Path::new("/r"),
            Path::new("/w"),
            true,
            Some(&none_net),
            &[],
        )
        .unwrap();
        let env_none: Vec<&str> = oci_none["process"]["env"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(!env_none.iter().any(|e| e.starts_with("HTTP_PROXY=")));
        assert!(!env_none.iter().any(|e| e.starts_with("npm_config_registry=")));
        let mounts_none = oci_none["mounts"].as_array().unwrap();
        assert!(!mounts_none.iter().any(|m| m["destination"] == "/etc/ctcache"));
        assert!(!mounts_none.iter().any(|m| m["destination"] == "/etc/hosts"));

        // Direct mode: no HTTP_PROXY, but /etc/hosts is mounted
        let direct_net = CrunDirectNetSpec {
            egress_mode: net::CrunEgressMode::Direct,
            proxy_port: 3128,
            pkg_cache: None,
            etc_hosts_path: Some(PathBuf::from("/tmp/bundle/etc/hosts")),
            netns_path: None,
            userns_path: None,
        };
        let oci_direct = build_oci_spec(
            &spec,
            Path::new("/r"),
            Path::new("/w"),
            true,
            Some(&direct_net),
            &[],
        )
        .unwrap();
        let env_direct: Vec<&str> = oci_direct["process"]["env"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(!env_direct.iter().any(|e| e.starts_with("HTTP_PROXY=")));
        assert!(oci_direct["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["destination"] == "/etc/hosts"));

        // ProxyAllowlist mode with pkgcache: injects proxy env, pkgcache env, ro /etc/ctcache, /.cargo/config.toml, /etc/hosts
        let proxy_net = CrunDirectNetSpec {
            egress_mode: net::CrunEgressMode::ProxyAllowlist,
            proxy_port: 3128,
            pkg_cache: Some(PkgCacheMountCfg {
                port: 3129,
                routes: vec![
                    "npm".into(),
                    "pypi".into(),
                    "apt".into(),
                    "go".into(),
                    "crates".into(),
                ],
                cfg_dir: PathBuf::from("/var/lib/ctnode/pkgcache-cfg"),
            }),
            etc_hosts_path: Some(PathBuf::from("/tmp/bundle/etc/hosts")),
            netns_path: None,
            userns_path: None,
        };
        let oci_proxy = build_oci_spec(
            &spec,
            Path::new("/r"),
            Path::new("/w"),
            true,
            Some(&proxy_net),
            &[],
        )
        .unwrap();
        let env_proxy: Vec<&str> = oci_proxy["process"]["env"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for expected in [
            "HTTP_PROXY=http://127.0.0.1:3128",
            "HTTPS_PROXY=http://127.0.0.1:3128",
            "http_proxy=http://127.0.0.1:3128",
            "https_proxy=http://127.0.0.1:3128",
            "NO_PROXY=localhost,127.0.0.1,ctcache",
            "no_proxy=localhost,127.0.0.1,ctcache",
            "npm_config_registry=http://ctcache:3129/npm/",
            "PIP_INDEX_URL=http://ctcache:3129/pypi/simple/",
            "APT_CONFIG=/etc/ctcache/apt.conf",
            "GOPROXY=http://ctcache:3129/go,direct",
        ] {
            assert!(
                env_proxy.contains(&expected),
                "missing env {expected} in {env_proxy:?}"
            );
        }
        let mounts_proxy = oci_proxy["mounts"].as_array().unwrap();
        let ctcache_m = mounts_proxy
            .iter()
            .find(|m| m["destination"] == "/etc/ctcache")
            .expect("missing /etc/ctcache mount");
        assert!(ctcache_m["options"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o == "ro"));
        assert!(mounts_proxy
            .iter()
            .any(|m| m["destination"] == "/.cargo/config.toml"));
        assert!(mounts_proxy.iter().any(|m| m["destination"] == "/etc/hosts"));
    }

    #[tokio::test]
    async fn stop_and_remove_clean_sandbox_table_and_loopback_pool() {
        let tmp = tempfile::tempdir().unwrap();
        let table = Arc::new(SandboxTable::default());
        let mut cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        cfg.crun_bin = PathBuf::from("/bin/true");
        cfg.egress_table = Some(table.clone());
        let driver = CrunDirectDriver::new(cfg);

        // Register a sandbox IP in table and verify stop/remove forgets it cleanly.
        let ip = driver.loopback_pool().alloc().unwrap();
        table.set(
            "l-sb-net-1",
            EgressPolicy::ProxyAllowlist,
            &["example.com".into()],
        );
        table.bind("l-sb-net-1", IpAddr::V4(ip));
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_some());

        driver.stop("l-sb-net-1", 0).await.unwrap();
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_none());

        // Re-bind and verify remove also forgets it.
        table.set(
            "l-sb-net-1",
            EgressPolicy::ProxyAllowlist,
            &["example.com".into()],
        );
        table.bind("l-sb-net-1", IpAddr::V4(ip));
        driver.remove("l-sb-net-1", true).await.unwrap();
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_none());
        driver.loopback_pool().release(ip);
        assert_eq!(driver.loopback_pool().allocated_count(), 0);
    }

    #[test]
    fn registry_selects_crun_direct_driver() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        let crun_driver: Arc<dyn SandboxDriver> = Arc::new(CrunDirectDriver::new(cfg));

        let reg = DriverRegistry::empty().with_crun_direct(crun_driver);

        let d = reg.for_kind(DriverKind::CrunDirect).unwrap();
        assert_eq!(d.kind(), DriverKind::CrunDirect);
        assert_eq!(d.name(), "crun");
        assert!(d.supports_fast_lane());
        assert_eq!(reg.for_name("crun").unwrap().name(), "crun");
        assert_eq!(reg.for_name("crun-direct").unwrap().name(), "crun");
    }

    #[test]
    fn format_doctor_lines_reports_present_and_missing() {
        let present = format_doctor_lines(
            Some(Path::new("/usr/bin/crun")),
            Some(Path::new("/usr/bin/pasta")),
        );
        assert_eq!(present[0], "crun: ok (/usr/bin/crun)");
        assert_eq!(present[1], "pasta: ok (/usr/bin/pasta)");

        let missing = format_doctor_lines(None, None);
        assert!(missing[0].contains("crun: not found"));
        assert!(missing[1].contains("pasta: not found"));

        let full = format_runtime_doctor_lines(
            Some(Path::new("/usr/bin/crun")),
            Some(Path::new("/usr/bin/pasta")),
            Some(Path::new("/usr/bin/podman")),
            Some(Path::new("/home/u/.local/share/ctnode/runtimes/gvisor/runsc")),
        );
        assert_eq!(full.len(), 4);
        assert!(full[2].contains("runtime-ext podman: ok"));
        assert!(full[3].contains("runtime-ext gvisor (runsc): ok"));
    }

    #[test]
    fn disk_reserve_is_the_larger_of_2gib_and_5_percent() {
        const G: u64 = 1 << 30;
        // large disk: exactly 5% passes, one byte less does not
        assert!(disk_reserve_ok(100 * G, 5 * G));
        assert!(!disk_reserve_ok(100 * G, 5 * G - 1));
        // small disk: the 2 GiB floor wins
        assert!(disk_reserve_ok(10 * G, 2 * G));
        assert!(!disk_reserve_ok(10 * G, 2 * G - 1));
        assert!(!disk_reserve_ok(G, G));
    }

    #[test]
    fn ram_upper_cap_stays_under_disk_and_half_of_memory() {
        const M: u64 = 1 << 20;
        assert_eq!(ram_upper_cap(512 * M, 4096 * M, 256 * M), 128 * M);
        assert_eq!(ram_upper_cap(512 * M, 64 * M, 4096 * M), 64 * M);
        assert_eq!(ram_upper_cap(32 * M, 4096 * M, 4096 * M), 32 * M);
        assert_eq!(ram_upper_cap(512 * M, 0, 4096 * M), 512 * M);
    }

    #[test]
    fn doctor_says_ram_upper_is_lost_and_old_kernels_are_refused() {
        let ram = disk_cap_line(storage::UpperMode::RamEphemeral { max_bytes: 1 });
        assert!(ram.contains("ram upper: lost on stop"), "{ram}");
        assert_eq!(overlayfs_line(true), "overlayfs: userxattr ok (in sandbox userns)");
        assert_eq!(overlayfs_line(false), "overlayfs: missing (kernel < 5.11): crun-direct disabled");
    }

    #[test]
    fn disk_cap_line_says_the_daemon_must_run() {
        let line = disk_cap_line(storage::UpperMode::Disk);
        assert!(line.contains("disk cap enforced only while daemon runs"), "{line}");
    }

    #[test]
    fn disk_cap_line_follows_the_upper_mode() {
        let disk = disk_cap_line(storage::UpperMode::Disk);
        assert!(
            disk.starts_with("disk cap: soft (measured every 10 s, stop on exceed"),
            "{disk}"
        );
        assert!(disk.ends_with("hard: /tmp tmpfs only"), "{disk}");
        let ram = disk_cap_line(storage::UpperMode::RamEphemeral { max_bytes: 1 });
        assert!(ram.contains("hard: /tmp tmpfs only, ram upper: "), "{ram}");
    }

    #[tokio::test]
    async fn create_is_refused_for_every_owner_when_host_disk_is_low() {
        fn low(_: &Path) -> Option<(u64, u64)> {
            Some((100 << 30, 1 << 30))
        }
        fn unreadable(_: &Path) -> Option<(u64, u64)> {
            None
        }
        fn roomy(_: &Path) -> Option<(u64, u64)> {
            Some((100 << 30, 50 << 30))
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        let create = |host_disk: fn(&Path) -> Option<(u64, u64)>, key: &str| {
            let mut cfg = CrunDirectCfg::new(root.clone(), tmp.path().join("rootfs"));
            cfg.crun_bin = PathBuf::from("/bin/false");
            cfg.host_disk = host_disk;
            let mut spec = sample_spec();
            spec.key = key.into();
            async move { CrunDirectDriver::new(cfg).create(&spec).await }
        };
        for key in ["l-a", "l-b"] {
            for (probe, want) in [
                (low as fn(&Path) -> _, "1024 MiB free, reserve 5120 MiB"),
                (unreadable, "free space unreadable"),
            ] {
                let err = create(probe, key).await.unwrap_err();
                assert!(
                    matches!(&err, RtError::Rejected(m) if m.contains("host disk low") && m.contains(want)),
                    "{key}: {err:?}"
                );
            }
            // enough room: fails later, on the missing image
            let err = create(roomy, key).await.unwrap_err();
            assert!(!format!("{err:?}").contains("host disk"), "{err:?}");
        }
        assert!(!root.join("bundles").exists());
    }

    /// Pre-`xfer-local` staging dir: an empty one goes at boot, one with files is never touched.
    #[test]
    fn boot_drops_only_an_empty_legacy_xfer_dir() {
        let d = tempfile::tempdir().unwrap();
        let boot = |n: &str| CrunDirectDriver::new(CrunDirectCfg::new(d.path().join(n), d.path().join("rootfs")));
        for n in ["empty", "full"] {
            std::fs::create_dir_all(d.path().join(n).join("xfer")).unwrap();
        }
        std::fs::write(d.path().join("full/xfer/f"), b"x").unwrap();
        boot("empty");
        boot("full");
        assert!(!d.path().join("empty/xfer").exists());
        assert!(d.path().join("full/xfer/f").exists());
    }

    #[test]
    fn resolve_rootfs_rejects_absolute_and_symlink_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs_dir = tmp.path().join("rootfs");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(rootfs_dir.join("alpine")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, rootfs_dir.join("escape")).unwrap();

        assert!(resolve_rootfs_path(&rootfs_dir, "alpine").is_ok());
        assert!(resolve_rootfs_path(&rootfs_dir, outside.to_str().unwrap()).is_err());
        assert!(resolve_rootfs_path(&rootfs_dir, "escape").is_err());
    }

    /// Two `l-` bundles and two foreign ones, with and without the old `owner` field in meta.
    fn owner_fixture() -> (tempfile::TempDir, CrunDirectDriver) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        for (id, meta) in [
            ("u1-a", r#"{"owner":"server"}"#),
            ("l-a", r#"{"owner":"local"}"#),
            ("u1-old", "{}"),
            ("l-old", "{}"),
        ] {
            let b = root.join("bundles").join(id);
            std::fs::create_dir_all(b.join("work")).unwrap();
            std::fs::write(b.join("meta.json"), meta).unwrap();
            std::fs::write(b.join("console.log"), b"secret line\n").unwrap();
        }
        let mut cfg = CrunDirectCfg::new(root, tmp.path().join("rootfs"));
        cfg.crun_bin = PathBuf::from("/bin/false");
        cfg.layout = Some(HomeLayout {
            home_dir: tmp.path().join("home"),
            cache_dir: tmp.path().join("home/cache"),
            runtime_dir: tmp.path().join("run"),
        });
        (tmp, CrunDirectDriver::new(cfg))
    }

    /// After a daemon restart admission charges what `meta.json` granted, not the ceiling.
    #[tokio::test]
    async fn restart_admission_charges_the_limits_in_meta() {
        let (tmp, d) = owner_fixture();
        let bundles = tmp.path().join("crun/bundles");
        for id in ["l-a", "l-old"] {
            std::fs::remove_dir_all(bundles.join(id)).unwrap();
        }
        let mut spec = sample_spec();
        spec.cpus = 0.5;
        spec.memory_bytes = 512 << 20;
        for id in ["l-b1", "l-b2", "l-b3"] {
            std::fs::create_dir_all(bundles.join(id)).unwrap();
            std::fs::write(bundles.join(id).join("meta.json"), bundle_meta(&spec).to_string()).unwrap();
        }
        let sa = crate::standalone::Standalone::new(crate::standalone::StandaloneCfg {
            max_cpus: 1000.0,
            max_memory_bytes: 1 << 50,
            max_disk_bytes: 1 << 30,
            total_cpus: 2.0,
            total_memory_bytes: 4 << 30,
            ..Default::default()
        });
        spec.key = "l-new".into();
        sa.reserve(&d, &spec).await.map(drop).expect("3 x 0.5 cpu leave room for a 4th");
    }

    /// `update` raises what a later daemon charges; lowering does not (`config.json` keeps the old limit).
    #[test]
    fn update_only_raises_the_recorded_limits() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("meta.json"), r#"{"cpus":1.0,"memory_bytes":100}"#).unwrap();
        let patch = |cpus, memory_bytes| ResourceUpdate { cpus, memory_bytes, ..Default::default() };
        raise_meta_limits(tmp.path(), &patch(Some(0.5), Some(200))).unwrap();
        let meta = read_meta(tmp.path());
        assert_eq!((meta["cpus"].as_f64(), meta["memory_bytes"].as_u64()), (Some(1.0), Some(200)));
        raise_meta_limits(tmp.path(), &patch(Some(2.0), None)).unwrap();
        assert_eq!(read_meta(tmp.path())["cpus"].as_f64(), Some(2.0));
    }

    /// A `meta.json` that cannot be read is never replaced; nothing to raise writes nothing.
    #[test]
    fn update_never_overwrites_a_meta_it_cannot_read_or_need_not_change() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("meta.json");
        let patch = ResourceUpdate { cpus: Some(2.0), ..Default::default() };
        for bad in ["{\"image\":", "[1]"] {
            std::fs::write(&file, bad).unwrap();
            assert!(raise_meta_limits(tmp.path(), &patch).is_err(), "{bad}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), bad);
        }
        let same = r#"{"image": "alpine", "cpus": 4.0}"#;
        std::fs::write(&file, same).unwrap();
        raise_meta_limits(tmp.path(), &patch).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), same);
    }

    /// Two `update`s must not interleave their read and write of `meta.json`.
    #[tokio::test]
    async fn update_holds_the_sandbox_lock_while_it_records_limits() {
        let (tmp, d) = owner_fixture();
        let file = tmp.path().join("crun/bundles/l-a/meta.json");
        std::fs::write(&file, r#"{"cpus":1.0}"#).unwrap();
        let held = d.lock_id("l-a").await;
        let task = {
            let d = d.clone();
            tokio::spawn(async move {
                let patch = ResourceUpdate { cpus: Some(2.0), ..Default::default() };
                let _ = d.update("l-a", patch).await;
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"cpus":1.0}"#);
        drop(held);
        task.await.unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains("2.0"));
    }

    /// Preservation (standalone cut T5): `l-` sandboxes already on disk stay listed and usable, and local crun
    /// needs no more (and no less) opt-in than before.
    #[tokio::test]
    async fn keep_local_sandbox_on_disk_listed_and_runnable() {
        let (tmp, d) = owner_fixture();
        let b = tmp.path().join("crun/bundles/l-x");
        std::fs::create_dir_all(b.join("work")).unwrap();
        std::fs::write(b.join("meta.json"), r#"{"owner":"local","image":"alpine"}"#).unwrap();
        let listed: Vec<_> = d.list().await.unwrap().into_iter().map(|s| s.key).collect();
        assert!(listed.iter().any(|k| k == "l-x"), "{listed:?}");
        assert_eq!(d.find("l-x").await.unwrap().as_deref(), Some("l-x"));
        assert!(d.inspect("l-x").await.is_ok());
        let mut spec = sample_spec();
        spec.key = "l-new".into();
        for r in [d.start("l-x").await, d.create(&spec).await.map(drop)] {
            let e = format!("{:?}", r.unwrap_err()); // crun is /bin/false
            assert!(!e.contains("isolation_below_floor") && !e.contains("NotFound"), "{e}");
        }
    }

    /// Preservation (standalone cut T5): a non-`l-` bundle is hidden and `remove` leaves it on disk.
    #[tokio::test]
    async fn keep_foreign_bundle_hidden_and_untouched() {
        let (tmp, d) = owner_fixture();
        let listed: Vec<_> = d.list().await.unwrap().into_iter().map(|s| s.key).collect();
        assert!(!listed.iter().any(|k| k == "u1-old"), "{listed:?}");
        assert_eq!(d.find("u1-old").await.unwrap(), None);
        assert!(matches!(d.remove("u1-old", true).await, Err(RtError::NotFound)));
        for f in ["meta.json", "console.log", "work"] {
            assert!(tmp.path().join("crun/bundles/u1-old").join(f).exists(), "{f}");
        }
    }

    #[tokio::test]
    async fn non_local_sandboxes_cannot_be_reached() {
        let (tmp, all) = owner_fixture();
        {
            let (mine, theirs) = (["l-a", "l-old"], ["u1-a", "u1-old"]);
            let d = all;
            let mut seen: Vec<_> = d.list().await.unwrap().into_iter().map(|s| s.id).collect();
            seen.sort();
            assert_eq!(seen, mine, "list");
            for id in mine {
                assert_eq!(d.find(id).await.unwrap().as_deref(), Some(id));
                assert!(d.inspect(id).await.is_ok());
            }
            for id in theirs {
                assert_eq!(d.find(id).await.unwrap(), None, "find {id}");
                let req = ExecReq {
                    argv: vec!["true".into()],
                    env: Default::default(),
                    workdir: None,
                    timeout_secs: 5,
                    cap: 0,
                };
                let denied = [
                    ("inspect", d.inspect(id).await.map(drop)),
                    ("logs", d.logs(id, 0).await.map(drop)),
                    ("stats", d.stats(id).await.map(drop)),
                    ("disk_used", d.disk_used(id).await.map(drop)),
                    ("exec", d.exec(id, req).await.map(drop)),
                    ("start", d.start(id).await),
                    ("stop", d.stop(id, 0).await),
                    ("restart", d.restart(id).await),
                    ("pause", d.pause(id).await),
                    ("unpause", d.unpause(id).await),
                    ("update", d.update(id, Default::default()).await),
                    ("archive_put", d.archive_put(id, "/work", vec![]).await),
                    ("put_commit", d.xfer_put_commit(id, "x", "f", false, 1).await.map(drop)),
                    ("get_open", d.xfer_get_open(id, "x", "console.log", false, 1).await.map(drop)),
                    ("remove", d.remove(id, true).await),
                ];
                for (op, res) in denied {
                    assert!(matches!(res, Err(RtError::NotFound)), "{op} {id}: {res:?}");
                }
                assert!(d.cgroup_dir(id).await.is_none());
                assert!(tmp.path().join("crun/bundles").join(id).join("meta.json").is_file());
            }
        }
    }

    #[tokio::test]
    async fn create_refuses_non_local_key() {
        let (_tmp, d) = owner_fixture();
        let mut spec = sample_spec();
        spec.key = "u1-new".into();
        let err = d.create(&spec).await.unwrap_err();
        assert!(matches!(err, RtError::Rejected(ref m) if m == "sandbox key must start with l-"), "{err}");
    }

    #[tokio::test]
    async fn create_refuses_existing_bundle_without_deleting_it() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs_dir = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs_dir.join("alpine")).unwrap();
        let state_root = tmp.path().join("crun");
        let existing_work = state_root.join("bundles").join("l-sb-crun-1").join("work");
        std::fs::create_dir_all(&existing_work).unwrap();
        let sentinel = existing_work.join("keep.txt");
        std::fs::write(&sentinel, b"important").unwrap();

        let cfg = CrunDirectCfg::new(state_root, rootfs_dir);
        let driver = CrunDirectDriver::new(cfg);
        let err = driver.create(&sample_spec()).await.unwrap_err();
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("already exists")));
        assert!(sentinel.is_file(), "existing bundle work must not be deleted");
    }

    #[test]
    fn exec_argv_sets_no_new_privs() {
        let req = ExecReq {
            argv: vec!["id".into(), "-u".into()],
            env: Default::default(),
            workdir: Some("/work".into()),
            timeout_secs: 5,
            cap: 0,
        };
        let args = exec_args(Path::new("/s/root"), "l-a", &req);
        let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(args, ["--root", "/s/root", "exec", "--no-new-privs", "--cwd", "/work", "l-a", "id", "-u"]);
    }

    #[tokio::test]
    async fn create_refuses_crun_without_seccomp() {
        fn roomy(_: &Path) -> Option<(u64, u64)> {
            Some((100 << 30, 50 << 30))
        }
        let tmp = tempfile::tempdir().unwrap();
        let rootfs_dir = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs_dir.join("alpine")).unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("crun"), rootfs_dir);
        cfg.crun_bin = tmp.path().join("crun-fake");
        fake_bin(&cfg.crun_bin, r#"echo "+SYSTEMD +CAP""#);
        cfg.host_disk = roomy;
        let err = CrunDirectDriver::new(cfg).create(&sample_spec()).await.unwrap_err();
        assert!(matches!(err, RtError::Unavailable(ref m) if m == "crun built without seccomp"), "{err:?}");
        assert!(!tmp.path().join("crun/bundles/l-sb-crun-1").exists());
    }

    #[test]
    fn joined_netns_is_not_listed_and_restart_drops_user_and_network() {
        let joined = CrunDirectNetSpec {
            egress_mode: net::CrunEgressMode::Direct,
            proxy_port: 3128,
            pkg_cache: None,
            etc_hosts_path: None,
            netns_path: Some("/proc/1/fd/9".into()),
            userns_path: None,
        };
        let kinds = |v: &Value| -> Vec<String> {
            let ns = v["linux"]["namespaces"].as_array().unwrap();
            ns.iter().map(|n| n["type"].as_str().unwrap().to_string()).collect()
        };
        let oci = build_oci_spec(&sample_spec(), Path::new("/r"), Path::new("/w"), true, Some(&joined), &[]).unwrap();
        assert!(!kinds(&oci).iter().any(|k| k == "network" || k == "user"), "{:?}", kinds(&oci));

        let tmp = tempfile::tempdir().unwrap();
        write_config(tmp.path(), &json!({"linux": {"uidMappings": [], "gidMappings": [], "namespaces": [
            {"type": "pid"}, {"type": "user", "path": "/x"}, {"type": "network", "path": "/y"}]}}))
        .unwrap();
        let read = || -> Value {
            serde_json::from_slice(&std::fs::read(tmp.path().join("config.json")).unwrap()).unwrap()
        };
        rewrite_namespaces(tmp.path(), None, true).unwrap();
        assert_eq!(kinds(&read()), ["pid", "network"]);
        assert!(read()["linux"].get("uidMappings").is_none());
        rewrite_namespaces(tmp.path(), Some(Path::new("/proc/1/fd/9")), true).unwrap();
        assert_eq!(kinds(&read()), ["pid"]);
    }

    #[test]
    fn meta_keeps_layers_top_first_and_older_bundles_are_refused() {
        let mut meta = bundle_meta(&sample_spec());
        assert!(rootfs_meta(&meta).unwrap_err().to_string().contains("older ctnode"));
        let layers = vec!["top".to_string(), "base".to_string()];
        let ram = storage::UpperMode::RamEphemeral { max_bytes: 7 };
        add_rootfs_meta(&mut meta, &layers, ram);
        assert_eq!(rootfs_meta(&meta).unwrap(), (layers, ram));
    }

    #[test]
    fn caps_need_a_user_namespace() {
        let oci = build_oci_spec(&sample_spec(), Path::new("/r"), Path::new("/w"), false, None, &[]).unwrap();
        let ns = oci["linux"]["namespaces"].as_array().unwrap();
        assert!(!ns.iter().any(|n| n["type"] == "user"));
        for set in ["bounding", "effective", "permitted", "inheritable", "ambient"] {
            assert_eq!(oci["process"]["capabilities"][set], json!([]), "{set}");
        }
    }

    #[tokio::test]
    async fn create_refuses_rootful_without_user_namespace() {
        fn roomy(_: &Path) -> Option<(u64, u64)> {
            Some((100 << 30, 50 << 30))
        }
        let tmp = tempfile::tempdir().unwrap();
        let rootfs_dir = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs_dir.join("alpine")).unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("crun"), rootfs_dir);
        cfg.rootless = false;
        cfg.crun_bin = PathBuf::from("/bin/false");
        cfg.host_disk = roomy;
        let err = CrunDirectDriver::new(cfg).create(&sample_spec()).await.unwrap_err();
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("user namespace")), "{err:?}");
        assert!(!tmp.path().join("crun/bundles").exists());
    }

    #[test]
    fn doctor_seccomp_probe_is_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("crun-fake");
        fake_bin(&bin, "exec sleep 20");
        let start = std::time::Instant::now();
        let line = seccomp_line(Some(&bin), Duration::from_millis(200));
        assert!(line.starts_with("seccomp: unknown"), "{line}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn remove_respects_purge_work_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("crun");
        let bundle = state_root.join("bundles").join("l-sb-keep");
        let work = bundle.join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(bundle.join("config.json"), b"{}").unwrap();
        std::fs::write(work.join("data.txt"), b"ok").unwrap();

        let mut cfg = CrunDirectCfg::new(state_root, tmp.path().join("rootfs"));
        cfg.crun_bin = PathBuf::from("/bin/true");
        let driver = CrunDirectDriver::new(cfg);

        driver.remove("l-sb-keep", false).await.unwrap();
        assert!(!bundle.join("config.json").exists());
        assert!(work.join("data.txt").is_file(), "work/ must be preserved when purge_work=false");

        driver.remove("l-sb-keep", true).await.unwrap();
        assert!(!bundle.exists(), "bundle must be removed when purge_work=true");
    }

    #[test]
    fn build_oci_spec_mounts_staged_secrets_read_only() {
        let spec = sample_spec();
        let staged = vec![
            (
                "API_KEY".to_string(),
                PathBuf::from("/tmp/bundle/secrets/API_KEY"),
            ),
            (
                "DB_PASS".to_string(),
                PathBuf::from("/tmp/bundle/secrets/DB_PASS"),
            ),
        ];
        let oci = build_oci_spec(
            &spec,
            Path::new("/r"),
            Path::new("/w"),
            true,
            None,
            &staged,
        )
        .unwrap();
        let mounts = oci["mounts"].as_array().unwrap();
        for (name, src) in &staged {
            let dest = format!("/run/secrets/{name}");
            let m = mounts
                .iter()
                .find(|m| m["destination"] == dest)
                .unwrap_or_else(|| panic!("missing secret mount {dest}"));
            assert_eq!(m["type"], "bind");
            assert_eq!(m["source"], src.to_string_lossy().as_ref());
            let opts: Vec<&str> = m["options"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            for req in ["rbind", "ro", "nosuid", "nodev", "noexec"] {
                assert!(opts.contains(&req), "secret mount missing {req}");
            }
        }
    }

    #[tokio::test]
    async fn logs_tail_and_disk_used_work_on_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("crun");
        let bundle = state_root.join("bundles").join("l-sb-ops");
        std::fs::create_dir_all(bundle.join("work")).unwrap();
        std::fs::create_dir_all(bundle.join("upper")).unwrap();
        std::fs::write(bundle.join("console.log"), b"l1\nl2\nl3\nl4\n").unwrap();
        std::fs::write(bundle.join("work/a.bin"), vec![1u8; 100]).unwrap();
        std::fs::write(bundle.join("upper/b.bin"), vec![2u8; 250]).unwrap();

        let mut cfg = CrunDirectCfg::new(state_root, tmp.path().join("rootfs"));
        // only a running sandbox is measured
        cfg.crun_bin = tmp.path().join("crun-fake");
        fake_bin(&cfg.crun_bin, r#"echo '{"status":"running","pid":1}'"#);
        let driver = CrunDirectDriver::new(cfg);

        assert_eq!(driver.logs("l-sb-ops", 2).await.unwrap(), b"l3\nl4\n");
        assert_eq!(driver.logs("l-sb-ops", 0).await.unwrap(), b"l1\nl2\nl3\nl4\n");
        // du counts allocated blocks, so at least the bytes written
        assert!(driver.disk_used("l-sb-ops").await.unwrap().unwrap() >= 350);
    }

    /// Script written by a child process, so this one never holds it open for writing (ETXTBSY).
    fn fake_bin(bin: &Path, body: &str) {
        let ok = std::process::Command::new("sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 755 "$1""#,
                "sh",
            ])
            .arg(bin)
            .arg(body)
            .status()
            .unwrap();
        assert!(ok.success());
    }

    #[tokio::test]
    async fn exec_env_is_merged_over_the_sandbox_env() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("state"), tmp.path().join("rootfs"));
        cfg.crun_bin = tmp.path().join("crun-fake");
        fake_bin(&cfg.crun_bin, r#"for a in "$@"; do echo "$a"; done"#);
        let driver = CrunDirectDriver::new(cfg);
        let bundle = driver.bundle_dir("l-a");
        std::fs::create_dir_all(&bundle).unwrap();
        let config = r#"{"process":{"env":["PATH=/bin","HTTP_PROXY=http://p","A=old"]}}"#;
        std::fs::write(bundle.join("config.json"), config).unwrap();
        let env = vec![("A".into(), "new".into())];
        let req = ExecReq { argv: vec!["true".into()], workdir: None, env, timeout_secs: 5, cap: 4096 };
        let out = String::from_utf8(driver.exec("l-a", req).await.unwrap().stdout).unwrap();
        for want in ["PATH=/bin\n", "HTTP_PROXY=http://p\n", "A=new\n"] {
            assert!(out.contains(want), "{out}");
        }
        assert!(!out.contains("A=old"), "{out}");
    }

    #[tokio::test]
    async fn pasta_network_joins_a_multi_uid_userns_created_by_crun() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("state"), tmp.path().join("rootfs"));
        cfg.crun_bin = tmp.path().join("crun-fake");
        cfg.pasta_bin = Some(tmp.path().join("pasta-fake"));
        // the fake holder is this process, so "our own" namespaces are stand-in files
        cfg.own_ns_dir = tmp.path().to_path_buf();
        std::fs::write(tmp.path().join("user"), b"").unwrap();
        std::fs::write(tmp.path().join("net"), b"").unwrap();
        let pid = std::process::id();
        fake_bin(
            &cfg.crun_bin,
            &format!(
                r#"echo "$@" >> "$0.log"
case "$3" in create) cp "$5/config.json" "$0.cfg";; state) echo '{{"pid":{pid}}}';; esac"#
            ),
        );
        fake_bin(
            cfg.pasta_bin.as_deref().unwrap(),
            r#"echo "$@" > "$0.args"
while [ "$1" != --pid ]; do shift; done
echo $$ > "$2"
exec sleep 30"#,
        );
        let plan = uidmap::build_id_map_plan(
            1000,
            1000,
            "alice",
            Some("alice:100000:65536\n"),
            Some("alice:100000:65536\n"),
            Some(PathBuf::from("/usr/bin/newuidmap")),
            Some(PathBuf::from("/usr/bin/newgidmap")),
        );
        let driver = CrunDirectDriver::new(cfg);
        let mut guard = driver
            .start_network_holder(
                "l-a",
                &[],
                &[],
                &bundle,
                net::CrunEgressMode::Direct,
                None,
                Some(&plan),
            )
            .await
            .unwrap()
            .unwrap();

        let holder: Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join("crun-fake.cfg")).unwrap())
                .unwrap();
        assert_eq!(holder["linux"]["uidMappings"][1]["size"], 65536);
        assert_eq!(holder["linux"]["gidMappings"][1]["hostID"], 100000);
        let args = std::fs::read_to_string(tmp.path().join("pasta-fake.args")).unwrap();
        assert!(args.contains(&format!("--userns /proc/{pid}/ns/user")), "{args}");
        assert!(args.contains(&format!("--netns /proc/{pid}/ns/net")), "{args}");
        assert!(args.contains("--no-netns-quit") && !args.contains("sleep"), "{args}");
        // what the sandbox joins stays valid after the holder is gone
        let (net_ns, user_ns) = guard.ns_paths().unwrap();
        let link = |p: &Path| std::fs::read_link(p).unwrap();
        assert_eq!(link(&user_ns), link(Path::new("/proc/self/ns/user")));
        assert_eq!(link(&net_ns), link(Path::new("/proc/self/ns/net")));
        let log = std::fs::read_to_string(tmp.path().join("crun-fake.log")).unwrap();
        assert!(log.lines().last().unwrap().ends_with("delete --force l-a-netns"), "{log}");
        assert!(!bundle.join("netholder").exists());
        guard.shutdown().await;
    }

    /// `start_network_holder` with a multi-uid plan against fake binaries; returns the error and crun log.
    async fn failing_holder(tmp: &Path, crun_case: &str, own_ns: bool) -> (String, String) {
        let bundle = tmp.join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.join("state"), tmp.join("rootfs"));
        cfg.crun_bin = tmp.join("crun-fake");
        cfg.pasta_bin = Some(tmp.join("pasta-fake"));
        if !own_ns {
            cfg.own_ns_dir = tmp.to_path_buf();
            std::fs::write(tmp.join("user"), b"").unwrap();
            std::fs::write(tmp.join("net"), b"").unwrap();
        }
        let pid = std::process::id();
        fake_bin(
            &cfg.crun_bin,
            &format!(
                r#"echo "$@" >> "$0.log"
case "$3" in {crun_case} state) echo '{{"pid":{pid}}}';; esac"#
            ),
        );
        fake_bin(cfg.pasta_bin.as_deref().unwrap(), r#"echo ran > "$0.args"; exit 1"#);
        let plan = uidmap::build_id_map_plan(
            1000,
            1000,
            "alice",
            Some("alice:100000:65536\n"),
            Some("alice:100000:65536\n"),
            Some(PathBuf::from("/usr/bin/newuidmap")),
            Some(PathBuf::from("/usr/bin/newgidmap")),
        );
        let driver = CrunDirectDriver::new(cfg);
        let err = driver
            .start_network_holder("l-a", &[], &[], &bundle, net::CrunEgressMode::Direct, None, Some(&plan))
            .await
            .err()
            .expect("must fail")
            .to_string();
        assert!(!bundle.join("netholder").exists());
        let log = std::fs::read_to_string(tmp.join("crun-fake.log")).unwrap();
        assert!(log.lines().last().unwrap().ends_with("delete --force l-a-netns"), "{log}");
        (err, log)
    }

    #[tokio::test]
    async fn netns_holder_and_pasta_failures_roll_back() {
        let tmp = tempfile::tempdir().unwrap();
        let (err, _) = failing_holder(tmp.path(), "create) exit 1;;", false).await;
        assert!(err.contains("netns holder create"), "{err}");
        assert!(!tmp.path().join("pasta-fake.args").exists());

        let tmp = tempfile::tempdir().unwrap();
        let (err, _) = failing_holder(tmp.path(), "", false).await;
        assert!(err.contains("pasta exited early"), "{err}");
    }

    #[tokio::test]
    async fn allowlist_listener_failure_registers_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("state"), tmp.path().join("rootfs"));
        let table = Arc::new(crate::wire::SandboxTable::default());
        cfg.egress_table = Some(table.clone());
        let driver = CrunDirectDriver::new(cfg);
        // joining our own user namespace is refused by the kernel, so the helper never runs
        let own = |kind: &str| std::fs::File::open(format!("/proc/self/ns/{kind}")).unwrap();
        let ns = userns::NsFds {
            user: own("user").into(),
            net: Some(own("net").into()),
        };
        let ip = driver.loopback_pool.alloc().unwrap();
        let err = driver
            .allowlist_guard("l-a", &["example.com".into()], ip, ns)
            .await
            .err()
            .expect("must fail");
        assert!(err.to_string().contains("listen in sandbox netns"), "{err}");
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_none());
    }

    /// A driver whose `crun state` reports this test process as the init of every sandbox,
    /// and whose bind helper is `bind`.
    fn rebind_fixture(
        tmp: &Path,
        meta: &str,
        status: &str,
        bind: TestBind,
    ) -> (CrunDirectDriver, Arc<crate::wire::SandboxTable>) {
        let state = tmp.join("state");
        bundle_with_meta(&state, "l-a", meta);
        let mut cfg = CrunDirectCfg::new(state, tmp.join("rootfs"));
        let table = Arc::new(crate::wire::SandboxTable::default());
        cfg.egress_table = Some(table.clone());
        cfg.own_ns_dir = tmp.to_path_buf();
        for kind in ["user", "net"] {
            std::fs::write(tmp.join(kind), "").unwrap();
        }
        cfg.crun_bin = tmp.join("crun-fake");
        let pid = std::process::id();
        fake_bin(
            &cfg.crun_bin,
            &format!(r#"echo '{{"status":"{status}","pid":{pid}}}'"#),
        );
        let mut driver = CrunDirectDriver::new(cfg);
        driver.test_bind = Some(bind);
        (driver, table)
    }

    fn counting_bind(calls: Arc<std::sync::atomic::AtomicUsize>, busy: bool) -> TestBind {
        Arc::new(move |ports: &[u16]| {
            calls.fetch_add(1, Ordering::SeqCst);
            if busy {
                return Err(std::io::ErrorKind::AddrInUse.into());
            }
            ports
                .iter()
                .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
                .collect()
        })
    }

    fn egress_entry(table: &crate::wire::SandboxTable) -> bool {
        (1..=4).any(|h| {
            let ip = IpAddr::from([127, 10, 0, h]);
            crate::egress::proxy::PolicyLookup::policy_for(table, ip).is_some()
        })
    }

    fn has_guard(driver: &CrunDirectDriver) -> bool {
        let guards = driver.active_guards.lock().unwrap();
        guards.get("l-a").is_some_and(|g| g.net_guard.is_some())
    }

    const ALLOW_META: &str =
        r#"{"owner":"local","egress":"proxy_allowlist","egress_allow":["example.com"]}"#;

    #[tokio::test]
    async fn rebind_restores_running_and_paused_allowlist_sandboxes() {
        for status in ["running", "paused"] {
            let tmp = tempfile::tempdir().unwrap();
            let calls = Arc::default();
            let bind = counting_bind(Arc::clone(&calls), false);
            let (driver, table) = rebind_fixture(tmp.path(), ALLOW_META, status, bind);
            driver.rebind_allowlist().await;
            assert!(has_guard(&driver) && egress_entry(&table), "{status}");
            driver.rebind_allowlist().await;
            assert_eq!(calls.load(Ordering::SeqCst), 1, "already attached");
        }
    }

    #[tokio::test]
    async fn rebind_on_a_busy_port_retries_once_and_gives_no_egress() {
        let tmp = tempfile::tempdir().unwrap();
        let calls = Arc::default();
        let bind = counting_bind(Arc::clone(&calls), true);
        let (driver, table) = rebind_fixture(tmp.path(), ALLOW_META, "running", bind);
        driver.rebind_allowlist().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(!has_guard(&driver) && !egress_entry(&table));
    }

    #[tokio::test]
    async fn rebind_skips_direct_sandboxes() {
        let tmp = tempfile::tempdir().unwrap();
        let calls = Arc::default();
        let bind = counting_bind(Arc::clone(&calls), false);
        let meta = r#"{"owner":"local","egress":"direct"}"#;
        let (driver, table) = rebind_fixture(tmp.path(), meta, "running", bind);
        driver.rebind_allowlist().await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!has_guard(&driver) && !egress_entry(&table));
    }

    #[tokio::test]
    async fn rebind_refuses_namespaces_that_are_not_the_sandboxes() {
        let me = |kind: &str| {
            let m = std::fs::metadata(format!("/proc/self/ns/{kind}")).unwrap();
            [m.dev(), m.ino()]
        };
        let meta = |net_ino: u64| {
            json!({"owner":"local","egress":"proxy_allowlist",
                   "userns_id": me("user"), "netns_id": [me("net")[0], net_ino]})
            .to_string()
        };
        for (ino, ok) in [(me("net")[1], true), (me("net")[1] + 1, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let calls = Arc::default();
            let bind = counting_bind(Arc::clone(&calls), false);
            let (driver, table) = rebind_fixture(tmp.path(), &meta(ino), "running", bind);
            driver.rebind_allowlist().await;
            assert_eq!((has_guard(&driver), egress_entry(&table)), (ok, ok));
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(ok));
        }
    }

    #[tokio::test]
    async fn rebind_waits_for_a_lifecycle_operation_on_the_same_sandbox() {
        let tmp = tempfile::tempdir().unwrap();
        let calls = Arc::default();
        let bind = counting_bind(Arc::clone(&calls), false);
        let (driver, _) = rebind_fixture(tmp.path(), ALLOW_META, "running", bind);
        let held = driver.lock_id("l-a").await;
        let blocked = tokio::time::timeout(Duration::from_millis(300), driver.rebind_one("l-a"));
        assert!(blocked.await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(held);
        driver.rebind_one("l-a").await.unwrap();
        assert!(has_guard(&driver));
    }

    #[tokio::test]
    async fn a_failed_allowlist_guard_leaves_the_address_with_its_caller() {
        let tmp = tempfile::tempdir().unwrap();
        let bind = counting_bind(Arc::default(), false);
        let (driver, _) = rebind_fixture(tmp.path(), ALLOW_META, "running", bind);
        let ns = || userns::NsFds {
            user: std::fs::File::open(tmp.path().join("user")).unwrap().into(),
            net: Some(std::fs::File::open(tmp.path().join("net")).unwrap().into()),
        };
        let ip = driver.loopback_pool.alloc().unwrap();
        let guard = driver.allowlist_guard("l-a", &[], ip, ns()).await.unwrap();
        assert!(driver.loopback_pool.is_used(ip));
        drop(guard);
        assert!(!driver.loopback_pool.is_used(ip), "a guard that is up owns the lease");
    }

    #[tokio::test]
    async fn netns_holder_sharing_our_namespaces_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (err, _) = failing_holder(tmp.path(), "", true).await;
        assert!(err.contains("its own user namespace"), "{err}");
        assert!(!tmp.path().join("pasta-fake.args").exists());
    }

    #[tokio::test]
    async fn restart_fails_closed_when_config_cannot_be_rewritten() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let bundle = bundle_with_meta(&state, "l-a", r#"{"owner":"local","egress":"direct"}"#);
        std::fs::write(
            bundle.join("config.json"),
            r#"{"linux":{"namespaces":[{"type":"network","path":"/proc/1/fd/9"}]}}"#,
        )
        .unwrap();
        std::fs::create_dir(bundle.join("config.json.tmp")).unwrap(); // injected write failure
        let mut cfg = CrunDirectCfg::new(state, tmp.path().join("rootfs"));
        cfg.rootless = false;
        cfg.crun_bin = tmp.path().join("crun-fake");
        cfg.pasta_bin = Some(tmp.path().join("pasta-fake"));
        let pid = std::process::id();
        fake_bin(
            &cfg.crun_bin,
            &format!(
                r#"echo "$@" >> "$0.log"
case "$3" in state) echo '{{"pid":{pid}}}';; esac"#
            ),
        );
        fake_bin(
            cfg.pasta_bin.as_deref().unwrap(),
            r#"sleep 30 &
echo $$ > "$0.pid"
while [ "$1" != --pid ]; do shift; done
echo $$ > "$2"
wait"#,
        );
        let err = CrunDirectDriver::new(cfg)
            .restart("l-a")
            .await
            .expect_err("stale config must not be recreated")
            .to_string();
        assert!(err.contains("write config.json"), "{err}");
        let log = std::fs::read_to_string(tmp.path().join("crun-fake.log")).unwrap();
        assert!(!log.contains("create"), "{log}");
        let pasta = std::fs::read_to_string(tmp.path().join("pasta-fake.pid")).unwrap();
        assert!(!Path::new("/proc").join(pasta.trim()).exists(), "pasta left running");
    }

    /// A bundle with this meta egress and a driver whose `crun`/`pasta` only log their calls.
    fn egress_meta_driver(tmp: &Path, egress: &str) -> CrunDirectDriver {
        let state = tmp.join("state");
        let meta = format!(r#"{{"owner":"local","egress":{egress}}}"#);
        let bundle = bundle_with_meta(&state, "l-a", &meta);
        std::fs::write(bundle.join("config.json"), r#"{"linux":{"namespaces":[]}}"#).unwrap();
        let mut cfg = CrunDirectCfg::new(state, tmp.join("rootfs"));
        cfg.rootless = false;
        cfg.crun_bin = tmp.join("crun-fake");
        cfg.pasta_bin = Some(tmp.join("pasta-fake"));
        let pid = std::process::id();
        fake_bin(
            &cfg.crun_bin,
            &format!(
                r#"echo "$@" >> "$0.log"
case "$3" in state) echo '{{"pid":{pid}}}';; esac"#
            ),
        );
        fake_bin(cfg.pasta_bin.as_deref().unwrap(), r#"echo "$@" >> "$0.log""#);
        CrunDirectDriver::new(cfg)
    }

    #[tokio::test]
    async fn restart_keeps_egress_none_without_holder_or_pasta() {
        let tmp = tempfile::tempdir().unwrap();
        let drv = egress_meta_driver(tmp.path(), r#""none""#);
        // rootful stops at the "as root" refusal, after the network would have been set up
        let err = drv.restart("l-a").await.unwrap_err();
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("as root")), "{err:?}");
        assert_eq!(drv.loopback_pool.allocated_count(), 0);
        assert!(!tmp.path().join("pasta-fake.log").exists(), "pasta ran");
        let log = std::fs::read_to_string(tmp.path().join("crun-fake.log")).unwrap();
        assert!(!log.contains("netns"), "{log}");
    }

    #[tokio::test]
    async fn restart_refuses_an_unknown_egress_and_leaves_the_sandbox_running() {
        for egress in [r#""open""#, "7"] {
            let tmp = tempfile::tempdir().unwrap();
            let drv = egress_meta_driver(tmp.path(), egress);
            let err = drv.restart("l-a").await.unwrap_err().to_string();
            assert!(err.contains("unknown egress"), "{err}");
            assert!(!tmp.path().join("crun-fake.log").exists(), "crun ran");
        }
    }

    #[tokio::test]
    async fn rebind_gives_no_listener_to_egress_none_or_unknown() {
        for egress in [r#""none""#, r#""open""#] {
            let tmp = tempfile::tempdir().unwrap();
            let drv = egress_meta_driver(tmp.path(), egress);
            let res = drv.rebind_one("l-a").await;
            assert_eq!(res.is_ok(), egress.contains("none"), "{egress}: {res:?}");
            assert!(!tmp.path().join("crun-fake.log").exists(), "crun ran for {egress}");
        }
    }

    #[test]
    fn oci_spec_of_egress_none_has_only_a_localhost_hosts_file() {
        let mut spec = sample_spec();
        spec.egress = serde_json::from_str(r#""none""#).expect("none is a policy");
        let ns = CrunDirectNetSpec {
            egress_mode: net::CrunEgressMode::None,
            proxy_port: 3128,
            pkg_cache: None,
            etc_hosts_path: Some(PathBuf::from("/tmp/bundle/etc/hosts")),
            netns_path: None,
            userns_path: None,
        };
        let oci = build_oci_spec(&spec, Path::new("/r"), Path::new("/w"), true, Some(&ns), &[]).unwrap();
        let dests: Vec<&str> = oci["mounts"].as_array().unwrap().iter().filter_map(|m| m["destination"].as_str()).collect();
        assert!(dests.contains(&"/etc/hosts") && !dests.contains(&"/etc/resolv.conf"), "{dests:?}");
        assert!(!oci["process"]["env"].to_string().contains("PROXY"));
    }

    #[tokio::test]
    async fn restart_as_root_is_rejected_without_crun_create() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let bundle = bundle_with_meta(&state, "l-a", r#"{"owner":"local","egress":"direct"}"#);
        std::fs::write(bundle.join("config.json"), r#"{"linux":{"namespaces":[]}}"#).unwrap();
        let mut cfg = CrunDirectCfg::new(state, tmp.path().join("rootfs"));
        cfg.rootless = false;
        cfg.crun_bin = tmp.path().join("crun-fake");
        cfg.pasta_bin = Some(tmp.path().join("pasta-fake"));
        let pid = std::process::id();
        fake_bin(
            &cfg.crun_bin,
            &format!(
                r#"echo "$@" >> "$0.log"
case "$3" in state) echo '{{"pid":{pid}}}';; esac"#
            ),
        );
        fake_bin(
            cfg.pasta_bin.as_deref().unwrap(),
            r#"sleep 30 &
echo $$ > "$0.pid"
while [ "$1" != --pid ]; do shift; done
echo $$ > "$2"
wait"#,
        );
        let err = CrunDirectDriver::new(cfg).restart("l-a").await.unwrap_err();
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("as root")), "{err:?}");
        let log = std::fs::read_to_string(tmp.path().join("crun-fake.log")).unwrap();
        assert!(!log.contains("create"), "{log}");
        let pasta = std::fs::read_to_string(tmp.path().join("pasta-fake.pid")).unwrap();
        assert!(!Path::new("/proc").join(pasta.trim()).exists(), "pasta left running");
    }

    #[tokio::test]
    async fn start_of_a_stopped_sandbox_recreates_it_instead_of_crun_start() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        bundle_with_meta(&state, "l-a", r#"{"owner":"local","egress":"direct"}"#);
        let mut cfg = CrunDirectCfg::new(state, tmp.path().join("rootfs"));
        cfg.rootless = true;
        cfg.crun_bin = tmp.path().join("crun-fake");
        fake_bin(
            &cfg.crun_bin,
            r#"echo "$@" >> "$0.log"
case "$3" in state) echo '{"status":"stopped"}';; esac"#,
        );
        // the recreate path reads meta.layers; a bundle without them says so instead of `crun start`
        let err = CrunDirectDriver::new(cfg)
            .start("l-a")
            .await
            .expect_err("legacy bundle")
            .to_string();
        assert!(err.contains("older ctnode"), "{err}");
        let log = std::fs::read_to_string(tmp.path().join("crun-fake.log")).unwrap();
        assert!(!log.contains("start l-a"), "{log}");
    }

    #[tokio::test]
    async fn startup_sweep_removes_only_leftover_netns_holders() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        for d in ["netns-root/l-a-netns", "netns-root/other", "bundles/l-a/netholder/rootfs", "bundles/l-a/work"] {
            std::fs::create_dir_all(state.join(d)).unwrap();
        }
        let crun = tmp.path().join("crun-fake");
        fake_bin(&crun, r#"echo "$@" >> "$0.log""#);
        sweep_netns_holders(&state, &crun).await;
        let log = std::fs::read_to_string(tmp.path().join("crun-fake.log")).unwrap();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("delete --force l-a-netns"), "{log}");
        assert!(!state.join("bundles/l-a/netholder").exists());
        assert!(state.join("bundles/l-a/work").exists());
    }

    /// Host only (real crun + subuid): `CTNODE_IT_BIN=<ctnode> CTNODE_IT_DIR=<new dir>
    /// CTNODE_IT_HOME=<CTNODE_HOME copy with the blobs of `CTNODE_IT_IMAGE`>`.
    #[tokio::test]
    #[ignore = "needs real crun, subuid ranges, a built ctnode and local image blobs"]
    async fn real_disk_used_of_a_stopped_sandbox_counts_sub_uid_files() {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} unset"));
        let base = PathBuf::from(env("CTNODE_IT_DIR"));
        let layout = crate::layout::HomeLayout::new(
            PathBuf::from(env("CTNODE_IT_HOME")),
            base.join("cache"),
            base.join("run"),
        );
        let mut cfg = CrunDirectCfg::new(base.join("state"), base.join("rootfs"));
        cfg.helper_bin = env("CTNODE_IT_BIN").into();
        cfg.layout = Some(layout);
        std::fs::create_dir_all(&cfg.state_root).unwrap();
        let driver = CrunDirectDriver::new(cfg.clone());
        let spec: SandboxSpec = serde_json::from_value(json!({
            "key": "l-r5du", "image": env("CTNODE_IT_IMAGE"), "cpus": 1.0, "cpu_weight": 100,
            "memory_bytes": 512u64 << 20, "swap_bytes": 0, "pids": 256, "nofile": 1024,
            "disk_bytes": 1u64 << 30, "egress": "direct", "egress_allow": [], "labels": {},
        }))
        .unwrap();
        let id = driver.create(&spec).await.expect("create");
        let script = "mkdir -p /var/lib/pg && dd if=/dev/zero of=/var/lib/pg/big bs=1M count=300 \
                      && chown -R 999:999 /var/lib/pg && chmod 700 /var/lib/pg";
        let req: ExecReq = serde_json::from_value(json!({
            "argv": ["sh", "-c", script], "workdir": null, "env": [], "timeout_secs": 60, "cap": 4096,
        }))
        .unwrap();
        let wrote = driver.exec(&id, req).await;
        driver.stop(&id, 2).await.expect("stop");
        let used = driver.disk_used(&id).await;
        // a restarted daemon has no cached value either
        let fresh = CrunDirectDriver::new(cfg.clone()).disk_used(&id).await;
        let from_host = std::fs::read_dir(cfg.state_root.join("bundles/l-r5du/upper/var/lib/pg"))
            .map(drop)
            .map_err(|e| e.kind());
        driver.remove(&id, true).await.expect("remove");
        println!("exec={wrote:?}\nused={used:?} fresh={fresh:?} from_host={from_host:?}");
        assert_eq!(from_host, Err(std::io::ErrorKind::PermissionDenied));
        for n in [used, fresh] {
            let n = n.unwrap().unwrap();
            assert!((300u64 << 20..400 << 20).contains(&n), "{n}");
        }
    }

    fn bundle_with_meta(state_root: &Path, id: &str, meta: &str) -> PathBuf {
        let b = state_root.join("bundles").join(id);
        std::fs::create_dir_all(b.join("upper")).unwrap();
        std::fs::write(b.join("meta.json"), meta).unwrap();
        b
    }

    #[test]
    fn meta_records_the_disk_ceilings() {
        let spec = sample_spec();
        let m = bundle_meta(&spec);
        assert_eq!(m["disk_bytes"], 512u64 << 20);
    }

    #[tokio::test]
    async fn disk_limits_default_to_2gib() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        bundle_with_meta(&root, "l-old", r#"{"owner":"server","egress":"direct"}"#);
        bundle_with_meta(
            &root,
            "l-new",
            r#"{"owner":"local","disk_bytes":5}"#,
        );
        let mut cfg = CrunDirectCfg::new(root, tmp.path().join("rootfs"));
        cfg.crun_bin = PathBuf::from("/bin/false");
        let driver = CrunDirectDriver::new(cfg);
        let all = driver.disk_limits();
        assert_eq!(all["l-old"], (2 << 30, false));
        assert_eq!(all["l-new"], (5, true));
        // no container: stopped and never measured, so the ceiling
        assert_eq!(driver.disk_used("l-old").await.unwrap(), Some(2 << 30));
    }

    #[tokio::test]
    async fn disk_used_enters_the_init_userns_when_du_is_denied() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        let locked = bundle_with_meta(&root, "l-a", r#"{"owner":"server"}"#).join("upper/locked");
        std::fs::create_dir(&locked).unwrap();
        let mut cfg = CrunDirectCfg::new(root, tmp.path().join("rootfs"));
        cfg.crun_bin = tmp.path().join("crun-fake");
        cfg.nsenter_bin = tmp.path().join("nsenter-fake");
        fake_bin(&cfg.crun_bin, r#"echo '{"status":"running","pid":4242}'"#);
        fake_bin(
            &cfg.nsenter_bin,
            r#"echo "$@" > "$0.args"; printf '8192\ttotal\n'"#,
        );
        let driver = CrunDirectDriver::new(cfg.clone());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0)).unwrap();
        let used = driver.disk_used("l-a").await;
        // unmeasurable while running is an error, never a partial total
        fake_bin(&cfg.nsenter_bin, "exit 1");
        let failed = CrunDirectDriver::new(cfg).disk_used("l-a").await;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(used.unwrap(), Some(8192));
        let args = std::fs::read_to_string(tmp.path().join("nsenter-fake.args")).unwrap();
        assert!(
            args.starts_with("-U --preserve-credentials -t 4242 -- "),
            "{args}"
        );
        assert!(failed.is_err(), "{failed:?}");
    }

    #[tokio::test]
    async fn xfer_put_and_get_roundtrip_on_driver() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("crun");
        let bundle = state_root.join("bundles").join("l-sb-xfer");
        std::fs::create_dir_all(bundle.join("work")).unwrap();

        let cfg = CrunDirectCfg::new(state_root, tmp.path().join("rootfs"));
        let driver = CrunDirectDriver::new(cfg);
        assert!(driver.supports("xfer1") && driver.supports("egress_none"));

        driver.xfer_put_open("x1", 1024).await.unwrap();
        driver.xfer_put_chunk("x1", 0, b"hello ".to_vec()).await.unwrap();
        driver.xfer_put_chunk("x1", 1, b"crun!".to_vec()).await.unwrap();
        let (written, unpacked) = driver
            .xfer_put_commit("l-sb-xfer", "x1", "sub/msg.txt", false, 0)
            .await
            .unwrap();
        assert_eq!(written, 11);
        assert_eq!(unpacked, 11);

        let sz = driver
            .xfer_get_open("l-sb-xfer", "g1", "sub/msg.txt", false, 1024)
            .await
            .unwrap();
        assert_eq!(sz, 11);
        let data = driver.xfer_get_read("g1", 0, 64).await.unwrap();
        assert_eq!(data, b"hello crun!");
        driver.xfer_close("g1").await.unwrap();
    }

    #[tokio::test]
    async fn daemon_side_writes_mark_the_sandbox_for_measurement() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        let bundle = bundle_with_meta(&root, "l-a", r#"{"owner":"server"}"#);
        std::fs::create_dir_all(bundle.join("work")).unwrap();
        let driver = CrunDirectDriver::new(CrunDirectCfg::new(root, tmp.path().join("rootfs")));
        let mut tar = tar::Builder::new(Vec::new());
        tar.finish().unwrap();
        driver.archive_put("l-a", "/work", tar.into_inner().unwrap()).await.unwrap();
        assert!(driver.disk_meter.is_dirty("l-a"), "archive_put");

        driver.disk_meter.forget("l-a");
        driver.xfer_put_open("x1", 100).await.unwrap();
        driver.xfer_put_chunk("x1", 0, b"hi".to_vec()).await.unwrap();
        driver.xfer_put_commit("l-a", "x1", "f", false, 100).await.unwrap();
        assert!(driver.disk_meter.is_dirty("l-a"), "xfer_put_commit");

        driver.disk_meter.forget("l-a");
        std::fs::write(bundle.join("console.log"), vec![7u8; 100]).unwrap();
        driver.rotate_logs(&[("l-a".to_string(), (40u64, true))].into()).await;
        assert!(driver.disk_meter.is_dirty("l-a"), "rotation");
    }

    #[tokio::test]
    async fn cgroup_dir_comes_from_the_crun_status_file() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        let driver = CrunDirectDriver::new(cfg);
        assert_eq!(driver.cgroup_dir("l-sb-1").await, None);
        let state = tmp.path().join("crun/root/l-sb-1");
        std::fs::create_dir_all(&state).unwrap();
        // shape written by crun 1.21
        std::fs::write(state.join("status"), br#"{"pid":1,"cgroup-path":"/user.slice/app.slice/l-sb-1","scope":""}"#).unwrap();
        assert_eq!(
            driver.cgroup_dir("l-sb-1").await,
            Some("/sys/fs/cgroup/user.slice/app.slice/l-sb-1".into())
        );
    }

    #[test]
    fn ports_meta_round_trip_and_bad_meta_refused() {
        let default_policy = ctcommon::PortPolicy::default();
        let mut spec = sample_spec();
        spec.ports = vec!["18080:8080".parse().unwrap()];
        assert_eq!(meta_ports(&bundle_meta(&spec), &default_policy).unwrap(), spec.ports);
        assert!(meta_ports(&json!({}), &default_policy).unwrap().is_empty());
        for bad in [json!(7), json!([{"host":18080,"container":1,"bind":"0.0.0.0"}])] {
            assert!(meta_ports(&json!({ "ports": bad }), &default_policy).is_err());
        }
        let public_policy = ctcommon::PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((18000, 18100)),
        };
        let pub_meta = json!({ "ports": [{"host": 18080, "container": 80, "bind": "0.0.0.0"}] });
        assert!(meta_ports(&pub_meta, &public_policy).is_ok());
        let out_of_range = json!({ "ports": [{"host": 19000, "container": 80, "bind": "0.0.0.0"}] });
        assert!(meta_ports(&out_of_range, &public_policy).is_err());
    }

    #[tokio::test]
    async fn ports_need_direct_egress_and_a_free_host_port() {
        let tmp = tempfile::tempdir().unwrap();
        let drv = egress_meta_driver(tmp.path(), r#""direct""#);
        assert!(drv.supports("ports"));
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let mut spec = sample_spec();
        spec.ports = vec![format!("{port}:80").parse().unwrap()];
        for egress in [EgressPolicy::ProxyAllowlist, EgressPolicy::None] {
            spec.egress = egress;
            let err = drv.create(&spec).await.unwrap_err().to_string();
            assert!(err.contains("ports need direct egress"), "{err}");
        }
        let err = drv
            .start_network_holder("l-a", &[], &spec.ports, tmp.path(), net::CrunEgressMode::Direct, None, None)
            .await
            .err()
            .expect("busy port")
            .to_string();
        assert!(err.contains(&format!("host port {port} unavailable")), "{err}");
        assert!(!tmp.path().join("pasta-fake.log").exists(), "pasta ran");
    }

    #[tokio::test]
    async fn restart_with_bad_ports_leaves_the_sandbox_running() {
        let tmp = tempfile::tempdir().unwrap();
        let drv = egress_meta_driver(tmp.path(), r#""direct","ports":7"#);
        let err = drv.restart("l-a").await.unwrap_err().to_string();
        assert!(err.contains("bad ports"), "{err}");
        assert!(!tmp.path().join("crun-fake.log").exists(), "crun ran");
    }

    #[tokio::test]
    async fn create_checks_ports_against_the_real_egress_mode_and_their_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let mut drv = egress_meta_driver(tmp.path(), r#""direct""#);
        let mut spec = sample_spec();
        spec.egress = EgressPolicy::Direct;
        spec.ports = vec!["18080:80".parse().unwrap()];
        spec.ports[0].host = 80;
        let err = drv.create(&spec).await.unwrap_err().to_string();
        assert!(err.contains("must be >= 1024"), "{err}");
        spec.ports[0].host = 18080;
        drv.cfg.egress_override = Some(net::CrunEgressMode::None);
        let err = drv.create(&spec).await.unwrap_err().to_string();
        assert!(err.contains("ports need direct egress"), "{err}");
    }

    #[tokio::test]
    async fn create_refuses_a_bad_egress_allow_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let drv = egress_meta_driver(tmp.path(), r#""direct""#);
        let mut spec = sample_spec();
        spec.egress_allow = vec!["1.2.3.4".into()];
        let err = drv.create(&spec).await.unwrap_err().to_string();
        assert!(err.contains("egress_allow: invalid hostname"), "{err}");
    }

    #[tokio::test]
    async fn stop_and_remove_end_the_pasta_an_earlier_daemon_left() {
        let tmp = tempfile::tempdir().unwrap();
        let mut drv = egress_meta_driver(tmp.path(), r#""direct""#);
        drv.cfg.pasta_bin = Some("/usr/bin/sleep".into());
        let record = drv.bundle_dir("l-a").join("pasta.json");
        for remove in [false, true] {
            let mut child = std::process::Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
            let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
            let starttime = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap();
            let exe = std::fs::canonicalize("/usr/bin/sleep").unwrap();
            let rec = format!(r#"{{"pid":{},"starttime":{starttime},"comm":"sleep","exe":{exe:?}}}"#, child.id());
            std::fs::write(&record, rec).unwrap();
            if remove {
                drv.remove("l-a", false).await.unwrap();
            } else {
                drv.stop("l-a", 1).await.unwrap();
            }
            let status = child.try_wait().unwrap();
            let _ = child.kill();
            assert!(status.is_some(), "pasta left running (remove: {remove})");
            assert!(!record.exists());
        }
    }

    #[test]
    fn build_oci_spec_supports_volumes_and_entrypoint() {
        let tmp = tempfile::tempdir().unwrap();
        let vol_dir = std::fs::canonicalize(tmp.path()).unwrap().join("data");
        std::fs::create_dir_all(&vol_dir).unwrap();

        // default entrypoint (None) keeps INIT_SCRIPT
        let spec_default = sample_spec();
        let oci_def = build_oci_spec(
            &spec_default,
            tmp.path(),
            tmp.path(),
            true,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            oci_def["process"]["args"],
            json!(["/bin/sh", "-c", INIT_SCRIPT])
        );

        // custom entrypoint + custom volumes
        let mut spec = sample_spec();
        spec.entrypoint = Some(vec!["/usr/bin/app".into(), "--serve".into()]);
        spec.volumes = vec![ctcommon::VolumeMount {
            host_path: vol_dir.clone(),
            container_path: "/var/lib/app".into(),
            readonly: true,
        }];
        let oci = build_oci_spec(&spec, tmp.path(), tmp.path(), true, None, &[]).unwrap();
        assert_eq!(oci["process"]["args"], json!(["/usr/bin/app", "--serve"]));
        assert!(oci["linux"]["seccomp"].is_object());
        assert_eq!(oci["process"]["noNewPrivileges"], json!(true));
        let mounts = oci["mounts"].as_array().unwrap();
        let m = mounts
            .iter()
            .find(|m| m["destination"] == "/var/lib/app")
            .expect("custom volume mounted");
        assert_eq!(m["source"], vol_dir.to_string_lossy().as_ref());
        assert_eq!(m["options"], json!(["rbind", "ro", "nosuid", "nodev"]));

        // invalid volume rejected fail-closed
        spec.volumes[0].container_path = "/etc/evil".into();
        assert!(build_oci_spec(&spec, tmp.path(), tmp.path(), true, None, &[]).is_err());
    }
}
