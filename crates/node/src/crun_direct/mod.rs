//! Direct OCI sandbox driver calling `crun` without Podman or `conmon`.
//! Manages OCI bundles under `<state_root>/<id>` with optional rootless userns and `pasta` networking.
pub mod image_store;
pub mod net;
pub mod ops;
pub mod storage;
pub mod uidmap;
pub mod volumes;

use crate::driver::{DriverKind, SandboxDriver};
use crate::front::Owner;
use crate::hostmem;
use crate::layout::HomeLayout;
use crate::monitor::{self, WorkMeter};
use crate::wire::SandboxTable;
use ctcommon::limits::{EgressPolicy, SandboxSpec};
use ctcommon::runtime::{
    ExecOut, ExecReq, NodeCapacity, ResourceUpdate, RtError, RtResult, Runtime, SandboxInfo,
    SandboxState,
};
use ctcommon::storage::FEATURE_DATA;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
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
    pub node_id: String,
    pub upper_mode: storage::UpperMode,
    pub egress_table: Option<Arc<SandboxTable>>,
    pub proxy_port: u16,
    pub pkgcache_port: Option<u16>,
    pub pkgcache_routes: Vec<String>,
    pub pkgcache_cfg_dir: Option<PathBuf>,
    pub pkgcache_ready: Arc<AtomicBool>,
    pub egress_override: Option<net::CrunEgressMode>,
    pub secrets_dir: Option<PathBuf>,
    /// Owner policy does not allow crun (no `allow_unsafe = ["crun"]`): server sandboxes are refused (local ones run).
    pub refuse_server: bool,
    /// `nsenter` used to read, inside a running sandbox's user namespace, what `du` is denied.
    pub nsenter_bin: PathBuf,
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
            .field("node_id", &self.node_id)
            .field("upper_mode", &self.upper_mode)
            .field("has_egress_table", &self.egress_table.is_some())
            .field("proxy_port", &self.proxy_port)
            .field("pkgcache_port", &self.pkgcache_port)
            .field("pkgcache_routes", &self.pkgcache_routes)
            .field("pkgcache_cfg_dir", &self.pkgcache_cfg_dir)
            .field("pkgcache_ready", &self.pkgcache_ready.load(Ordering::Relaxed))
            .field("egress_override", &self.egress_override)
            .field("secrets_dir", &self.secrets_dir)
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
            state_root,
            rootfs_dir,
            rootless,
            cmd_timeout: Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS),
            layout: None,
            node_id: "local".to_string(),
            upper_mode: detect_upper_mode_from_env(),
            egress_table: None,
            proxy_port: 3128,
            pkgcache_port: None,
            pkgcache_routes: Vec::new(),
            pkgcache_cfg_dir: None,
            pkgcache_ready: Arc::new(AtomicBool::new(false)),
            egress_override: None,
            secrets_dir: None,
            monitor_interval: monitor::MonitorCfg::default().interval,
            refuse_server: false,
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

fn is_same_file(open: &std::fs::File, other: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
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

/// Point the bundle's network/user namespaces at `ns` (`(net, user)`), or make them fresh ones.
fn rewrite_namespaces(bundle: &Path, ns: Option<&(PathBuf, PathBuf)>, rootless: bool) -> RtResult<()> {
    let bad = || RtError::Other("crun-direct: read bundle config.json for recreate".into());
    let mut cfg: Value = std::fs::read(bundle.join("config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(bad)?;
    let linux = cfg.get_mut("linux").and_then(Value::as_object_mut).ok_or_else(bad)?;
    let entries = linux.get_mut("namespaces").and_then(Value::as_array_mut).ok_or_else(bad)?;
    for entry in entries.iter_mut() {
        let (kind, path) = match entry.get("type").and_then(Value::as_str) {
            Some("network") => ("network", ns.map(|(net, _)| net)),
            Some("user") if rootless => ("user", ns.map(|(_, user)| user)),
            _ => continue,
        };
        *entry = match path {
            Some(p) => json!({ "type": kind, "path": p.to_string_lossy() }),
            None => json!({ "type": kind }),
        };
    }
    if rootless {
        if ns.is_some() {
            linux.remove("uidMappings");
            linux.remove("gidMappings");
        } else if !linux.contains_key("uidMappings") || !linux.contains_key("gidMappings") {
            let plan = uidmap::detect_id_map_plan();
            linux.insert("uidMappings".into(), plan.oci_uid_mappings_json());
            linux.insert("gidMappings".into(), plan.oci_gid_mappings_json());
        }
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
    lines.push(match storage::detect_backend() {
        Ok(storage::OverlayBackend::KernelOverlay { userxattr: true }) => {
            "overlayfs: ok (kernel userxattr)".to_string()
        }
        Ok(storage::OverlayBackend::KernelOverlay { userxattr: false }) => {
            "overlayfs: ok (kernel)".to_string()
        }
        Ok(storage::OverlayBackend::FuseOverlayfs { bin }) => {
            format!("overlayfs: ok (fuse-overlayfs: {})", bin.display())
        }
        Err(e) => format!("overlayfs: unavailable ({e})"),
    });
    lines.push(uidmap::detect_id_map_plan().doctor_line());
    lines.push(disk_cap_line(detect_upper_mode_from_env()));
    lines
}

pub fn format_doctor_lines(crun: Option<&Path>, pasta: Option<&Path>) -> Vec<String> {
    let crun_line = match crun {
        Some(p) => format!("crun: ok ({})", p.display()),
        None => "crun: not found (--runtime crun unavailable)".to_string(),
    };
    let pasta_line = match pasta {
        Some(p) => format!("pasta: ok ({})", p.display()),
        None => "pasta: not found (crun-direct will use isolated no-net)".to_string(),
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
    data_mount: Option<&volumes::VolumeHandle>,
    id_map: Option<&uidmap::IdMapPlan>,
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

    let net_ns_entry = match net_spec.and_then(|ns| ns.netns_path.as_ref()) {
        Some(p) => json!({ "type": "network", "path": p.to_string_lossy() }),
        None => json!({ "type": "network" }),
    };
    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
        net_ns_entry,
        json!({ "type": "cgroup" }),
    ];
    let mut linux = serde_json::Map::new();
    if rootless {
        if let Some(userns_path) = net_spec.and_then(|ns| ns.userns_path.as_ref()) {
            namespaces.push(json!({ "type": "user", "path": userns_path.to_string_lossy() }));
        } else {
            namespaces.push(json!({ "type": "user" }));
            let detected;
            let plan = match id_map {
                Some(p) => p,
                None => {
                    detected = uidmap::detect_id_map_plan();
                    &detected
                }
            };
            linux.insert("uidMappings".into(), plan.oci_uid_mappings_json());
            linux.insert("gidMappings".into(), plan.oci_gid_mappings_json());
        }
    }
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
    if let Some(vol) = data_mount {
        mounts.push(vol.oci_data_mount_json());
    }
    for (name, host_path) in staged_secrets {
        mounts.push(json!({
            "destination": format!("{}/{name}", crate::secrets::SANDBOX_SECRETS_MOUNT),
            "type": "bind",
            "source": host_path.to_string_lossy(),
            "options": ["rbind", "ro", "nosuid", "nodev", "noexec"]
        }));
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
        if ns.egress_mode != net::CrunEgressMode::None {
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

    Ok(json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 60; done"],
            "env": env,
            "cwd": "/work",
            "noNewPrivileges": true,
            "rlimits": rlimits,
            "capabilities": {
                "bounding": [],
                "effective": [],
                "inheritable": [],
                "permitted": [],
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

fn disk_cap_line(upper: storage::UpperMode) -> String {
    let ram = match upper {
        storage::UpperMode::RamEphemeral { .. } => ", upper tmpfs (ram mode)",
        storage::UpperMode::Disk => "",
    };
    format!(
        "disk cap: soft (measured every {} s, stop on exceed: disk_bytes per sandbox, volume quota for /data; may overshoot within one interval); disk cap enforced only while daemon runs; hard: /tmp tmpfs only{ram}",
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

struct ActiveSandboxGuards {
    rootfs: Option<storage::RootfsMount>,
    vol_lock: Option<volumes::VolumeLockGuard>,
    net_guard: Option<net::NetGuard>,
}

async fn rollback_create(
    rootfs_mount: storage::RootfsMount,
    vol_lock: Option<volumes::VolumeLockGuard>,
    net_guard: Option<net::NetGuard>,
    bundle: PathBuf,
) {
    if let Some(mut ng) = net_guard {
        ng.shutdown().await;
    }
    let unmount_ok = tokio::task::spawn_blocking(move || match rootfs_mount.unmount() {
        Ok(()) => true,
        Err((mount, e)) => {
            tracing::warn!("crun-direct: rollback unmount failed: {e}");
            drop(mount);
            false
        }
    })
    .await
    .unwrap_or(false);
    drop(vol_lock);
    crate::secrets::clean_sandbox_dir(&bundle);
    if unmount_ok {
        let _ =
            tokio::task::spawn_blocking(move || uidmap::remove_dir_all_rootless(&bundle)).await;
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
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

fn resolve_snapshot_file_path(allowed_dir: &Path, url: &str) -> RtResult<PathBuf> {
    let Some(raw) = url.strip_prefix("file://") else {
        return Err(RtError::Rejected(format!(
            "crun-direct: unsupported snapshot url scheme: {url}"
        )));
    };
    let req_path = Path::new(raw);
    if req_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RtError::Rejected(format!(
            "crun-direct: path traversal in snapshot url: {url}"
        )));
    }
    std::fs::create_dir_all(allowed_dir)
        .map_err(|e| RtError::Other(format!("crun-direct: create snapshots dir: {e}")))?;
    let canon_allowed = std::fs::canonicalize(allowed_dir)
        .map_err(|e| RtError::Other(format!("crun-direct: canonicalize snapshots dir: {e}")))?;
    let parent = req_path.parent().ok_or_else(|| {
        RtError::Rejected(format!("crun-direct: invalid snapshot path: {url}"))
    })?;
    let file_name = req_path.file_name().ok_or_else(|| {
        RtError::Rejected(format!("crun-direct: missing snapshot filename: {url}"))
    })?;
    let canon_parent = std::fs::canonicalize(parent).map_err(|_| {
        RtError::Rejected(format!(
            "crun-direct: snapshot path outside allowed dir: {url}"
        ))
    })?;
    if !canon_parent.starts_with(&canon_allowed) {
        return Err(RtError::Rejected(format!(
            "crun-direct: snapshot path escapes allowed dir: {url}"
        )));
    }
    let target = canon_parent.join(file_name);
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(RtError::Rejected(format!(
                "crun-direct: snapshot target must not be a symlink: {url}"
            )));
        }
    }
    Ok(target)
}

async fn write_url_bytes(allowed_dir: &Path, url: &str, data: &[u8]) -> RtResult<()> {
    let p = resolve_snapshot_file_path(allowed_dir, url)?;
    let bytes = data.to_vec();
    tokio::task::spawn_blocking(move || std::fs::write(&p, &bytes))
        .await
        .map_err(|e| RtError::Other(format!("crun-direct: write snapshot task: {e}")))?
        .map_err(|e| RtError::Other(format!("crun-direct: write snapshot file: {e}")))?;
    Ok(())
}

async fn read_url_bytes(allowed_dir: &Path, url: &str) -> RtResult<Vec<u8>> {
    let p = resolve_snapshot_file_path(allowed_dir, url)?;
    let bytes = tokio::task::spawn_blocking(move || -> RtResult<Vec<u8>> {
        use std::io::Read;
        let meta = std::fs::symlink_metadata(&p).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RtError::NotFound
            } else {
                RtError::Other(format!("crun-direct: stat restore file: {e}"))
            }
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(RtError::Rejected(
                "crun-direct: restore source is not a regular file".into(),
            ));
        }
        if meta.len() > ops::DEFAULT_SNAPSHOT_MAX_BYTES {
            return Err(RtError::Rejected(format!(
                "crun-direct: restore file exceeds max size ({} > {})",
                meta.len(),
                ops::DEFAULT_SNAPSHOT_MAX_BYTES
            )));
        }
        let f = std::fs::File::open(&p)
            .map_err(|e| RtError::Other(format!("crun-direct: open restore file: {e}")))?;
        let mut buf = Vec::with_capacity(meta.len() as usize);
        f.take(ops::DEFAULT_SNAPSHOT_MAX_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| RtError::Other(format!("crun-direct: read restore file: {e}")))?;
        if buf.len() as u64 > ops::DEFAULT_SNAPSHOT_MAX_BYTES {
            return Err(RtError::Rejected(
                "crun-direct: restore file exceeds max size".into(),
            ));
        }
        Ok(buf)
    })
    .await
    .map_err(|e| RtError::Other(format!("crun-direct: read restore task: {e}")))??;
    Ok(bytes)
}

/// Owner of sandbox `id`: its `l-` key namespace, which the owner stored in `meta.json` must agree with.
/// `None` (hidden from every handle, fail closed): meta unreadable or unparsable, or an owner value that is not
/// exactly `local`/`server` or contradicts the key. No meta or no field: see the migration note on
/// [`legacy_local_without_owner`].
pub(crate) fn sandbox_owner(state_root: &Path, id: &str) -> Option<Owner> {
    let by_key = key_owner(id);
    let bytes = match std::fs::read(state_root.join("bundles").join(id).join("meta.json")) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(by_key),
        Err(_) => return None,
    };
    let meta: serde_json::Map<String, Value> = serde_json::from_slice(&bytes).ok()?;
    match meta.get("owner") {
        None => Some(by_key),
        Some(o) => (o.as_str() == Some(by_key.as_str())).then_some(by_key),
    }
}

/// Migration note: sandboxes created before `meta.json` stored the owner are attributed by key, so an `l-*` one that
/// the server created before that change is now treated as local. Listed for the operator; nothing is changed.
fn legacy_local_without_owner(state_root: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(state_root.join("bundles")) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|id| id.starts_with("l-"))
        .filter(|id| {
            std::fs::read(state_root.join("bundles").join(id).join("meta.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Map<String, Value>>(&b).ok())
                .is_some_and(|m| !m.contains_key("owner"))
        })
        .collect();
    ids.sort();
    ids
}

pub(crate) const BELOW_FLOOR: &str =
    "isolation_below_floor: crun runs below gVisor; set allow_unsafe = [\"crun\"] in policy.toml";

fn key_owner(key: &str) -> Owner {
    if key.starts_with("l-") {
        Owner::Local
    } else {
        Owner::Server
    }
}

/// Largest `console.log` (and largest rotated copy) kept per sandbox.
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

/// Disk ceiling of a sandbox or `/data` volume that names none (missing or 0).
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
fn bundle_meta(spec: &SandboxSpec, owner: Owner) -> Value {
    let egress = match spec.egress {
        EgressPolicy::Direct => "direct",
        EgressPolicy::ProxyAllowlist => "proxy_allowlist",
    };
    let mut meta = json!({
        "key": spec.key,
        "owner": owner.as_str(),
        "image": spec.image,
        "cpus": spec.cpus,
        "memory_bytes": spec.memory_bytes,
        "disk_bytes": spec.disk_bytes,
        "pids": spec.pids,
        "egress": egress,
        "egress_allow": spec.egress_allow,
        "secrets": spec.secrets,
    });
    if let Some(ref dm) = spec.data {
        meta["vol_id"] = json!(dm.vol_id);
        meta["quota_bytes"] = json!(dm.quota_bytes);
    }
    meta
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
/// (`unshare --map-auto` is blocked by AppArmor on some hosts). Unknown state is an Err.
async fn du_access(cfg: Arc<CrunDirectCfg>, id: String) -> Result<monitor::DuAccess, String> {
    let out = crun_output(&cfg, &["state", &id], cfg.cmd_timeout)
        .await
        .map_err(|e| e.to_string())?;
    let stopped = || monitor::DuAccess::Stopped {
        ceiling: disk_ceiling(
            &read_meta(&cfg.state_root.join("bundles").join(&id)),
            "disk_bytes",
        ),
    };
    if !out.status.success() {
        // no container at all = stopped; a container crun cannot describe = unknown
        let status = cfg.state_root.join("root").join(&id).join("status");
        return match status.try_exists() {
            Ok(false) => Ok(stopped()),
            _ => Err(format!("crun state {id}: {}", out.status)),
        };
    }
    let v: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("crun state {id}: {e}"))?;
    if v.get("status").and_then(Value::as_str) == Some("stopped") {
        return Ok(stopped());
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

/// Meter over everything a sandbox writes in its bundle. Paths are built here from the validated key.
fn disk_meter(cfg: &CrunDirectCfg) -> Arc<WorkMeter> {
    let cfg_interval = cfg.monitor_interval;
    let cfg = Arc::new(cfg.clone());
    let bundles = cfg.state_root.join("bundles");
    let dirs = monitor::MeterPaths::Dirs(Arc::new(move |key: &str| {
        let bundle = bundles.join(key);
        ["upper", "ovl_work", "work", "ram", "console.log", "console.log.1"]
            .map(|d| bundle.join(d))
            .to_vec()
    }));
    let access: monitor::AccessFn = Arc::new(move |id| Box::pin(du_access(cfg.clone(), id)));
    let interval = cfg_interval;
    Arc::new(WorkMeter::with_paths(dirs, interval).with_access(access))
}

/// Meter over the `/data` volumes. A volume is read through any running sandbox that mounts it.
fn volume_meter(cfg: &CrunDirectCfg) -> Arc<WorkMeter> {
    let volumes_dir = cfg.layout.as_ref().map(|l| l.volumes_dir());
    let interval = cfg.monitor_interval;
    let cfg = Arc::new(cfg.clone());
    let access: monitor::AccessFn = Arc::new(move |vol| Box::pin(volume_access(cfg.clone(), vol)));
    volumes::volume_meter(volumes_dir, access, interval)
}

/// `du_access` of the first running sandbox mounting `vol_id`; none running = it cannot grow.
async fn volume_access(
    cfg: Arc<CrunDirectCfg>,
    vol_id: String,
) -> Result<monitor::DuAccess, String> {
    let rd = std::fs::read_dir(cfg.state_root.join("bundles")).map_err(|e| e.to_string())?;
    let mut failed = None;
    for id in rd.flatten().filter_map(|e| e.file_name().into_string().ok()) {
        let meta = read_meta(&cfg.state_root.join("bundles").join(&id));
        if meta.get("vol_id").and_then(Value::as_str) != Some(vol_id.as_str()) {
            continue;
        }
        match du_access(cfg.clone(), id).await {
            Ok(run @ monitor::DuAccess::Run(_)) => return Ok(run),
            Ok(monitor::DuAccess::Stopped { .. }) => {}
            Err(e) => failed = Some(e),
        }
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(monitor::DuAccess::Stopped { ceiling: 0 }),
    }
}

pub struct CrunDirectDriver {
    cfg: CrunDirectCfg,
    /// Disk use per sandbox, cached and shared by all scoped handles.
    pub(crate) disk_meter: Arc<WorkMeter>,
    /// Disk use per `/data` volume (by `vol_id`), shared like `disk_meter`.
    pub(crate) volume_meter: Arc<WorkMeter>,
    loopback_pool: Arc<net::LoopbackPool>,
    active_guards: Arc<Mutex<HashMap<String, ActiveSandboxGuards>>>,
    /// `[server/unscoped, local]`: transfer sessions are addressed by name only, so owners never share a store.
    xfers: [Arc<ops::XferStore>; 2],
    /// None = sees every sandbox (node internals); Some = only that owner's, anything else is NotFound.
    owner: Option<Owner>,
    /// Node safety state (local-sandbox accounting); None = nothing local is accounted.
    guards: Option<crate::guards::NodeGuards>,
}

impl CrunDirectDriver {
    pub fn new(cfg: CrunDirectCfg) -> Self {
        let xfers = ["xfer", "xfer-local"].map(|d| Arc::new(ops::XferStore::new(cfg.state_root.join(d))));
        let legacy = legacy_local_without_owner(&cfg.state_root);
        if !legacy.is_empty() {
            tracing::warn!(
                sandboxes = ?legacy,
                "crun-direct: l-* sandboxes with no owner in meta.json are treated as local; check none was created by the server"
            );
        }
        Self {
            disk_meter: disk_meter(&cfg),
            volume_meter: volume_meter(&cfg),
            cfg,
            loopback_pool: Arc::new(net::LoopbackPool::new()),
            active_guards: Default::default(),
            xfers,
            owner: None,
            guards: None,
        }
    }

    pub(crate) fn with_guards(mut self, g: crate::guards::NodeGuards) -> Self {
        self.guards = Some(g);
        self
    }

    /// Handle over the same sandboxes, guards and IP pool that only sees `owner` (None = all).
    pub(crate) fn scoped_to(&self, owner: Option<Owner>) -> Self {
        Self {
            cfg: self.cfg.clone(),
            disk_meter: self.disk_meter.clone(),
            volume_meter: self.volume_meter.clone(),
            loopback_pool: self.loopback_pool.clone(),
            active_guards: self.active_guards.clone(),
            xfers: self.xfers.clone(),
            owner,
            guards: self.guards.clone(),
        }
    }

    /// crun is below every isolation floor (`spec::select_runtime`): tenant (server) code never runs on it unasked.
    fn floor(&self, owner: Owner) -> RtResult<()> {
        if self.cfg.refuse_server && owner == Owner::Server {
            return Err(RtError::Rejected(BELOW_FLOOR.into()));
        }
        Ok(())
    }

    /// `check` plus the floor: for ops that run code in, or feed data to, an existing sandbox.
    fn check_floor(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        self.floor(key_owner(id))
    }

    fn owns(&self, id: &str) -> bool {
        sandbox_owner(&self.cfg.state_root, id)
            .is_some_and(|actual| self.owner.is_none_or(|o| o == actual))
    }

    /// Gate of every per-sandbox operation: valid name and visible to this handle's owner.
    fn check(&self, id: &str) -> RtResult<()> {
        validate_name(id)?;
        if self.owns(id) {
            Ok(())
        } else {
            Err(RtError::NotFound)
        }
    }

    fn xfer(&self) -> &Arc<ops::XferStore> {
        &self.xfers[usize::from(self.owner == Some(Owner::Local))]
    }

    /// Volumes carry no owner: the local owner gets no data operations (as on Podman).
    fn data_layout(&self) -> RtResult<&HomeLayout> {
        match &self.cfg.layout {
            Some(l) if self.owner != Some(Owner::Local) => Ok(l),
            _ => Err(RtError::Rejected("data_unsupported".into())),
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
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_bytes)
                .await
                .map_err(|e| RtError::Other(format!("crun stdin write: {e}")))?;
            let _ = stdin.shutdown().await;
        }
        match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(e)) => Err(RtError::Other(format!("crun wait: {e}"))),
            Err(_) => Err(RtError::Other(format!(
                "crun timed out after {}s",
                timeout.as_secs()
            ))),
        }
    }

    async fn run_crun_create(&self, bundle: &Path, id: &str) -> RtResult<std::process::ExitStatus> {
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
        let mut child = cmd
            .spawn()
            .map_err(|e| RtError::Unavailable(format!("spawn crun create: {e}")))?;
        match tokio::time::timeout(self.cfg.cmd_timeout, child.wait()).await {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(e)) => Err(RtError::Other(format!("crun create wait: {e}"))),
            Err(_) => Err(RtError::Other(format!(
                "crun create timed out after {}s",
                self.cfg.cmd_timeout.as_secs()
            ))),
        }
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

    /// Start `pasta` (and `LoopbackForwarder`s + `SandboxTable` in `ProxyAllowlist` mode) on a
    /// user+network namespace pair that `crun create` then joins: see [`Self::spawn_network`].
    /// `pasta` cannot attach to the sandbox itself, whose init is non-dumpable until `crun start`.
    async fn start_network_holder(
        &self,
        id: &str,
        egress_allow: &[String],
        bundle: &Path,
        egress_mode: net::CrunEgressMode,
        sandbox_ip: Option<std::net::Ipv4Addr>,
        id_map: Option<&uidmap::IdMapPlan>,
    ) -> RtResult<Option<net::NetGuard>> {
        if egress_mode == net::CrunEgressMode::None {
            return Ok(None);
        }
        let Some(ref pasta_bin) = self.cfg.pasta_bin else {
            return Err(RtError::Unavailable(
                "crun-direct: pasta binary not found for requested egress mode".into(),
            ));
        };
        let pid_file = bundle.join("pasta.pid");
        match egress_mode {
            net::CrunEgressMode::None => Ok(None),
            net::CrunEgressMode::Direct => {
                let args = net::build_pasta_args_direct_holder(&pid_file);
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
                if let Some(ref table) = self.cfg.egress_table {
                    table.set(id, EgressPolicy::ProxyAllowlist, egress_allow);
                    table.bind(id, IpAddr::V4(ip));
                }
                let mut forwarders = Vec::new();
                let mut forwards = Vec::new();
                let fwd_proxy = match net::LoopbackForwarder::start(ip, self.cfg.proxy_port).await
                {
                    Ok(f) => f,
                    Err(e) => {
                        if let Some(ref table) = self.cfg.egress_table {
                            table.forget(id);
                        }
                        return Err(e);
                    }
                };
                forwards.push((self.cfg.proxy_port, fwd_proxy.local_port()));
                forwarders.push(fwd_proxy);

                if self.cfg.pkgcache_ready.load(Ordering::Acquire) {
                    if let Some(pk_port) = self.cfg.pkgcache_port {
                        match net::LoopbackForwarder::start(ip, pk_port).await {
                            Ok(fwd_pk) => {
                                forwards.push((pk_port, fwd_pk.local_port()));
                                forwarders.push(fwd_pk);
                            }
                            Err(e) => {
                                for mut f in forwarders {
                                    f.shutdown().await;
                                }
                                if let Some(ref table) = self.cfg.egress_table {
                                    table.forget(id);
                                }
                                return Err(e);
                            }
                        }
                    }
                }

                let args = net::build_pasta_args_splice_holder(&pid_file, &forwards);
                let pasta = match self
                    .spawn_network(id, bundle, pasta_bin, &args, pid_file, id_map)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        for mut f in forwarders {
                            f.shutdown().await;
                        }
                        if let Some(ref table) = self.cfg.egress_table {
                            table.forget(id);
                        }
                        return Err(e);
                    }
                };
                Ok(Some(net::NetGuard::new(
                    id.to_string(),
                    Some(pasta),
                    forwarders,
                    Some(ip),
                    Some(self.loopback_pool.clone()),
                    self.cfg.egress_table.clone(),
                )))
            }
        }
    }

    /// With a multi-uid plan the user namespace must come from `crun` (only it maps the sub-uid
    /// range): a transient holder container creates it, `pasta` attaches, the descriptors are
    /// pinned and the holder is deleted. Otherwise `pasta` creates a single-uid namespace itself.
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
        let Some(plan) = id_map.filter(|p| p.is_multi_uid()) else {
            return net::PastaHandle::spawn_holder(pasta_bin, holder_args, pid_file, ready).await;
        };
        let dir = bundle.join("netholder");
        // its own crun root: the holder must never show up as a sandbox
        let root = self.cfg.state_root.join("netns-root");
        let name = format!("{id}-netns");
        let attached = async {
            let pid = self.start_ns_holder(&dir, &root, &name, plan).await?;
            let user_path = PathBuf::from(format!("/proc/{pid}/ns/user"));
            let net_path = PathBuf::from(format!("/proc/{pid}/ns/net"));
            wait_init_exec(
                || std::fs::File::open(&user_path).map(drop),
                INIT_EXEC_WAIT,
                INIT_EXEC_POLL,
            )
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: netns holder not ready: {e}")))?;
            let open = |p: &Path| {
                std::fs::File::open(p)
                    .map_err(|e| RtError::Other(format!("crun-direct: open {}: {e}", p.display())))
            };
            let (user_ns, net_ns) = (open(&user_path)?, open(&net_path)?);
            // a holder that died early can leave its pid to an unrelated process
            for (ns, name) in [(&user_ns, "user"), (&net_ns, "net")] {
                if is_same_file(ns, &self.cfg.own_ns_dir.join(name)).unwrap_or(true) {
                    return Err(RtError::Other(format!(
                        "crun-direct: netns holder did not get its own {name} namespace"
                    )));
                }
            }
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
                let proxy = meta.get("egress").and_then(Value::as_str) != Some("direct");
                let limit = (disk_ceiling(&meta, "disk_bytes"), proxy);
                (id, limit)
            })
            .collect()
    }

    /// Rotates the `console.log` of every sandbox in `limits`: the log counts against `disk_bytes`, so it
    /// is held to min(64 MiB, a quarter of it) per copy and a chatty sandbox is not stopped for it.
    pub(crate) async fn rotate_logs(&self, limits: &HashMap<String, (u64, bool)>) {
        let logs: Vec<(PathBuf, u64)> = limits
            .iter()
            .filter(|(id, _)| self.check(id).is_ok())
            .map(|(id, &(disk, _))| {
                (self.bundle_dir(id).join("console.log"), (disk / 4).min(MAX_LOG_BYTES))
            })
            .collect();
        let _ = tokio::task::spawn_blocking(move || {
            for (log, cap) in logs {
                if let Err(e) = ops::rotate_log(&log, cap) {
                    tracing::warn!("rotate {}: {e}", log.display());
                }
            }
        })
        .await;
    }

    /// `/data` volume of a sandbox and its ceiling.
    pub(crate) fn volume_of(&self, id: &str) -> Option<(String, u64)> {
        self.check(id).ok()?;
        let meta = read_meta(&self.bundle_dir(id));
        let vol = meta.get("vol_id")?.as_str()?.to_string();
        Some((vol, disk_ceiling(&meta, "quota_bytes")))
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

    fn scoped(&self, owner: Option<Owner>) -> Option<Arc<dyn SandboxDriver>> {
        Some(Arc::new(self.scoped_to(owner)))
    }

    fn crun_unscoped(&self) -> Option<Arc<CrunDirectDriver>> {
        Some(Arc::new(self.scoped_to(None)))
    }
}

#[async_trait::async_trait]
impl Runtime for CrunDirectDriver {
    fn isolated_ready(&self) -> bool {
        false
    }

    fn supports(&self, feature: &str) -> bool {
        feature == "xfer1" || (feature == FEATURE_DATA && self.cfg.layout.is_some())
    }

    async fn pause(&self, id: &str) -> RtResult<()> {
        self.freeze_sandbox(id).await
    }

    async fn unpause(&self, id: &str) -> RtResult<()> {
        self.check_floor(id)?;
        self.thaw_sandbox(id).await
    }

    async fn update(&self, id: &str, patch: ResourceUpdate) -> RtResult<()> {
        self.check(id)?;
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
        let out = self
            .run_crun_with_stdin(&["update", "--resources", "-", id], &payload, self.cfg.cmd_timeout)
            .await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun update failed: {msg}")));
        }
        Ok(())
    }

    async fn data_snapshot(
        &self,
        id: &str,
        vol: &str,
        url: &str,
        max: u64,
        pause: bool,
    ) -> RtResult<(u64, String)> {
        let layout = self.data_layout()?;
        if !id.is_empty() {
            self.check(id)?;
        }
        let volumes_dir = layout.volumes_dir();
        let vol_id = vol.to_string();
        let data_dir = volumes::volume_data_dir(&volumes_dir, &vol_id)
            .map_err(|e| RtError::Rejected(format!("crun-direct: data_snapshot: {e}")))?;

        let paused = if pause && !id.is_empty() {
            self.freeze_sandbox(id).await?;
            true
        } else {
            false
        };

        let snap_res = tokio::task::spawn_blocking(move || {
            let _lock = volumes::acquire_volume_lock(&volumes_dir, &vol_id)
                .map_err(|e| RtError::Rejected(format!("crun-direct: lock volume {vol_id}: {e}")))?;
            ops::data_snapshot_tar_zstd(&data_dir, max)
        })
        .await;

        if paused {
            let _ = self.thaw_sandbox(id).await;
        }

        let bytes = snap_res
            .map_err(|e| RtError::Other(format!("crun-direct: data_snapshot task: {e}")))??;
        let sha256 = hex_sha256(&bytes);
        let snap_dir = layout.volumes_dir().join("snapshots");
        write_url_bytes(&snap_dir, url, &bytes).await?;
        Ok((bytes.len() as u64, sha256))
    }

    async fn data_restore(
        &self,
        vol: &str,
        url: &str,
        unpacked_max: u64,
    ) -> RtResult<(u64, String)> {
        let layout = self.data_layout()?;
        let snap_dir = layout.volumes_dir().join("snapshots");
        let archive_bytes = read_url_bytes(&snap_dir, url).await?;
        let sha256 = hex_sha256(&archive_bytes);
        let volumes_dir = layout.volumes_dir();
        let vol_id = vol.to_string();
        let node_id = self.cfg.node_id.clone();
        let unpacked = tokio::task::spawn_blocking(move || {
            let _lock = volumes::acquire_volume_lock(&volumes_dir, &vol_id)
                .map_err(|e| RtError::Rejected(format!("crun-direct: lock volume {vol_id}: {e}")))?;
            let handle = volumes::ensure_volume(&volumes_dir, &vol_id, &node_id, 0)
                .map_err(|e| RtError::Rejected(format!("crun-direct: ensure volume {vol_id}: {e}")))?;
            ops::data_restore_tar_zstd(&handle.data_dir, &archive_bytes, unpacked_max)
        })
        .await
        .map_err(|e| RtError::Other(format!("crun-direct: data_restore task: {e}")))??;
        Ok((unpacked, sha256))
    }

    async fn data_purge(&self, vol: &str) -> RtResult<()> {
        let layout = self.data_layout()?;
        let volumes_dir = layout.volumes_dir();
        let vol_id = vol.to_string();
        tokio::task::spawn_blocking(move || volumes::purge_volume(&volumes_dir, &vol_id))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: data_purge task: {e}")))?
            .map_err(|e| RtError::Rejected(format!("crun-direct: data_purge: {e}")))
    }

    async fn create(&self, spec: &SandboxSpec) -> RtResult<String> {
        validate_name(&spec.key)?;
        // as on Podman: local keys are `l-*`, server keys never are; unscoped handles are unchecked
        if self.owner.is_some_and(|o| key_owner(&spec.key) != o) {
            return Err(RtError::Rejected("key prefix does not match owner".into()));
        }
        // volumes carry no owner (see `data_layout`)
        if self.owner == Some(Owner::Local) && spec.data.is_some() {
            return Err(RtError::Rejected("data_unsupported".into()));
        }
        self.floor(key_owner(&spec.key))?;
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
        let lowerdirs = match resolve_rootfs_path(&self.cfg.rootfs_dir, &spec.image) {
            Ok(dir) => vec![dir],
            Err(local_err) => {
                let Some(ref layout) = self.cfg.layout else {
                    return Err(local_err);
                };
                let store = image_store::ImageStore::new(layout.clone());
                let meta = match store.get_cached(&spec.image) {
                    Ok(Some(cached)) => cached,
                    Ok(None) | Err(_) => store.pull(&spec.image).await.map_err(|e| {
                        RtError::Other(format!("crun-direct: pull image {:?}: {e}", spec.image))
                    })?,
                };
                let mut dirs = Vec::with_capacity(meta.layers.len());
                // ImageMeta.layers is base -> top; overlayfs lowerdir is top -> base.
                for hex in meta.layers.iter().rev() {
                    let d = store.layer_dir(hex).map_err(|e| {
                        RtError::Other(format!("crun-direct: layer dir {hex}: {e}"))
                    })?;
                    dirs.push(d);
                }
                if dirs.is_empty() {
                    return Err(RtError::Rejected(format!(
                        "crun-direct: image {:?} has no layers",
                        spec.image
                    )));
                }
                dirs
            }
        };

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
        let workdir = bundle.join("work");
        if let Err(e) = std::fs::create_dir(&workdir) {
            let _ = uidmap::remove_dir_all_rootless(&bundle);
            return Err(RtError::Other(format!("create bundle workdir: {e}")));
        }

        let egress_mode = match net::resolve_egress_mode(
            spec.egress,
            self.cfg.pasta_bin.as_deref(),
            self.cfg.egress_override,
        ) {
            Ok(m) => m,
            Err(e) => {
                let _ = uidmap::remove_dir_all_rootless(&bundle);
                return Err(e);
            }
        };

        let mount_cfg = storage::RootfsMountCfg {
            bundle_dir: bundle.clone(),
            lowerdirs,
            upper_mode: self.cfg.upper_mode,
            backend: None,
        };
        let rootfs_mount =
            match tokio::task::spawn_blocking(move || storage::mount_rootfs(&mount_cfg)).await {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => {
                    let _ = uidmap::remove_dir_all_rootless(&bundle);
                    return Err(RtError::Other(format!("crun-direct: mount rootfs: {e}")));
                }
                Err(e) => {
                    let _ = uidmap::remove_dir_all_rootless(&bundle);
                    return Err(RtError::Other(format!(
                        "crun-direct: mount rootfs task: {e}"
                    )));
                }
            };
        let rootfs = rootfs_mount.merged_dir().to_path_buf();

        let (vol_handle, vol_lock) = if let Some(ref dm) = spec.data {
            let Some(ref layout) = self.cfg.layout else {
                rollback_create(rootfs_mount, None, None, bundle).await;
                return Err(RtError::Rejected(
                    "crun-direct: persistent /data volume requires HomeLayout".into(),
                ));
            };
            let volumes_dir = layout.volumes_dir();
            // Acquire shared volume lock BEFORE ensure_volume to prevent races with data_purge.
            let lock = match volumes::acquire_volume_lock(&volumes_dir, &dm.vol_id) {
                Ok(l) => l,
                Err(e) => {
                    rollback_create(rootfs_mount, None, None, bundle).await;
                    return Err(RtError::Rejected(format!(
                        "crun-direct: lock volume {}: {e}",
                        dm.vol_id
                    )));
                }
            };
            let handle = match volumes::ensure_volume(
                &volumes_dir,
                &dm.vol_id,
                &self.cfg.node_id,
                dm.quota_bytes,
            ) {
                Ok(h) => h,
                Err(e) => {
                    rollback_create(rootfs_mount, Some(lock), None, bundle).await;
                    return Err(RtError::Rejected(format!(
                        "crun-direct: volume {}: {e}",
                        dm.vol_id
                    )));
                }
            };
            (Some(handle), Some(lock))
        } else {
            (None, None)
        };

        let sandbox_ip = if egress_mode == net::CrunEgressMode::ProxyAllowlist {
            match self.loopback_pool.alloc() {
                Ok(ip) => Some(ip),
                Err(e) => {
                    rollback_create(rootfs_mount, vol_lock, None, bundle).await;
                    return Err(e);
                }
            }
        } else {
            None
        };
        // Early guard holds the loopback IP lease and egress_table so any failure or cancellation
        // before attach_network releases the IP and forgets the sandbox from SandboxTable.
        let mut net_guard = sandbox_ip.map(|ip| {
            net::NetGuard::new(
                id.clone(),
                None,
                Vec::new(),
                Some(ip),
                Some(self.loopback_pool.clone()),
                self.cfg.egress_table.clone(),
            )
        });

        let etc_hosts_path = if egress_mode != net::CrunEgressMode::None {
            let etc_dir = bundle.join("etc");
            if let Err(e) = std::fs::create_dir_all(&etc_dir) {
                rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
                return Err(RtError::Other(format!("create bundle etc dir: {e}")));
            }
            let hosts_path = etc_dir.join("hosts");
            let hostname = sanitize_hostname(&spec.key);
            let hosts_content = if egress_mode == net::CrunEgressMode::ProxyAllowlist {
                format!(
                    "127.0.0.1 localhost\n::1 localhost\n127.0.0.1 ctcache\n127.0.1.1 {hostname}\n"
                )
            } else {
                format!("127.0.0.1 localhost\n::1 localhost\n127.0.1.1 {hostname}\n")
            };
            if let Err(e) = std::fs::write(&hosts_path, hosts_content) {
                rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
                return Err(RtError::Other(format!("write bundle etc/hosts: {e}")));
            }
            if egress_mode == net::CrunEgressMode::Direct {
                // same resolvers the podman/gVisor drivers give Direct sandboxes
                for (name, _, content) in crate::spec::etc_files(&spec.key, &[], EgressPolicy::Direct) {
                    if name != "resolv.conf" {
                        continue;
                    }
                    if let Err(e) = std::fs::write(etc_dir.join(name), content) {
                        rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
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
                    rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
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
                            rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
                            return Err(RtError::Other(format!(
                                "crun-direct: shift secrets dir: {e}"
                            )));
                        }
                    }
                    staged
                }
                Err(e) => {
                    rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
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
            vol_handle.as_ref(),
            id_map.as_ref(),
            Some(&net_spec),
            &staged_secrets,
        ) {
            Ok(v) => v,
            Err(e) => {
                rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
                return Err(e);
            }
        };
        if let Err(e) = write_config(&bundle, &oci) {
            rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
            return Err(e);
        }

        let owner = self.owner.unwrap_or_else(|| key_owner(&spec.key));
        let meta = bundle_meta(spec, owner);
        let _ = std::fs::write(
            bundle.join("meta.json"),
            serde_json::to_vec(&meta).unwrap_or_default(),
        );

        let create_status = self.run_crun_create(&bundle, &id).await;
        match create_status {
            Ok(st) if st.success() => {}
            Ok(_) => {
                let _ = self
                    .run_crun(&["delete", "--force", &id], self.cfg.cmd_timeout)
                    .await;
                let msg = ops::tail_log_bytes(&bundle.join("console.log"), Some(20))
                    .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                    .unwrap_or_default();
                rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
                return Err(RtError::Other(format!("crun create failed: {msg}")));
            }
            Err(e) => {
                let _ = self
                    .run_crun(&["delete", "--force", &id], self.cfg.cmd_timeout)
                    .await;
                rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
                return Err(e);
            }
        }

        if let Err(e) = self.start(&id).await {
            let _ = self
                .run_crun(&["delete", "--force", &id], self.cfg.cmd_timeout)
                .await;
            rollback_create(rootfs_mount, vol_lock, net_guard, bundle).await;
            return Err(e);
        }

        self.active_guards.lock().unwrap().insert(
            id.clone(),
            ActiveSandboxGuards {
                rootfs: Some(rootfs_mount),
                vol_lock,
                net_guard,
            },
        );
        Ok(id)
    }

    async fn start(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        self.floor(key_owner(id))?;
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

    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        self.check(id)?;
        let _ = self
            .run_crun(&["kill", id, "TERM"], self.cfg.cmd_timeout)
            .await;
        let wait_secs = timeout_secs.min(10);
        let mut stopped = false;
        if wait_secs > 0 {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(st)) = self.state_json(id).await {
                    if st.get("status").and_then(Value::as_str) != Some("running") {
                        stopped = true;
                        break;
                    }
                } else {
                    stopped = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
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
        Ok(())
    }

    async fn restart(&self, id: &str) -> RtResult<()> {
        self.check(id)?;
        // before `stop`: a refused restart leaves the sandbox as it is
        self.floor(key_owner(id))?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        self.stop(id, 5).await?;
        let _ = self
            .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
            .await;

        let meta: Value = std::fs::read(bundle.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| json!({}));
        let egress_policy = match meta.get("egress").and_then(Value::as_str) {
            Some("direct") => EgressPolicy::Direct,
            _ => EgressPolicy::ProxyAllowlist,
        };
        let egress_allow: Vec<String> = meta
            .get("egress_allow")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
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
        let mut net_guard = sandbox_ip.map(|ip| {
            net::NetGuard::new(
                id.to_string(),
                None,
                Vec::new(),
                Some(ip),
                Some(self.loopback_pool.clone()),
                self.cfg.egress_table.clone(),
            )
        });

        let secret_names: Vec<String> = meta
            .get("secrets")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        if !secret_names.is_empty() {
            let store_dir = self.secrets_store_dir();
            crate::secrets::ensure_staged_for_sandbox(&store_dir, &bundle, &secret_names)
                .map_err(|e| RtError::Rejected(format!("crun-direct: ensure secrets: {e:?}")))?;
        }

        if egress_mode != net::CrunEgressMode::None {
            let id_map = self.cfg.rootless.then(uidmap::detect_id_map_plan);
            match self
                .start_network_holder(
                    id,
                    &egress_allow,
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
                    if let Some(mut ng) = net_guard {
                        ng.shutdown().await;
                    }
                    return Err(e);
                }
            }
        }
        let ns = net_guard.as_ref().and_then(net::NetGuard::ns_paths);
        if let Err(e) = rewrite_namespaces(&bundle, ns.as_ref(), self.cfg.rootless) {
            if let Some(mut ng) = net_guard {
                ng.shutdown().await;
            }
            return Err(e);
        }

        let create_status = self.run_crun_create(&bundle, id).await;
        match create_status {
            Ok(st) if st.success() => {}
            Ok(_) => {
                if let Some(mut ng) = net_guard {
                    ng.shutdown().await;
                }
                let msg = ops::tail_log_bytes(&bundle.join("console.log"), Some(20))
                    .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                    .unwrap_or_default();
                return Err(RtError::Other(format!("crun recreate failed: {msg}")));
            }
            Err(e) => {
                if let Some(mut ng) = net_guard {
                    ng.shutdown().await;
                }
                return Err(e);
            }
        }

        if let Err(e) = self.start(id).await {
            let _ = self
                .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
                .await;
            if let Some(mut ng) = net_guard {
                ng.shutdown().await;
            }
            return Err(e);
        }

        if let Some(ng) = net_guard {
            let mut guards = self.active_guards.lock().unwrap();
            if let Some(active) = guards.get_mut(id) {
                active.net_guard = Some(ng);
            } else {
                guards.insert(
                    id.to_string(),
                    ActiveSandboxGuards {
                        rootfs: None,
                        vol_lock: None,
                        net_guard: Some(ng),
                    },
                );
            }
        }
        Ok(())
    }

    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()> {
        self.check(id)?;
        let _ = self
            .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
            .await;
        // a later sandbox with this key must not inherit the cached size
        self.disk_meter.forget(id);
        let bundle = self.bundle_dir(id);
        // Always zero and remove staged secrets before unmount so unmount failures cannot leave secrets behind.
        crate::secrets::clean_sandbox_dir(&bundle);
        let guard = self.active_guards.lock().unwrap().remove(id);
        if let Some(ActiveSandboxGuards {
            rootfs,
            vol_lock,
            net_guard,
        }) = guard
        {
            if let Some(mut ng) = net_guard {
                ng.shutdown().await;
            } else if let Some(ref table) = self.cfg.egress_table {
                table.forget(id);
            }
            if let Some(rootfs) = rootfs {
                match tokio::task::spawn_blocking(move || rootfs.unmount()).await {
                    Ok(Ok(())) => {
                        drop(vol_lock);
                    }
                    Ok(Err((mount, e))) => {
                        self.active_guards.lock().unwrap().insert(
                            id.to_string(),
                            ActiveSandboxGuards {
                                rootfs: Some(mount),
                                vol_lock,
                                net_guard: None,
                            },
                        );
                        return Err(RtError::Other(format!(
                            "crun-direct: unmount rootfs for {id}: {e}"
                        )));
                    }
                    Err(e) => {
                        return Err(RtError::Other(format!(
                            "crun-direct: unmount rootfs task for {id}: {e}"
                        )));
                    }
                }
            } else {
                drop(vol_lock);
            }
        } else {
            if let Some(ref table) = self.cfg.egress_table {
                table.forget(id);
            }
            let bundle_for_unmount = bundle.clone();
            tokio::task::spawn_blocking(move || storage::unmount_and_cleanup(&bundle_for_unmount))
                .await
                .map_err(|e| RtError::Other(format!("crun-direct: unmount task for {id}: {e}")))?
                .map_err(|e| {
                    RtError::Other(format!("crun-direct: unmount rootfs for {id}: {e}"))
                })?;
        }
        if bundle.exists() {
            crate::secrets::clean_sandbox_dir(&bundle);
            if purge_work {
                let bundle_rm = bundle.clone();
                tokio::task::spawn_blocking(move || uidmap::remove_dir_all_rootless(&bundle_rm))
                    .await
                    .map_err(|e| RtError::Other(format!("remove bundle task: {e}")))?
                    .map_err(|e| RtError::Other(format!("remove bundle: {e}")))?;
            } else {
                for file in ["config.json", "meta.json", "console.log", "console.log.1"] {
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
        let meta: Value = std::fs::read(bundle.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| json!({}));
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
        // written by `crun create`, kept until `crun delete`: independent of the init pid
        let status = std::fs::read(self.crun_root().join(id).join("status")).ok()?;
        let status: Value = serde_json::from_slice(&status).ok()?;
        crate::events::health::sandbox_cgroup_dir(status.get("cgroup-path")?.as_str()?, id)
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

    async fn exec(&self, id: &str, req: ExecReq) -> RtResult<ExecOut> {
        self.check_floor(id)?;
        if req.argv.is_empty() {
            return Err(RtError::Rejected("crun-direct: empty argv".into()));
        }
        let root = self.crun_root();
        let mut cmd = Command::new(&self.cfg.crun_bin);
        cmd.arg("--root").arg(&root).arg("exec");
        if let Some(ref wd) = req.workdir {
            cmd.arg("--cwd").arg(wd);
        }
        for (k, v) in &req.env {
            cmd.arg("--env").arg(format!("{k}={v}"));
        }
        cmd.arg(id).args(&req.argv);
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
        self.check_floor(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let dest = resolve_archive_dest(&bundle.join("work"), dir)?;
        tokio::task::spawn_blocking(move || ops::archive_put_tar(&dest, &tar))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: archive_put task: {e}")))??;
        Ok(())
    }

    async fn xfer_put_open(&self, xfer: &str, max: u64) -> RtResult<()> {
        self.xfer().put_open(xfer, max)
    }

    async fn xfer_put_chunk(&self, xfer: &str, seq: u32, data: Vec<u8>) -> RtResult<()> {
        self.xfer().put_chunk(xfer, seq, &data)
    }

    async fn xfer_put_commit(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        unpacked_max: u64,
    ) -> RtResult<(u64, u64)> {
        self.check_floor(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let store = self.xfer().clone();
        let xfer = xfer.to_string();
        let work = bundle.join("work");
        let path = path.to_string();
        tokio::task::spawn_blocking(move || {
            store.put_commit(&xfer, &work, &path, archive, unpacked_max)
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
        self.check_floor(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        let store = self.xfer().clone();
        let xfer = xfer.to_string();
        let work = bundle.join("work");
        let path = path.to_string();
        tokio::task::spawn_blocking(move || store.get_open(&xfer, &work, &path, archive, max))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: xfer_get_open task: {e}")))?
    }

    async fn xfer_get_read(&self, xfer: &str, offset: u64, len: u32) -> RtResult<Vec<u8>> {
        let store = self.xfer().clone();
        let xfer = xfer.to_string();
        tokio::task::spawn_blocking(move || store.get_read(&xfer, offset, len))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: xfer_get_read task: {e}")))?
    }

    async fn xfer_close(&self, xfer: &str) -> RtResult<()> {
        self.xfer().close(xfer)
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
        // as on Podman: the server's view is the total minus what local sandboxes hold
        match (self.owner, self.guards.as_ref().and_then(|g| g.local_use())) {
            (Some(Owner::Server), Some(sa)) => {
                let (cpus, mem, _) = sa.used(&self.scoped_to(Some(Owner::Local))).await?;
                // disk is free space (statvfs): what local sandboxes wrote is already gone from it
                // shortcut: their unused disk limits are not held back
                Ok(crate::standalone::advertised(total, (cpus, mem, 0)))
            }
            _ => Ok(total),
        }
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
            key: "sb-crun-1".into(),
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
            data: None,
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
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
        let tmp = tempfile::tempdir().unwrap();
        let vol_id = "0123456789abcdef0123456789abcdef";
        let vol = volumes::ensure_volume(tmp.path(), vol_id, "node-1", 128 << 20).unwrap();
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
            Path::new("/var/lib/ctnode/crun/bundles/sb-crun-1/work"),
            true,
            Some(&vol),
            Some(&plan),
            None,
            &[],
        )
        .expect("valid oci spec");

        assert_eq!(oci["ociVersion"], "1.0.2");
        assert_eq!(oci["process"]["cwd"], "/work");
        assert_eq!(oci["process"]["noNewPrivileges"], true);
        assert_eq!(oci["root"]["path"], "/var/lib/ctnode/rootfs/alpine");
        assert_eq!(oci["root"]["readonly"], false);
        assert_eq!(oci["hostname"], "sb-crun-1");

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
        for required in ["pid", "ipc", "uts", "mount", "network", "cgroup", "user"] {
            assert!(ns.contains(&required), "missing namespace {required}");
        }
        let uid_maps = oci["linux"]["uidMappings"].as_array().unwrap();
        assert_eq!(uid_maps.len(), 2);
        assert_eq!(uid_maps[0]["containerID"], 0);
        assert_eq!(uid_maps[0]["hostID"], 1000);
        assert_eq!(uid_maps[0]["size"], 1);
        assert_eq!(uid_maps[1]["containerID"], 1);
        assert_eq!(uid_maps[1]["hostID"], 100000);
        assert_eq!(uid_maps[1]["size"], 65536);
        assert_eq!(oci["linux"]["gidMappings"].as_array().unwrap().len(), 2);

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
            && m["source"] == "/var/lib/ctnode/crun/bundles/sb-crun-1/work"));
        let data_m = mounts.iter().find(|m| m["destination"] == "/data").unwrap();
        assert_eq!(data_m["type"], "bind");
        assert_eq!(data_m["source"], vol.data_dir.to_string_lossy().as_ref());

        assert_eq!(oci["linux"]["resources"]["memory"]["limit"], 256 << 20);
        assert_eq!(oci["linux"]["resources"]["pids"]["limit"], 256);
        assert_eq!(oci["linux"]["resources"]["cpu"]["quota"], 150_000);
    }

    #[test]
    fn build_oci_spec_never_loosens_requested_pids() {
        for pids in [8u32, 32, 127, 128, 512] {
            let mut spec = sample_spec();
            spec.pids = pids;
            let oci = build_oci_spec(&spec, Path::new("/r"), Path::new("/w"), true, None, None, None, &[]).unwrap();
            assert_eq!(oci["linux"]["resources"]["pids"]["limit"], pids, "pids {pids}");
        }
        for pids in [1u32, 2, 3] {
            let mut spec = sample_spec();
            spec.pids = pids;
            let err = build_oci_spec(&spec, Path::new("/r"), Path::new("/w"), true, None, None, None, &[]).unwrap_err();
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
        assert!(build_oci_spec(&bad_mem, Path::new("/r"), Path::new("/w"), true, None, None, None, &[]).is_err());

        let mut bad_pids = sample_spec();
        bad_pids.pids = 0;
        assert!(build_oci_spec(&bad_pids, Path::new("/r"), Path::new("/w"), true, None, None, None, &[]).is_err());

        let mut bad_key = sample_spec();
        bad_key.key = "../escape".into();
        assert!(build_oci_spec(&bad_key, Path::new("/r"), Path::new("/w"), true, None, None, None, &[]).is_err());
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
            let oci = build_oci_spec(&sample_spec(), Path::new("/r"), Path::new("/w"), true, None, None, Some(&ns), &[]).unwrap();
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
            None,
            None,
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
            None,
            None,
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
            None,
            None,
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
            "sb-net-1",
            EgressPolicy::ProxyAllowlist,
            &["example.com".into()],
        );
        table.bind("sb-net-1", IpAddr::V4(ip));
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_some());

        driver.stop("sb-net-1", 0).await.unwrap();
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_none());

        // Re-bind and verify remove also forgets it.
        table.set(
            "sb-net-1",
            EgressPolicy::ProxyAllowlist,
            &["example.com".into()],
        );
        table.bind("sb-net-1", IpAddr::V4(ip));
        driver.remove("sb-net-1", true).await.unwrap();
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_none());
        driver.loopback_pool().release(ip);
        assert_eq!(driver.loopback_pool().allocated_count(), 0);
    }

    #[tokio::test]
    async fn supports_feature_data_and_data_purge() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_no_layout = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        let driver_no_layout = CrunDirectDriver::new(cfg_no_layout);
        assert!(!driver_no_layout.supports(FEATURE_DATA));
        assert!(driver_no_layout
            .data_purge("0123456789abcdef0123456789abcdef")
            .await
            .is_err());

        let layout = HomeLayout::new(
            tmp.path().join("home"),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );
        layout.ensure_base_dirs().unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        cfg.layout = Some(layout.clone());
        let driver = CrunDirectDriver::new(cfg);
        assert!(driver.supports(FEATURE_DATA));
        assert!(!driver.supports("unknown_feature"));

        let vol_id = "0123456789abcdef0123456789abcdef";
        let handle = volumes::ensure_volume(&layout.volumes_dir(), vol_id, "local", 4096).unwrap();
        assert!(handle.data_dir.is_dir());
        driver.data_purge(vol_id).await.unwrap();
        assert!(!handle.root_dir.exists());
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
        assert!(
            ram.ends_with("hard: /tmp tmpfs only, upper tmpfs (ram mode)"),
            "{ram}"
        );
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
        for key in ["u1-a", "l-a"] {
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

    /// Two bundles with a stored owner and two legacy ones (no `owner` in meta).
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

    #[tokio::test]
    async fn bad_meta_owner_is_not_found_for_every_handle() {
        let (tmp, all) = owner_fixture();
        let bad = [
            ("l-case", r#"{"owner":"Local"}"#),
            ("l-mism", r#"{"owner":"server"}"#),
            ("u1-mism", r#"{"owner":"local"}"#),
            ("u1-type", r#"{"owner":5}"#),
            ("u1-junk", "not json"),
        ];
        for (id, meta) in bad {
            let b = tmp.path().join("crun/bundles").join(id);
            std::fs::create_dir_all(b.join("work")).unwrap();
            std::fs::write(b.join("meta.json"), meta).unwrap();
        }
        let server = all.scoped_to(Some(Owner::Server));
        let local = all.scoped_to(Some(Owner::Local));
        for h in [&all, &server, &local] {
            let listed: Vec<_> = h.list().await.unwrap().into_iter().map(|s| s.key).collect();
            for (id, _) in bad {
                assert!(!listed.iter().any(|k| k == id), "{id} listed");
                assert!(matches!(h.inspect(id).await, Err(RtError::NotFound)), "{id}");
                assert!(matches!(h.remove(id, true).await, Err(RtError::NotFound)), "{id}");
            }
        }
    }

    #[test]
    fn legacy_local_bundles_without_owner_are_reported() {
        let (tmp, _all) = owner_fixture();
        assert_eq!(
            legacy_local_without_owner(&tmp.path().join("crun")),
            ["l-old"]
        );
    }

    #[tokio::test]
    async fn local_handle_create_with_a_volume_is_rejected() {
        let (_tmp, all) = owner_fixture();
        let mut spec = sample_spec();
        spec.key = "l-vol".into();
        spec.data = Some(ctcommon::storage::DataMount {
            vol_id: "v1".into(),
            quota_bytes: 1 << 20,
        });
        let e = all.scoped_to(Some(Owner::Local)).create(&spec).await;
        assert!(
            matches!(&e, Err(RtError::Rejected(m)) if m == "data_unsupported"),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn owner_scoped_handle_cannot_reach_the_other_owners_sandboxes() {
        let (tmp, all) = owner_fixture();
        for (owner, mine, theirs) in [
            (Owner::Server, ["u1-a", "u1-old"], ["l-a", "l-old"]),
            (Owner::Local, ["l-a", "l-old"], ["u1-a", "u1-old"]),
        ] {
            let d = all.scoped_to(Some(owner));
            let mut seen: Vec<_> = d.list().await.unwrap().into_iter().map(|s| s.id).collect();
            seen.sort();
            assert_eq!(seen, mine, "{owner:?} list");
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
                let vol = "0123456789abcdef0123456789abcdef";
                let snap = match d.data_snapshot(id, vol, "file:///x", 1, true).await {
                    // the local owner has no data operations at all
                    Err(RtError::Rejected(m)) if m == "data_unsupported" => Err(RtError::NotFound),
                    r => r.map(drop),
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
                    ("data_snapshot", snap),
                    ("remove", d.remove(id, true).await),
                ];
                for (op, res) in denied {
                    assert!(matches!(res, Err(RtError::NotFound)), "{owner:?} {op} {id}: {res:?}");
                }
                assert!(d.cgroup_dir(id).await.is_none());
                assert!(tmp.path().join("crun/bundles").join(id).join("meta.json").is_file());
            }
        }
        assert_eq!(all.list().await.unwrap().len(), 4, "unscoped sees all");
    }

    #[tokio::test]
    async fn owner_scoped_handle_guards_create_transfers_and_volumes() {
        let (_tmp, all) = owner_fixture();
        let (server, local) = (all.scoped_to(Some(Owner::Server)), all.scoped_to(Some(Owner::Local)));
        for (d, key) in [(&server, "l-new"), (&local, "u1-new")] {
            let mut spec = sample_spec();
            spec.key = key.into();
            let err = d.create(&spec).await.unwrap_err();
            assert!(matches!(err, RtError::Rejected(ref m) if m == "key prefix does not match owner"), "{err}");
        }
        local.xfer_put_open("up", 16).await.unwrap();
        assert!(matches!(server.xfer_put_chunk("up", 0, vec![1]).await, Err(RtError::NotFound)));
        assert!(matches!(server.xfer_put_commit("u1-a", "up", "f", false, 16).await, Err(RtError::NotFound)));
        // sessions survive across handles of the same owner
        all.scoped_to(Some(Owner::Local)).xfer_put_chunk("up", 0, vec![1]).await.unwrap();
        let vol = "0123456789abcdef0123456789abcdef";
        assert!(matches!(local.data_purge(vol).await, Err(RtError::Rejected(m)) if m == "data_unsupported"));
        assert!(matches!(local.data_restore(vol, "file:///x", 1).await, Err(RtError::Rejected(m)) if m == "data_unsupported"));
    }

    #[tokio::test]
    async fn registry_crun_runtime_is_scoped_and_pty_hides_local() {
        use crate::pty_table::PtyBackend;
        let (tmp, all) = owner_fixture();
        let root = tmp.path().join("crun").join("root");
        let pty = crate::pty_table::CrunPtyBackend::new(PathBuf::from("/bin/false"), root);
        for id in ["l-a", "l-old"] {
            assert!(matches!(pty.open(id, 80, 24).await, Err(RtError::NotFound)), "pty {id}");
        }
        let reg = DriverRegistry::empty().with_crun_direct(Arc::new(all.scoped_to(Some(Owner::Server))));
        let server = reg.for_kind(DriverKind::CrunDirect).unwrap();
        assert!(server.find("l-a").await.unwrap().is_none());
        // what `active_runtime_for(Local)` hands the local frontend
        let local = server.scoped(Some(Owner::Local)).unwrap();
        assert!(local.find("l-a").await.unwrap().is_some() && local.find("u1-a").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn create_refuses_existing_bundle_without_deleting_it() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs_dir = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs_dir.join("alpine")).unwrap();
        let state_root = tmp.path().join("crun");
        let existing_work = state_root.join("bundles").join("sb-crun-1").join("work");
        std::fs::create_dir_all(&existing_work).unwrap();
        let sentinel = existing_work.join("keep.txt");
        std::fs::write(&sentinel, b"important").unwrap();

        let cfg = CrunDirectCfg::new(state_root, rootfs_dir);
        let driver = CrunDirectDriver::new(cfg);
        let err = driver.create(&sample_spec()).await.unwrap_err();
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("already exists")));
        assert!(sentinel.is_file(), "existing bundle work must not be deleted");
    }

    #[tokio::test]
    async fn remove_respects_purge_work_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("crun");
        let bundle = state_root.join("bundles").join("sb-keep");
        let work = bundle.join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(bundle.join("config.json"), b"{}").unwrap();
        std::fs::write(work.join("data.txt"), b"ok").unwrap();

        let mut cfg = CrunDirectCfg::new(state_root, tmp.path().join("rootfs"));
        cfg.crun_bin = PathBuf::from("/bin/true");
        let driver = CrunDirectDriver::new(cfg);

        driver.remove("sb-keep", false).await.unwrap();
        assert!(!bundle.join("config.json").exists());
        assert!(work.join("data.txt").is_file(), "work/ must be preserved when purge_work=false");

        driver.remove("sb-keep", true).await.unwrap();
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
            None,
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
        let bundle = state_root.join("bundles").join("sb-ops");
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

        assert_eq!(driver.logs("sb-ops", 2).await.unwrap(), b"l3\nl4\n");
        assert_eq!(driver.logs("sb-ops", 0).await.unwrap(), b"l1\nl2\nl3\nl4\n");
        // du counts allocated blocks, so at least the bytes written
        assert!(driver.disk_used("sb-ops").await.unwrap().unwrap() >= 350);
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
                "u1-a",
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
        assert!(log.lines().last().unwrap().ends_with("delete --force u1-a-netns"), "{log}");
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
            .start_network_holder("u1-a", &[], &bundle, net::CrunEgressMode::Direct, None, Some(&plan))
            .await
            .err()
            .expect("must fail")
            .to_string();
        assert!(!bundle.join("netholder").exists());
        let log = std::fs::read_to_string(tmp.join("crun-fake.log")).unwrap();
        assert!(log.lines().last().unwrap().ends_with("delete --force u1-a-netns"), "{log}");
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

    #[tokio::test]
    async fn startup_sweep_removes_only_leftover_netns_holders() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        for d in ["netns-root/u1-a-netns", "netns-root/other", "bundles/u1-a/netholder/rootfs", "bundles/u1-a/work"] {
            std::fs::create_dir_all(state.join(d)).unwrap();
        }
        let crun = tmp.path().join("crun-fake");
        fake_bin(&crun, r#"echo "$@" >> "$0.log""#);
        sweep_netns_holders(&state, &crun).await;
        let log = std::fs::read_to_string(tmp.path().join("crun-fake.log")).unwrap();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("delete --force u1-a-netns"), "{log}");
        assert!(!state.join("bundles/u1-a/netholder").exists());
        assert!(state.join("bundles/u1-a/work").exists());
    }

    fn bundle_with_meta(state_root: &Path, id: &str, meta: &str) -> PathBuf {
        let b = state_root.join("bundles").join(id);
        std::fs::create_dir_all(b.join("upper")).unwrap();
        std::fs::write(b.join("meta.json"), meta).unwrap();
        b
    }

    #[test]
    fn meta_records_the_disk_ceilings() {
        let mut spec = sample_spec();
        let m = bundle_meta(&spec, Owner::Server);
        assert_eq!(m["disk_bytes"], 512u64 << 20);
        assert!(m.get("vol_id").is_none() && m.get("quota_bytes").is_none());
        spec.data = Some(ctcommon::storage::DataMount {
            vol_id: "v1".into(),
            quota_bytes: 7,
        });
        let m = bundle_meta(&spec, Owner::Local);
        assert_eq!((&m["vol_id"], &m["quota_bytes"]), (&json!("v1"), &json!(7)));
    }

    #[tokio::test]
    async fn disk_limits_default_to_2gib_and_follow_the_handle_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        bundle_with_meta(&root, "u1-old", r#"{"owner":"server","egress":"direct"}"#);
        bundle_with_meta(
            &root,
            "l-new",
            r#"{"owner":"local","disk_bytes":5,"vol_id":"v1","quota_bytes":0}"#,
        );
        let mut cfg = CrunDirectCfg::new(root, tmp.path().join("rootfs"));
        cfg.crun_bin = PathBuf::from("/bin/false");
        let driver = CrunDirectDriver::new(cfg);
        let all = driver.disk_limits();
        assert_eq!(all["u1-old"], (2 << 30, false));
        assert_eq!(all["l-new"], (5, true));
        assert_eq!(driver.volume_of("l-new"), Some(("v1".into(), 2 << 30)));
        assert_eq!(driver.volume_of("u1-old"), None);
        // no container: stopped and never measured, so the ceiling
        assert_eq!(driver.disk_used("u1-old").await.unwrap(), Some(2 << 30));
        let local = driver.scoped_to(Some(Owner::Local));
        assert_eq!(local.disk_limits().into_keys().collect::<Vec<_>>(), ["l-new"]);
        assert_eq!(local.volume_of("u1-old"), None);
        assert_eq!(local.disk_used("u1-old").await, Err(RtError::NotFound));
    }

    #[tokio::test]
    async fn disk_used_enters_the_init_userns_when_du_is_denied() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        let locked = bundle_with_meta(&root, "u1-a", r#"{"owner":"server"}"#).join("upper/locked");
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
        let used = driver.disk_used("u1-a").await;
        // unmeasurable while running is an error, never a partial total
        fake_bin(&cfg.nsenter_bin, "exit 1");
        let failed = CrunDirectDriver::new(cfg).disk_used("u1-a").await;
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
        let bundle = state_root.join("bundles").join("sb-xfer");
        std::fs::create_dir_all(bundle.join("work")).unwrap();

        let cfg = CrunDirectCfg::new(state_root, tmp.path().join("rootfs"));
        let driver = CrunDirectDriver::new(cfg);
        assert!(driver.supports("xfer1"));

        driver.xfer_put_open("x1", 1024).await.unwrap();
        driver.xfer_put_chunk("x1", 0, b"hello ".to_vec()).await.unwrap();
        driver.xfer_put_chunk("x1", 1, b"crun!".to_vec()).await.unwrap();
        let (written, unpacked) = driver
            .xfer_put_commit("sb-xfer", "x1", "sub/msg.txt", false, 0)
            .await
            .unwrap();
        assert_eq!(written, 11);
        assert_eq!(unpacked, 11);

        let sz = driver
            .xfer_get_open("sb-xfer", "g1", "sub/msg.txt", false, 1024)
            .await
            .unwrap();
        assert_eq!(sz, 11);
        let data = driver.xfer_get_read("g1", 0, 64).await.unwrap();
        assert_eq!(data, b"hello crun!");
        driver.xfer_close("g1").await.unwrap();
    }

    #[tokio::test]
    async fn cgroup_dir_comes_from_the_crun_status_file() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        let driver = CrunDirectDriver::new(cfg);
        assert_eq!(driver.cgroup_dir("sb-1").await, None);
        let state = tmp.path().join("crun/root/sb-1");
        std::fs::create_dir_all(&state).unwrap();
        // shape written by crun 1.21
        std::fs::write(state.join("status"), br#"{"pid":1,"cgroup-path":"/user.slice/app.slice/sb-1","scope":""}"#).unwrap();
        assert_eq!(
            driver.cgroup_dir("sb-1").await,
            Some("/sys/fs/cgroup/user.slice/app.slice/sb-1".into())
        );
    }

    #[tokio::test]
    async fn data_snapshot_and_restore_roundtrip_on_driver() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::new(
            tmp.path().join("home"),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );
        layout.ensure_base_dirs().unwrap();
        let mut cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
        cfg.layout = Some(layout.clone());
        let driver = CrunDirectDriver::new(cfg);

        let vol_src = "0123456789abcdef0123456789abcdef";
        let vol_dst = "fedcba9876543210fedcba9876543210";
        let h_src = volumes::ensure_volume(&layout.volumes_dir(), vol_src, "local", 0).unwrap();
        std::fs::write(h_src.data_dir.join("state.txt"), b"persisted-data").unwrap();

        let snap_dir = layout.volumes_dir().join("snapshots");
        std::fs::create_dir_all(&snap_dir).unwrap();
        let snap_file = snap_dir.join("snap.tar.gz");
        let snap_url = format!("file://{}", snap_file.display());
        let (snap_bytes, snap_sha) = driver
            .data_snapshot("", vol_src, &snap_url, 1024 * 1024, false)
            .await
            .unwrap();
        assert!(snap_bytes > 0);
        assert_eq!(snap_sha.len(), 64);

        let (unpacked, restore_sha) = driver
            .data_restore(vol_dst, &snap_url, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(restore_sha, snap_sha);
        assert_eq!(unpacked, 14);
        let dst_data = volumes::volume_data_dir(&layout.volumes_dir(), vol_dst).unwrap();
        assert_eq!(
            std::fs::read(dst_data.join("state.txt")).unwrap(),
            b"persisted-data"
        );
    }
}
