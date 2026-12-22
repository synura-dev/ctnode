//! Direct OCI sandbox driver calling `crun` without Podman or `conmon`.
//! Manages OCI bundles under `<state_root>/<id>` with optional rootless userns and `pasta` networking.
pub mod image_store;
pub mod net;
pub mod storage;
pub mod uidmap;
pub mod volumes;

use crate::driver::{DriverKind, SandboxDriver};
use crate::hostmem;
use crate::layout::HomeLayout;
use ctcommon::limits::SandboxSpec;
use ctcommon::runtime::{
    ExecOut, ExecReq, NodeCapacity, RtError, RtResult, Runtime, SandboxInfo, SandboxState,
};
use ctcommon::storage::FEATURE_DATA;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const DEFAULT_CMD_TIMEOUT_SECS: u64 = 30;
const TMPFS_MAX_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_RAM_UPPER_MAX_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_EXEC_CAP: usize = 1024 * 1024;
const MAX_EXEC_CAP: usize = 4 * 1024 * 1024;
const MIN_PIDS_LIMIT: u32 = 128;

#[derive(Debug, Clone)]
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
            state_root,
            rootfs_dir,
            rootless,
            cmd_timeout: Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS),
            layout: None,
            node_id: "local".to_string(),
            upper_mode: detect_upper_mode_from_env(),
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
/// Prefers `HomeLayout` (`$CTNODE_HOME/store/runtimes/gvisor/{current,<ver>}/runsc`)
/// and falls back to legacy `<home_dir>/runtimes/gvisor/runsc`.
pub fn portable_runsc_bin() -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let is_exec = |p: &Path| {
        std::fs::metadata(p)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    };

    let layout = crate::layout::HomeLayout::from_env();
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
pub fn build_oci_spec(
    spec: &SandboxSpec,
    rootfs: &Path,
    workdir: &Path,
    rootless: bool,
    data_mount: Option<&volumes::VolumeHandle>,
    id_map: Option<&uidmap::IdMapPlan>,
) -> RtResult<Value> {
    validate_name(&spec.key)?;
    if spec.memory_bytes == 0 {
        return Err(RtError::Rejected(
            "crun-direct: memory_bytes must be > 0".into(),
        ));
    }
    if spec.pids == 0 {
        return Err(RtError::Rejected("crun-direct: pids must be > 0".into()));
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
        json!({ "type": "network" }),
        json!({ "type": "cgroup" }),
    ];
    let mut linux = serde_json::Map::new();
    if rootless {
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
        json!({ "limit": spec.pids.max(MIN_PIDS_LIMIT) }),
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

    Ok(json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 60; done"],
            "env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "TERM=xterm"
            ],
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

fn statvfs_avail(path: &Path) -> Option<u64> {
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
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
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
    rootfs: storage::RootfsMount,
    vol_lock: Option<volumes::VolumeLockGuard>,
}

async fn rollback_create(
    rootfs_mount: storage::RootfsMount,
    vol_lock: Option<volumes::VolumeLockGuard>,
    bundle: PathBuf,
) {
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
    if unmount_ok {
        let _ =
            tokio::task::spawn_blocking(move || uidmap::remove_dir_all_rootless(&bundle)).await;
    }
}

pub struct CrunDirectDriver {
    cfg: CrunDirectCfg,
    active_guards: Mutex<HashMap<String, ActiveSandboxGuards>>,
}

impl CrunDirectDriver {
    pub fn new(cfg: CrunDirectCfg) -> Self {
        Self {
            cfg,
            active_guards: Mutex::new(HashMap::new()),
        }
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
        let root = self.crun_root();
        let _ = std::fs::create_dir_all(&root);
        let mut cmd = Command::new(&self.cfg.crun_bin);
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

    async fn state_json(&self, id: &str) -> RtResult<Option<Value>> {
        let out = self.run_crun(&["state", id], self.cfg.cmd_timeout).await?;
        if !out.status.success() {
            return Ok(None);
        }
        let v: Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| RtError::Other(format!("parse crun state: {e}")))?;
        Ok(Some(v))
    }

    /// Freeze an idle sandbox via `crun pause` (cgroup.freeze).
    pub async fn freeze_sandbox(&self, id: &str) -> RtResult<()> {
        validate_name(id)?;
        let out = self.run_crun(&["pause", id], self.cfg.cmd_timeout).await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun pause failed: {msg}")));
        }
        Ok(())
    }

    /// Thaw a frozen sandbox via `crun resume`.
    pub async fn thaw_sandbox(&self, id: &str) -> RtResult<()> {
        validate_name(id)?;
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
}

#[async_trait::async_trait]
impl Runtime for CrunDirectDriver {
    fn isolated_ready(&self) -> bool {
        false
    }

    fn supports(&self, feature: &str) -> bool {
        feature == FEATURE_DATA && self.cfg.layout.is_some()
    }

    async fn data_purge(&self, vol: &str) -> RtResult<()> {
        let Some(ref layout) = self.cfg.layout else {
            return Err(RtError::Rejected("data_unsupported".into()));
        };
        let volumes_dir = layout.volumes_dir();
        let vol_id = vol.to_string();
        tokio::task::spawn_blocking(move || volumes::purge_volume(&volumes_dir, &vol_id))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: data_purge task: {e}")))?
            .map_err(|e| RtError::Rejected(format!("crun-direct: data_purge: {e}")))
    }

    async fn create(&self, spec: &SandboxSpec) -> RtResult<String> {
        validate_name(&spec.key)?;
        let lowerdirs = match resolve_rootfs_path(&self.cfg.rootfs_dir, &spec.image) {
            Ok(dir) => vec![dir],
            Err(local_err) => {
                let Some(ref layout) = self.cfg.layout else {
                    return Err(local_err);
                };
                let store = image_store::ImageStore::new(layout.clone());
                let meta = store.pull(&spec.image).await.map_err(|e| {
                    RtError::Other(format!("crun-direct: pull image {:?}: {e}", spec.image))
                })?;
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
                rollback_create(rootfs_mount, None, bundle).await;
                return Err(RtError::Rejected(
                    "crun-direct: persistent /data volume requires HomeLayout".into(),
                ));
            };
            let volumes_dir = layout.volumes_dir();
            // Acquire shared volume lock BEFORE ensure_volume to prevent races with data_purge.
            let lock = match volumes::acquire_volume_lock(&volumes_dir, &dm.vol_id) {
                Ok(l) => l,
                Err(e) => {
                    rollback_create(rootfs_mount, None, bundle).await;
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
                    rollback_create(rootfs_mount, Some(lock), bundle).await;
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

        let id_map = self.cfg.rootless.then(uidmap::detect_id_map_plan);
        let oci = match build_oci_spec(
            spec,
            &rootfs,
            &workdir,
            self.cfg.rootless,
            vol_handle.as_ref(),
            id_map.as_ref(),
        ) {
            Ok(v) => v,
            Err(e) => {
                rollback_create(rootfs_mount, vol_lock, bundle).await;
                return Err(e);
            }
        };
        let cfg_path = bundle.join("config.json");
        let cfg_bytes = match serde_json::to_vec_pretty(&oci) {
            Ok(b) => b,
            Err(e) => {
                rollback_create(rootfs_mount, vol_lock, bundle).await;
                return Err(RtError::Other(format!("serialize oci config: {e}")));
            }
        };
        if let Err(e) = std::fs::write(&cfg_path, cfg_bytes) {
            rollback_create(rootfs_mount, vol_lock, bundle).await;
            return Err(RtError::Other(format!("write config.json: {e}")));
        }

        let meta = json!({
            "key": spec.key,
            "image": spec.image,
            "cpus": spec.cpus,
            "memory_bytes": spec.memory_bytes,
            "pids": spec.pids,
        });
        let _ = std::fs::write(
            bundle.join("meta.json"),
            serde_json::to_vec(&meta).unwrap_or_default(),
        );

        let bundle_str = bundle.to_string_lossy().to_string();
        let out = self
            .run_crun(
                &["create", "--bundle", &bundle_str, &id],
                self.cfg.cmd_timeout,
            )
            .await;
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let _ = self
                    .run_crun(&["delete", "--force", &id], self.cfg.cmd_timeout)
                    .await;
                rollback_create(rootfs_mount, vol_lock, bundle).await;
                let msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
                return Err(RtError::Other(format!("crun create failed: {msg}")));
            }
            Err(e) => {
                let _ = self
                    .run_crun(&["delete", "--force", &id], self.cfg.cmd_timeout)
                    .await;
                rollback_create(rootfs_mount, vol_lock, bundle).await;
                return Err(e);
            }
        }

        if let Err(e) = self.start(&id).await {
            let _ = self
                .run_crun(&["delete", "--force", &id], self.cfg.cmd_timeout)
                .await;
            rollback_create(rootfs_mount, vol_lock, bundle).await;
            return Err(e);
        }

        self.active_guards.lock().unwrap().insert(
            id.clone(),
            ActiveSandboxGuards {
                rootfs: rootfs_mount,
                vol_lock,
            },
        );
        Ok(id)
    }

    async fn start(&self, id: &str) -> RtResult<()> {
        validate_name(id)?;
        let out = self.run_crun(&["start", id], self.cfg.cmd_timeout).await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun start failed: {msg}")));
        }
        Ok(())
    }

    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        validate_name(id)?;
        let _ = self
            .run_crun(&["kill", id, "TERM"], self.cfg.cmd_timeout)
            .await;
        let wait_secs = timeout_secs.min(10);
        if wait_secs > 0 {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(st)) = self.state_json(id).await {
                    if st.get("status").and_then(Value::as_str) != Some("running") {
                        return Ok(());
                    }
                } else {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        let _ = self
            .run_crun(&["kill", id, "KILL"], self.cfg.cmd_timeout)
            .await;
        Ok(())
    }

    async fn restart(&self, id: &str) -> RtResult<()> {
        validate_name(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        self.stop(id, 5).await?;
        let _ = self
            .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
            .await;
        let bundle_str = bundle.to_string_lossy().to_string();
        let out = self
            .run_crun(
                &["create", "--bundle", &bundle_str, id],
                self.cfg.cmd_timeout,
            )
            .await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RtError::Other(format!("crun recreate failed: {msg}")));
        }
        self.start(id).await
    }

    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()> {
        validate_name(id)?;
        let _ = self
            .run_crun(&["delete", "--force", id], self.cfg.cmd_timeout)
            .await;
        let bundle = self.bundle_dir(id);
        let guard = self.active_guards.lock().unwrap().remove(id);
        if let Some(ActiveSandboxGuards { rootfs, vol_lock }) = guard {
            match tokio::task::spawn_blocking(move || rootfs.unmount()).await {
                Ok(Ok(())) => {
                    drop(vol_lock);
                }
                Ok(Err((mount, e))) => {
                    self.active_guards.lock().unwrap().insert(
                        id.to_string(),
                        ActiveSandboxGuards {
                            rootfs: mount,
                            vol_lock,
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
            let bundle_for_unmount = bundle.clone();
            tokio::task::spawn_blocking(move || storage::unmount_and_cleanup(&bundle_for_unmount))
                .await
                .map_err(|e| RtError::Other(format!("crun-direct: unmount task for {id}: {e}")))?
                .map_err(|e| {
                    RtError::Other(format!("crun-direct: unmount rootfs for {id}: {e}"))
                })?;
        }
        if bundle.exists() {
            if purge_work {
                let bundle_rm = bundle.clone();
                tokio::task::spawn_blocking(move || uidmap::remove_dir_all_rootless(&bundle_rm))
                    .await
                    .map_err(|e| RtError::Other(format!("remove bundle task: {e}")))?
                    .map_err(|e| RtError::Other(format!("remove bundle: {e}")))?;
            } else {
                for file in ["config.json", "meta.json", "console.log"] {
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
        if validate_name(key).is_err() {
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
            if validate_name(&name).is_err() {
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
        validate_name(id)?;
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

    async fn logs(&self, id: &str, _tail: u32) -> RtResult<Vec<u8>> {
        validate_name(id)?;
        let bundle = self.bundle_dir(id);
        if !bundle.is_dir() {
            return Err(RtError::NotFound);
        }
        Ok(std::fs::read(bundle.join("console.log")).unwrap_or_default())
    }

    async fn stats(&self, id: &str) -> RtResult<Value> {
        validate_name(id)?;
        if !self.bundle_dir(id).is_dir() {
            return Err(RtError::NotFound);
        }
        Ok(json!({ "driver": "crun", "id": id }))
    }

    async fn disk_used(&self, _id: &str) -> RtResult<Option<u64>> {
        Ok(None)
    }

    async fn exec(&self, id: &str, req: ExecReq) -> RtResult<ExecOut> {
        validate_name(id)?;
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

    async fn archive_put(&self, id: &str, dir: &str, _tar: Vec<u8>) -> RtResult<()> {
        validate_name(id)?;
        if !self.bundle_dir(id).is_dir() {
            return Err(RtError::NotFound);
        }
        Err(RtError::Rejected(format!(
            "crun-direct: archive_put to {dir} not implemented"
        )))
    }

    async fn capacity(&self) -> RtResult<NodeCapacity> {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        let memory_bytes = hostmem::mem_total_kib(Path::new("/proc")).unwrap_or(0) << 10;
        let disk_bytes = statvfs_avail(&self.cfg.state_root).unwrap_or(0);
        Ok(NodeCapacity {
            cpus,
            memory_bytes,
            disk_bytes,
            ram_used_pct: hostmem::ram_used_pct(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{DriverRegistry, PodmanDriver};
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
    fn build_oci_spec_rejects_invalid_limits_and_keys() {
        let mut bad_mem = sample_spec();
        bad_mem.memory_bytes = 0;
        assert!(build_oci_spec(&bad_mem, Path::new("/r"), Path::new("/w"), true, None, None).is_err());

        let mut bad_pids = sample_spec();
        bad_pids.pids = 0;
        assert!(build_oci_spec(&bad_pids, Path::new("/r"), Path::new("/w"), true, None, None).is_err());

        let mut bad_key = sample_spec();
        bad_key.key = "../escape".into();
        assert!(build_oci_spec(&bad_key, Path::new("/r"), Path::new("/w"), true, None, None).is_err());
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

        let lp = Arc::new(crate::local::LocalPodman::new(
            tmp.path().join("podman.sock"),
            crate::recipe::NodeRecipe::default(),
        ));
        let podman: Arc<dyn SandboxDriver> = Arc::new(PodmanDriver::new(lp));
        let reg = DriverRegistry::new(podman).with_crun_direct(crun_driver);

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
}
