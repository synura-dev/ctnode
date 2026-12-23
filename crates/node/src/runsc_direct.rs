//! Fast-lane sandbox driver calling `runsc` (gVisor) directly on pre-built read-only rootfs.
//! No Podman/conmon, no image pulls, no fallback to `crun` (fail-closed).
use crate::driver::{DriverKind, SandboxDriver};
use crate::front::Owner;
use crate::hostmem;
use ctcommon::limits::SandboxSpec;
use ctcommon::runtime::{
    ExecOut, ExecReq, NodeCapacity, RtError, RtResult, Runtime, SandboxInfo, SandboxState,
};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const DEFAULT_CMD_TIMEOUT_SECS: u64 = 30;
const TMPFS_MAX_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_EXEC_CAP: usize = 1024 * 1024;
const MAX_EXEC_CAP: usize = 4 * 1024 * 1024;
#[derive(Debug, Clone)]
pub struct RunscDirectCfg {
    pub runsc_bin: PathBuf,
    pub state_root: PathBuf,
    pub rootfs_dir: PathBuf,
    pub rootless: bool,
    pub ignore_cgroups: bool,
    pub platform: Option<String>,
    pub cmd_timeout: Duration,
}

impl RunscDirectCfg {
    pub fn new(state_root: PathBuf, rootfs_dir: PathBuf) -> Self {
        Self {
            runsc_bin: PathBuf::from("runsc"),
            state_root,
            rootfs_dir,
            rootless: false,
            ignore_cgroups: false,
            platform: None,
            cmd_timeout: Duration::from_secs(DEFAULT_CMD_TIMEOUT_SECS),
        }
    }
}

/// Strict identifier validation: starts with ASCII alphanumeric (`[a-zA-Z0-9]`),
/// body `[a-zA-Z0-9._-]`, 1..=128 chars, no `..` or path separators (prevents flag injection & path traversal).
fn resolve_rootfs_name(rootfs_dir: &Path, image: &str) -> RtResult<String> {
    if image.is_empty() || image.contains('\0') || image.split('/').any(|seg| seg == "..") {
        return Err(RtError::Rejected(format!("invalid image name: {image:?}")));
    }
    if validate_name(image).is_ok() {
        return Ok(image.to_string());
    }
    let last = image.rsplit('/').next().unwrap_or(image);
    let no_digest = last.split('@').next().unwrap_or(last);
    if let Some((name, tag)) = no_digest.split_once(':') {
        let tagged = format!("{name}-{tag}");
        if validate_name(&tagged).is_ok() && rootfs_dir.join(&tagged).is_dir() {
            return Ok(tagged);
        }
        validate_name(name)?;
        return Ok(name.to_string());
    }
    validate_name(no_digest)?;
    Ok(no_digest.to_string())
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

pub fn validate_name(s: &str) -> RtResult<()> {
    if s.is_empty() || s.len() > 128 {
        return Err(RtError::Rejected(format!(
            "runsc-direct: invalid name length: {s:?}"
        )));
    }
    if !s.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(RtError::Rejected(format!(
            "runsc-direct: name must start with alphanumeric: {s:?}"
        )));
    }
    if s.contains("..") || s.contains('/') || s.contains('\\') {
        return Err(RtError::Rejected(format!(
            "runsc-direct: path traversal in name: {s:?}"
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RtError::Rejected(format!(
            "runsc-direct: invalid character in name: {s:?}"
        )));
    }
    Ok(())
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

/// Pure helper: builds a minimal, hardened OCI runtime spec v1.0.2 for `runsc`.
/// Fail-closed: rejects `memory_bytes == 0` or `pids == 0`.
pub fn build_oci_spec(spec: &SandboxSpec, rootfs: &Path, workdir: &Path) -> RtResult<Value> {
    validate_name(&spec.key)?;
    let rootfs_parent = rootfs.parent().unwrap_or_else(|| Path::new(""));
    let resolved_image = resolve_rootfs_name(rootfs_parent, &spec.image)?;
    validate_name(&resolved_image)?;

    if spec.memory_bytes == 0 {
        return Err(RtError::Rejected(
            "runsc-direct: memory_bytes must be > 0".into(),
        ));
    }
    // fail closed, never raise the caller's limit: runsc's cgroup also counts sentry threads
    if spec.pids < crate::spec::MIN_PIDS {
        return Err(RtError::Rejected(format!(
            "runsc-direct: pids must be >= {} for gVisor (requested {})",
            crate::spec::MIN_PIDS,
            spec.pids
        )));
    }
    if !spec.cpus.is_finite() || spec.cpus <= 0.0 {
        return Err(RtError::Rejected(
            "runsc-direct: cpus must be finite and > 0".into(),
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
    if spec.data.is_some() {
        return Err(RtError::Rejected(
            "runsc-direct: persistent /data mount is not supported yet".into(),
        ));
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

    let mut resources = serde_json::Map::new();
    resources.insert(
        "memory".into(),
        json!({
            "limit": spec.memory_bytes,
            "swap": spec.memory_bytes,
        }),
    );
    resources.insert(
        "pids".into(),
        json!({ "limit": spec.pids }),
    );
    let period: u64 = 100_000;
    let quota = (spec.cpus * period as f64).round().max(1.0) as i64;
    let mut cpu = json!({ "period": period, "quota": quota });
    if let Some(ref cpus) = spec.cpuset_cpus {
        cpu["cpus"] = json!(cpus);
    }
    resources.insert("cpu".into(), cpu);

    Ok(json!({
        "ociVersion": "1.0.2",
        "root": {
            "path": rootfs,
            "readonly": true,
        },
        "hostname": sanitize_hostname(&spec.key),
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": ["/bin/sleep", "infinity"],
            "env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "TERM=xterm",
            ],
            "cwd": "/work",
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [],
                "effective": [],
                "inheritable": [],
                "permitted": [],
                "ambient": [],
            },
            "rlimits": rlimits,
        },
        "mounts": [
            {
                "destination": "/proc",
                "type": "proc",
                "source": "proc",
            },
            {
                "destination": "/dev",
                "type": "tmpfs",
                "source": "tmpfs",
                "options": ["nosuid", "strictatime", "mode=755", "size=65536k"],
            },
            {
                "destination": "/tmp",
                "type": "tmpfs",
                "source": "tmpfs",
                "options": ["nosuid", "nodev", "noexec", format!("size={tmp_size}")],
            },
            {
                "destination": "/work",
                "type": "bind",
                "source": workdir,
                "options": ["rbind", "rw"],
            },
        ],
        "linux": {
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "network" },
            ],
            "resources": Value::Object(resources),
        },
        "annotations": {
            "ct.key": spec.key,
            "ct.image": spec.image,
        },
    }))
}

/// `--platform=<p>` from an extension runtime's (whitelisted) args.
#[cfg(any(test, not(feature = "runtime-podman")))]
pub(crate) fn platform_arg(args: &[String]) -> Option<String> {
    args.iter()
        .find_map(|a| a.strip_prefix("--platform=").map(str::to_string))
}

pub struct RunscDirectDriver {
    cfg: RunscDirectCfg,
    /// None = both owners (boot `has_running`, runtime probe); Some = only that owner's key namespace.
    /// Either way a sandbox with a corrupt or mismatched `meta.json` belongs to nobody.
    owner: Option<Owner>,
}

impl RunscDirectDriver {
    pub fn new(cfg: RunscDirectCfg) -> Self {
        Self { cfg, owner: None }
    }

    /// Only `owner`'s sandboxes are visible (same rule as crun-direct: `l-` keys are local).
    pub(crate) fn scoped_to(mut self, owner: Option<Owner>) -> Self {
        self.owner = owner;
        self
    }

    fn owns(&self, id: &str) -> bool {
        crate::crun_direct::sandbox_owner(&self.cfg.state_root, id)
            .is_some_and(|actual| self.owner.is_none_or(|o| o == actual))
    }

    /// Gate of every per-sandbox operation: valid name and visible to this handle's owner.
    fn gate(&self, id: &str) -> RtResult<()> {
        validate_name(id)?;
        if !self.owns(id) {
            return Err(RtError::NotFound);
        }
        Ok(())
    }

    fn root_dir(&self) -> PathBuf {
        self.cfg.state_root.join("root")
    }

    fn bundles_dir(&self) -> PathBuf {
        self.cfg.state_root.join("bundles")
    }

    fn bundle_dir(&self, id: &str) -> PathBuf {
        self.bundles_dir().join(id)
    }

    fn base_args(&self) -> Vec<String> {
        let mut args = vec![
            "--root".to_string(),
            self.root_dir().to_string_lossy().into_owned(),
            "--network=none".to_string(),
        ];
        // Note: gVisor `runsc` rejects `--rootless` with `create` ("Rootless mode not supported with \"create\""),
        // so OCI lifecycle commands (`create/start/exec/delete/state`) never pass `--rootless`.
        if self.cfg.ignore_cgroups {
            args.push("--ignore-cgroups".to_string());
        }
        if let Some(ref p) = self.cfg.platform {
            args.push(format!("--platform={p}"));
        }
        args
    }

    async fn run_runsc(
        &self,
        sub_args: &[String],
        timeout: Duration,
    ) -> RtResult<std::process::Output> {
        let mut cmd = Command::new(&self.cfg.runsc_bin);
        cmd.args(self.base_args());
        cmd.args(sub_args);
        cmd.kill_on_drop(true);

        match tokio::time::timeout(timeout, cmd.output()).await {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Err(RtError::Unavailable(
                format!("runsc binary not found at {}", self.cfg.runsc_bin.display()),
            )),
            Ok(Err(e)) => Err(RtError::Other(format!("runsc spawn failed: {e}"))),
            Err(_) => Err(RtError::Other(format!(
                "runsc timed out after {}s",
                timeout.as_secs()
            ))),
        }
    }

    async fn run_runsc_ok(&self, sub_args: &[String]) -> RtResult<Vec<u8>> {
        let out = self.run_runsc(sub_args, self.cfg.cmd_timeout).await?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("not found") || lower.contains("does not exist") {
                return Err(RtError::NotFound);
            }
            Err(RtError::Other(format!(
                "runsc failed ({}): {stderr}",
                out.status
            )))
        }
    }
}

impl SandboxDriver for RunscDirectDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::RunscDirect
    }

    fn name(&self) -> &'static str {
        "runsc-direct"
    }

    fn supports_fast_lane(&self) -> bool {
        true
    }

    fn scoped(&self, owner: Option<Owner>) -> Option<Arc<dyn SandboxDriver>> {
        Some(Arc::new(Self::new(self.cfg.clone()).scoped_to(owner)))
    }
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .await?;
    if buf.len() > limit {
        buf.truncate(limit);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

#[async_trait::async_trait]
impl Runtime for RunscDirectDriver {
    fn isolated_ready(&self) -> bool {
        true
    }

    async fn create(&self, spec: &SandboxSpec) -> RtResult<String> {
        validate_name(&spec.key)?;
        if !self.owns(&spec.key) {
            return Err(RtError::Rejected("key prefix does not match owner".into()));
        }
        let image_name = resolve_rootfs_name(&self.cfg.rootfs_dir, &spec.image)?;

        let rootfs = self.cfg.rootfs_dir.join(&image_name);
        if !rootfs.is_dir() {
            return Err(RtError::Rejected(format!(
                "runsc-direct: rootfs not found for image {:?} at {}",
                spec.image,
                rootfs.display()
            )));
        }

        let root_dir = self.root_dir();
        let bundles_dir = self.bundles_dir();
        std::fs::create_dir_all(&root_dir)
            .map_err(|e| RtError::Other(format!("create state root failed: {e}")))?;
        std::fs::create_dir_all(&bundles_dir)
            .map_err(|e| RtError::Other(format!("create bundles dir failed: {e}")))?;

        let bundle = self.bundle_dir(&spec.key);
        let bundle_existed = bundle.exists();
        let workdir = bundle.join("work");
        std::fs::create_dir_all(&workdir)
            .map_err(|e| RtError::Other(format!("create bundle workdir failed: {e}")))?;

        let config_path = bundle.join("config.json");
        // Atomic create_new on config.json: refuse to overwrite a live bundle while allowing
        // re-create over a preserved work/ directory left by remove(id, false).
        let mut cfg_file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&config_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(RtError::Rejected(format!(
                    "runsc-direct: sandbox {:?} already exists",
                    spec.key
                )));
            }
            Err(e) => return Err(RtError::Other(format!("create config.json failed: {e}"))),
        };

        let cleanup = || {
            let _ = std::fs::remove_file(&config_path);
            if !bundle_existed {
                let _ = std::fs::remove_dir_all(&bundle);
            }
        };

        let setup = (|| -> RtResult<()> {
            let oci = build_oci_spec(spec, &rootfs, &workdir)?;
            let config_bytes = serde_json::to_vec_pretty(&oci)
                .map_err(|e| RtError::Other(format!("serialize oci spec failed: {e}")))?;
            cfg_file
                .write_all(&config_bytes)
                .map_err(|e| RtError::Other(format!("write config.json failed: {e}")))?;
            Ok(())
        })();
        if let Err(e) = setup {
            drop(cfg_file);
            cleanup();
            return Err(e);
        }
        drop(cfg_file);

        let create_args = vec![
            "create".to_string(),
            "--bundle".to_string(),
            bundle.to_string_lossy().into_owned(),
            spec.key.clone(),
        ];
        if let Err(e) = self.run_runsc_ok(&create_args).await {
            cleanup();
            return Err(e);
        }

        if let Err(e) = self.run_runsc_ok(&["start".into(), spec.key.clone()]).await {
            let _ = self
                .run_runsc(
                    &["delete".into(), "--force".into(), spec.key.clone()],
                    self.cfg.cmd_timeout,
                )
                .await;
            cleanup();
            return Err(e);
        }

        Ok(spec.key.clone())
    }

    async fn start(&self, id: &str) -> RtResult<()> {
        self.gate(id)?;
        self.run_runsc_ok(&["start".into(), id.into()]).await?;
        Ok(())
    }

    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        self.gate(id)?;
        let cmd_t = self.cfg.cmd_timeout;
        let term = self
            .run_runsc(&["kill".into(), id.into(), "SIGTERM".into()], cmd_t)
            .await?;
        if !term.status.success() {
            let stderr = String::from_utf8_lossy(&term.stderr).to_ascii_lowercase();
            if stderr.contains("not found") || stderr.contains("does not exist") {
                return Err(RtError::NotFound);
            }
        }

        if timeout_secs > 0 {
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            while Instant::now() < deadline {
                match self.inspect(id).await {
                    Ok(info) if info.state == "stopped" => return Ok(()),
                    Err(RtError::NotFound) => return Ok(()),
                    _ => {}
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        let kill = self
            .run_runsc(&["kill".into(), id.into(), "SIGKILL".into()], cmd_t)
            .await?;
        if !kill.status.success() {
            let stderr = String::from_utf8_lossy(&kill.stderr).trim().to_string();
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("not found") || lower.contains("does not exist") {
                return Err(RtError::NotFound);
            }
            return Err(RtError::Other(format!(
                "runsc kill SIGKILL failed ({}): {stderr}",
                kill.status
            )));
        }
        Ok(())
    }

    async fn pause(&self, id: &str) -> RtResult<()> {
        self.gate(id)?;
        self.run_runsc_ok(&["pause".into(), id.into()]).await?;
        Ok(())
    }

    async fn unpause(&self, id: &str) -> RtResult<()> {
        self.gate(id)?;
        self.run_runsc_ok(&["resume".into(), id.into()]).await?;
        Ok(())
    }

    async fn update(&self, _id: &str, _patch: ctcommon::ResourceUpdate) -> RtResult<()> {
        Err(RtError::Rejected("runsc-direct: unsupported update".into()))
    }

    async fn restart(&self, _id: &str) -> RtResult<()> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported restart".into(),
        ))
    }

    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()> {
        self.gate(id)?;
        match self
            .run_runsc_ok(&["delete".into(), "--force".into(), id.into()])
            .await
        {
            Ok(_) | Err(RtError::NotFound) => {}
            Err(e) => return Err(e),
        }

        let bundle = self.bundle_dir(id);
        if bundle.exists() {
            if purge_work {
                std::fs::remove_dir_all(&bundle)
                    .map_err(|e| RtError::Other(format!("cleanup bundle failed: {e}")))?;
            } else {
                let cfg = bundle.join("config.json");
                if cfg.exists() {
                    std::fs::remove_file(&cfg)
                        .map_err(|e| RtError::Other(format!("cleanup config.json failed: {e}")))?;
                }
            }
        }
        Ok(())
    }

    async fn find(&self, key: &str) -> RtResult<Option<String>> {
        validate_name(key)?;
        let items = self.list().await?;
        Ok(items
            .into_iter()
            .find(|s| s.key == key || s.id == key)
            .map(|s| s.id))
    }

    async fn list(&self) -> RtResult<Vec<SandboxState>> {
        let stdout = self
            .run_runsc_ok(&["list".into(), "--format=json".into()])
            .await?;
        let trimmed = String::from_utf8_lossy(&stdout).trim().to_string();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(vec![]);
        }
        let rows: Vec<Value> = serde_json::from_str(&trimmed)
            .map_err(|e| RtError::Other(format!("parse runsc list json failed: {e}")))?;
        Ok(rows
            .into_iter()
            .filter_map(|v| {
                let id = v.get("id")?.as_str()?.to_string();
                if !self.owns(&id) {
                    return None;
                }
                let state = v
                    .get("status")
                    .and_then(|s| s.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                Some(SandboxState {
                    key: id.clone(),
                    id,
                    state,
                })
            })
            .collect())
    }

    async fn inspect(&self, id: &str) -> RtResult<SandboxInfo> {
        self.gate(id)?;
        let stdout = self.run_runsc_ok(&["state".into(), id.into()]).await?;
        let v: Value = serde_json::from_slice(&stdout)
            .map_err(|e| RtError::Other(format!("parse runsc state json failed: {e}")))?;
        let key = v
            .pointer("/annotations/ct.key")
            .and_then(|s| s.as_str())
            .or_else(|| v.get("id").and_then(|s| s.as_str()))
            .unwrap_or(id)
            .to_string();
        let image = v
            .pointer("/annotations/ct.image")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let state = v
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown")
            .to_string();
        let started_at = v
            .get("created")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        Ok(SandboxInfo {
            key,
            image,
            state,
            started_at,
            limits: json!({}),
        })
    }

    async fn logs(&self, _id: &str, _tail: u32) -> RtResult<Vec<u8>> {
        Err(RtError::Rejected("runsc-direct: unsupported logs".into()))
    }

    async fn stats(&self, _id: &str) -> RtResult<Value> {
        Err(RtError::Rejected("runsc-direct: unsupported stats".into()))
    }

    async fn disk_used(&self, _id: &str) -> RtResult<Option<u64>> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported disk_used".into(),
        ))
    }

    async fn exec(&self, id: &str, req: ExecReq) -> RtResult<ExecOut> {
        self.gate(id)?;
        if req.argv.is_empty() {
            return Err(RtError::Rejected("runsc-direct: empty exec argv".into()));
        }

        let mut args = vec!["exec".to_string()];
        if let Some(ref cwd) = req.workdir {
            args.push("--cwd".to_string());
            args.push(cwd.clone());
        }
        for (k, v) in &req.env {
            args.push("--env".to_string());
            args.push(format!("{k}={v}"));
        }
        args.push(id.to_string());
        args.extend(req.argv);

        let limit = if req.cap == 0 {
            DEFAULT_EXEC_CAP
        } else {
            req.cap.min(MAX_EXEC_CAP)
        };
        let timeout = Duration::from_secs(req.timeout_secs.max(1));

        let mut cmd = Command::new(&self.cfg.runsc_bin);
        cmd.args(self.base_args())
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(RtError::Unavailable(format!(
                    "runsc binary not found at {}",
                    self.cfg.runsc_bin.display()
                )));
            }
            Err(e) => return Err(RtError::Other(format!("runsc exec spawn failed: {e}"))),
        };

        let out_pipe = child
            .stdout
            .take()
            .ok_or_else(|| RtError::Other("missing stdout pipe".into()))?;
        let err_pipe = child
            .stderr
            .take()
            .ok_or_else(|| RtError::Other("missing stderr pipe".into()))?;

        let work = async {
            let (out_res, err_res, status_res) = tokio::join!(
                read_capped(out_pipe, limit),
                read_capped(err_pipe, limit),
                child.wait()
            );
            let (stdout, out_trunc) =
                out_res.map_err(|e| RtError::Other(format!("read stdout: {e}")))?;
            let (stderr, err_trunc) =
                err_res.map_err(|e| RtError::Other(format!("read stderr: {e}")))?;
            let status = status_res.map_err(|e| RtError::Other(format!("wait exec: {e}")))?;
            Ok::<ExecOut, RtError>(ExecOut {
                stdout,
                stderr,
                exit_code: status.code().map(i64::from),
                truncated: out_trunc || err_trunc,
                timed_out: false,
            })
        };

        match tokio::time::timeout(timeout, work).await {
            Ok(res) => res,
            Err(_) => {
                let _ = child.kill().await;
                Ok(ExecOut {
                    stdout: vec![],
                    stderr: vec![],
                    exit_code: None,
                    truncated: false,
                    timed_out: true,
                })
            }
        }
    }

    async fn archive_put(&self, _id: &str, _dir: &str, _tar: Vec<u8>) -> RtResult<()> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported archive_put".into(),
        ))
    }

    async fn capacity(&self) -> RtResult<NodeCapacity> {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        let memory_bytes = hostmem::mem_total_kib(Path::new("/proc")).unwrap_or(0) << 10;
        const FALLBACK_DISK_BYTES: u64 = 10 * 1024 * 1024 * 1024;
        let disk_bytes = statvfs_avail(&self.cfg.state_root)
            .filter(|&b| b > 0)
            .unwrap_or(FALLBACK_DISK_BYTES);
        Ok(NodeCapacity {
            cpus,
            memory_bytes,
            disk_bytes,
            ram_used_pct: hostmem::ram_used_pct(),
        })
    }

    async fn xfer_put_open(&self, _xfer: &str, _max: u64) -> RtResult<()> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported xfer_put_open".into(),
        ))
    }
    async fn xfer_put_chunk(&self, _xfer: &str, _seq: u32, _data: Vec<u8>) -> RtResult<()> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported xfer_put_chunk".into(),
        ))
    }
    async fn xfer_put_commit(
        &self,
        _id: &str,
        _xfer: &str,
        _path: &str,
        _archive: bool,
        _unpacked_max: u64,
    ) -> RtResult<(u64, u64)> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported xfer_put_commit".into(),
        ))
    }
    async fn xfer_get_open(
        &self,
        _id: &str,
        _xfer: &str,
        _path: &str,
        _archive: bool,
        _max: u64,
    ) -> RtResult<u64> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported xfer_get_open".into(),
        ))
    }
    async fn xfer_get_read(&self, _xfer: &str, _offset: u64, _len: u32) -> RtResult<Vec<u8>> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported xfer_get_read".into(),
        ))
    }
    async fn xfer_close(&self, _xfer: &str) -> RtResult<()> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported xfer_close".into(),
        ))
    }
    async fn data_snapshot(
        &self,
        _id: &str,
        _vol: &str,
        _url: &str,
        _max: u64,
        _pause: bool,
    ) -> RtResult<(u64, String)> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported data_snapshot".into(),
        ))
    }
    async fn data_restore(
        &self,
        _vol: &str,
        _url: &str,
        _unpacked_max: u64,
    ) -> RtResult<(u64, String)> {
        // restore blocked for any owner: userspace RNG state repeats across restores of one image (spike results 2026-12-08)
        Err(RtError::Rejected("restore-disabled: rng".into()))
    }
    async fn data_purge(&self, _vol: &str) -> RtResult<()> {
        Err(RtError::Rejected(
            "runsc-direct: unsupported data_purge".into(),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::driver::DriverRegistry;
    use ctcommon::limits::EgressPolicy;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    pub(crate) fn sample_spec(key: &str, image: &str) -> SandboxSpec {
        SandboxSpec {
            key: key.into(),
            image: image.into(),
            cpus: 0.5,
            cpu_weight: 50,
            memory_bytes: 256 * 1024 * 1024,
            swap_bytes: 0,
            pids: 128,
            nofile: 1024,
            disk_bytes: 512 * 1024 * 1024,
            egress: EgressPolicy::ProxyAllowlist,
            egress_allow: vec![],
            labels: BTreeMap::new(),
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
    fn pids_below_gvisor_floor_is_rejected_not_raised() {
        let build = |pids| {
            let mut s = sample_spec("sb-1", "alpine");
            s.pids = pids;
            build_oci_spec(&s, Path::new("/r"), Path::new("/w"))
        };
        for pids in [0, 1, 64, 127] {
            let want = format!("pids must be >= 128 for gVisor (requested {pids})");
            let got = build(pids);
            assert!(
                matches!(&got, Err(RtError::Rejected(m)) if m.contains(&want)),
                "pids {pids}: {got:?}"
            );
        }
        for pids in [128, 512] {
            assert_eq!(build(pids).unwrap()["linux"]["resources"]["pids"]["limit"], pids);
        }
    }

    #[tokio::test]
    async fn restore_rejected_rng() {
        let d = RunscDirectDriver::new(RunscDirectCfg::new(
            "/nonexistent/s".into(),
            "/nonexistent/r".into(),
        ));
        assert!(
            matches!(d.data_restore("v", "http://x/y", 8).await, Err(RtError::Rejected(m)) if m == "restore-disabled: rng")
        );
    }

    #[test]
    fn validate_name_rules() {
        for ok in ["sb-1", "u12_foo.bar", "A0-z9.x"] {
            assert!(validate_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", ".", "..", "-foo", ".foo", "_foo", "../etc", "a/b", "a\\b", "a..b", "bad name",
            "a:b", "a$b",
        ] {
            assert!(
                matches!(validate_name(bad), Err(RtError::Rejected(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn build_oci_spec_hardened_and_fail_closed_resources() {
        let long_key = format!("sb_{}", "a".repeat(80));
        let spec = sample_spec(&long_key, "alpine-3.20");
        let v = build_oci_spec(
            &spec,
            Path::new("/rootfs/alpine-3.20"),
            Path::new("/bundles/sb/work"),
        )
        .unwrap();

        assert_eq!(v["ociVersion"], "1.0.2");
        assert_eq!(v["root"]["path"], "/rootfs/alpine-3.20");
        assert_eq!(v["root"]["readonly"], true);
        assert_eq!(v["process"]["noNewPrivileges"], true);
        assert_eq!(
            v["linux"]["resources"]["memory"]["limit"],
            256 * 1024 * 1024
        );
        assert_eq!(v["linux"]["resources"]["memory"]["swap"], 256 * 1024 * 1024);
        assert_eq!(v["linux"]["resources"]["pids"]["limit"], 128); // exactly what was requested
        assert_eq!(v["linux"]["resources"]["cpu"]["period"], 100_000);
        assert_eq!(v["linux"]["resources"]["cpu"]["quota"], 50_000);

        let host = v["hostname"].as_str().unwrap();
        assert!(host.len() <= 63);
        assert!(host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));

        let mounts = v["mounts"].as_array().unwrap();
        assert!(mounts
            .iter()
            .any(|m| m["destination"] == "/tmp" && m["type"] == "tmpfs"));
        assert!(mounts
            .iter()
            .any(|m| m["destination"] == "/work" && m["type"] == "bind"));

        // Fail-closed: memory_bytes == 0 rejected
        let mut zero_mem = sample_spec("sb-1", "alpine");
        zero_mem.memory_bytes = 0;
        assert!(matches!(
            build_oci_spec(&zero_mem, Path::new("/r"), Path::new("/w")),
            Err(RtError::Rejected(_))
        ));

        // Fail-closed: pids == 0 rejected
        let mut zero_pids = sample_spec("sb-1", "alpine");
        zero_pids.pids = 0;
        assert!(matches!(
            build_oci_spec(&zero_pids, Path::new("/r"), Path::new("/w")),
            Err(RtError::Rejected(_))
        ));

        // Fail-closed: cpus <= 0.0 or non-finite rejected
        for bad_cpu in [0.0, -0.5, f64::NAN, f64::INFINITY] {
            let mut s = sample_spec("sb-1", "alpine");
            s.cpus = bad_cpu;
            assert!(
                matches!(
                    build_oci_spec(&s, Path::new("/r"), Path::new("/w")),
                    Err(RtError::Rejected(_))
                ),
                "bad cpu: {bad_cpu}"
            );
        }

        // Fail-closed: persistent /data mount rejected until runsc-direct supports it
        let mut with_data = sample_spec("sb-1", "alpine");
        with_data.data = Some(ctcommon::storage::DataMount {
            vol_id: "0123456789abcdef0123456789abcdef".into(),
            quota_bytes: 1 << 30,
        });
        assert!(matches!(
            build_oci_spec(&with_data, Path::new("/r"), Path::new("/w")),
            Err(RtError::Rejected(msg)) if msg.contains("/data")
        ));
    }

    pub(crate) fn write_fake_runsc(dir: &Path) -> PathBuf {
        let script = dir.join("fake-runsc.sh");
        let body = r#"#!/usr/bin/env bash
set -euo pipefail
ROOT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --rootless|--ignore-cgroups|--network=*|--platform=*) shift ;;
    *) break ;;
  esac
done
CMD="${1:-}"
shift || true
mkdir -p "$ROOT/state"
case "$CMD" in
  create)
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --bundle) shift 2 ;;
        *) ID="$1"; shift ;;
      esac
    done
    echo "created" > "$ROOT/state/$ID"
    ;;
  start)
    ID="$1"
    echo "running" > "$ROOT/state/$ID"
    ;;
  pause)
    ID="$1"
    echo "paused" > "$ROOT/state/$ID"
    ;;
  resume)
    ID="$1"
    echo "running" > "$ROOT/state/$ID"
    ;;
  kill)
    ID="$1"
    if [[ ! -f "$ROOT/state/$ID" ]]; then
      echo "container not found" >&2
      exit 1
    fi
    echo "stopped" > "$ROOT/state/$ID"
    ;;
  delete)
    shift # --force
    ID="$1"
    rm -f "$ROOT/state/$ID"
    ;;
  state)
    ID="$1"
    if [[ ! -f "$ROOT/state/$ID" ]]; then
      echo "container not found" >&2
      exit 1
    fi
    ST=$(cat "$ROOT/state/$ID")
    printf '{"id":"%s","status":"%s","annotations":{"ct.key":"%s","ct.image":"alpine"}}\n' "$ID" "$ST" "$ID"
    ;;
  list)
    first=1
    printf '['
    for f in "$ROOT/state"/*; do
      [[ -e "$f" ]] || continue
      id=$(basename "$f")
      st=$(cat "$f")
      if [[ $first -eq 0 ]]; then printf ','; fi
      first=0
      printf '{"id":"%s","status":"%s"}' "$id" "$st"
    done
    printf ']\n'
    ;;
  exec)
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --cwd|--env) shift 2 ;;
        *) break ;;
      esac
    done
    ID="$1"; shift
    printf "exec:%s:%s\n" "$ID" "$*"
    ;;
  *)
    echo "unknown cmd: $CMD" >&2
    exit 2
    ;;
esac
"#;
        std::fs::write(&script, body).unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
        script
    }

    /// Corrupt or foreign `meta.json` = nobody's sandbox, for scoped and unscoped handles alike.
    #[tokio::test]
    async fn corrupt_or_mismatched_meta_belongs_to_nobody() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let mut cfg = RunscDirectCfg::new(state.clone(), tmp.path().join("rootfs"));
        cfg.runsc_bin = write_fake_runsc(tmp.path());
        std::fs::create_dir_all(state.join("root/state")).unwrap();
        for (id, meta) in [
            ("u1-junk", "not json"),
            ("l-odd", r#"{"owner":"Local"}"#),
            ("u1-cross", r#"{"owner":"local"}"#),
        ] {
            std::fs::create_dir_all(state.join("bundles").join(id)).unwrap();
            std::fs::write(state.join("bundles").join(id).join("meta.json"), meta).unwrap();
            std::fs::write(state.join("root/state").join(id), "running").unwrap();
        }
        for owner in [None, Some(Owner::Server), Some(Owner::Local)] {
            let d = RunscDirectDriver::new(cfg.clone()).scoped_to(owner);
            assert!(d.list().await.unwrap().is_empty(), "{owner:?}");
            for id in ["u1-junk", "l-odd", "u1-cross"] {
                let r = d.inspect(id).await.map(|_| ());
                assert!(matches!(r, Err(RtError::NotFound)), "{owner:?} {id}: {r:?}");
                let r = d.remove(id, true).await;
                assert!(matches!(r, Err(RtError::NotFound)), "{owner:?} {id}: {r:?}");
            }
        }
    }

    #[tokio::test]
    async fn owner_scope_hides_other_owners_sandboxes() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs_dir = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs_dir.join("alpine")).unwrap();
        let mut cfg = RunscDirectCfg::new(tmp.path().join("state"), rootfs_dir);
        cfg.runsc_bin = write_fake_runsc(tmp.path());
        let local = RunscDirectDriver::new(cfg.clone()).scoped_to(Some(Owner::Local));
        let server = RunscDirectDriver::new(cfg).scoped_to(Some(Owner::Server));
        server.create(&sample_spec("u1-a", "alpine")).await.unwrap();
        assert!(matches!(
            local.create(&sample_spec("u1-b", "alpine")).await,
            Err(RtError::Rejected(_))
        ));
        assert!(local.list().await.unwrap().is_empty());
        assert_eq!(local.find("u1-a").await.unwrap(), None);
        let req = ExecReq {
            argv: vec!["true".into()],
            workdir: None,
            env: vec![],
            timeout_secs: 5,
            cap: 0,
        };
        for r in [
            local.inspect("u1-a").await.map(|_| ()),
            local.start("u1-a").await,
            local.stop("u1-a", 0).await,
            local.pause("u1-a").await,
            local.unpause("u1-a").await,
            local.remove("u1-a", true).await,
            local.exec("u1-a", req).await.map(|_| ()),
        ] {
            assert!(matches!(r, Err(RtError::NotFound)), "{r:?}");
        }
        assert_eq!(server.list().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn lifecycle_duplicate_create_exec_cap_and_purge_work() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_bin = write_fake_runsc(tmp.path());
        let rootfs_dir = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs_dir.join("alpine")).unwrap();

        let mut cfg = RunscDirectCfg::new(tmp.path().join("state"), rootfs_dir);
        cfg.runsc_bin = fake_bin;
        let drv = RunscDirectDriver::new(cfg);

        assert_eq!(drv.kind(), DriverKind::RunscDirect);
        assert_eq!(drv.name(), "runsc-direct");
        assert!(drv.supports_fast_lane());

        // Fail-closed when rootfs is missing
        let missing = drv.create(&sample_spec("sb-bad", "no-such-image")).await;
        assert!(matches!(missing, Err(RtError::Rejected(ref m)) if m.contains("rootfs not found")));

        // create() creates and starts container
        let id = drv.create(&sample_spec("sb-1", "alpine")).await.unwrap();
        assert_eq!(id, "sb-1");
        assert_eq!(drv.inspect(&id).await.unwrap().state, "running");
        assert_eq!(drv.find("sb-1").await.unwrap(), Some("sb-1".into()));

        // Duplicate create() rejects and preserves existing bundle
        let sentinel = drv.bundle_dir(&id).join("work").join("keep.txt");
        std::fs::write(&sentinel, b"alive").unwrap();
        let dup = drv.create(&sample_spec("sb-1", "alpine")).await;
        assert!(matches!(dup, Err(RtError::Rejected(ref m)) if m.contains("already exists")));
        assert!(
            sentinel.exists(),
            "duplicate create must not delete live bundle"
        );

        // exec() respects cap and marks truncated
        let out = drv
            .exec(
                &id,
                ExecReq {
                    argv: vec!["echo".into(), "hello-world-1234567890".into()],
                    workdir: Some("/work".into()),
                    env: vec![("K".into(), "V".into())],
                    timeout_secs: 5,
                    cap: 10,
                },
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(out.truncated);
        assert_eq!(out.stdout.len(), 10);

        drv.pause(&id).await.unwrap();
        assert_eq!(drv.inspect(&id).await.unwrap().state, "paused");
        drv.unpause(&id).await.unwrap();
        assert_eq!(drv.inspect(&id).await.unwrap().state, "running");

        drv.stop(&id, 1).await.unwrap();
        assert_eq!(drv.inspect(&id).await.unwrap().state, "stopped");

        // remove(purge_work=false) removes config.json but keeps work/
        drv.remove(&id, false).await.unwrap();
        assert!(drv.list().await.unwrap().is_empty());
        assert!(!drv.bundle_dir(&id).join("config.json").exists());
        assert!(
            sentinel.exists(),
            "work/ must be preserved when purge_work=false"
        );

        // Re-creating the same key reuses preserved work/
        let id2 = drv.create(&sample_spec("sb-1", "alpine")).await.unwrap();
        assert_eq!(id2, "sb-1");
        assert!(
            sentinel.exists(),
            "work/ must survive recreate after remove(false)"
        );
        drv.remove(&id2, true).await.unwrap();
        assert!(!drv.bundle_dir(&id2).exists());

        // Unsupported ops fail closed
        assert!(matches!(drv.logs(&id, 10).await, Err(RtError::Rejected(_))));
        assert!(matches!(drv.restart(&id).await, Err(RtError::Rejected(_))));
    }

    #[test]
    fn register_in_driver_registry_fast_lane() {
        let tmp = tempfile::tempdir().unwrap();
        let fast: Arc<dyn SandboxDriver> = Arc::new(RunscDirectDriver::new(RunscDirectCfg::new(
            tmp.path().join("state"),
            tmp.path().join("rootfs"),
        )));
        let reg = DriverRegistry::new(fast.clone()).with_fast_lane(fast);
        let d = reg.for_kind(DriverKind::RunscDirect).unwrap();
        assert_eq!(d.kind(), DriverKind::RunscDirect);
        assert_eq!(d.name(), "runsc-direct");
        assert!(d.supports_fast_lane());
    }

    #[test]
    fn build_oci_spec_accepts_qualified_image_and_rejects_traversal() {
        let rootfs = Path::new("/tmp/rootfs/alpine");
        let work = Path::new("/tmp/work");
        for ok_img in [
            "alpine",
            "docker.io/library/alpine",
            "docker.io/library/alpine:latest",
        ] {
            let spec = sample_spec("sb-1", ok_img);
            assert!(
                build_oci_spec(&spec, rootfs, work).is_ok(),
                "expected ok for image {ok_img:?}"
            );
        }
        for bad_img in ["", "../etc", "a/../../b", "docker.io/library/.."] {
            let spec = sample_spec("sb-1", bad_img);
            assert!(
                matches!(
                    build_oci_spec(&spec, rootfs, work),
                    Err(RtError::Rejected(_))
                ),
                "expected rejected for image {bad_img:?}"
            );
        }
    }

    #[test]
    fn base_args_omits_rootless_for_oci_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RunscDirectCfg::new(tmp.path().join("state"), tmp.path().join("rootfs"));
        assert!(!cfg.ignore_cgroups);
        let drv = RunscDirectDriver::new(cfg.clone());
        let args = drv.base_args();
        assert!(
            !args.iter().any(|a| a == "--rootless"),
            "runsc create rejects --rootless; base_args={args:?}"
        );
        assert!(
            !args.iter().any(|a| a == "--ignore-cgroups"),
            "default config must not fail-open with --ignore-cgroups; base_args={args:?}"
        );

        let mut cfg_ig = cfg;
        cfg_ig.ignore_cgroups = true;
        let args_ig = RunscDirectDriver::new(cfg_ig).base_args();
        assert!(
            args_ig.iter().any(|a| a == "--ignore-cgroups"),
            "explicit ignore_cgroups=true must pass --ignore-cgroups; base_args={args_ig:?}"
        );
    }
}
