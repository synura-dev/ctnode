use crate::cgroup::{CgroupHandle, CgroupLimits};
use crate::guest_proto::{decode_frame, encode_frame, GuestEnvelope, GuestReq, GuestResp};
use crate::protocol::{
    read_bounded_line, DisplayEndpointOut, DriverError, ExecOut, ExecReq, HealthOut, HelloOut,
    NodeCapacity, ProbeCanaryOut, ProbeCanaryReq, ReadLineStatus, ResourceUpdate, SandboxInfo,
    SandboxSpec, SandboxState, MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
use crate::qemu::{
    detect_dri_rendernode, set_pdeathsig_sigterm, MicrovmConfig, NetworkMode, VmProfile,
    DEFAULT_QEMU_BIN,
};
use crate::qmp::QmpClient;
use crate::storage::{cleanup_sandbox_dir, create_overlay, dir_disk_used};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout, Duration};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_GUEST_REQ_ID: AtomicU64 = AtomicU64::new(1);

/// Maximum raw bytes read from console.log so base64 encoding stays well under 16 MiB.
pub const MAX_LOG_READ_BYTES: u64 = 8 * 1024 * 1024;

struct SandboxRecord {
    id: String,
    key: String,
    image: String,
    state: String,
    dir: PathBuf,
    qmp_sock: PathBuf,
    agent_sock: PathBuf,
    display_sock: Option<PathBuf>,
    log_path: PathBuf,
    limits: CgroupLimits,
    cfg: MicrovmConfig,
    child: Option<Child>,
    cgroup: Option<CgroupHandle>,
    agent_lock: Arc<Mutex<()>>,
}

pub struct VmDriver {
    state_dir: PathBuf,
    cgroup_base: PathBuf,
    qemu_bin: String,
    sandboxes: Mutex<HashMap<String, SandboxRecord>>,
}

impl VmDriver {
    pub fn new(state_dir: PathBuf) -> Arc<Self> {
        let _ = std::fs::create_dir_all(state_dir.join("sandboxes"));
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        Arc::new(Self {
            state_dir,
            cgroup_base: PathBuf::from("/sys/fs/cgroup"),
            qemu_bin: std::env::var("CTNODE_QEMU_BIN")
                .unwrap_or_else(|_| DEFAULT_QEMU_BIN.to_string()),
            sandboxes: Mutex::new(HashMap::new()),
        })
    }

    pub fn hello(&self) -> HelloOut {
        HelloOut {
            protocol_version: PROTOCOL_VERSION.to_string(),
            name: "vm".to_string(),
            runtime_kind: "vm".to_string(),
            features: vec![
                "pause".into(),
                "update".into(),
                "snapshot".into(),
                "gui_vsock".into(),
            ],
            pid: std::process::id(),
        }
    }

    pub async fn health(&self) -> HealthOut {
        let kvm_rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok();
        let qemu_ok = std::process::Command::new(&self.qemu_bin)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let ovmf_ok = Path::new("/usr/share/OVMF/OVMF_CODE.fd").exists()
            || Path::new("/usr/share/OVMF/OVMF_CODE_4M.fd").exists();
        let swtpm_ok = std::process::Command::new("swtpm")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let active = self.sandboxes.lock().await.len();
        HealthOut {
            ok: kvm_rw && qemu_ok,
            kvm_rw,
            qemu_ok,
            ovmf_ok,
            swtpm_ok,
            active_sandboxes: active,
            detail: if kvm_rw && qemu_ok {
                None
            } else {
                Some("requires /dev/kvm (rw) and qemu-system-x86_64".into())
            },
        }
    }

    pub async fn create(&self, spec: SandboxSpec) -> Result<String, DriverError> {
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let id = format!("vm-{}-{seq}", std::process::id());
        let sb_dir = self.state_dir.join("sandboxes").join(&id);
        std::fs::create_dir_all(&sb_dir)
            .map_err(|e| DriverError::Other(format!("mkdir sandbox dir: {e}")))?;
        std::fs::set_permissions(&sb_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| DriverError::Other(format!("chmod 0700 sandbox dir: {e}")))?;

        let overlay = sb_dir.join("overlay.qcow2");
        let base_path = resolve_base_image(&spec.image);
        if let Some(base) = base_path {
            create_overlay(&base, &overlay, spec.disk_bytes)
                .map_err(DriverError::Unavailable)?;
        }

        let cpus = spec.cpus.unwrap_or(1.0).max(0.1);
        let mem_bytes = spec.memory_bytes.unwrap_or(512 * 1024 * 1024);
        let pids_max = spec.pids.unwrap_or(256);

        let network = match spec.egress_proxy_sock {
            Some(ref sock) => NetworkMode::EgressProxy {
                proxy_sock: PathBuf::from(sock),
                allowlist: spec.egress_allowlist.clone(),
            },
            None => NetworkMode::None,
        };

        let kernel = spec
            .kernel
            .map(PathBuf::from)
            .or_else(|| std::env::var("CTNODE_VM_KERNEL").ok().map(PathBuf::from));

        let qmp_sock = sb_dir.join("qmp.sock");
        let agent_sock = sb_dir.join("agent.sock");
        let log_path = sb_dir.join("console.log");

        let is_gui = spec.profile.as_deref() == Some("linux-gui")
            || spec.image.starts_with("vm-gui://");
        let (profile, display_sock) = if is_gui {
            let ds = sb_dir.join("display.sock");
            let gl_enabled = spec.gui_gl.unwrap_or_else(|| {
                std::env::var("CTNODE_VM_GUI_GL")
                    .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true)
            });
            let dri_rendernode = if gl_enabled {
                detect_dri_rendernode()
            } else {
                None
            };
            (
                VmProfile::LinuxGui {
                    dri_rendernode,
                    display_sock: ds.clone(),
                },
                Some(ds),
            )
        } else {
            (VmProfile::LinuxMicrovm, None)
        };

        let cfg = MicrovmConfig {
            qemu_bin: self.qemu_bin.clone(),
            vcpus: cpus.ceil() as u32,
            mem_mib: (mem_bytes / (1024 * 1024)).max(64),
            kernel,
            kernel_append: "console=hvc0 root=/dev/vda rw quiet".to_string(),
            rootfs_overlay: overlay,
            work_disk: None,
            qmp_sock: qmp_sock.clone(),
            agent_sock: agent_sock.clone(),
            vsock_cid: None,
            network,
            enable_balloon: true,
            profile,
        };

        let limits = CgroupLimits {
            cpus,
            memory_bytes: mem_bytes,
            pids_max,
            io_weight: None,
        };

        let rec = SandboxRecord {
            id: id.clone(),
            key: spec.key,
            image: spec.image,
            state: "created".into(),
            dir: sb_dir,
            qmp_sock,
            agent_sock,
            display_sock,
            log_path,
            limits,
            cfg,
            child: None,
            cgroup: None,
            agent_lock: Arc::new(Mutex::new(())),
        };

        self.sandboxes.lock().await.insert(id.clone(), rec);
        Ok(id)
    }

    pub async fn start(&self, id: &str) -> Result<(), DriverError> {
        let (qmp_sock, agent_sock, display_sock) = {
            let mut map = self.sandboxes.lock().await;
            let rec = map
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
            if rec.child.is_some() {
                return Ok(());
            }
            if !rec.cfg.rootfs_overlay.exists() {
                return Err(DriverError::Unavailable(format!(
                    "rootfs overlay missing: {}",
                    rec.cfg.rootfs_overlay.display()
                )));
            }

            let log_file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&rec.log_path)
                .map_err(|e| DriverError::Other(format!("open console log: {e}")))?;
            let log_err = log_file
                .try_clone()
                .map_err(|e| DriverError::Other(format!("clone console log: {e}")))?;

            let argv = rec.cfg.build_argv();
            let mut cmd = Command::new(&rec.cfg.qemu_bin);
            cmd.args(&argv)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err));

            unsafe {
                cmd.pre_exec(|| set_pdeathsig_sigterm());
            }

            let child = cmd
                .spawn()
                .map_err(|e| DriverError::Unavailable(format!("spawn qemu: {e}")))?;

            if let Some(pid) = child.id() {
                match CgroupHandle::create_and_apply(&self.cgroup_base, id, &rec.limits) {
                    Ok(Some(cg)) => {
                        if let Err(e) = cg.attach_pid(pid) {
                            eprintln!("cgroup attach warning for {id}: {e}");
                        }
                        rec.cgroup = Some(cg);
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!("cgroup setup warning for {id}: {e}"),
                }
            }

            rec.child = Some(child);
            rec.state = "running".into();
            (
                rec.qmp_sock.clone(),
                rec.agent_sock.clone(),
                rec.display_sock.clone(),
            )
        };

        // Wait briefly for QEMU to create sockets and enforce 0600 permissions
        for _ in 0..25 {
            let disp_ready = display_sock.as_ref().map(|p| p.exists()).unwrap_or(true);
            if qmp_sock.exists() && agent_sock.exists() && disp_ready {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        for sock in [Some(&qmp_sock), Some(&agent_sock), display_sock.as_ref()]
            .into_iter()
            .flatten()
        {
            if sock.exists() {
                let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600));
            }
        }
        Ok(())
    }

    pub async fn display_endpoint(&self, id: &str) -> Result<DisplayEndpointOut, DriverError> {
        let map = self.sandboxes.lock().await;
        let rec = map
            .get(id)
            .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
        match &rec.display_sock {
            Some(path) => Ok(DisplayEndpointOut {
                transport: "unix".into(),
                path: path.display().to_string(),
            }),
            None => Err(DriverError::Rejected(format!(
                "sandbox {id} is not configured with linux-gui profile"
            ))),
        }
    }

    pub async fn stop(&self, id: &str, timeout_secs: u64) -> Result<(), DriverError> {
        // Extract qmp_sock and child without holding the sandboxes mutex across async I/O
        let (qmp_sock, child_opt) = {
            let mut map = self.sandboxes.lock().await;
            let rec = map
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
            (rec.qmp_sock.clone(), rec.child.take())
        };

        let grace = Duration::from_secs(timeout_secs.clamp(1, 5));
        if qmp_sock.exists() {
            if let Ok(mut qmp) = QmpClient::connect(&qmp_sock).await {
                let _ = qmp.system_powerdown().await;
            }
        }

        if let Some(mut child) = child_opt {
            if timeout(grace, child.wait()).await.is_err() {
                if qmp_sock.exists() {
                    if let Ok(mut qmp) = QmpClient::connect(&qmp_sock).await {
                        let _ = qmp.quit().await;
                    }
                }
                if timeout(Duration::from_secs(2), child.wait()).await.is_err() {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            }
        }

        if let Some(rec) = self.sandboxes.lock().await.get_mut(id) {
            rec.state = "stopped".into();
        }
        Ok(())
    }

    pub async fn restart(&self, id: &str) -> Result<(), DriverError> {
        self.stop(id, 5).await?;
        self.start(id).await
    }

    pub async fn pause(&self, id: &str) -> Result<(), DriverError> {
        let qmp_sock = {
            let map = self.sandboxes.lock().await;
            let rec = map
                .get(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
            rec.qmp_sock.clone()
        };
        if !qmp_sock.exists() {
            return Err(DriverError::Unavailable(
                "qmp socket not available for pause".into(),
            ));
        }
        let mut qmp = QmpClient::connect(&qmp_sock)
            .await
            .map_err(DriverError::Unavailable)?;
        qmp.stop().await.map_err(DriverError::Unavailable)?;

        if let Some(rec) = self.sandboxes.lock().await.get_mut(id) {
            rec.state = "paused".into();
        }
        Ok(())
    }

    pub async fn unpause(&self, id: &str) -> Result<(), DriverError> {
        let qmp_sock = {
            let map = self.sandboxes.lock().await;
            let rec = map
                .get(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
            rec.qmp_sock.clone()
        };
        if !qmp_sock.exists() {
            return Err(DriverError::Unavailable(
                "qmp socket not available for unpause".into(),
            ));
        }
        let mut qmp = QmpClient::connect(&qmp_sock)
            .await
            .map_err(DriverError::Unavailable)?;
        qmp.cont().await.map_err(DriverError::Unavailable)?;

        if let Some(rec) = self.sandboxes.lock().await.get_mut(id) {
            rec.state = "running".into();
        }
        Ok(())
    }

    pub async fn update(&self, id: &str, patch: ResourceUpdate) -> Result<(), DriverError> {
        let mut map = self.sandboxes.lock().await;
        let rec = map
            .get_mut(id)
            .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
        if let Some(c) = patch.cpus {
            rec.limits.cpus = c;
        }
        if let Some(m) = patch.memory_bytes {
            rec.limits.memory_bytes = m;
        }
        if let Some(w) = patch.io_weight {
            rec.limits.io_weight = Some(w);
        }
        if let Some(ref cg) = rec.cgroup {
            cg.apply(&rec.limits).map_err(DriverError::Other)?;
        }
        Ok(())
    }

    pub async fn remove(&self, id: &str, purge_work: bool) -> Result<(), DriverError> {
        let mut rec = {
            let mut map = self.sandboxes.lock().await;
            map.remove(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?
        };
        if let Some(mut child) = rec.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        if let Some(cg) = rec.cgroup.take() {
            cg.remove();
        }
        cleanup_sandbox_dir(&rec.dir, purge_work).map_err(DriverError::Other)?;
        Ok(())
    }

    pub async fn find(&self, key: &str) -> Option<String> {
        let map = self.sandboxes.lock().await;
        map.values().find(|r| r.key == key).map(|r| r.id.clone())
    }

    pub async fn list(&self) -> Vec<SandboxState> {
        let map = self.sandboxes.lock().await;
        map.values()
            .map(|r| SandboxState {
                key: r.key.clone(),
                id: r.id.clone(),
                state: r.state.clone(),
            })
            .collect()
    }

    pub async fn inspect(&self, id: &str) -> Result<SandboxInfo, DriverError> {
        let map = self.sandboxes.lock().await;
        let rec = map
            .get(id)
            .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
        Ok(SandboxInfo {
            key: rec.key.clone(),
            image: rec.image.clone(),
            state: rec.state.clone(),
            started_at: None,
            limits: serde_json::json!({
                "cpus": rec.limits.cpus,
                "memory_bytes": rec.limits.memory_bytes,
                "pids_max": rec.limits.pids_max,
            }),
        })
    }

    pub async fn logs(&self, id: &str, tail: u32) -> Result<Vec<u8>, DriverError> {
        let log_path = {
            let map = self.sandboxes.lock().await;
            map.get(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?
                .log_path
                .clone()
        };
        let content = read_tail_capped(&log_path, MAX_LOG_READ_BYTES);
        if tail == 0 {
            return Ok(content);
        }
        let text = String::from_utf8_lossy(&content);
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(tail as usize);
        Ok(lines[start..].join("\n").into_bytes())
    }

    pub async fn stats(&self, id: &str) -> Result<serde_json::Value, DriverError> {
        let (agent_sock, agent_lock) = {
            let map = self.sandboxes.lock().await;
            let rec = map
                .get(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
            (rec.agent_sock.clone(), Arc::clone(&rec.agent_lock))
        };
        if !agent_sock.exists() {
            return Ok(serde_json::json!({ "status": "agent_unavailable" }));
        }
        let _guard = agent_lock.lock().await;
        match guest_rpc(&agent_sock, &GuestReq::Stats, Duration::from_secs(5)).await {
            Ok(GuestResp::Stats {
                mem_total_bytes,
                mem_avail_bytes,
                uptime_secs,
            }) => Ok(serde_json::json!({
                "mem_total_bytes": mem_total_bytes,
                "mem_avail_bytes": mem_avail_bytes,
                "uptime_secs": uptime_secs,
            })),
            Ok(other) => Err(DriverError::Other(format!("unexpected guest stats: {other:?}"))),
            Err(e) => Err(DriverError::Unavailable(e)),
        }
    }

    pub async fn disk_used(&self, id: &str) -> Result<Option<u64>, DriverError> {
        let dir = {
            let map = self.sandboxes.lock().await;
            map.get(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?
                .dir
                .clone()
        };
        Ok(Some(dir_disk_used(&dir)))
    }

    pub async fn capacity(&self) -> NodeCapacity {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        NodeCapacity {
            cpus,
            memory_bytes: read_mem_total_bytes().unwrap_or(4 * 1024 * 1024 * 1024),
            disk_bytes: 64 * 1024 * 1024 * 1024,
            ram_used_pct: None,
        }
    }

    pub async fn exec(&self, id: &str, req: ExecReq) -> Result<ExecOut, DriverError> {
        let (agent_sock, agent_lock) = {
            let map = self.sandboxes.lock().await;
            let rec = map
                .get(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
            (rec.agent_sock.clone(), Arc::clone(&rec.agent_lock))
        };
        let dur = Duration::from_secs(req.timeout_secs.max(1) + 5);
        let greq = GuestReq::Exec {
            argv: req.argv,
            workdir: req.workdir,
            env: req.env,
            timeout_secs: req.timeout_secs,
            cap: req.cap,
        };
        let _guard = agent_lock.lock().await;
        match guest_rpc(&agent_sock, &greq, dur).await {
            Ok(GuestResp::ExecResult {
                stdout,
                stderr,
                exit_code,
                truncated,
                timed_out,
            }) => Ok(ExecOut {
                stdout,
                stderr,
                exit_code,
                truncated,
                timed_out,
            }),
            Ok(GuestResp::Error { message }) => Err(DriverError::Other(message)),
            Ok(other) => Err(DriverError::Other(format!("unexpected guest reply: {other:?}"))),
            Err(e) => Err(DriverError::Unavailable(e)),
        }
    }

    pub async fn archive_put(&self, id: &str, dir: &str, tar: Vec<u8>) -> Result<(), DriverError> {
        let (agent_sock, agent_lock) = {
            let map = self.sandboxes.lock().await;
            let rec = map
                .get(id)
                .ok_or_else(|| DriverError::NotFound(format!("sandbox {id} not found")))?;
            (rec.agent_sock.clone(), Arc::clone(&rec.agent_lock))
        };
        let greq = GuestReq::ArchivePut {
            dir: dir.to_string(),
            tar,
        };
        let _guard = agent_lock.lock().await;
        match guest_rpc(&agent_sock, &greq, Duration::from_secs(30)).await {
            Ok(GuestResp::Ok) => Ok(()),
            Ok(GuestResp::Error { message }) => Err(DriverError::Other(message)),
            Ok(other) => Err(DriverError::Other(format!("unexpected guest reply: {other:?}"))),
            Err(e) => Err(DriverError::Unavailable(e)),
        }
    }

    pub async fn probe_canary(&self, req: ProbeCanaryReq) -> Result<ProbeCanaryOut, DriverError> {
        let base_img = std::env::var("CTNODE_VM_BASE_IMG").map_err(|_| {
            DriverError::Unavailable("CTNODE_VM_BASE_IMG not configured for canary".into())
        })?;
        let kernel = std::env::var("CTNODE_VM_KERNEL").map_err(|_| {
            DriverError::Unavailable("CTNODE_VM_KERNEL not configured for canary".into())
        })?;
        let id = self
            .create(SandboxSpec {
                key: format!("canary-{}", std::process::id()),
                image: base_img,
                cpus: Some(req.cpus),
                memory_bytes: Some(req.mem_bytes),
                disk_bytes: None,
                pids: Some(128),
                egress_proxy_sock: None,
                egress_allowlist: Vec::new(),
                kernel: Some(kernel),
                profile: None,
                gui_gl: None,
            })
            .await?;

        let run_res = async {
            self.start(&id).await?;
            // Retry briefly while guest kernel + guest-agent boot
            let mut last_err = None;
            for _ in 0..10 {
                match self
                    .exec(
                        &id,
                        ExecReq {
                            argv: vec!["/bin/sh".into(), "-c".into(), req.script.clone()],
                            workdir: None,
                            env: Vec::new(),
                            timeout_secs: req.timeout_secs.max(5),
                            cap: 64 * 1024,
                        },
                    )
                    .await
                {
                    Ok(out) => {
                        return Ok(ProbeCanaryOut {
                            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                            exit_code: out.exit_code.unwrap_or(-1),
                        });
                    }
                    Err(e) => {
                        last_err = Some(e);
                        sleep(Duration::from_millis(250)).await;
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| DriverError::Unavailable("canary boot timeout".into())))
        }
        .await;

        let _ = self.remove(&id, true).await;
        run_res
    }

    pub async fn shutdown(&self) {
        let ids: Vec<String> = self.sandboxes.lock().await.keys().cloned().collect();
        for id in ids {
            let _ = self.stop(&id, 3).await;
        }
    }
}

fn read_tail_capped(path: &Path, max_bytes: u64) -> Vec<u8> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max_bytes {
        let _ = f.seek(SeekFrom::End(-(max_bytes as i64)));
    }
    let mut buf = Vec::new();
    let _ = f.take(max_bytes).read_to_end(&mut buf);
    buf
}

fn resolve_base_image(image: &str) -> Option<PathBuf> {
    let stripped = image
        .strip_prefix("vm-micro://")
        .or_else(|| image.strip_prefix("vm-gui://"))
        .or_else(|| image.strip_prefix("file://"))
        .unwrap_or(image);
    let p = PathBuf::from(stripped);
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

fn read_mem_total_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

async fn guest_rpc(sock: &Path, req: &GuestReq, dur: Duration) -> Result<GuestResp, String> {
    let req_id = NEXT_GUEST_REQ_ID.fetch_add(1, Ordering::Relaxed);
    let env = GuestEnvelope {
        id: req_id,
        payload: req.clone(),
    };
    timeout(dur, async {
        let stream = UnixStream::connect(sock)
            .await
            .map_err(|e| format!("connect guest agent {}: {e}", sock.display()))?;
        let (r, mut w) = stream.into_split();
        let frame = encode_frame(&env)?;
        w.write_all(&frame)
            .await
            .map_err(|e| format!("write guest agent: {e}"))?;
        w.flush()
            .await
            .map_err(|e| format!("flush guest agent: {e}"))?;
        let mut reader = BufReader::new(r);
        loop {
            match read_bounded_line(&mut reader, MAX_FRAME_BYTES)
                .await
                .map_err(|e| format!("read guest agent: {e}"))?
            {
                ReadLineStatus::Eof => return Err("guest agent closed connection".into()),
                ReadLineStatus::TooLong => return Err("guest agent frame exceeds max size".into()),
                ReadLineStatus::Line(line) => {
                    let resp: GuestEnvelope<GuestResp> = decode_frame(&line)?;
                    if resp.id == req_id {
                        return Ok(resp.payload);
                    }
                    // Discard stale/late response from a previous timed-out request
                }
            }
        }
    })
    .await
    .map_err(|_| "guest agent timeout".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pause_and_unpause_fail_without_qmp_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let drv = VmDriver::new(tmp.path().join("state"));
        let id = drv
            .create(SandboxSpec {
                key: "k1".into(),
                image: "vm-micro://nonexistent".into(),
                cpus: None,
                memory_bytes: None,
                disk_bytes: None,
                pids: None,
                egress_proxy_sock: None,
                egress_allowlist: Vec::new(),
                kernel: None,
                profile: None,
                gui_gl: None,
            })
            .await
            .unwrap();

        assert!(matches!(drv.pause(&id).await, Err(DriverError::Unavailable(_))));
        assert!(matches!(drv.unpause(&id).await, Err(DriverError::Unavailable(_))));
        assert_eq!(drv.inspect(&id).await.unwrap().state, "created");
    }

    #[test]
    fn read_tail_capped_truncates_large_logs() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("console.log");
        std::fs::write(&p, b"0123456789abcdef").unwrap();
        let out = read_tail_capped(&p, 6);
        assert_eq!(out, b"abcdef");
    }
}
