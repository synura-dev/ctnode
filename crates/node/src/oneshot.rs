//! `ctnode sb ...`: the one-shot client. With a daemon (`<state>/cli/ctnode.sock` accepts) the op goes over the socket;
//! without one it takes the state flock, builds a lazy `NodeCore` (never `net()/monitor()/gvisor()`), runs ONE op on the
//! local-owner runtime through the same `cli::handle` path (dispatch + `after`), releases the lock and exits. No task, no socket.
//! Only the read-only ops `ls|inspect|logs|stats` run without a daemon: `rm|stop` touch egress state that only a daemon has rebuilt (a one-shot would push an empty ruleset),
//! `exec` and `create|start|restart` need the node up, so all of them are refused (exit 2) and point at `ctnode serve`.
//! Exit codes: the command's own for `exec`; 2 usage/refused; 125 tool error (as `docker run`), never confused with a command code.
//! Output: one JSON line (`{"ok":..}` on stdout, `{"err":..}` on stderr); `exec` prints raw stdout/stderr and exits with the
//! command's code; `logs` prints the raw log bytes.
use crate::agent::AgentCfg;
use crate::front::cli::{handle, Backend, Tagged, XFER_MAX_BYTES};
use crate::standalone::local_key;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ctcommon::proto::{RpcOk, RpcOp, XFER_CHUNK};
use ctcommon::{EgressPolicy, ExecReq, SandboxSpec};
use serde_json::Value;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

fn parse_egress(v: &str) -> Result<EgressPolicy, String> {
    match v {
        "none" => Ok(EgressPolicy::None),
        "allowlist" => Ok(EgressPolicy::ProxyAllowlist),
        "direct" => Ok(EgressPolicy::Direct),
        _ => Err("expected `allowlist`, `none` or `direct`".into()),
    }
}

/// Parse a disk size like `2G`, `10G`, `512M`, `2GiB`, or raw bytes.
fn parse_disk_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty disk size".into());
    }
    let expanded: String = match t.as_bytes().last() {
        Some(b'G' | b'g') => format!("{}GiB", &t[..t.len() - 1]),
        Some(b'M' | b'm') => format!("{}MiB", &t[..t.len() - 1]),
        Some(b'K' | b'k') => format!("{}KiB", &t[..t.len() - 1]),
        _ => t.to_string(),
    };
    match ctcommon::sbspec::parse_size(&expanded) {
        Some(b) if b >= 1.0 => Ok(b as u64),
        _ => Err(format!("invalid --disk {s:?}")),
    }
}

/// Parse `--cpus` for `sb create`, validated against `ctcommon::MIN_CPUS..=MAX_CPUS`.
fn parse_cpus(v: &str) -> Result<f64, String> {
    let c: f64 = v.parse().map_err(|_| format!("invalid --cpus {v:?}"))?;
    validate_create_cpus(c)?;
    Ok(c)
}

fn validate_create_cpus(c: f64) -> Result<(), String> {
    if !(c.is_finite() && c >= ctcommon::MIN_CPUS && c <= crate::standalone::MAX_CPUS) {
        return Err(format!(
            "--cpus must be finite and within {}..={}",
            ctcommon::MIN_CPUS,
            crate::standalone::MAX_CPUS
        ));
    }
    Ok(())
}

/// Parse `--memory` (MiB) for `sb create`, validated against `MIN_MEMORY..=MAX_MEM`.
fn parse_memory_mb(v: &str) -> Result<u64, String> {
    let mb: u64 = v
        .parse()
        .map_err(|_| format!("invalid --memory {v:?} (expected integer MiB)"))?;
    validate_create_memory_mb(mb)?;
    Ok(mb)
}

fn validate_create_memory_mb(mb: u64) -> Result<u64, String> {
    let bytes = mb
        .checked_mul(1 << 20)
        .ok_or_else(|| format!("invalid --memory {mb} (overflow)"))?;
    if !(ctcommon::MIN_MEMORY..=crate::standalone::MAX_MEM).contains(&bytes) {
        return Err(format!(
            "--memory must be within {}..={} MiB",
            ctcommon::MIN_MEMORY >> 20,
            crate::standalone::MAX_MEM >> 20
        ));
    }
    Ok(bytes)
}

/// Parse `--secret NAME=HOST_FILE_PATH`, read the host file (regular file, O_NOFOLLOW|O_NONBLOCK, <= 64 KiB, non-empty),
/// store it in the node secret store without logging its value, and return `NAME`.
fn load_secret_arg(raw: &str, store_dir: &Path) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let Some((name, path_str)) = raw.split_once('=') else {
        return Err("invalid --secret: expected NAME=HOST_FILE_PATH".into());
    };
    if !crate::secrets::valid_name(name) {
        return Err("invalid secret name (allowed: [A-Z0-9_]{1,64})".into());
    }
    let path = Path::new(path_str);
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("cannot open secret file for {name}: {e}"))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot stat secret file for {name}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("secret path for {name} is not a regular file"));
    }
    let val = crate::secrets::read_value(f)
        .map_err(|e| format!("invalid secret file for {name}: {e}"))?;
    if val.is_empty() {
        return Err(format!("secret file for {name} is empty"));
    }
    crate::secrets::set(store_dir, name, &val)
        .map_err(|e| format!("cannot store secret {name}: {e}"))?;
    Ok(name.to_string())
}

/// `*.` is dropped as the proxy's `Allowlist::new` does (an entry covers its subdomains), then the spec rule.
fn parse_allow(v: &str) -> Result<String, String> {
    let d = v.strip_prefix("*.").unwrap_or(v).to_string();
    ctcommon::validate_egress_allow(std::slice::from_ref(&d))?;
    Ok(d)
}

#[derive(clap::Subcommand, Clone, Debug, PartialEq)]
pub enum SbCmd {
    /// List local sandboxes.
    Ls,
    Inspect {
        name: String,
    },
    /// Raw log bytes.
    Logs {
        name: String,
        #[arg(long, default_value_t = 100)]
        tail: u32,
    },
    /// Run argv (no shell) in the sandbox; exits with its exit code.
    Exec {
        name: String,
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    Stats {
        name: String,
    },
    /// Copy one file, max 256 MiB, to or from `NAME:/work/PATH` (mode bits are not kept). Needs a daemon (`ctnode serve`).
    Cp {
        src: String,
        dst: String,
    },
    /// Remove (and purge /work).
    Rm {
        name: String,
    },
    Stop {
        name: String,
        #[arg(long, default_value_t = 10)]
        timeout: u64,
    },
    /// Interactive shell on a PTY (the image's login shell, or ARGV after `--`); exits with its code. Needs a daemon.
    Shell {
        name: String,
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Needs a daemon (`ctnode serve`).
    Create {
        name: String,
        #[arg(long, default_value = "docker.io/library/alpine:latest")]
        image: String,
        /// Opt-in desktop GUI capability (Wayland/PipeWire/DRM/fonts; requires non-gVisor local profile).
        #[arg(long)]
        gui: bool,
        /// Opt-in NVIDIA GPU (reduced isolation: runs on crun; the node policy must enable it). Needs --gpu-mem.
        #[arg(long, requires = "gpu_mem")]
        gpu: bool,
        /// VRAM to request in MB (the node checks range and free VRAM).
        #[arg(long, requires = "gpu")]
        gpu_mem: Option<u32>,
        /// GPU device id (must be allowed by the node policy).
        #[arg(long, requires = "gpu")]
        gpu_device: Option<String>,
        /// Publish a TCP port, HOST:SB or BIND:HOST:SB (loopback BIND only). HOST >= 1024, at most 16.
        /// Needs `--egress direct` for now; fixed at create.
        #[arg(short = 'p', long = "publish")]
        publish: Vec<ctcommon::PortMap>,
        /// Network: `allowlist`, `none` (only `lo`) or `direct` (NO egress filtering: full outbound network).
        #[arg(long, value_parser = parse_egress, default_value = "allowlist")]
        egress: Option<EgressPolicy>,
        /// Reachable domain and its subdomains (`*.example.com` = `example.com`); repeatable, `allowlist` only.
        #[arg(long, value_parser = parse_allow)]
        allow: Vec<String>,
        /// Optional runtime override for this sandbox (e.g. podman, crun, runsc-direct).
        #[arg(long = "sb-runtime")]
        runtime: Option<String>,
        /// vCPU limit (0.1..=4.0); default 0.5.
        #[arg(long, value_parser = parse_cpus, default_value = "0.5")]
        cpus: f64,
        /// Memory limit in MiB (64..=8192); default 512.
        #[arg(long, value_parser = parse_memory_mb, default_value = "512")]
        memory: u64,
        /// Rootfs disk cap (e.g. 2G, 10G, 512M, 2GiB, or bytes); default 2 GiB.
        #[arg(long)]
        disk: Option<String>,
        /// Mount a secret from a host file at `/run/secrets/<NAME>`: `NAME=HOST_FILE_PATH` (repeatable).
        #[arg(long = "secret")]
        secret: Vec<String>,
    },
    /// Needs a daemon (`ctnode serve`).
    Start {
        name: String,
    },
    /// Needs a daemon (`ctnode serve`).
    Restart {
        name: String,
    },
    /// Freeze sandbox processes; needs a daemon (`ctnode serve`).
    Pause {
        name: String,
    },
    /// Thaw a paused sandbox; needs a daemon (`ctnode serve`).
    Unpause {
        name: String,
    },
    /// Live-update sandbox resource limits; needs a daemon (`ctnode serve`).
    Update {
        name: String,
        #[arg(long)]
        cpus: Option<f64>,
        #[arg(long)]
        cpuset: Option<String>,
        #[arg(long)]
        cpu_weight: Option<u32>,
        #[arg(long)]
        io_weight: Option<u16>,
        /// Memory limit (e.g. 512MiB, 2GiB, or bytes).
        #[arg(long)]
        memory: Option<String>,
    },
}

impl SbCmd {
    fn needs_daemon(&self) -> bool {
        !matches!(
            self,
            SbCmd::Ls | SbCmd::Inspect { .. } | SbCmd::Logs { .. } | SbCmd::Stats { .. }
        )
    }
    fn name(&self) -> Option<&str> {
        match self {
            SbCmd::Ls | SbCmd::Cp { .. } => None,
            SbCmd::Inspect { name }
            | SbCmd::Logs { name, .. }
            | SbCmd::Exec { name, .. }
            | SbCmd::Shell { name, .. }
            | SbCmd::Stats { name }
            | SbCmd::Rm { name }
            | SbCmd::Stop { name, .. }
            | SbCmd::Create { name, .. }
            | SbCmd::Start { name }
            | SbCmd::Restart { name }
            | SbCmd::Pause { name }
            | SbCmd::Unpause { name }
            | SbCmd::Update { name, .. } => Some(name),
        }
    }
}

/// What a command produced; `run` prints it and exits with `code`.
#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: i32,
}

/// Tool failure (not the command's own code), as `docker run`.
pub const TOOL_ERR: i32 = 125;

fn fail(code: i32, msg: impl std::fmt::Display) -> Outcome {
    Outcome {
        stdout: vec![],
        stderr: format!("{msg}\n").into_bytes(),
        code,
    }
}

enum Wire {
    Sock(BufReader<UnixStream>),
    Local(Arc<dyn Backend>),
}

impl Wire {
    /// One op -> the parsed `{"ok":..}|{"err":..}` response.
    async fn call(&mut self, op: &RpcOp) -> Result<Value> {
        let line = serde_json::to_string(op)?;
        let resp = match self {
            Wire::Local(be) => handle(be, line.as_bytes()).await,
            Wire::Sock(s) => {
                // exec waits for the command (+30s slack); everything else must answer within 120s
                let limit = std::time::Duration::from_secs(if let RpcOp::Exec { req, .. } = op {
                    req.timeout_secs + 30
                } else {
                    120
                });
                let io = async {
                    s.get_mut()
                        .write_all(format!("{line}\n").as_bytes())
                        .await?;
                    let mut out = String::new();
                    if s.read_line(&mut out).await? == 0 {
                        bail!("daemon closed the connection");
                    }
                    Ok(out)
                };
                tokio::time::timeout(limit, io)
                    .await
                    .map_err(|_| anyhow::anyhow!("daemon did not answer within {limit:?}"))??
            }
        };
        Ok(serde_json::from_str(&resp)?)
    }

    /// Ok payload, or the error response as `Err(Value)`.
    async fn ok(&mut self, op: RpcOp) -> Result<Result<RpcOk, Value>> {
        let mut v = self.call(&op).await?;
        match v.get_mut("ok") {
            Some(ok) => Ok(Ok(
                serde_json::from_value(ok.take()).context("bad ok payload")?
            )),
            None => Ok(Err(v
                .get_mut("err")
                .map(Value::take)
                .unwrap_or(Value::Null))),
        }
    }

    async fn id_of(&mut self, name: &str) -> Result<Result<String, Outcome>> {
        let key = if crate::front::cli::valid_ext_id(name) {
            name.to_string()
        } else {
            let Some(k) = local_key(name) else {
                return Ok(Err(fail(2, "invalid name")));
            };
            k
        };
        Ok(match self.ok(RpcOp::Find { key }).await? {
            Ok(RpcOk::MaybeId { id: Some(id) }) => Ok(id),
            Ok(RpcOk::MaybeId { id: None }) => {
                Err(fail(TOOL_ERR, format!("no such sandbox: {name}")))
            }
            Ok(_) => Err(fail(TOOL_ERR, "unexpected reply")),
            Err(e) => Err(err_out(&e)),
        })
    }
}

fn err_out(e: &Value) -> Outcome {
    fail(TOOL_ERR, serde_json::json!({"err": e}))
}

fn json_out(ok: &RpcOk) -> Outcome {
    Outcome {
        stdout: format!("{}\n", serde_json::json!({"ok": ok})).into_bytes(),
        ..Default::default()
    }
}

fn detect_gui_spec() -> std::result::Result<ctcommon::GuiSpec, String> {
    let xdg = std::env::var("XDG_RUNTIME_DIR")
        .map_err(|_| "XDG_RUNTIME_DIR is not set; cannot enable --gui".to_string())?;
    let wd = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into());
    let wayland_path = Path::new(&xdg).join(&wd);
    let wayland_socket = wayland_path
        .exists()
        .then(|| wayland_path.to_string_lossy().into_owned());
    let pw_path = Path::new(&xdg).join("pipewire-0");
    let pipewire_socket = pw_path
        .exists()
        .then(|| pw_path.to_string_lossy().into_owned());
    let spec = ctcommon::GuiSpec {
        wayland_socket,
        pipewire_socket,
        dri_render: Path::new("/dev/dri/renderD128").exists(),
        fonts_ro: Path::new("/usr/share/fonts").is_dir(),
        shm_size_bytes: Some(64 << 20),
    };
    spec.validate()?;
    Ok(spec)
}

/// `--gpu` -> request; range/policy checks stay on the node (`check_create`, `E_GPU_*`), so 0 passes through.
fn gpu_spec(gpu: bool, mem: Option<u32>, device: Option<String>) -> Option<ctcommon::GpuSpec> {
    gpu.then(|| ctcommon::GpuSpec {
        gpu_mem_mb: mem.unwrap_or(0),
        device,
    })
}

/// `NAME:/work/REL` -> (NAME, REL); Ok(None) = a host path.
fn sb_path(arg: &str) -> Result<Option<(&str, &str)>, &'static str> {
    let Some((name, path)) = arg.split_once(":/") else {
        return Ok(None);
    };
    if local_key(name).is_none() {
        return Ok(None);
    }
    match path.strip_prefix("work/") {
        Some(rel)
            if !rel.is_empty() && !rel.ends_with('/') && rel.split('/').all(|c| c != "..") =>
        {
            Ok(Some((name, rel)))
        }
        _ => Err("sandbox path must be a file under /work (no `..`)"),
    }
}

/// Host -> sandbox in `XFER_CHUNK` pieces through the staged `xfer_put_*` ops.
async fn put(w: &mut Wire, id: String, xfer: &str, host: &str, rel: &str) -> Result<Option<Outcome>> {
    // checked before open: opening a FIFO would block
    if !std::fs::metadata(host)
        .with_context(|| format!("stat {host}"))?
        .is_file()
    {
        return Ok(Some(fail(2, format!("not a regular file: {host}"))));
    }
    let mut f = std::fs::File::open(host).with_context(|| format!("open {host}"))?;
    let open = RpcOp::XferPutOpen {
        xfer: xfer.into(),
        max: XFER_MAX_BYTES,
    };
    if let Err(e) = w.ok(open).await? {
        return Ok(Some(err_out(&e)));
    }
    let mut buf = Vec::new();
    for seq in 0.. {
        buf.clear();
        (&mut f).take(XFER_CHUNK as u64).read_to_end(&mut buf)?;
        if buf.is_empty() {
            break;
        }
        let chunk = RpcOp::XferPutChunk {
            xfer: xfer.into(),
            seq,
            data_b64: STANDARD.encode(&buf),
        };
        if let Err(e) = w.ok(chunk).await? {
            return Ok(Some(err_out(&e)));
        }
    }
    let commit = RpcOp::XferPutCommit {
        id,
        xfer: xfer.into(),
        path: rel.into(),
        archive: false,
        unpacked_max: XFER_MAX_BYTES,
    };
    Ok(w.ok(commit).await?.err().map(|e| err_out(&e)))
}

/// Sandbox -> host: written next to the target, renamed over it only when complete (a symlink there is replaced).
async fn get(w: &mut Wire, id: String, xfer: &str, rel: &str, host: &str) -> Result<Option<Outcome>> {
    let open = RpcOp::XferGetOpen {
        id,
        xfer: xfer.into(),
        path: rel.into(),
        archive: false,
        max: XFER_MAX_BYTES,
    };
    let size = match w.ok(open).await? {
        Ok(RpcOk::XferSize { bytes }) => bytes,
        Ok(_) => bail!("unexpected reply"),
        Err(e) => return Ok(Some(err_out(&e))),
    };
    let mut dst = PathBuf::from(host);
    if dst.is_dir() {
        dst.push(rel.rsplit('/').next().unwrap_or(rel));
    }
    let tmp = dst.with_file_name(format!(".{xfer}.tmp"));
    let mut f = std::fs::File::create_new(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    let done: Result<Option<Outcome>> = async {
        let mut offset = 0;
        while offset < size {
            let read = RpcOp::XferGetRead {
                xfer: xfer.into(),
                offset,
                len: XFER_CHUNK as u32,
            };
            let data = match w.ok(read).await? {
                Ok(RpcOk::Bytes { data }) if !data.is_empty() => data,
                Ok(_) => bail!("file changed while being copied"),
                Err(e) => return Ok(Some(err_out(&e))),
            };
            f.write_all(&data)?;
            offset += data.len() as u64;
        }
        std::fs::rename(&tmp, &dst).with_context(|| format!("write {}", dst.display()))?;
        Ok(None)
    }
    .await;
    if !matches!(done, Ok(None)) {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// `sb cp`: exactly one side is in the sandbox. Path safety inside /work is the daemon's job (`XferStore`).
async fn cp(w: &mut Wire, src: &str, dst: &str) -> Result<Outcome> {
    let (name, rel, host, up) = match (sb_path(src), sb_path(dst)) {
        (Err(e), _) | (_, Err(e)) => return Ok(fail(2, e)),
        (Ok(None), Ok(Some((name, rel)))) => (name, rel, src, true),
        (Ok(Some((name, rel))), Ok(None)) => (name, rel, dst, false),
        _ => return Ok(fail(2, "cp needs exactly one side as NAME:/work/PATH")),
    };
    let id = match w.id_of(name).await? {
        Ok(id) => id,
        Err(o) => return Ok(o),
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let xfer = format!("cp-{}-{nanos}", std::process::id());
    let done = if up {
        put(w, id, &xfer, host, rel).await
    } else {
        get(w, id, &xfer, rel, host).await
    };
    // frees the daemon's session and staging file (a committed put is already gone)
    let _ = w.ok(RpcOp::XferClose { xfer }).await;
    Ok(done?.unwrap_or_default())
}

/// `sb shell`: the connection itself becomes the shell session (daemon only).
async fn shell(w: &mut Wire, name: &str, argv: &[String]) -> Result<Outcome> {
    let id = match w.id_of(name).await? {
        Ok(id) => id,
        Err(o) => return Ok(o),
    };
    let Wire::Sock(s) = w else {
        return Ok(refuse_hint());
    };
    let input = std::io::stdin().as_fd().try_clone_to_owned()?;
    let output = std::io::stdout().as_fd().try_clone_to_owned()?;
    Ok(match crate::front::tty::session(s.get_mut(), id, argv.to_vec(), input, output).await? {
        Ok(code) => Outcome {
            code,
            ..Default::default()
        },
        Err(e) => err_out(&e),
    })
}

async fn exec_on(w: &mut Wire, cmd: &SbCmd) -> Result<Outcome> {
    if let SbCmd::Cp { src, dst } = cmd {
        return cp(w, src, dst).await;
    }
    if let SbCmd::Shell { name, argv } = cmd {
        return shell(w, name, argv).await;
    }
    // create has no id yet; everything else resolves the name first
    let op = match cmd {
        SbCmd::Ls => RpcOp::List {},
        SbCmd::Create {
            name,
            image,
            gui,
            gpu,
            gpu_mem,
            gpu_device,
            runtime,
            cpus,
            memory,
            publish,
            egress,
            allow,
            disk,
            secret,
        } => {
            let Some(key) = local_key(name) else {
                return Ok(fail(2, "invalid name"));
            };
            if let Err(e) = validate_create_cpus(*cpus) {
                return Ok(fail(2, e));
            }
            let memory_bytes = match validate_create_memory_mb(*memory) {
                Ok(b) => b,
                Err(e) => return Ok(fail(2, e)),
            };
            let egress = egress.unwrap_or(EgressPolicy::ProxyAllowlist);
            if !allow.is_empty() && egress != EgressPolicy::ProxyAllowlist {
                return Ok(fail(2, "--allow needs --egress allowlist"));
            }
            let disk_bytes = match disk {
                Some(d) => match parse_disk_size(d) {
                    Ok(b) => b,
                    Err(e) => return Ok(fail(2, e)),
                },
                None => 2 << 30,
            };
            let mut secrets = Vec::with_capacity(secret.len());
            if !secret.is_empty() {
                let store_dir = crate::secrets::store_dir(&crate::paths::Paths::current().data);
                for raw in secret {
                    match load_secret_arg(raw, &store_dir) {
                        Ok(n) => secrets.push(n),
                        Err(e) => return Ok(fail(2, e)),
                    }
                }
            }
            let gui_spec = if *gui {
                match detect_gui_spec() {
                    Ok(g) => Some(g),
                    Err(e) => return Ok(fail(2, e)),
                }
            } else {
                None
            };
            let mut labels = std::collections::BTreeMap::new();
            if let Some(rt) = runtime.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(why) = crate::channel_refusal(crate::CHANNEL, rt) {
                    return Ok(fail(2, why));
                }
                labels.insert("ct.runtime".to_string(), rt.to_string());
            }
            let spec = SandboxSpec {
                ports: publish.clone(),
                key,
                image: image.clone(),
                cpus: *cpus,
                cpu_weight: 50,
                memory_bytes,
                swap_bytes: 0,
                pids: 512,
                nofile: 4096,
                disk_bytes,
                egress,
                egress_allow: allow.clone(),
                labels,
                cpuset_cpus: None,
                io_weight: None,
                nice: None,
                gui: gui_spec,
                gpu: gpu_spec(*gpu, *gpu_mem, gpu_device.clone()),
                secrets,
                volumes: vec![],
                entrypoint: None,
            };
            RpcOp::Create { spec }
        }
        c => {
            let id = match w.id_of(c.name().expect("named")).await? {
                Ok(id) => id,
                Err(o) => return Ok(o),
            };
            match c {
                SbCmd::Inspect { .. } => RpcOp::Inspect { id },
                SbCmd::Logs { tail, .. } => RpcOp::Logs { id, tail: *tail },
                SbCmd::Exec { argv, timeout, .. } => RpcOp::Exec {
                    id,
                    req: ExecReq {
                        argv: argv.clone(),
                        workdir: None,
                        env: vec![],
                        timeout_secs: *timeout,
                        cap: 64 * 1024,
                    },
                },
                SbCmd::Stats { .. } => RpcOp::Stats { id },
                SbCmd::Rm { .. } => RpcOp::Remove {
                    id,
                    purge_work: true,
                },
                SbCmd::Stop { timeout, .. } => RpcOp::Stop {
                    id,
                    timeout_secs: *timeout,
                },
                SbCmd::Start { .. } => RpcOp::Start { id },
                SbCmd::Restart { .. } => RpcOp::Restart { id },
                SbCmd::Pause { .. } => RpcOp::Pause { id },
                SbCmd::Unpause { .. } => RpcOp::Unpause { id },
                SbCmd::Update {
                    cpus,
                    cpuset,
                    cpu_weight,
                    io_weight,
                    memory,
                    ..
                } => {
                    let memory_bytes = match memory {
                        Some(m) => match ctcommon::sbspec::parse_size(m) {
                            Some(b) if b >= 1.0 => Some(b as u64),
                            _ => return Ok(fail(2, format!("invalid --memory {m:?}"))),
                        },
                        None => None,
                    };
                    let patch = ctcommon::ResourceUpdate {
                        cpus: *cpus,
                        cpuset_cpus: cpuset.clone(),
                        cpu_weight: *cpu_weight,
                        io_weight: *io_weight,
                        memory_bytes,
                    };
                    if patch.is_empty() {
                        return Ok(fail(2, "update requires at least one resource flag"));
                    }
                    if let Err(e) = patch.validate() {
                        return Ok(fail(2, e));
                    }
                    RpcOp::Update { id, patch }
                }
                SbCmd::Ls | SbCmd::Cp { .. } | SbCmd::Create { .. } | SbCmd::Shell { .. } => unreachable!(),
            }
        }
    };
    Ok(match w.ok(op).await? {
        Err(e) => err_out(&e),
        Ok(RpcOk::Exec { mut out }) => {
            if out.truncated {
                out.stderr
                    .extend_from_slice(b"\nctnode: output truncated\n");
            }
            Outcome {
                stdout: out.stdout,
                stderr: out.stderr,
                code: if out.timed_out {
                    124
                } else {
                    out.exit_code.map_or(TOOL_ERR, |c| c as i32)
                },
            }
        }
        Ok(RpcOk::Bytes { data }) => Outcome {
            stdout: data,
            ..Default::default()
        },
        Ok(ok) => json_out(&ok),
    })
}

fn refuse_hint() -> Outcome {
    fail(2, "no ctnode daemon: only ls|inspect|logs|stats work without one; run `ctnode serve` (mode cli is the default)")
}

/// Daemon socket if it accepts. Ok(None) = no socket / nobody listening (ENOENT, ECONNREFUSED); any other failure is real.
async fn connect(state: &Path) -> Result<Option<Wire>> {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    let sock = state.join("cli").join("ctnode.sock");
    match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        UnixStream::connect(&sock),
    )
    .await
    {
        Err(_) => bail!("connect {} timed out", sock.display()),
        Ok(Ok(s)) => Ok(Some(Wire::Sock(BufReader::new(s)))),
        Ok(Err(e)) if matches!(e.kind(), NotFound | ConnectionRefused) => Ok(None),
        Ok(Err(e)) => Err(e).with_context(|| format!("connect {}", sock.display())),
    }
}

/// `local` builds the backend only when no daemon answers and the lock is ours (tests pass a fake).
pub(crate) async fn run_with<F, Fut>(state: &Path, cmd: &SbCmd, local: F) -> Result<Outcome>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Arc<dyn Backend>>>,
{
    if let Some(mut w) = connect(state).await? {
        return exec_on(&mut w, cmd).await;
    }
    if cmd.needs_daemon() {
        return Ok(refuse_hint());
    }
    let _lock = match crate::lock::StateLock::acquire(state) {
        Ok(l) => l,
        Err(e) if e.to_string().contains("another ctnode") => {
            return Ok(fail(TOOL_ERR, format!("a ctnode daemon holds {} but its cli socket is not reachable (started without --mode cli, or still starting): {e:#}", state.display())));
        }
        Err(e) => return Err(e),
    };
    let be = local().await?;
    recorded(state, be, |be| async move {
        exec_on(&mut Wire::Local(be), cmd).await
    })
    .await // `_lock` drops here, after the flush
}

/// Runs `f` with usage events of `be` written to disk and flushed before returning. Needs the state lock held.
// shortcut: extension rejections are not reported by one-shots (they would repeat on every `ls`)
async fn recorded<T, F, Fut>(state: &Path, be: Arc<dyn Backend>, f: F) -> T
where
    F: FnOnce(Arc<dyn Backend>) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let Some((sink, log)) = crate::front::open_log(state) else {
        return f(be).await;
    };
    let out = f(Arc::new(Tagged {
        inner: be,
        sink: Some(sink),
        actor: None,
    }))
    .await;
    crate::front::close_log(log).await;
    out
}

#[derive(clap::Args, Clone, Debug, PartialEq)]
pub struct EventsOpts {
    #[arg(long, env = "CTNODE_STATE", default_value_os_t = crate::paths::Paths::current().state)]
    pub state: PathBuf,
    /// Filter by sandbox key.
    #[arg(long)]
    pub sb: Option<String>,
    /// Filter by event kind (snake_case, repeatable or comma-separated).
    #[arg(long = "kind", value_delimiter = ',')]
    pub kinds: Vec<String>,
    /// Lower bound timestamp: relative (e.g. 30s, 15m, 2h, 1d), unix s/ms, or ISO-8601.
    #[arg(long)]
    pub since: Option<String>,
    /// Show only failed events (ok == false).
    #[arg(long)]
    pub errors: bool,
    /// Maximum number of most recent matching events to print.
    #[arg(long, default_value_t = 50)]
    pub limit: usize,
}

/// Entry point of `ctnode events`: reads `<state>/events/events.jsonl` directly (no UDS or `jq`).
pub fn run_events(opts: EventsOpts) -> Result<i32> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut kinds = Vec::with_capacity(opts.kinds.len());
    for raw in &opts.kinds {
        kinds.push(crate::events::log::parse_event_kind(raw).map_err(|e| anyhow::anyhow!(e))?);
    }
    let since_ms = match &opts.since {
        Some(raw) => Some(
            crate::events::log::parse_since_ms(raw, now_ms).map_err(|e| anyhow::anyhow!(e))?,
        ),
        None => None,
    };
    let filter = crate::events::log::EventFilter {
        sb: opts.sb,
        kinds,
        since_ms,
        errors_only: opts.errors,
        limit: opts.limit,
    };
    let out = crate::events::log::query(&opts.state.join("events"), &filter)?;
    let stdout = std::io::stdout();
    let mut w = std::io::BufWriter::new(stdout.lock());
    for ev in &out.events {
        serde_json::to_writer(&mut w, ev)?;
        w.write_all(b"\n")?;
    }
    w.flush()?;
    if out.truncated {
        eprintln!("note: event log scan truncated at read cap");
    }
    Ok(0)
}

/// Entry point of `ctnode sb`: prints the outcome, returns the process exit code.
pub async fn run(cfg: AgentCfg, cmd: SbCmd) -> Result<i32> {
    let state: PathBuf = cfg.state_dir.clone();
    let o = run_with(&state, &cmd, || async move {
        Ok(crate::core::NodeCore::start(cfg).await? as Arc<dyn Backend>)
    })
    .await?;
    use std::io::Write;
    std::io::stdout().write_all(&o.stdout)?;
    std::io::stderr().write_all(&o.stderr)?;
    Ok(o.code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::{ExecOut, NodeCapacity, RtError, Runtime, SandboxInfo, SandboxState};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncBufReadExt;
    use tokio::net::UnixListener;

    struct Fake(AtomicUsize);
    #[async_trait::async_trait]
    impl Backend for Fake {
        async fn ensure(&self, _: &RpcOp) -> Result<()> {
            Ok(())
        }
        fn rt(&self) -> Arc<dyn ctcommon::Runtime> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Arc::new(FakeRt)
        }
        async fn after(&self, _: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
            res
        }
    }

    struct FakeRt;
    #[async_trait::async_trait]
    impl Runtime for FakeRt {
        async fn create(&self, s: &SandboxSpec) -> Result<String, RtError> {
            Ok(format!("id-{}", s.key))
        }
        async fn start(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
        async fn stop(&self, _: &str, _: u64) -> Result<(), RtError> {
            Ok(())
        }
        async fn restart(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
        async fn remove(&self, _: &str, _: bool) -> Result<(), RtError> {
            Ok(())
        }
        async fn find(&self, _: &str) -> Result<Option<String>, RtError> {
            Ok(None)
        }
        async fn list(&self) -> Result<Vec<SandboxState>, RtError> {
            Ok(vec![])
        }
        async fn inspect(&self, _: &str) -> Result<SandboxInfo, RtError> {
            Err(RtError::NotFound)
        }
        async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
            Ok(vec![])
        }
        async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
            Ok(serde_json::json!({}))
        }
        async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
            Ok(None)
        }
        async fn exec(&self, _: &str, _: ExecReq) -> Result<ExecOut, RtError> {
            Err(RtError::NotFound)
        }
        async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> Result<(), RtError> {
            Ok(())
        }
        async fn capacity(&self) -> Result<NodeCapacity, RtError> {
            Ok(NodeCapacity {
                cpus: 1.0,
                memory_bytes: 2,
                disk_bytes: 3,
                ram_used_pct: None,
            })
        }
        async fn xfer_put_open(&self, _: &str, _: u64) -> Result<(), RtError> {
            Ok(())
        }
        async fn xfer_put_chunk(&self, _: &str, _: u32, _: Vec<u8>) -> Result<(), RtError> {
            Ok(())
        }
        async fn xfer_put_commit(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: bool,
            _: u64,
        ) -> Result<(u64, u64), RtError> {
            Ok((0, 0))
        }
        async fn xfer_get_open(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: bool,
            _: u64,
        ) -> Result<u64, RtError> {
            Ok(0)
        }
        async fn xfer_get_read(&self, _: &str, _: u64, _: u32) -> Result<Vec<u8>, RtError> {
            Ok(vec![])
        }
        async fn xfer_close(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
    }

    fn fake() -> Arc<Fake> {
        Arc::new(Fake(AtomicUsize::new(0)))
    }

    /// A fake daemon: answers every line with `reply` and records the lines.
    fn daemon(state: &Path, reply: &'static str) -> Arc<std::sync::Mutex<Vec<String>>> {
        let dir = state.join("cli");
        std::fs::create_dir_all(&dir).unwrap();
        let l = UnixListener::bind(dir.join("ctnode.sock")).unwrap();
        let seen = Arc::new(std::sync::Mutex::new(vec![]));
        let s2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let (rd, mut wr) = s.into_split();
                let mut rd = BufReader::new(rd);
                let mut line = String::new();
                while rd.read_line(&mut line).await.unwrap_or(0) > 0 {
                    s2.lock().unwrap().push(line.trim().to_string());
                    let r = if line.contains("\"find\"") {
                        r#"{"ok":{"r":"maybe_id","id":"cid"}}"#
                    } else {
                        reply
                    };
                    wr.write_all(format!("{r}\n").as_bytes()).await.unwrap();
                    line.clear();
                }
            }
        });
        seen
    }

    /// Fake daemon whose xfer ops hit a real `XferStore` over `<dir>/work`.
    fn xfer_daemon(dir: &Path) {
        use crate::crun_direct::ops::XferStore;
        use base64::{engine::general_purpose::STANDARD, Engine};
        std::fs::create_dir_all(dir.join("cli")).unwrap();
        std::fs::create_dir_all(dir.join("work")).unwrap();
        let l = UnixListener::bind(dir.join("cli").join("ctnode.sock")).unwrap();
        let store = XferStore::new(dir.join("staging"));
        let work = dir.join("work");
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let (rd, mut wr) = s.into_split();
                let mut rd = BufReader::new(rd).lines();
                while let Ok(Some(line)) = rd.next_line().await {
                    let r = match serde_json::from_str::<RpcOp>(&line).unwrap() {
                        RpcOp::Find { .. } => Ok(RpcOk::MaybeId {
                            id: Some("l-box".into()),
                        }),
                        RpcOp::XferPutOpen { xfer, max } => {
                            store.put_open(&xfer, max).map(|()| RpcOk::Unit {})
                        }
                        RpcOp::XferPutChunk {
                            xfer,
                            seq,
                            data_b64,
                        } => store
                            .put_chunk(&xfer, seq, &STANDARD.decode(data_b64).unwrap())
                            .map(|()| RpcOk::Unit {}),
                        RpcOp::XferPutCommit {
                            xfer,
                            path,
                            archive,
                            unpacked_max,
                            ..
                        } => store
                            .put_commit(&xfer, &work, &path, archive, unpacked_max)
                            .map(|(bytes, unpacked)| RpcOk::XferDone { bytes, unpacked }),
                        RpcOp::XferGetOpen {
                            xfer,
                            path,
                            archive,
                            max,
                            ..
                        } => store
                            .get_open(&xfer, &work, &path, archive, max)
                            .map(|bytes| RpcOk::XferSize { bytes }),
                        RpcOp::XferGetRead { xfer, offset, len } => store
                            .get_read(&xfer, offset, len)
                            .map(|data| RpcOk::Bytes { data }),
                        RpcOp::XferClose { xfer } => store.close(&xfer).map(|()| RpcOk::Unit {}),
                        o => panic!("unexpected {o:?}"),
                    };
                    let v = match r {
                        Ok(ok) => serde_json::json!({"ok": ok}),
                        Err(e) => serde_json::json!({"err": e}),
                    };
                    wr.write_all(format!("{v}\n").as_bytes()).await.unwrap();
                }
            }
        });
    }

    async fn cp(state: &Path, src: &str, dst: &str) -> Outcome {
        let cmd = SbCmd::Cp {
            src: src.into(),
            dst: dst.into(),
        };
        run_with(state, &cmd, || async { bail!("no local core") })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn cp_in_then_out_keeps_bytes_and_leaves_no_temp() {
        let d = tempfile::tempdir().unwrap();
        xfer_daemon(d.path());
        let data: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        let src = d.path().join("in.bin");
        std::fs::write(&src, &data).unwrap();
        let o = cp(d.path(), src.to_str().unwrap(), "box:/work/sub/a.bin").await;
        assert_eq!(o.code, 0, "{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(std::fs::read(d.path().join("work/sub/a.bin")).unwrap(), data);
        // into a host directory: keeps the sandbox file name
        let out = d.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let o = cp(d.path(), "box:/work/sub/a.bin", out.to_str().unwrap()).await;
        assert_eq!(o.code, 0, "{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(std::fs::read(out.join("a.bin")).unwrap(), data);
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1, "no temp left");
    }

    #[tokio::test]
    async fn cp_refuses_bad_paths() {
        let d = tempfile::tempdir().unwrap();
        xfer_daemon(d.path());
        std::fs::write(d.path().join("h"), b"x").unwrap();
        let h = d.path().join("h");
        let h = h.to_str().unwrap();
        for (s, t) in [
            (h, "box:/work/../x"),
            (h, "box:/work/a/../../x"),
            (h, "box:/etc/x"),
            (h, "box:/work/"),
            (h, "box:/work/dir/"),
            ("box:/work/a", "box:/work/b"),
            (h, h),
        ] {
            assert_eq!(cp(d.path(), s, t).await.code, 2, "{s} -> {t}");
        }
        assert!(!d.path().join("x").exists());
    }

    #[tokio::test]
    async fn cp_does_not_follow_symlinks_out_of_work() {
        let d = tempfile::tempdir().unwrap();
        xfer_daemon(d.path());
        let outside = d.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(&outside, d.path().join("work/dir")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), d.path().join("work/file")).unwrap();
        let got = d.path().join("got");
        for p in ["box:/work/dir/secret", "box:/work/file"] {
            let o = cp(d.path(), p, got.to_str().unwrap()).await;
            assert_eq!(o.code, TOOL_ERR, "{p}");
            assert!(!got.exists(), "{p}");
        }
        std::fs::write(d.path().join("h"), b"new").unwrap();
        let h = d.path().join("h");
        let o = cp(d.path(), h.to_str().unwrap(), "box:/work/dir/secret").await;
        assert_eq!(o.code, TOOL_ERR);
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"s");
    }

    #[tokio::test]
    async fn cp_needs_a_daemon() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(cp(d.path(), "/etc/hostname", "box:/work/h").await.code, 2);
    }

    #[tokio::test]
    async fn ls_goes_through_the_daemon_socket() {
        let d = tempfile::tempdir().unwrap();
        let seen = daemon(d.path(), r#"{"ok":{"r":"list","items":[]}}"#);
        let be = fake();
        let b2 = be.clone();
        let o = run_with(d.path(), &SbCmd::Ls, || async move {
            Ok(b2 as Arc<dyn Backend>)
        })
        .await
        .unwrap();
        assert_eq!(
            (o.code, String::from_utf8(o.stdout).unwrap()),
            (0, "{\"ok\":{\"items\":[],\"r\":\"list\"}}\n".to_string())
        );
        assert!(seen.lock().unwrap()[0].contains("\"list\""));
        assert_eq!(
            be.0.load(Ordering::SeqCst),
            0,
            "no local core when a daemon answers"
        );
        assert!(
            !d.path().join("ctnode.lock").exists(),
            "client takes no lock with a daemon"
        );
    }

    #[tokio::test]
    async fn exec_via_daemon_resolves_name_and_returns_exit_code() {
        let d = tempfile::tempdir().unwrap();
        // "hi\n" / "" / exit 3
        let seen = daemon(
            d.path(),
            r#"{"ok":{"r":"exec","out":{"stdout":"aGkK","stderr":"","exit_code":3,"truncated":false,"timed_out":false}}}"#,
        );
        let cmd = SbCmd::Exec {
            name: "box".into(),
            timeout: 5,
            argv: vec!["echo".into(), "hi".into()],
        };
        let o = run_with(d.path(), &cmd, || async { bail!("no") })
            .await
            .unwrap();
        assert_eq!((o.code, o.stdout.as_slice()), (3, b"hi\n".as_slice()));
        assert!(seen.lock().unwrap()[0].contains("l-box"), "name -> l- key");
    }

    #[tokio::test]
    async fn no_daemon_runs_once_and_leaves_nothing() {
        let d = tempfile::tempdir().unwrap();
        let be = fake();
        let b2 = be.clone();
        let o = run_with(d.path(), &SbCmd::Ls, || async move {
            Ok(b2 as Arc<dyn Backend>)
        })
        .await
        .unwrap();
        assert_eq!(o.code, 0, "{:?}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(be.0.load(Ordering::SeqCst), 1);
        assert!(String::from_utf8(o.stdout).unwrap().contains("\"list\""));
        assert!(!d.path().join("cli").exists(), "no socket dir");
        crate::lock::StateLock::acquire(d.path()).expect("lock released after the op");
    }

    #[tokio::test]
    async fn one_shot_events_are_on_disk_on_return() {
        let d = tempfile::tempdir().unwrap();
        let op = RpcOp::Remove {
            id: "id-l-oneshot".into(),
            purge_work: false,
        };
        let _ = recorded(d.path(), fake(), |be| crate::front::cli::run_local(be, op)).await;
        let log = std::fs::read_to_string(d.path().join("events/events.jsonl")).unwrap();
        assert!(
            log.contains("id-l-oneshot") && log.contains("\"cli\""),
            "{log}"
        );
    }

    #[tokio::test]
    async fn only_the_lock_holder_opens_the_event_log() {
        // no daemon: we take the lock, so we open it
        let d = tempfile::tempdir().unwrap();
        run_with(d.path(), &SbCmd::Ls, || async {
            Ok(fake() as Arc<dyn Backend>)
        })
        .await
        .unwrap();
        assert!(d.path().join("events/events.jsonl").is_file());
        // lock held elsewhere: not opened
        let d = tempfile::tempdir().unwrap();
        let _held = crate::lock::StateLock::acquire(d.path()).unwrap();
        run_with(d.path(), &SbCmd::Ls, || async { bail!("no") })
            .await
            .unwrap();
        assert!(!d.path().join("events").exists());
        // a daemon answers: it owns the log
        let d = tempfile::tempdir().unwrap();
        daemon(d.path(), r#"{"ok":{"r":"list","items":[]}}"#);
        run_with(d.path(), &SbCmd::Ls, || async { bail!("no") })
            .await
            .unwrap();
        assert!(!d.path().join("events").exists());
    }

    #[tokio::test]
    async fn create_without_daemon_is_refused_with_hint() {
        let d = tempfile::tempdir().unwrap();
        for c in [
            SbCmd::Create {
                name: "a".into(),
                image: "i".into(),
                gui: false,
                gpu: false,
                gpu_mem: None,
                gpu_device: None,
                runtime: None,
                cpus: 0.5,
                memory: 512,
                publish: vec![],
                egress: None,
                allow: vec![],
                disk: None,
                secret: vec![],
            },
            SbCmd::Start { name: "a".into() },
            SbCmd::Restart { name: "a".into() },
            SbCmd::Rm { name: "a".into() },
            SbCmd::Stop {
                name: "a".into(),
                timeout: 1,
            },
            SbCmd::Exec {
                name: "a".into(),
                timeout: 1,
                argv: vec!["x".into()],
            },
        ] {
            let o = run_with(d.path(), &c, || async { bail!("must not build a core") })
                .await
                .unwrap();
            assert_eq!(o.code, 2);
            assert!(String::from_utf8(o.stderr)
                .unwrap()
                .contains("ctnode serve"));
        }
    }

    #[tokio::test]
    async fn lock_held_and_no_socket_is_a_clear_error() {
        let d = tempfile::tempdir().unwrap();
        let _held = crate::lock::StateLock::acquire(d.path()).unwrap();
        let o = run_with(d.path(), &SbCmd::Ls, || async {
            bail!("must not build a core")
        })
        .await
        .unwrap();
        assert_eq!(o.code, TOOL_ERR);
        assert!(String::from_utf8(o.stderr)
            .unwrap()
            .contains("socket is not reachable"));
    }

    #[tokio::test]
    async fn truncated_exec_warns_on_stderr() {
        let d = tempfile::tempdir().unwrap();
        daemon(
            d.path(),
            r#"{"ok":{"r":"exec","out":{"stdout":"","stderr":"","exit_code":0,"truncated":true,"timed_out":false}}}"#,
        );
        let cmd = SbCmd::Exec {
            name: "box".into(),
            timeout: 5,
            argv: vec!["x".into()],
        };
        let o = run_with(d.path(), &cmd, || async { bail!("no") })
            .await
            .unwrap();
        assert!(String::from_utf8(o.stderr).unwrap().contains("truncated"));
    }

    #[tokio::test]
    async fn other_connect_errors_are_reported_not_treated_as_no_daemon() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("cli"), b"").unwrap(); // `cli` is a file: ENOTDIR, not ENOENT/ECONNREFUSED
        let e = run_with(d.path(), &SbCmd::Ls, || async {
            bail!("must not build a core")
        })
        .await
        .unwrap_err();
        assert!(e.to_string().contains("connect"), "{e:#}");
        assert!(
            !d.path().join("ctnode.lock").exists(),
            "did not fall through to the lock path"
        );
    }

    #[test]
    fn names_use_the_local_rule() {
        assert_eq!(local_key("a").as_deref(), Some("l-a"));
        assert_eq!(local_key("l-a").as_deref(), Some("l-a"));
        assert_eq!(local_key("A"), None);
        assert_eq!(local_key("-a"), None);
        assert_eq!(local_key(""), None);
    }

    #[tokio::test]
    async fn pause_unpause_update_via_daemon() {
        let d = tempfile::tempdir().unwrap();
        let seen = daemon(d.path(), r#"{"ok":{"r":"unit"}}"#);
        for cmd in [
            SbCmd::Pause { name: "box".into() },
            SbCmd::Unpause { name: "box".into() },
            SbCmd::Update {
                name: "box".into(),
                cpus: Some(1.5),
                cpuset: Some("0-1".into()),
                cpu_weight: Some(200),
                io_weight: Some(500),
                memory: Some("512MiB".into()),
            },
        ] {
            let o = run_with(d.path(), &cmd, || async { bail!("no") })
                .await
                .unwrap();
            assert_eq!(o.code, 0, "{:?}", String::from_utf8_lossy(&o.stderr));
        }
        let log = seen.lock().unwrap();
        assert!(log.iter().any(|l| l.contains("\"pause\"")));
        assert!(log.iter().any(|l| l.contains("\"unpause\"")));
        assert!(log
            .iter()
            .any(|l| l.contains("\"update\"") && l.contains("\"cpuset_cpus\":\"0-1\"")));
    }

    #[derive(clap::Parser)]
    struct P {
        #[command(subcommand)]
        c: SbCmd,
    }
    fn gpu_of(a: &[&str]) -> Result<Option<ctcommon::GpuSpec>, clap::Error> {
        use clap::Parser;
        let v: Vec<&str> = ["p", "create", "x"].iter().chain(a).copied().collect();
        match P::try_parse_from(v)?.c {
            SbCmd::Create {
                gpu,
                gpu_mem,
                gpu_device,
                ..
            } => Ok(gpu_spec(gpu, gpu_mem, gpu_device)),
            _ => unreachable!(),
        }
    }

    fn publish_of(a: &[&str]) -> Result<Vec<ctcommon::PortMap>, clap::Error> {
        use clap::Parser;
        let v: Vec<&str> = ["p", "create", "x"].iter().chain(a).copied().collect();
        match P::try_parse_from(v)?.c {
            SbCmd::Create { publish, .. } => Ok(publish),
            _ => unreachable!(),
        }
    }

    #[test]
    fn create_egress_flag() {
        use clap::Parser;
        let of = |a: &[&str]| {
            let v: Vec<&str> = ["p", "create", "x"].iter().chain(a).copied().collect();
            P::try_parse_from(v).map(|p| match p.c {
                SbCmd::Create { egress, .. } => egress,
                _ => unreachable!(),
            })
        };
        assert_eq!(of(&[]).unwrap(), Some(ctcommon::EgressPolicy::ProxyAllowlist));
        assert_eq!(of(&["--egress", "direct"]).unwrap(), Some(ctcommon::EgressPolicy::Direct));
        assert_eq!(of(&["--egress", "none"]).unwrap(), Some(ctcommon::EgressPolicy::None));
        assert!(of(&["--egress", "Direct"]).is_err() && of(&["--egress", "off"]).is_err());
    }

    #[tokio::test]
    async fn create_allow_flag() {
        use clap::Parser;
        let cmd = |a: &[&str]| {
            let v: Vec<&str> = ["p", "create", "x"].iter().chain(a).copied().collect();
            P::try_parse_from(v).map(|p| p.c)
        };
        for bad in ["localhost", "GitHub.com", "1.2.3.4", "*", "a.*.com"] {
            assert!(cmd(&["--allow", bad]).is_err(), "{bad}");
        }
        let d = tempfile::tempdir().unwrap();
        let seen = daemon(d.path(), r#"{"ok":{"r":"id","id":"cid"}}"#);
        for e in ["none", "direct"] {
            let c = cmd(&["--egress", e, "--allow", "pypi.org"]).unwrap();
            let o = run_with(d.path(), &c, || async { bail!("no") }).await.unwrap();
            assert_eq!(o.code, 2, "{e}");
            assert!(String::from_utf8(o.stderr).unwrap().contains("--allow"));
        }
        assert!(seen.lock().unwrap().is_empty());
        let c = cmd(&["--allow", "deb.debian.org", "--allow", "*.example.com"]).unwrap();
        run_with(d.path(), &c, || async { bail!("no") }).await.unwrap();
        let sent = seen.lock().unwrap().join("\n");
        assert!(sent.contains(r#""egress_allow":["deb.debian.org","example.com"]"#), "{sent}");
    }

    #[test]
    fn create_publish_flags() {
        assert!(publish_of(&[]).unwrap().is_empty());
        let v = publish_of(&["-p", "18080:8080", "--publish", "0.0.0.0:2000:80", "-p", "[::1]:2001:81"])
            .unwrap();
        let got: Vec<_> = v.iter().map(|m| (m.bind.to_string(), m.host, m.container)).collect();
        assert_eq!(
            got,
            [
                ("127.0.0.1".to_string(), 18080, 8080),
                ("0.0.0.0".to_string(), 2000, 80),
                ("::1".to_string(), 2001, 81)
            ]
        );
        for bad in ["8080", "a:80", "2000:70000", "host:2000:80", "1:2:3:4"] {
            assert!(publish_of(&["-p", bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn create_gpu_flags_map_to_spec() {
        assert_eq!(gpu_of(&[]).unwrap(), None);
        assert_eq!(
            gpu_of(&["--gpu", "--gpu-mem", "512"]).unwrap(),
            Some(ctcommon::GpuSpec { gpu_mem_mb: 512, device: None })
        );
        assert_eq!(
            gpu_of(&["--gpu", "--gpu-mem", "0", "--gpu-device", "GPU-1"]).unwrap(),
            Some(ctcommon::GpuSpec { gpu_mem_mb: 0, device: Some("GPU-1".into()) })
        );
        // memory/device without --gpu, or --gpu without memory, are CLI errors
        assert!(gpu_of(&["--gpu-mem", "512"]).is_err());
        assert!(gpu_of(&["--gpu-device", "GPU-1"]).is_err());
        assert!(gpu_of(&["--gpu"]).is_err());
        assert!(gpu_of(&["--gpu", "--gpu-mem", "99999999999"]).is_err());
    }

    #[test]
    fn parse_disk_size_and_load_secret_arg() {
        assert_eq!(parse_disk_size("2G").unwrap(), 2 << 30);
        assert_eq!(parse_disk_size("10G").unwrap(), 10 << 30);
        assert_eq!(parse_disk_size("512M").unwrap(), 512 << 20);
        assert_eq!(parse_disk_size("2GiB").unwrap(), 2 << 30);
        assert_eq!(parse_disk_size("1048576").unwrap(), 1_048_576);
        assert!(parse_disk_size("").is_err());
        assert!(parse_disk_size("0").is_err());
        assert!(parse_disk_size("abc").is_err());

        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("secrets");
        let sf = tmp.path().join("api.key");
        std::fs::write(&sf, "super-secret-val\n").unwrap();
        let name = load_secret_arg(&format!("API_KEY={}", sf.display()), &store).unwrap();
        assert_eq!(name, "API_KEY");
        let resolved = crate::secrets::resolve(&store, &[name]).unwrap();
        assert_eq!(resolved[0].1.expose(), "super-secret-val");

        assert!(load_secret_arg("NO_EQUALS", &store).is_err());
        assert!(load_secret_arg(&format!("bad-name={}", sf.display()), &store).is_err());
        assert!(load_secret_arg("API_KEY=/no/such/file", &store).is_err());
        let empty = tmp.path().join("empty.key");
        std::fs::write(&empty, "").unwrap();
        assert!(load_secret_arg(&format!("EMPTY_KEY={}", empty.display()), &store).is_err());
    }

    #[tokio::test]
    async fn create_cpus_and_memory_flags_parse_and_validate() {
        use clap::Parser;
        let cmd = |a: &[&str]| {
            let v: Vec<&str> = ["p", "create", "x"].iter().chain(a).copied().collect();
            P::try_parse_from(v).map(|p| p.c)
        };
        match cmd(&[]).unwrap() {
            SbCmd::Create { cpus, memory, .. } => {
                assert_eq!(cpus, 0.5);
                assert_eq!(memory, 512);
            }
            _ => unreachable!(),
        }
        let custom = cmd(&["--cpus", "1.5", "--memory", "1024"]).unwrap();
        match &custom {
            SbCmd::Create { cpus, memory, .. } => {
                assert_eq!(*cpus, 1.5);
                assert_eq!(*memory, 1024);
            }
            _ => unreachable!(),
        }
        for bad in [
            vec!["--cpus", "0"],
            vec!["--cpus", "0.05"],
            vec!["--cpus", "4.5"],
            vec!["--cpus", "NaN"],
            vec!["--cpus", "inf"],
            vec!["--cpus", "-1"],
            vec!["--memory", "32"],
            vec!["--memory", "8193"],
            vec!["--memory", "512MiB"],
            vec!["--memory", "18446744073709551615"],
        ] {
            assert!(cmd(&bad).is_err(), "{bad:?}");
        }
        let d = tempfile::tempdir().unwrap();
        let seen = daemon(d.path(), r#"{"ok":{"r":"id","id":"cid"}}"#);
        let o = run_with(d.path(), &custom, || async { bail!("no") })
            .await
            .unwrap();
        assert_eq!(o.code, 0, "{}", String::from_utf8_lossy(&o.stderr));
        let sent = seen.lock().unwrap().join("\n");
        assert!(sent.contains(r#""cpus":1.5"#), "{sent}");
        assert!(sent.contains(r#""memory_bytes":1073741824"#), "{sent}");
        let bad_direct = SbCmd::Create {
            name: "x".into(),
            image: "i".into(),
            gui: false,
            gpu: false,
            gpu_mem: None,
            gpu_device: None,
            runtime: None,
            cpus: 0.05,
            memory: 512,
            publish: vec![],
            egress: None,
            allow: vec![],
            disk: None,
            secret: vec![],
        };
        assert_eq!(
            run_with(d.path(), &bad_direct, || async { bail!("no") })
                .await
                .unwrap()
                .code,
            2
        );
    }
}
