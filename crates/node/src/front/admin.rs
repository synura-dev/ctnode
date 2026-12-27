//! Admin UDS frontend (`<state_dir>/admin/ctnode-admin.sock`, mode 0600, NDJSON RPC).
//!
//! Protocol:
//! - Request:  `{"id":"1","op":"<op>","params":{...}}`
//! - Response: `{"id":"1","ok":true,"data":...}` or `{"id":"1","ok":false,"error":"..."}`

use super::Frontend;
use crate::core::NodeCore;
use crate::events::{emit_global, EventKind, UsageEvent};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const MAX_CONNS: usize = 16;
const MAX_LINE_BYTES: usize = 256 * 1024;
const IDLE: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_AUDIT_EVENTS: usize = 200;
const MAX_AUDIT_ACTOR_CHARS: usize = 64;
const MAX_AUDIT_DETAIL_CHARS: usize = 256;
const AUDIT_ERR_MAX_PER_SEC: u32 = 30;
const AUDIT_ERR_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);
const MAX_APP_LOG_TAIL: u32 = 1000;
const MAX_APP_LOG_BYTES: usize = 1024 * 1024;
const MAX_APP_STDERR_BYTES: usize = 64 * 1024;

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push_str("...");
    }
    out
}

fn is_valid_ext_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct AuditEvent {
    pub ts_ms: u64,
    pub action: String,
    pub actor: String,
    pub detail: Value,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct AuditErrLimiter {
    window_start: std::time::Instant,
    count: u32,
}

impl AuditErrLimiter {
    fn new(now: std::time::Instant) -> Self {
        Self {
            window_start: now,
            count: 0,
        }
    }

    fn allow_at(&mut self, now: std::time::Instant) -> bool {
        if now.duration_since(self.window_start) >= AUDIT_ERR_WINDOW {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= AUDIT_ERR_MAX_PER_SEC {
            return false;
        }
        self.count += 1;
        true
    }
}

fn is_rate_limited_audit_action(action: &str) -> bool {
    matches!(
        action,
        "admin_peer_rejected"
            | "admin_peer_cred_failed"
            | "admin_conn_rejected"
            | "admin_frame_too_large"
            | "admin_invalid_json"
            | "admin_invalid_ext_id"
            | "admin_unknown_op"
            | "permission_denied"
            | "admin_op_error"
    )
}

static AUDIT_RING: OnceLock<Mutex<VecDeque<AuditEvent>>> = OnceLock::new();
static AUDIT_ERR_LIMITER: OnceLock<Mutex<AuditErrLimiter>> = OnceLock::new();

fn audit_ring() -> &'static Mutex<VecDeque<AuditEvent>> {
    AUDIT_RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_AUDIT_EVENTS)))
}

fn allow_error_audit() -> bool {
    let lim = AUDIT_ERR_LIMITER.get_or_init(|| Mutex::new(AuditErrLimiter::new(std::time::Instant::now())));
    lim.lock()
        .map(|mut l| l.allow_at(std::time::Instant::now()))
        .unwrap_or(false)
}

pub(crate) fn record_audit(action: impl Into<String>, actor: impl Into<String>, detail: Value) {
    let action = action.into();
    if is_rate_limited_audit_action(&action) && !allow_error_audit() {
        return;
    }
    let actor_s = truncate_chars(&actor.into(), MAX_AUDIT_ACTOR_CHARS);
    let bounded_detail = match serde_json::to_string(&detail) {
        Ok(s) if s.chars().count() > MAX_AUDIT_DETAIL_CHARS => {
            Value::String(truncate_chars(&s, MAX_AUDIT_DETAIL_CHARS))
        }
        _ => detail,
    };
    let tee = UsageEvent::new(EventKind::Audit)
        .actor(actor_s.as_str())
        .data(json!({ "action": action, "detail": bounded_detail }));
    if let Ok(mut q) = audit_ring().lock() {
        if q.len() >= MAX_AUDIT_EVENTS {
            q.pop_front();
        }
        q.push_back(AuditEvent {
            ts_ms: now_ms(),
            action,
            actor: actor_s,
            detail: bounded_detail,
        });
    }
    emit_global(tee);
}

pub(crate) fn audit_count() -> usize {
    audit_ring().lock().map(|q| q.len()).unwrap_or(0)
}

pub(crate) fn recent_audit(limit: usize) -> Vec<AuditEvent> {
    let cap = limit.min(MAX_AUDIT_EVENTS);
    let Ok(q) = audit_ring().lock() else {
        return Vec::new();
    };
    let n = if cap == 0 || cap >= q.len() {
        q.len()
    } else {
        cap
    };
    q.iter().skip(q.len() - n).cloned().collect()
}

pub struct Admin {
    sock: PathBuf,
}

impl Admin {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            sock: state_dir.join("admin").join("ctnode-admin.sock"),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AdminReq {
    #[serde(default)]
    id: String,
    op: String,
    #[serde(default)]
    params: Value,
    /// Declarative extension scope check on the host-admin UDS (`uid == daemon`).
    /// NOTE: `admin.sock` is a host-admin channel; self-declared `ext_id` is NOT a hard
    /// security boundary against same-UID processes (hard isolation requires per-extension UDS).
    #[serde(default)]
    ext_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct AdminResp {
    id: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl AdminResp {
    fn ok(id: String, data: Value) -> Self {
        Self {
            id,
            ok: true,
            data: Some(data),
            error: None,
        }
    }
    fn err(id: String, msg: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[async_trait::async_trait]
impl Frontend for Admin {
    fn name(&self) -> &'static str {
        "admin"
    }
    async fn run(self: Box<Self>, core: Arc<NodeCore>, stop: CancellationToken) -> Result<()> {
        let c = core.clone();
        let s = stop.clone();
        core.ext_mgr.set_admin_spawner(Arc::new(move |ext_id, stream| {
            let (c, s) = (c.clone(), s.clone());
            tokio::spawn(async move {
                serve_ext_channel(stream, ext_id, c, IDLE, s).await;
            });
        }));
        let refresher_stop = stop.child_token();
        let refresher = crate::telemetry::TelemetryHub::spawn_refresher(
            core.clone(),
            std::time::Duration::from_secs(5),
            refresher_stop.clone(),
        );
        let daemon = unsafe { libc::geteuid() };
        let res = serve(&self.sock, daemon, core, stop, IDLE).await;
        refresher_stop.cancel();
        let _ = refresher.await;
        res
    }
}

fn prepare(sock: &Path) -> Result<()> {
    if let Some(dir) = sock.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("create {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    match std::fs::symlink_metadata(sock) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(sock).context("remove stale admin socket")?
        }
        Ok(_) => bail!(
            "{} exists and is not a socket; refusing to remove it",
            sock.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn bind(sock: &Path) -> Result<UnixListener> {
    prepare(sock)?;
    let l = UnixListener::bind(sock).with_context(|| format!("bind {}", sock.display()))?;
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

pub(crate) async fn serve(
    sock: &Path,
    daemon: u32,
    core: Arc<NodeCore>,
    stop: CancellationToken,
    idle: std::time::Duration,
) -> Result<()> {
    let l = bind(sock)?;
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    tracing::info!("admin socket {}", sock.display());
    loop {
        let (mut s, _) = tokio::select! {
            r = l.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("admin accept: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.cancelled() => break,
        };
        match s.peer_cred() {
            Ok(c) if c.uid() == daemon => {}
            Ok(c) => {
                tracing::warn!("admin: rejected peer uid {}", c.uid());
                record_audit(
                    "admin_peer_rejected",
                    format!("uid:{}", c.uid()),
                    json!({ "uid": c.uid(), "expected_uid": daemon }),
                );
                continue;
            }
            Err(e) => {
                tracing::warn!("admin: no peer cred: {e}");
                record_audit(
                    "admin_peer_cred_failed",
                    "unknown",
                    json!({ "error": e.to_string() }),
                );
                continue;
            }
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            record_audit(
                "admin_conn_rejected",
                "local",
                json!({ "reason": "too_many_connections" }),
            );
            let _ = s
                .write_all(b"{\"id\":\"\",\"ok\":false,\"error\":\"too many connections\"}\n")
                .await;
            continue;
        };
        let (core, stop) = (core.clone(), stop.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = conn(s, core, idle) => {},
                _ = stop.cancelled() => {},
            }
            drop(permit);
        });
    }
    let _ = std::fs::remove_file(sock);
    Ok(())
}

async fn conn(stream: UnixStream, core: Arc<NodeCore>, idle: std::time::Duration) {
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    loop {
        let mut line = String::new();
        let read_res = tokio::time::timeout(
            idle,
            (&mut reader).take((MAX_LINE_BYTES + 1) as u64).read_line(&mut line),
        )
        .await;
        match read_res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(_)) => break,
            Ok(Ok(n)) if n > MAX_LINE_BYTES => {
                record_audit(
                    "admin_frame_too_large",
                    "local",
                    json!({ "max_bytes": MAX_LINE_BYTES }),
                );
                let resp = AdminResp::err(String::new(), "request exceeds max frame size");
                let _ = write_resp(&mut wr, &resp).await;
                break;
            }
            Ok(Ok(_)) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<AdminReq>(trimmed) {
            Ok(req) => handle(&core, req, None).await,
            Err(e) => {
                record_audit(
                    "admin_invalid_json",
                    "local",
                    json!({ "error": e.to_string() }),
                );
                AdminResp::err(String::new(), format!("invalid json: {e}"))
            }
        };
        if write_resp(&mut wr, &resp).await.is_err() {
            break;
        }
    }
}

/// Serve a dedicated per-extension admin RPC channel (e.g. from `UnixStream::pair()`).
///
/// The `ext_id` is hard-bound by the host; any `ext_id` field supplied by the peer is ignored
/// and every request is checked fail-closed against `core.ext_mgr.require_permission(&ext_id, perm)`.
pub(crate) async fn serve_ext_channel(
    stream: UnixStream,
    ext_id: String,
    core: Arc<NodeCore>,
    idle: std::time::Duration,
    stop: CancellationToken,
) {
    let actor = format!("ext:{ext_id}");
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    loop {
        let mut line = String::new();
        let mut limited = (&mut reader).take((MAX_LINE_BYTES + 1) as u64);
        let read_res = tokio::select! {
            _ = stop.cancelled() => break,
            r = tokio::time::timeout(idle, limited.read_line(&mut line)) => r,
        };
        match read_res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(_)) => break,
            Ok(Ok(n)) if n > MAX_LINE_BYTES => {
                record_audit(
                    "admin_frame_too_large",
                    &actor,
                    json!({ "max_bytes": MAX_LINE_BYTES }),
                );
                let resp = AdminResp::err(String::new(), "request exceeds max frame size");
                tokio::select! {
                    _ = stop.cancelled() => {}
                    _ = write_resp(&mut wr, &resp) => {}
                }
                break;
            }
            Ok(Ok(_)) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<AdminReq>(trimmed) {
            Ok(req) => tokio::select! {
                _ = stop.cancelled() => break,
                r = handle(&core, req, Some(&ext_id)) => r,
            },
            Err(e) => {
                record_audit(
                    "admin_invalid_json",
                    &actor,
                    json!({ "error": e.to_string() }),
                );
                AdminResp::err(String::new(), format!("invalid json: {e}"))
            }
        };
        let wr_res = tokio::select! {
            _ = stop.cancelled() => break,
            r = write_resp(&mut wr, &resp) => r,
        };
        if wr_res.is_err() {
            break;
        }
    }
}

async fn write_resp(wr: &mut tokio::net::unix::OwnedWriteHalf, resp: &AdminResp) -> Result<()> {
    let mut buf = serde_json::to_vec(resp)?;
    buf.push(b'\n');
    wr.write_all(&buf).await?;
    Ok(())
}

fn egress_file(state_dir: &Path) -> PathBuf {
    state_dir.join("egress-allowlist.json")
}

fn read_egress_allowlist(state_dir: &Path) -> Result<Vec<String>, String> {
    let p = egress_file(state_dir);
    match std::fs::read_to_string(&p) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| format!("corrupt egress allowlist: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("read egress allowlist: {e}")),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn write_egress_allowlist(state_dir: &Path, list: &[String]) -> Result<(), String> {
    use std::io::Write;
    ctcommon::validate_egress_allow(list)?;
    std::fs::create_dir_all(state_dir).map_err(|e| format!("create state_dir: {e}"))?;
    let p = egress_file(state_dir);
    let tmp = state_dir.join(format!(
        ".egress-allowlist.json.tmp.{}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let body = serde_json::to_vec_pretty(list).map_err(|e| format!("serialize: {e}"))?;
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &p)?;
        std::fs::File::open(state_dir)?.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write egress allowlist: {e}"));
    }
    Ok(())
}

fn req_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing or invalid parameter: {key}"))
}

fn is_ctnode_app_scope(id: &str) -> bool {
    let Some(middle) = id
        .strip_prefix("ctnode-app-")
        .and_then(|s| s.strip_suffix(".scope"))
    else {
        return false;
    };
    !middle.is_empty()
        && middle.len() <= 128
        && middle
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

async fn run_capped_output(
    mut cmd: tokio::process::Command,
    label: &str,
    timeout: std::time::Duration,
    max_stdout: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>, bool, Vec<u8>), String> {
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("{label} failed: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let read_out = async {
        let mut buf = Vec::new();
        if let Some(s) = stdout {
            let _ = s.take((max_stdout as u64) + 1).read_to_end(&mut buf).await;
        }
        buf
    };
    let read_err = async {
        let mut buf = Vec::new();
        if let Some(s) = stderr {
            let _ = s.take(MAX_APP_STDERR_BYTES as u64).read_to_end(&mut buf).await;
        }
        buf
    };
    let res = tokio::time::timeout(timeout, async {
        let (out, err) = tokio::join!(read_out, read_err);
        let status = child.wait().await;
        (out, err, status)
    })
    .await;
    match res {
        Err(_) => {
            let _ = child.kill().await;
            Err(format!("{label} timed out"))
        }
        Ok((_, _, Err(e))) => Err(format!("{label} failed: {e}")),
        Ok((mut out, err, Ok(status))) => {
            let truncated = out.len() > max_stdout;
            if truncated {
                out.truncate(max_stdout);
            }
            Ok((status, out, truncated, err))
        }
    }
}

fn parse_ctnode_app_scope_line(line: &str) -> Option<Value> {
    let unit = line.split_whitespace().next()?;
    if !is_ctnode_app_scope(unit) {
        return None;
    }
    let rest = unit.strip_prefix("ctnode-app-")?.strip_suffix(".scope")?;
    let app = rest
        .rsplit_once('-')
        .map(|(a, _)| a)
        .filter(|a| !a.is_empty())
        .unwrap_or(rest);
    Some(json!({
        "id": unit,
        "name": app,
        "status": "active/running",
        "state": "running",
        "source": "ctnode-app",
    }))
}

async fn ctnode_app_scopes() -> Vec<Value> {
    let mut cmd = tokio::process::Command::new("systemctl");
    cmd.args([
        "--user",
        "list-units",
        "--type=scope",
        "--state=running",
        "--plain",
        "--no-legend",
        "--",
        "ctnode-app-*.scope",
    ]);
    let Ok((status, stdout, _, _)) = run_capped_output(
        cmd,
        "systemctl list-units",
        std::time::Duration::from_secs(3),
        MAX_APP_LOG_BYTES,
    )
    .await
    else {
        return Vec::new();
    };
    if !status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&stdout)
        .lines()
        .filter_map(parse_ctnode_app_scope_line)
        .collect()
}

async fn ctnode_app_scope_logs(unit: &str, tail: u32) -> Result<String, String> {
    if !is_ctnode_app_scope(unit) {
        return Err("invalid app scope unit name".into());
    }
    let tail_s = tail.min(MAX_APP_LOG_TAIL).to_string();
    let unit_arg = format!("--unit={unit}");
    let mut cmd = tokio::process::Command::new("journalctl");
    cmd.args(["--user", "-n", &tail_s, "--no-pager", &unit_arg, "--"]);
    let (status, stdout, truncated, stderr) = run_capped_output(
        cmd,
        "journalctl",
        std::time::Duration::from_secs(5),
        MAX_APP_LOG_BYTES,
    )
    .await?;
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("journalctl exited with {status}")
        } else {
            err
        });
    }
    let mut text = String::from_utf8_lossy(&stdout).into_owned();
    if truncated {
        text.push_str("\n...[truncated at 1 MiB]");
    }
    Ok(text)
}

async fn ctnode_app_scope_stop(unit: &str) -> Result<(), String> {
    if !is_ctnode_app_scope(unit) {
        return Err("invalid app scope unit name".into());
    }
    let mut cmd = tokio::process::Command::new("systemctl");
    cmd.args(["--user", "stop", "--", unit]);
    let (status, _, _, stderr) = run_capped_output(
        cmd,
        "systemctl stop",
        std::time::Duration::from_secs(5),
        64 * 1024,
    )
    .await?;
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("systemctl stop exited with {status}")
        } else {
            err
        });
    }
    Ok(())
}

fn required_permission_for_op(op: &str) -> Option<&'static str> {
    match op {
        "sandbox_list" | "sandbox_logs" | "sandbox_stats" => Some("sandbox:read"),
        "sandbox_delete" | "sandbox_create" | "sandbox_start" | "sandbox_stop" | "sandbox_exec" => {
            Some("sandbox:write")
        }
        "egress_get" | "egress_stats" => Some("egress:read"),
        "egress_set" => Some("egress:write"),
        "ext_list"
        | "ext_get"
        | "ext_logs"
        | "ext_set_enabled"
        | "ext_set_permissions"
        | "ext_set_config"
        | "ext_restart" => Some("ext:manage"),
        "node_info" | "doctor" | "pkgcache_stats" | "audit_recent" | "telemetry_snapshot"
        | "events_tail" => Some("admin"),
        _ => None,
    }
}

/// `events_tail{after_seq?, limit?, kinds?}`: reading is deliberately not audited.
fn events_tail(state_dir: &Path, params: &Value) -> Result<Value, String> {
    let after = params.get("after_seq").and_then(Value::as_u64).unwrap_or(0);
    let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    let kinds: Vec<EventKind> = match params.get("kinds") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            Deserialize::deserialize(v).map_err(|e| format!("invalid parameter: kinds: {e}"))?
        }
    };
    let t = crate::events::log::tail(&state_dir.join("events"), after, limit, &kinds)
        .map_err(|e| format!("read events: {e}"))?;
    Ok(json!({ "events": t.events, "next_seq": t.next_seq, "truncated": t.truncated }))
}

async fn handle(core: &Arc<NodeCore>, req: AdminReq, bound_ext_id: Option<&str>) -> AdminResp {
    let id = req.id;
    let params = req.params;
    // On a host-bound per-extension channel (`bound_ext_id.is_some()`), ignore client `req.ext_id`.
    let effective_ext_id = bound_ext_id.or(req.ext_id.as_deref());
    let actor = effective_ext_id
        .map(|e| format!("ext:{e}"))
        .unwrap_or_else(|| "local".to_string());
    let op_name = req.op.clone();
    if let Some(ext_id) = effective_ext_id {
        if !is_valid_ext_id(ext_id) {
            record_audit("admin_invalid_ext_id", &actor, json!({ "op": op_name }));
            return AdminResp::err(id, "invalid ext_id: must match [a-z0-9_-]{1,64}");
        }
        let Some(perm) = required_permission_for_op(&req.op) else {
            record_audit("admin_unknown_op", &actor, json!({ "op": op_name }));
            return AdminResp::err(id, format!("unknown op: {}", req.op));
        };
        if let Err(e) = core.ext_mgr.require_permission(ext_id, perm) {
            record_audit(
                "permission_denied",
                &actor,
                json!({ "op": req.op, "perm": perm }),
            );
            return AdminResp::err(id, e);
        }
    }
    let res: Result<Value, String> = match req.op.as_str() {
        "node_info" => Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "driver": format!("{:?}", core.cfg.driver),
            "topology": format!("{:?}", core.cfg.topology),
            "state_dir": core.cfg.state_dir.display().to_string(),
            "ext_features": core.ext_features,
            "extensions_count": core.ext_mgr.list().await.len(),
        })),
        "doctor" => {
            let rejected: Vec<Value> = core
                .ext_mgr
                .registry()
                .rejected()
                .iter()
                .map(|(name, code)| json!({ "name": name, "code": code }))
                .collect();
            Ok(json!({
                "ok": rejected.is_empty(),
                "driver": format!("{:?}", core.cfg.driver),
                "state_dir": core.cfg.state_dir.display().to_string(),
                "rejected_extensions": rejected,
            }))
        }
        "egress_get" => read_egress_allowlist(&core.cfg.state_dir)
            .map(|allowlist| json!({ "allowlist": allowlist, "live": false })),
        "egress_stats" => Ok(crate::egress::stats::global_metrics().snapshot()),
        "pkgcache_stats" => {
            if let Some(pk) = core.pkgcache_handle() {
                let mut v = pk.stats_json();
                v["enabled"] = json!(pk.enabled.load(std::sync::atomic::Ordering::Relaxed));
                Ok(v)
            } else {
                let mut v = crate::pkgcache::metrics::Metrics::default().snapshot();
                v["enabled"] = json!(false);
                v["entries"] = json!(0);
                v["bytes"] = json!(0);
                Ok(v)
            }
        }
        "telemetry_snapshot" => {
            let snap = core.telemetry.snapshot();
            serde_json::to_value(snap.as_ref())
                .map_err(|e| format!("serialize telemetry snapshot: {e}"))
        }
        "audit_recent" => {
            let limit = params
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(50);
            let events = recent_audit(limit);
            Ok(json!({ "events": events, "count": events.len() }))
        }
        "events_tail" => {
            // reads up to a few MiB with blocking IO: keep it off the async workers
            let (dir, params) = (core.cfg.state_dir.clone(), params.clone());
            tokio::task::spawn_blocking(move || events_tail(&dir, &params))
                .await
                .unwrap_or_else(|e| Err(format!("read events: {e}")))
        }
        "egress_set" => {
            let list_res: Result<Vec<String>, String> = params
                .get("allowlist")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "missing or invalid parameter: allowlist".to_string())
                .and_then(|arr| {
                    arr.iter()
                        .map(|v| {
                            v.as_str()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| "allowlist entries must be non-empty strings".into())
                        })
                        .collect()
                });
            list_res.and_then(|allowlist| {
                ctcommon::validate_egress_allow(&allowlist)?;
                Err("egress_set: live update is not wired to SandboxTable; refusing to write unused egress-allowlist.json".into())
            })
        }
        "sandbox_list" => {
            let rt = core.active_runtime();
            let list_res: Result<Vec<Value>, String> = match rt.list().await {
                Ok(list) => match serde_json::to_value(list) {
                    Ok(Value::Array(mut arr)) => {
                        for item in &mut arr {
                            if let Some(obj) = item.as_object_mut() {
                                obj.entry("source".to_string())
                                    .or_insert_with(|| Value::String("core".to_string()));
                            }
                        }
                        Ok(arr)
                    }
                    Ok(_) => Err("unexpected sandbox list format".into()),
                    Err(e) => Err(format!("serialize sandbox list: {e}")),
                },
                Err(e) => Err(e.to_string()),
            };
            match list_res {
                Err(e) => Err(e),
                Ok(mut items) => {
                    let mut seen = std::collections::HashSet::new();
                    for item in &items {
                        if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                            seen.insert(id.to_string());
                        }
                    }
                    for sc in ctnode_app_scopes().await {
                        let dup_id = sc
                            .get("id")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| seen.contains(s));
                        if !dup_id {
                            items.push(sc);
                        }
                    }
                    Ok(Value::Array(items))
                }
            }
        }
        "sandbox_stats" => {
            let rt = core.active_runtime();
            let target = params
                .get("name")
                .or_else(|| params.get("id"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let budget = std::time::Duration::from_secs(5);
            if let Some(name) = target {
                match tokio::time::timeout(budget, rt.stats(name)).await {
                    Ok(Ok(st)) => Ok(json!({
                        "name": name,
                        "ok": true,
                        "stats": st,
                    })),
                    Ok(Err(e)) => Ok(json!({
                        "name": name,
                        "ok": false,
                        "stats": Value::Null,
                        "error": e.to_string(),
                    })),
                    Err(_) => Err("sandbox_stats timed out".into()),
                }
            } else {
                let collect = async {
                    let list = rt.list().await.map_err(|e| e.to_string())?;
                    let mut out = Vec::with_capacity(list.len());
                    for sb in list {
                        match rt.stats(&sb.id).await {
                            Ok(st) => out.push(json!({
                                "id": sb.id,
                                "name": sb.key,
                                "state": sb.state,
                                "ok": true,
                                "stats": st,
                            })),
                            Err(e) => out.push(json!({
                                "id": sb.id,
                                "name": sb.key,
                                "state": sb.state,
                                "ok": false,
                                "stats": Value::Null,
                                "error": e.to_string(),
                            })),
                        }
                    }
                    Ok::<Value, String>(json!({ "sandboxes": out }))
                };
                match tokio::time::timeout(budget, collect).await {
                    Ok(r) => r,
                    Err(_) => Err("sandbox_stats timed out".into()),
                }
            }
        }
        "sandbox_create" => {
            let raw_spec = params.get("spec").unwrap_or(&params);
            match serde_json::from_value::<ctcommon::SandboxSpec>(raw_spec.clone()) {
                Ok(spec) => {
                    if let Err(e) = spec.validate() {
                        Err(format!("invalid spec: {e}"))
                    } else if let Err(e) = ctcommon::validate_ports(&spec.ports) {
                        Err(format!("invalid ports: {e}"))
                    } else {
                        let key = spec.key.clone();
                        let res: Result<Value, String> = match super::cli::run_local(
                            core.clone(),
                            ctcommon::proto::RpcOp::Create { spec },
                        )
                        .await
                        {
                            Ok(ctcommon::proto::RpcOk::Id { id: sb_id }) => Ok(json!({ "id": sb_id })),
                            Ok(_) => Err("node error".into()),
                            Err(super::cli::LocalErr::NotReady(m)) => Err(m.to_string()),
                            Err(super::cli::LocalErr::Rt(e)) => Err(e.to_string()),
                        };
                        if let Ok(ref v) = res {
                            record_audit(
                                "sandbox_create",
                                &actor,
                                json!({ "id": v.get("id"), "key": key }),
                            );
                        }
                        res
                    }
                }
                Err(e) => Err(format!("invalid spec: {e}")),
            }
        }
        "sandbox_start" => match req_str(&params, "id") {
            Ok(sb_id) => {
                let res: Result<Value, String> = match super::cli::run_local(
                    core.clone(),
                    ctcommon::proto::RpcOp::Start { id: sb_id.to_string() },
                )
                .await
                {
                    Ok(_) => Ok(json!({ "id": sb_id, "started": true })),
                    Err(super::cli::LocalErr::NotReady(m)) => Err(m.to_string()),
                    Err(super::cli::LocalErr::Rt(e)) => Err(e.to_string()),
                };
                if res.is_ok() {
                    record_audit("sandbox_start", &actor, json!({ "id": sb_id }));
                }
                res
            }
            Err(e) => Err(e),
        },
        "sandbox_stop" => match req_str(&params, "id") {
            Ok(sb_id) => {
                let timeout_secs = params
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(10);
                if timeout_secs > 300 {
                    Err("timeout_secs must be <= 300".into())
                } else {
                    let res: Result<Value, String> = match super::cli::run_local(
                        core.clone(),
                        ctcommon::proto::RpcOp::Stop {
                            id: sb_id.to_string(),
                            timeout_secs,
                        },
                    )
                    .await
                    {
                        Ok(_) => Ok(json!({ "id": sb_id, "stopped": true })),
                        Err(super::cli::LocalErr::NotReady(m)) => Err(m.to_string()),
                        Err(super::cli::LocalErr::Rt(e)) => Err(e.to_string()),
                    };
                    if res.is_ok() {
                        record_audit("sandbox_stop", &actor, json!({ "id": sb_id }));
                    }
                    res
                }
            }
            Err(e) => Err(e),
        },
        "sandbox_exec" => match req_str(&params, "id") {
            Ok(sb_id) => {
                let argv: Result<Vec<String>, String> = params
                    .get("argv")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| "missing or invalid parameter: argv".to_string())
                    .and_then(|arr| {
                        if arr.is_empty() || arr.len() > 64 {
                            return Err("argv must have 1..=64 entries".into());
                        }
                        arr.iter()
                            .map(|v| {
                                v.as_str()
                                    .filter(|s| s.len() <= 4096 && !s.contains('\0'))
                                    .map(str::to_string)
                                    .ok_or_else(|| {
                                        "argv entries must be strings <= 4096 bytes without NUL"
                                            .into()
                                    })
                            })
                            .collect()
                    });
                let timeout_secs = params
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30);
                let cap = params
                    .get("cap")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).min(256 * 1024))
                    .unwrap_or(64 * 1024);
                let workdir = match params.get("workdir") {
                    None | Some(Value::Null) => Ok(None),
                    Some(v) => match v.as_str() {
                        Some(s) if !s.contains('\0') => Ok(Some(s.to_string())),
                        _ => Err("workdir must be a string without NUL".to_string()),
                    },
                };
                match (argv, workdir) {
                    (Ok(argv), Ok(workdir)) if (1..=300).contains(&timeout_secs) => {
                        let req = ctcommon::ExecReq {
                            argv,
                            workdir,
                            env: vec![],
                            timeout_secs,
                            cap,
                        };
                        let res: Result<Value, String> = match super::cli::run_local(
                            core.clone(),
                            ctcommon::proto::RpcOp::Exec {
                                id: sb_id.to_string(),
                                req,
                            },
                        )
                        .await
                        {
                            Ok(ctcommon::proto::RpcOk::Exec { out }) => Ok(json!({
                                "exit_code": out.exit_code,
                                "stdout": String::from_utf8_lossy(&out.stdout),
                                "stderr": String::from_utf8_lossy(&out.stderr),
                                "truncated": out.truncated,
                                "timed_out": out.timed_out,
                            })),
                            Ok(_) => Err("node error".into()),
                            Err(super::cli::LocalErr::NotReady(m)) => Err(m.to_string()),
                            Err(super::cli::LocalErr::Rt(e)) => Err(e.to_string()),
                        };
                        if let Ok(ref v) = res {
                            record_audit(
                                "sandbox_exec",
                                &actor,
                                json!({ "id": sb_id, "exit_code": v.get("exit_code") }),
                            );
                        }
                        res
                    }
                    (Ok(_), Ok(_)) => Err("timeout_secs must be 1..=300".into()),
                    (Err(e), _) | (_, Err(e)) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        "sandbox_delete" => match req_str(&params, "id") {
            Ok(sb_id) => {
                let res = if is_ctnode_app_scope(sb_id) {
                    ctnode_app_scope_stop(sb_id)
                        .await
                        .map(|_| json!({ "deleted": sb_id }))
                } else {
                    let purge_work = params
                        .get("purge_work")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    match super::cli::run_local(
                        core.clone(),
                        ctcommon::proto::RpcOp::Remove {
                            id: sb_id.to_string(),
                            purge_work,
                        },
                    )
                    .await
                    {
                        Ok(_) => Ok(json!({ "deleted": sb_id })),
                        Err(super::cli::LocalErr::NotReady(m)) => Err(m.to_string()),
                        Err(super::cli::LocalErr::Rt(e)) => Err(e.to_string()),
                    }
                };
                if res.is_ok() {
                    record_audit("sandbox_delete", &actor, json!({ "id": sb_id }));
                }
                res
            }
            Err(e) => Err(e),
        },
        "sandbox_logs" => match req_str(&params, "id") {
            Ok(sb_id) => {
                let tail = params
                    .get("tail")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.min(MAX_APP_LOG_TAIL as u64) as u32)
                    .unwrap_or(100);
                if is_ctnode_app_scope(sb_id) {
                    ctnode_app_scope_logs(sb_id, tail)
                        .await
                        .map(|text| json!({ "id": sb_id, "logs": text }))
                } else {
                    let rt = core.active_runtime();
                    rt.logs(sb_id, tail)
                        .await
                        .map(|bytes| {
                            let text = String::from_utf8_lossy(&bytes).into_owned();
                            json!({ "id": sb_id, "logs": text })
                        })
                        .map_err(|e| e.to_string())
                }
            }
            Err(e) => Err(e),
        },
        "ext_list" => {
            let list = core.ext_mgr.list().await;
            Ok(serde_json::to_value(list).unwrap_or(json!([])))
        }
        "ext_get" => match req_str(&params, "id") {
            Ok(ext_id) => core
                .ext_mgr
                .get(ext_id)
                .await
                .map(|info| serde_json::to_value(info).unwrap_or(json!({}))),
            Err(e) => Err(e),
        },
        "ext_set_enabled" => match (
            req_str(&params, "id"),
            params.get("enabled").and_then(|v| v.as_bool()),
        ) {
            (Ok(ext_id), Some(enabled)) => {
                let res = core
                    .ext_mgr
                    .set_enabled(ext_id, enabled)
                    .await
                    .map(|info| serde_json::to_value(info).unwrap_or(json!({})));
                if res.is_ok() {
                    record_audit(
                        "ext_set_enabled",
                        &actor,
                        json!({ "id": ext_id, "enabled": enabled }),
                    );
                }
                res
            }
            (Err(e), _) => Err(e),
            (_, None) => Err("missing or invalid parameter: enabled".into()),
        },
        "ext_set_permissions" => match (
            req_str(&params, "id"),
            params.get("permissions").and_then(|v| v.as_array()),
        ) {
            (Ok(ext_id), Some(arr)) => {
                let perms: Result<Vec<String>, String> = arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.to_string())
                            .ok_or_else(|| "permissions must be strings".into())
                    })
                    .collect();
                match perms {
                    Ok(p) => {
                        let count = p.len();
                        let res = core
                            .ext_mgr
                            .set_permissions(ext_id, p)
                            .await
                            .map(|info| serde_json::to_value(info).unwrap_or(json!({})));
                        if res.is_ok() {
                            record_audit(
                                "ext_set_permissions",
                                &actor,
                                json!({ "id": ext_id, "count": count }),
                            );
                        }
                        res
                    }
                    Err(e) => Err(e),
                }
            }
            (Err(e), _) => Err(e),
            (_, None) => Err("missing or invalid parameter: permissions".into()),
        },
        "ext_set_config" => match (
            req_str(&params, "id"),
            params.get("config").and_then(|v| v.as_object()),
        ) {
            (Ok(ext_id), Some(obj)) => {
                let map: Map<String, Value> = obj.clone();
                let keys: Vec<String> = map.keys().cloned().collect();
                let res = core
                    .ext_mgr
                    .set_config(ext_id, map)
                    .await
                    .map(|info| serde_json::to_value(info).unwrap_or(json!({})));
                if res.is_ok() {
                    record_audit(
                        "ext_set_config",
                        &actor,
                        json!({ "id": ext_id, "keys": keys }),
                    );
                }
                res
            }
            (Err(e), _) => Err(e),
            (_, None) => Err("missing or invalid parameter: config".into()),
        },
        "ext_restart" => match req_str(&params, "id") {
            Ok(ext_id) => {
                let res = core
                    .ext_mgr
                    .restart(ext_id)
                    .await
                    .map(|info| serde_json::to_value(info).unwrap_or(json!({})));
                if res.is_ok() {
                    record_audit("ext_restart", &actor, json!({ "id": ext_id }));
                }
                res
            }
            Err(e) => Err(e),
        },
        "ext_logs" => match req_str(&params, "id") {
            Ok(ext_id) => {
                let tail = params
                    .get("tail")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(100);
                core.ext_mgr
                    .logs(ext_id, tail)
                    .map(|lines| json!({ "id": ext_id, "lines": lines }))
            }
            Err(e) => Err(e),
        },
        other => Err(format!("unknown op: {other}")),
    };
    match res {
        Ok(data) => AdminResp::ok(id, data),
        Err(e) => {
            if op_name != "events_tail" {
                record_audit("admin_op_error", &actor, json!({ "op": op_name, "error": e }));
            }
            AdminResp::err(id, e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "runtime-podman")]
    use crate::agent::AgentCfg;
    #[cfg(feature = "runtime-podman")]
    use crate::core::{Boot, NetState};
    #[cfg(feature = "runtime-podman")]
    use crate::local::LocalPodman;
    #[cfg(feature = "runtime-podman")]
    use crate::monitor::LimitStore;
    #[cfg(feature = "runtime-podman")]
    use ctcommon::app_runner::AppLimits;
    #[cfg(feature = "runtime-podman")]
    use std::collections::BTreeMap;

    #[cfg(feature = "runtime-podman")]
    struct NoopBoot;
    #[cfg(feature = "runtime-podman")]
    #[async_trait::async_trait]
    impl Boot for NoopBoot {
        async fn net(&self) -> Result<NetState> {
            Ok(NetState { pk: None })
        }
        async fn gvisor(&self) {}
        fn monitor(&self) {}
        fn xfer(&self) {}
        async fn has_running(&self) -> Result<bool> {
            Ok(false)
        }
    }

    #[cfg(feature = "runtime-podman")]
    async fn rpc(stream: &mut UnixStream, req: Value) -> Value {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stream.write_all(line.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        serde_json::from_str(resp.trim()).unwrap()
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn admin_uds_ndjson_roundtrip() {
        let td = tempfile::tempdir().unwrap();
        let cfg = AgentCfg { sock: td.path().join("podman.sock"), monitor: crate::monitor::MonitorCfg::default(), ..AgentCfg::test(td.path()) };
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(td.path().join("limits.json")));
        let mut core = Arc::try_unwrap(NodeCore::assemble(
            cfg,
            lp,
            limits,
            Arc::new(NoopBoot),
        ))
        .ok()
        .unwrap();
        core.ext_mgr = Arc::new(crate::ext_mgr::test_manager(
            td.path(),
            vec![crate::ext_host::LoadedExtension {
                name: "ui".into(),
                features: vec!["ext:ui".into()],
                ro_mounts: vec![],
                env: BTreeMap::new(),
                binary_path: None,
                sig_path: None,
                pubkey: None,
                limits: AppLimits::default(),
                startup_timeout_ms: 2000,
                runtime: None,
                gpu: None,
                permissions: vec!["admin".into(), "sandbox:read".into()],
                settings: vec![],
            }],
        ));
        let core = Arc::new(core);
        let sock = td.path().join("admin").join("ctnode-admin.sock");
        let stop = CancellationToken::new();
        let daemon = unsafe { libc::geteuid() };
        let srv = tokio::spawn({
            let (sock, core, stop) = (sock.clone(), core.clone(), stop.clone());
            async move { serve(&sock, daemon, core, stop, IDLE).await }
        });

        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let meta = std::fs::metadata(&sock).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let mut s = UnixStream::connect(&sock).await.unwrap();

        let r = rpc(&mut s, json!({"id":"1","op":"node_info","params":{}})).await;
        assert_eq!(r["id"], "1");
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["extensions_count"], 1);

        let r = rpc(&mut s, json!({"id":"2","op":"doctor"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["ok"], true);

        let r = rpc(
            &mut s,
            json!({"id":"3a","op":"egress_set","params":{"allowlist":["*.evil.com"]}}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("invalid hostname"));

        let r = rpc(
            &mut s,
            json!({"id":"3","op":"egress_set","params":{"allowlist":["example.com"]}}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("SandboxTable"));
        assert!(!egress_file(td.path()).exists());
        let r = rpc(&mut s, json!({"id":"4","op":"egress_get"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["allowlist"], json!([]));
        assert_eq!(r["data"]["live"], false);

        let r = rpc(&mut s, json!({"id":"5","op":"ext_list"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"][0]["id"], "ui");

        let r = rpc(
            &mut s,
            json!({"id":"6","op":"ext_set_permissions","params":{"id":"ui","permissions":["admin"]}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["granted_permissions"], json!(["admin"]));

        let r = rpc(
            &mut s,
            json!({"id":"7","op":"ext_set_enabled","params":{"id":"ui","enabled":true}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["enabled"], true);

        let r = rpc(
            &mut s,
            json!({"id":"8","op":"ext_logs","params":{"id":"ui","tail":10}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert!(!r["data"]["lines"].as_array().unwrap().is_empty());

        let r = rpc(&mut s, json!({"id":"9","op":"unknown_op"})).await;
        assert_eq!(r["ok"], false);

        // New read-only observability ops
        let r = rpc(&mut s, json!({"id":"10","op":"pkgcache_stats"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["enabled"], false);
        assert_eq!(r["data"]["hits"], 0);

        // sandbox_stats without name propagates rt.list() error when podman.sock is absent
        let r = rpc(&mut s, json!({"id":"11","op":"sandbox_stats"})).await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].is_string());

        let r = rpc(
            &mut s,
            json!({"id":"12","op":"sandbox_stats","params":{"name":"nonexistent"}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["name"], "nonexistent");
        assert_eq!(r["data"]["ok"], false);

        let r = rpc(&mut s, json!({"id":"13","op":"egress_stats"})).await;
        assert_eq!(r["ok"], true);
        assert!(r["data"]["allowed"].is_u64());
        assert!(r["data"]["blocked"].is_u64());
        assert!(r["data"]["recent_blocked"].is_array());

        let r = rpc(
            &mut s,
            json!({"id":"14","op":"audit_recent","params":{"limit":10}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert!(!r["data"]["events"].as_array().unwrap().is_empty());

        // Lock-free telemetry_snapshot reflects latest published snapshot
        core.telemetry.publish(crate::telemetry::TelemetrySnapshot {
            updated_at_secs: 123456,
            egress: json!({ "allowed": 42, "blocked": 1 }),
            pkgcache: Some(json!({ "enabled": true, "hits": 9 })),
            audit_count: 3,
        });
        let r = rpc(&mut s, json!({"id":"14a","op":"telemetry_snapshot"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["updated_at_secs"], 123456);
        assert_eq!(r["data"]["egress"]["allowed"], 42);
        assert_eq!(r["data"]["pkgcache"]["hits"], 9);
        assert_eq!(r["data"]["audit_count"], 3);

        // Invalid ext_id rejected before dispatch
        let r = rpc(&mut s, json!({"id":"14b","op":"node_info","ext_id":""})).await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("invalid ext_id"));

        // Extension permission enforcement via ext_id:
        // "ui" currently has ["admin"] granted, NOT "sandbox:read"
        let r = rpc(
            &mut s,
            json!({"id":"15","op":"sandbox_stats","params":{"name":"nonexistent"},"ext_id":"ui"}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("permission denied"));

        // "ui" has "admin" -> node_info allowed
        let r = rpc(&mut s, json!({"id":"16","op":"node_info","ext_id":"ui"})).await;
        assert_eq!(r["ok"], true);

        // Grant "sandbox:read" to "ui" -> sandbox_stats with name now allowed
        let r = rpc(
            &mut s,
            json!({"id":"17","op":"ext_set_permissions","params":{"id":"ui","permissions":["admin","sandbox:read"]}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        let r = rpc(
            &mut s,
            json!({"id":"18","op":"sandbox_stats","params":{"name":"nonexistent"},"ext_id":"ui"}),
        )
        .await;
        assert_eq!(r["ok"], true);

        drop(s);
        stop.cancel();
        srv.await.unwrap().unwrap();
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn ext_channel_binds_ext_id_and_enforces_permissions() {
        let td = tempfile::tempdir().unwrap();
        let cfg = AgentCfg { sock: td.path().join("podman.sock"), monitor: crate::monitor::MonitorCfg::default(), ..AgentCfg::test(td.path()) };
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(td.path().join("limits.json")));
        let mut core = Arc::try_unwrap(NodeCore::assemble(
            cfg,
            lp,
            limits,
            Arc::new(NoopBoot),
        ))
        .ok()
        .unwrap();
        let mk_ext = |name: &str, perms: Vec<&str>| crate::ext_host::LoadedExtension {
            name: name.into(),
            features: vec![format!("ext:{name}")],
            ro_mounts: vec![],
            env: BTreeMap::new(),
            binary_path: None,
            sig_path: None,
            pubkey: None,
            limits: AppLimits::default(),
            startup_timeout_ms: 2000,
            runtime: None,
            gpu: None,
            permissions: perms.into_iter().map(String::from).collect(),
            settings: vec![],
        };
        core.ext_mgr = Arc::new(crate::ext_mgr::test_manager(
            td.path(),
            vec![
                mk_ext("ext-a", vec!["sandbox:read", "egress:read"]),
                mk_ext("ext-b", vec!["admin", "sandbox:read", "egress:read"]),
            ],
        ));
        let core = Arc::new(core);

        // Give ext-b full permissions + enabled=true to prove ext-a cannot spoof ext-b.
        core.ext_mgr
            .set_permissions(
                "ext-b",
                vec!["admin".into(), "sandbox:read".into(), "egress:read".into()],
            )
            .await
            .unwrap();
        core.ext_mgr.set_enabled("ext-b", true).await.unwrap();

        let (host_stream, mut client_stream) = UnixStream::pair().unwrap();
        let ext_stop = CancellationToken::new();
        let srv = tokio::spawn(serve_ext_channel(
            host_stream,
            "ext-a".to_string(),
            core.clone(),
            IDLE,
            ext_stop,
        ));

        // 1. Spoofing ext-b on ext-a's channel -> denied as ext-a (fail-closed)
        let r = rpc(
            &mut client_stream,
            json!({"id":"1","op":"node_info","ext_id":"ext-b"}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("ext-a"));

        // 2. Omitting ext_id on ext-a's channel -> cannot bypass to "local"
        let r = rpc(&mut client_stream, json!({"id":"2","op":"node_info"})).await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("ext-a"));

        // 3. Grant sandbox:read to ext-a while enabled=false -> still denied fail-closed
        core.ext_mgr
            .set_permissions("ext-a", vec!["sandbox:read".into()])
            .await
            .unwrap();
        let r = rpc(
            &mut client_stream,
            json!({"id":"3","op":"sandbox_stats","params":{"name":"nonexistent"},"ext_id":"ext-b"}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("disabled"));

        // 4. Enable ext-a -> granted sandbox:read now succeeds (even with omitted or spoofed ext_id)
        core.ext_mgr.set_enabled("ext-a", true).await.unwrap();
        let r = rpc(
            &mut client_stream,
            json!({"id":"4","op":"sandbox_stats","params":{"name":"nonexistent"}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["name"], "nonexistent");

        let r = rpc(
            &mut client_stream,
            json!({"id":"5","op":"sandbox_stats","params":{"name":"nonexistent"},"ext_id":"ext-b"}),
        )
        .await;
        assert_eq!(r["ok"], true);

        // 5. Ungranted egress:read on ext-a -> denied even when spoofing ext-b (which has egress:read)
        let r = rpc(
            &mut client_stream,
            json!({"id":"6","op":"egress_get","ext_id":"ext-b"}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("ext-a"));

        // 6. Disabling ext-a immediately revokes access fail-closed
        core.ext_mgr.set_enabled("ext-a", false).await.unwrap();
        let r = rpc(
            &mut client_stream,
            json!({"id":"7","op":"sandbox_stats","params":{"name":"nonexistent"}}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("disabled"));

        // 7. telemetry_snapshot requires "admin" permission on ext channel
        let r = rpc(
            &mut client_stream,
            json!({"id":"8","op":"telemetry_snapshot","ext_id":"ext-b"}),
        )
        .await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("ext-a"));

        drop(client_stream);
        srv.await.unwrap();
    }

    #[test]
    fn parse_ctnode_app_scope_line_extracts_app_name() {
        let item = parse_ctnode_app_scope_line(
            "ctnode-app-my-app-12345.scope loaded active running /usr/bin/foo",
        )
        .unwrap();
        assert_eq!(item["id"], "ctnode-app-my-app-12345.scope");
        assert_eq!(item["name"], "my-app");
        assert_eq!(item["status"], "active/running");
        assert_eq!(item["state"], "running");
        assert_eq!(item["source"], "ctnode-app");

        assert!(parse_ctnode_app_scope_line("other-unit.scope loaded active running").is_none());
        assert!(parse_ctnode_app_scope_line("").is_none());
    }

    #[cfg(feature = "runtime-podman")]
    fn events_core(td: &Path) -> NodeCore {
        let cfg = AgentCfg { sock: td.join("podman.sock"), monitor: crate::monitor::MonitorCfg::default(), ..AgentCfg::test(td) };
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(td.join("limits.json")));
        let mut core = Arc::try_unwrap(NodeCore::assemble(
            cfg,
            lp,
            limits,
            Arc::new(NoopBoot),
        ))
        .ok()
        .unwrap();
        let ext = |name: &str, perm: &str| crate::ext_host::LoadedExtension {
            name: name.into(),
            features: vec![],
            ro_mounts: vec![],
            env: BTreeMap::new(),
            binary_path: None,
            sig_path: None,
            pubkey: None,
            limits: AppLimits::default(),
            startup_timeout_ms: 2000,
            runtime: None,
            gpu: None,
            permissions: vec![perm.into()],
            settings: vec![],
        };
        core.ext_mgr = Arc::new(crate::ext_mgr::test_manager(
            td,
            vec![ext("ev-admin", "admin"), ext("ev-reader", "sandbox:read")],
        ));
        core
    }

    #[cfg(feature = "runtime-podman")]
    async fn tail_as(core: &Arc<NodeCore>, ext: &str, params: Value) -> AdminResp {
        let req = AdminReq {
            id: "1".into(),
            op: "events_tail".into(),
            params,
            ext_id: None,
        };
        handle(core, req, Some(ext)).await
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn events_tail_needs_admin_and_reads_after_cursor() {
        use crate::events::{EventKind, UsageEvent};
        let td = tempfile::tempdir().unwrap();
        let core = Arc::new(events_core(td.path()));
        for (id, perm) in [("ev-admin", "admin"), ("ev-reader", "sandbox:read")] {
            let granted = vec![perm.to_string()];
            core.ext_mgr.set_permissions(id, granted).await.unwrap();
            core.ext_mgr.set_enabled(id, true).await.unwrap();
        }
        std::fs::create_dir(td.path().join("events")).unwrap();
        let log: String = (1..=600)
            .map(|seq| {
                let kind = if seq == 600 {
                    EventKind::SbCreate
                } else {
                    EventKind::Exec
                };
                let mut ev = UsageEvent::new(kind);
                ev.seq = seq;
                serde_json::to_string(&ev).unwrap() + "\n"
            })
            .collect();
        std::fs::write(td.path().join("events").join("events.jsonl"), log).unwrap();
        let audited = |actor: &str| -> Vec<AuditEvent> {
            let mut all = recent_audit(0);
            all.retain(|e| e.actor == actor);
            all
        };

        let r = tail_as(&core, "ev-reader", json!({})).await;
        assert!(!r.ok);
        assert!(audited("ext:ev-reader")
            .iter()
            .any(|e| e.action == "permission_denied" && e.detail["op"] == "events_tail"));

        let r = tail_as(&core, "ev-admin", json!({"after_seq": 2, "limit": 10000})).await;
        assert!(r.ok, "{:?}", r.error);
        let d = r.data.unwrap();
        let events = d["events"].as_array().unwrap();
        assert_eq!(events.len(), 500);
        assert_eq!(events[0]["seq"], 3);
        assert_eq!(d["next_seq"], 502);
        assert_eq!(d["truncated"], true);

        let r = tail_as(&core, "ev-admin", json!({"kinds": ["sb_create"]})).await;
        let d = r.data.unwrap();
        assert_eq!(d["events"].as_array().unwrap().len(), 1);
        assert_eq!(d["events"][0]["kind"], "sb_create");

        for bad in [json!(["bogus"]), json!("exec")] {
            let r = tail_as(&core, "ev-admin", json!({ "kinds": bad })).await;
            assert!(!r.ok);
            assert!(r.error.unwrap().contains("kinds"));
        }
        // reading the log is not itself audited
        assert!(audited("ext:ev-admin").is_empty());
    }

    #[test]
    fn audit_is_teed_to_event_log() {
        use crate::events::{set_global, EventKind, VecSink};
        let _guard = crate::events::test_global_lock();
        let sink = Arc::new(VecSink::default());
        set_global(sink.clone());
        record_audit("t5_tee", "t5-tee-actor", json!({ "k": "x".repeat(600) }));
        // other tests emit into the same process-wide sink: pick ours by actor and action
        let got = sink.0.lock().unwrap();
        let ev = got
            .iter()
            .find(|e| e.actor.as_deref() == Some("t5-tee-actor") && e.data["action"] == "t5_tee")
            .expect("audit event reaches the sink");
        assert_eq!(ev.kind, EventKind::Audit);
        assert!(ev.data["detail"].as_str().unwrap().len() <= 260);
        // the ring keeps its own copy
        assert!(recent_audit(0).iter().any(|e| e.action == "t5_tee"));
    }

    #[test]
    fn sandbox_write_ops_require_sandbox_write_scope() {
        for op in [
            "sandbox_create",
            "sandbox_start",
            "sandbox_stop",
            "sandbox_exec",
            "sandbox_delete",
        ] {
            assert_eq!(
                required_permission_for_op(op),
                Some("sandbox:write"),
                "op {op} must require sandbox:write"
            );
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn sandbox_create_checks_scope_and_routes_through_run_local_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let core = Arc::new(events_core(tmp.path()));
        // Extension without sandbox:write is rejected fail-closed
        let req_denied = AdminReq {
            id: "1".into(),
            op: "sandbox_create".into(),
            params: json!({}),
            ext_id: Some("ev-reader".into()),
        };
        let resp = handle(&core, req_denied, Some("ev-reader")).await;
        assert!(!resp.ok);

        // Local call with invalid key (rejected by run_local localize/policy before runtime)
        let bad_spec = json!({
            "key": "INVALID KEY WITH SPACES",
            "image": "alpine",
            "cpus": 0.5,
            "cpu_weight": 50,
            "memory_bytes": 536870912u64,
            "swap_bytes": 0u64,
            "pids": 512,
            "nofile": 4096,
            "disk_bytes": 2147483648u64,
            "egress": "proxy_allowlist",
            "labels": {}
        });
        let resp = handle(
            &core,
            AdminReq {
                id: "2".into(),
                op: "sandbox_create".into(),
                params: json!({ "spec": bad_spec }),
                ext_id: None,
            },
            None,
        )
        .await;
        assert!(!resp.ok);
    }

    #[test]
    fn is_ctnode_app_scope_rejects_globs_and_options() {
        assert!(is_ctnode_app_scope("ctnode-app-my_app-123.scope"));
        for bad in [
            "ctnode-app-*.scope",
            "ctnode-app-foo?.scope",
            "ctnode-app-.scope",
            "ctnode-app-FOO.scope",
            "ctnode-app-a/b.scope",
            "ctnode-app-a;b.scope",
            "--unit=foo",
            "ctnode-app-foo.service",
        ] {
            assert!(!is_ctnode_app_scope(bad), "should reject {bad:?}");
        }
        let long = format!("ctnode-app-{}.scope", "a".repeat(129));
        assert!(!is_ctnode_app_scope(&long));
    }

    #[test]
    fn write_egress_allowlist_creates_0600_and_validates() {
        let td = tempfile::tempdir().unwrap();
        assert!(write_egress_allowlist(td.path(), &["*.bad.com".into()]).is_err());
        assert!(!egress_file(td.path()).exists());
        write_egress_allowlist(td.path(), &["example.com".into()]).unwrap();
        let meta = std::fs::metadata(egress_file(td.path())).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            read_egress_allowlist(td.path()).unwrap(),
            vec!["example.com".to_string()]
        );
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn sandbox_list_propagates_runtime_error() {
        let td = tempfile::tempdir().unwrap();
        let core = Arc::new(events_core(td.path()));
        let r = handle(
            &core,
            AdminReq {
                id: "list-err".into(),
                op: "sandbox_list".into(),
                params: json!({}),
                ext_id: None,
            },
            None,
        )
        .await;
        assert!(!r.ok, "sandbox_list must return runtime error instead of []");
        assert!(r.error.is_some());
        assert!(recent_audit(0)
            .iter()
            .any(|e| e.action == "admin_op_error" && e.detail["op"] == "sandbox_list"));
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn serve_ext_channel_respects_idle_and_stop() {
        let td = tempfile::tempdir().unwrap();
        let core = Arc::new(events_core(td.path()));
        let (h1, _c1) = UnixStream::pair().unwrap();
        let s1 = CancellationToken::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            serve_ext_channel(h1, "ext-a".into(), core.clone(), std::time::Duration::from_millis(30), s1),
        )
        .await
        .expect("idle timeout should end serve_ext_channel");

        let (h2, _c2) = UnixStream::pair().unwrap();
        let s2 = CancellationToken::new();
        let s2_cancel = s2.clone();
        let t = tokio::spawn(serve_ext_channel(
            h2,
            "ext-a".into(),
            core,
            std::time::Duration::from_secs(60),
            s2,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        s2_cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), t)
            .await
            .expect("CancellationToken should end serve_ext_channel")
            .unwrap();
    }

    #[test]
    fn audit_err_limiter_caps_per_second_and_resets() {
        let t0 = std::time::Instant::now();
        let mut lim = AuditErrLimiter::new(t0);
        let allowed = (0..(AUDIT_ERR_MAX_PER_SEC + 50))
            .filter(|_| lim.allow_at(t0))
            .count();
        assert_eq!(allowed, AUDIT_ERR_MAX_PER_SEC as usize);
        assert!(!lim.allow_at(t0 + std::time::Duration::from_millis(500)));
        assert!(lim.allow_at(t0 + AUDIT_ERR_WINDOW));
        for a in [
            "admin_peer_rejected",
            "admin_invalid_json",
            "permission_denied",
            "admin_op_error",
        ] {
            assert!(is_rate_limited_audit_action(a), "expected limited: {a}");
        }
        for a in ["sandbox_create", "ext_set_permissions"] {
            assert!(!is_rate_limited_audit_action(a), "expected unlimited: {a}");
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn serve_ext_channel_stops_when_write_resp_blocks() {
        let td = tempfile::tempdir().unwrap();
        let core = Arc::new(events_core(td.path()));
        let (h, mut c) = UnixStream::pair().unwrap();
        let stop = CancellationToken::new();
        let stop_cancel = stop.clone();
        let t = tokio::spawn(serve_ext_channel(
            h,
            "ext-a".into(),
            core,
            std::time::Duration::from_secs(60),
            stop,
        ));
        // Flood invalid JSON requests without reading responses until the peer UDS send buffer fills.
        let req = format!("{{\"bad\":\"{}\"}}\n", "x".repeat(4096));
        let mut batch = Vec::with_capacity(req.len() * 256);
        for _ in 0..256 {
            batch.extend_from_slice(req.as_bytes());
        }
        // Send in a background task because client writes may block once the kernel buffer fills.
        let writer = tokio::spawn(async move {
            let _ = c.write_all(&batch).await;
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        stop_cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), t)
            .await
            .expect("stop.cancelled() must unblock serve_ext_channel even when write_resp blocks")
            .unwrap();
        writer.abort();
    }
}
