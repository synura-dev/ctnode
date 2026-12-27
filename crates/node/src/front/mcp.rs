//! `mcp` frontend: local MCP streamable-HTTP server (owner = local). Every request passes `gate`: Host check ->
//! IP lockout -> bearer -> rate limit (60/min tools/call, 600/min other). Tools (`sandbox_*`) build an `RpcOp`, then run the same path as the cli frontend:
//! `ensure_for` -> `dispatch` on the local runtime -> `NodeHooks::after` (limits bookkeeping). Keys get the `l-`
//! prefix (cli `localize`). create/exec/delete hold one `heavy()` permit; none left = immediate "busy".
//! Errors never carry host paths: only fixed codes/messages reach the client, details go to the log.
use super::cli::{run_local, valid_ext_id, Backend, LocalErr, Tagged};
use super::Frontend;
use crate::core::NodeCore;
use crate::events::{clean_text, EventKind, UsageEvent, MAX_DATA_BYTES, MAX_NOTE_CHARS};
use crate::mcp_token::TokenStore;
use crate::standalone::{local_key, valid_image, MAX_CPUS, MAX_DISK, MAX_MEM, MIN_DISK, MIN_MEM};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use ctcommon::proto::{RpcOk, RpcOp};
use ctcommon::{EgressPolicy, ExecReq, PortMap, RtError, SandboxSpec};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{schemars, tool, tool_handler, tool_router, ErrorData, ServerHandler};
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const MAX_BODY: usize = 2 << 20;
const RATE_PER_MIN: f64 = 60.0;
const RATE_BURST: f64 = 20.0;
// Every other request (initialize, SSE GET, DELETE, notifications...): cheap but not free, so a wider per-token DoS cap.
// A client opening a fresh session per call spends ~3-4 of these, so 600/min leaves ~10x headroom over the call rate.
const REQ_PER_MIN: f64 = 600.0;
const REQ_BURST: f64 = 100.0;
const HEAVY_MAX: usize = 4;
const FAIL_MAX: usize = 20;
const FAIL_WINDOW: Duration = Duration::from_secs(600);
const LOCK_FOR: Duration = Duration::from_secs(600);
/// Cap on tracked IPs so spoofed sources cannot grow memory without bound.
const MAX_TRACKED_IPS: usize = 4096;
/// Cap and idle TTL on token-bucket entries so churned token ids do not grow memory without bound.
const MAX_BUCKETS: usize = 4096;
const BUCKET_TTL: Duration = Duration::from_secs(600);
const AUDIT_MAX_PER_SEC: u32 = 20;
const AUDIT_WINDOW: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub struct McpCfg {
    pub bind: SocketAddr,
}

pub struct McpFront {
    pub cfg: McpCfg,
}

#[derive(Default)]
struct Fail {
    times: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

impl Fail {
    fn last(&self) -> Option<Instant> {
        self.locked_until.max(self.times.back().copied())
    }
}

/// Shared limits. `heavy()` is the node-wide semaphore (4 permits) heavy tools must take.
pub struct Guard {
    heavy: Arc<Semaphore>,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
    fails: Mutex<HashMap<IpAddr, Fail>>,
}

#[allow(dead_code)]
impl Guard {
    pub fn new() -> Self {
        Self {
            heavy: Arc::new(Semaphore::new(HEAVY_MAX)),
            buckets: Mutex::new(HashMap::new()),
            fails: Mutex::new(HashMap::new()),
        }
    }

    pub fn heavy(&self) -> Arc<Semaphore> {
        self.heavy.clone()
    }

    fn is_locked(&self, ip: IpAddr) -> bool {
        self.is_locked_at(ip, Instant::now())
    }

    fn is_locked_at(&self, ip: IpAddr, now: Instant) -> bool {
        let ip = lock_key(ip);
        let Ok(m) = self.fails.lock() else {
            return true;
        };
        m.get(&ip)
            .and_then(|f| f.locked_until)
            .is_some_and(|u| u > now)
    }

    /// Called for a request that did NOT present a valid token. Returns true when the source is locked
    /// (the request must get 429). `count`: the request carried a wrong token, so it adds to the counter
    /// (a missing Authorization header does not). Check and update happen under one mutex.
    fn reject(&self, ip: IpAddr, count: bool) -> bool {
        self.reject_at(ip, count, Instant::now())
    }

    fn reject_at(&self, ip: IpAddr, count: bool, now: Instant) -> bool {
        let ip = lock_key(ip);
        let Ok(mut m) = self.fails.lock() else {
            return true;
        };
        if m.get(&ip)
            .and_then(|f| f.locked_until)
            .is_some_and(|u| u > now)
        {
            return true;
        }
        if !count {
            return false;
        }
        if !m.contains_key(&ip) && m.len() >= MAX_TRACKED_IPS {
            m.retain(|_, f| {
                f.last()
                    .is_some_and(|t| now.duration_since(t) < FAIL_WINDOW)
                    || f.locked_until.is_some_and(|u| u > now)
            });
            if m.len() >= MAX_TRACKED_IPS {
                // still full of live entries: evict the least recently active one
                if let Some(old) = m.iter().min_by_key(|(_, f)| f.last()).map(|(k, _)| *k) {
                    m.remove(&old);
                }
            }
        }
        let f = m.entry(ip).or_default();
        while f
            .times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= FAIL_WINDOW)
        {
            f.times.pop_front();
        }
        f.times.push_back(now);
        if f.times.len() >= FAIL_MAX {
            f.locked_until = Some(now + LOCK_FOR);
            f.times.clear();
        }
        false
    }

    /// Token bucket per (kind, token id); takes `n` at once or nothing. Prunes stale entries when at capacity.
    fn take(&self, key: String, n: f64, per_min: f64, burst: f64) -> bool {
        self.take_at(key, n, per_min, burst, Instant::now())
    }

    fn take_at(&self, key: String, n: f64, per_min: f64, burst: f64, now: Instant) -> bool {
        let Ok(mut m) = self.buckets.lock() else {
            return false;
        };
        if !m.contains_key(&key) && m.len() >= MAX_BUCKETS {
            m.retain(|_, (_, t)| now.duration_since(*t) < BUCKET_TTL);
            if m.len() >= MAX_BUCKETS {
                if let Some(old) = m.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| k.clone()) {
                    m.remove(&old);
                }
            }
        }
        let e = m.entry(key).or_insert((burst, now));
        let refill = now.duration_since(e.1).as_secs_f64() * per_min / 60.0;
        e.0 = (e.0 + refill).min(burst);
        e.1 = now;
        if e.0 >= n {
            e.0 -= n;
            true
        } else {
            false
        }
    }
}

struct AuditWindow {
    window_start: Instant,
    count: u32,
}

impl AuditWindow {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            count: 0,
        }
    }

    fn allow_at(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= AUDIT_WINDOW {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= AUDIT_MAX_PER_SEC {
            return false;
        }
        self.count += 1;
        true
    }
}

struct Gate {
    guard: Arc<Guard>,
    store: Arc<TokenStore>,
    events: Arc<dyn crate::events::EventSink>,
    audit_limiter: Mutex<AuditWindow>,
}

impl Gate {
    fn host_ok(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        let name = if let Some(r) = h.strip_prefix('[') {
            r.split(']').next().unwrap_or("").to_string()
        } else {
            h.split(':').next().unwrap_or("").to_string()
        };
        // bind is always loopback, so only loopback names/IPs are legitimate Host values (any port)
        name == "localhost" || name.parse::<IpAddr>().is_ok_and(|i| i.is_loopback())
    }

    fn origin_ok(&self, origin: &str) -> bool {
        if origin.is_empty() {
            return true;
        }
        let lower = origin.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("http://") else {
            return false;
        };
        if rest.is_empty() || rest.contains(['@', '/', '?', '#']) {
            return false;
        }
        let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
            let Some((v6, tail)) = after_open.split_once(']') else {
                return false;
            };
            if !v6.parse::<std::net::Ipv6Addr>().is_ok_and(|i| i.is_loopback()) {
                return false;
            }
            match tail {
                "" => return true,
                t => match t.strip_prefix(':') {
                    Some(p) => (v6, Some(p)),
                    None => return false,
                },
            }
        } else {
            match rest.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (rest, None),
            }
        };
        let host_ok = host == "localhost"
            || host.parse::<std::net::Ipv4Addr>().is_ok_and(|i| i.is_loopback())
            || host.parse::<std::net::Ipv6Addr>().is_ok_and(|i| i.is_loopback());
        let port_ok = port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok());
        host_ok && port_ok
    }

    fn audit(&self, actor: &str, data: serde_json::Value) {
        self.audit_at(actor, data, Instant::now());
    }

    fn audit_at(&self, actor: &str, data: serde_json::Value, now: Instant) {
        let allowed = self
            .audit_limiter
            .lock()
            .map(|mut l| l.allow_at(now))
            .unwrap_or(false);
        if !allowed {
            return;
        }
        self.events.emit(
            UsageEvent::new(EventKind::Audit)
                .actor(actor)
                .ok(false)
                .data(data),
        );
    }
}

fn deny(code: StatusCode) -> Response {
    let mut r = code.into_response();
    if code == StatusCode::UNAUTHORIZED {
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    if code == StatusCode::TOO_MANY_REQUESTS {
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    r
}

/// IPv6 sources are tracked per /64 (one host owns a whole /64); IPv4-mapped become IPv4.
fn lock_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v) & (!0u128 << 64))),
        v4 => v4,
    }
}

/// `Bearer <token>` with any run of spaces/tabs; anything else is None.
fn bearer(req: &Request) -> Option<String> {
    let v = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let mut it = v.split_whitespace();
    let (scheme, tok) = (it.next()?, it.next()?);
    (scheme.eq_ignore_ascii_case("bearer") && it.next().is_none()).then(|| tok.to_string())
}

async fn gate(
    State(g): State<Arc<Gate>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let ip = peer.ip().to_canonical();
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| g.host_ok(h));
    if !host_ok {
        tracing::warn!("mcp: rejected host from {ip}");
        g.audit(
            "mcp",
            serde_json::json!({ "action": "mcp_rejected_host", "ip": ip.to_string() }),
        );
        return deny(StatusCode::FORBIDDEN);
    }
    let origin_ok = match req.headers().get(header::ORIGIN) {
        None => true,
        Some(v) => v.to_str().ok().is_some_and(|o| g.origin_ok(o)),
    };
    if !origin_ok {
        tracing::warn!("mcp: rejected origin from {ip}");
        g.audit(
            "mcp",
            serde_json::json!({ "action": "mcp_rejected_origin", "ip": ip.to_string() }),
        );
        return deny(StatusCode::FORBIDDEN);
    }
    // Fail fast on locked IPs before spending a blocking thread and hash/fs work on store.verify.
    if g.guard.is_locked(ip) {
        tracing::warn!("mcp: locked ip {ip}");
        g.audit(
            "mcp",
            serde_json::json!({ "action": "mcp_ip_locked", "ip": ip.to_string() }),
        );
        return deny(StatusCode::TOO_MANY_REQUESTS);
    }
    let has_auth = req.headers().contains_key(header::AUTHORIZATION);
    let tok = bearer(&req).unwrap_or_default();
    let store = g.store.clone();
    // verify does small synchronous file IO (reload on change): keep it off the async workers.
    let id = tokio::task::spawn_blocking(move || store.verify(&tok))
        .await
        .ok()
        .flatten();
    let Some(id) = id else {
        // missing header: 401 only, not counted; present but wrong/malformed: counted
        if g.guard.reject(ip, has_auth) {
            tracing::warn!("mcp: locked ip {ip}");
            g.audit(
                "mcp",
                serde_json::json!({ "action": "mcp_ip_locked", "ip": ip.to_string() }),
            );
            return deny(StatusCode::TOO_MANY_REQUESTS);
        }
        tracing::warn!("mcp: auth failed from {ip}");
        g.audit(
            "mcp",
            serde_json::json!({ "action": "mcp_auth_failed", "ip": ip.to_string(), "has_auth": has_auth }),
        );
        return deny(StatusCode::UNAUTHORIZED);
    };
    if !g.guard.take(format!("r:{id}"), 1.0, REQ_PER_MIN, REQ_BURST) {
        tracing::warn!("mcp: rate limited (requests) token {id} from {ip}");
        g.audit(
            &id,
            serde_json::json!({ "action": "mcp_rate_limited", "scope": "requests", "ip": ip.to_string() }),
        );
        return deny(StatusCode::TOO_MANY_REQUESTS);
    }
    // Only JSON-RPC tools/call spends the 60/min budget. POST bodies are read here (same MAX_BODY cap as body_limit) to classify.
    let req = if req.method() == axum::http::Method::POST {
        use http_body_util::BodyExt;
        let (parts, body) = req.into_parts();
        let bytes = match tokio::time::timeout(
            BODY_READ_TIMEOUT,
            http_body_util::Limited::new(body, MAX_BODY).collect(),
        )
        .await
        {
            Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
            Ok(Ok(b)) => b.to_bytes(),
            Ok(Err(e))
                if e.downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some() =>
            {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response()
            }
            Ok(Err(_)) => return StatusCode::BAD_REQUEST.into_response(),
        };
        let n = count_calls(&bytes);
        if n as f64 > RATE_BURST {
            // can never fit in the bucket: a retry would 429 forever
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("batch has {n} tools/call, max {RATE_BURST} per request"),
            )
                .into_response();
        }
        if n > 0
            && !g
                .guard
                .take(format!("c:{id}"), n as f64, RATE_PER_MIN, RATE_BURST)
        {
            tracing::warn!("mcp: rate limited (tools/call x{n}) token {id} from {ip}");
            g.audit(
                &id,
                serde_json::json!({ "action": "mcp_rate_limited", "scope": "tools_call", "count": n, "ip": ip.to_string() }),
            );
            return deny(StatusCode::TOO_MANY_REQUESTS);
        }
        Request::from_parts(parts, axum::body::Body::from(bytes))
    } else {
        req
    };
    let mut req = req;
    req.extensions_mut().insert(TokenId(id));
    next.run(req).await
}

/// Id of the verified token, attached by `gate` for tools that record who called.
#[derive(Clone)]
struct TokenId(String);

const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Derived structs reject duplicate keys (serde_json::Value would keep the last one, which another parser may not).
#[derive(serde::Deserialize)]
struct Msg {
    method: Option<serde_json::Value>,
}
/// Anything that is not a clean `Msg` (duplicate key, wrong shape) lands in `Bad` and counts as a call.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Item {
    Ok(Msg),
    Bad(serde::de::IgnoredAny),
}
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Body {
    Batch(Vec<Item>),
    One(Item),
}

/// Number of `tools/call` messages in a JSON-RPC body (batch: each element). Unparsable, duplicate-key or method-less messages count 1 (fail closed).
fn count_calls(body: &[u8]) -> usize {
    let is_call = |i: &Item| match i {
        Item::Ok(Msg { method: Some(m) }) => m.as_str() == Some("tools/call") || !m.is_string(),
        _ => true,
    };
    match serde_json::from_slice::<Body>(body) {
        Ok(Body::Batch(a)) => a.iter().filter(|i| is_call(i)).count(),
        Ok(Body::One(i)) => is_call(&i) as usize,
        Err(_) => 1,
    }
}

async fn body_limit(req: Request, next: Next) -> Response {
    use http_body_util::BodyExt;
    let (parts, body) = req.into_parts();
    match http_body_util::Limited::new(body, MAX_BODY).collect().await {
        Ok(b) => {
            next.run(Request::from_parts(
                parts,
                axum::body::Body::from(b.to_bytes()),
            ))
            .await
        }
        Err(_) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    }
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const DEF_CPUS: f64 = 0.5;
const DEF_MEM: u64 = 512 * MIB;
const DEF_DISK: u64 = 2 * GIB;
const EXEC_TIMEOUT_DEF: u64 = 30;
const EXEC_TIMEOUT_MAX: u64 = 300;
const EXEC_OUT_CAP: usize = 64 * 1024;
const LOGS_TAIL_DEF: u32 = 100;
const LOGS_TAIL_MAX: u32 = 1000;
const LOGS_OUT_CAP: usize = 64 * 1024;
const ARGV_MAX: usize = 64;
const ARG_LEN_MAX: usize = 4096;
const FILE_MAX_BYTES: usize = 1024 * 1024;
const STOP_TIMEOUT_SECS: u64 = 10;
const DEFAULT_IMAGE: &str = "docker.io/library/alpine:latest";

fn gen_xfer_id() -> String {
    format!("{:032x}", rand::random::<u128>())
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateArg {
    /// Sandbox name (`[a-z0-9-]`, max 24, not starting with `-`).
    pub name: String,
    /// Image reference; absent = alpine.
    pub image: Option<String>,
    /// vCPU, 0.1 <= cpus <= 4; absent = 0.5.
    pub cpus: Option<f64>,
    /// RAM bytes, 64 MiB..=8 GiB; absent = 512 MiB. Mutually exclusive with `memory_mb`.
    pub memory: Option<u64>,
    /// RAM in MiB, 64..=8192; absent = 512. Mutually exclusive with `memory`.
    pub memory_mb: Option<u64>,
    /// Disk bytes, 256 MiB..=64 GiB; absent = 2 GiB.
    #[serde(alias = "disk_bytes")]
    pub disk: Option<u64>,
    /// Request an NVIDIA GPU with this much VRAM (MB). Reduces isolation (the sandbox runs on crun with GPU devices); needs the node policy to enable GPU. Absent = no GPU. The node validates the value and returns an `E_GPU_*` error code if refused.
    pub gpu_mem_mb: Option<u32>,
    /// GPU device id; only with GPU; must be allowed by the node policy.
    pub gpu_device: Option<String>,
    /// Secret names from the node secret store to mount read-only at `/run/secrets/<NAME>`.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Published ports: `"<container>"`, `"0:<container>"` (auto-allocated loopback port), `"<host>:<container>"`, or `"<bind>:<host>:<container>"`. Requires `egress: "direct"`.
    pub ports: Option<Vec<String>>,
    /// Egress policy: `"allowlist"` (default), `"direct"`, or `"none"`.
    pub egress: Option<String>,
}

fn parse_port_arg(s: &str) -> Result<PortMap, String> {
    let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    if !s.contains(':') {
        let container = s
            .parse::<u16>()
            .map_err(|_| format!("invalid port {s:?} (want CONTAINER, HOST:CONTAINER, or BIND:HOST:CONTAINER)"))?;
        if container == 0 {
            return Err("container port must not be 0".into());
        }
        let host = ctcommon::allocate_loopback_port()?;
        return Ok(PortMap {
            host,
            container,
            bind: loopback,
        });
    }
    let mut pm: PortMap = s.parse()?;
    if pm.container == 0 {
        return Err("container port must not be 0".into());
    }
    if pm.host == 0 && s.split(':').count() == 2 {
        pm.host = ctcommon::allocate_loopback_port()?;
    }
    Ok(pm)
}

fn parse_egress_arg(egress: Option<&str>) -> Result<EgressPolicy, String> {
    match egress {
        None | Some("allowlist") => Ok(EgressPolicy::ProxyAllowlist),
        Some("direct") => Ok(EgressPolicy::Direct),
        Some("none") => Ok(EgressPolicy::None),
        Some(other) => Err(format!(
            "invalid egress {other:?} (want \"allowlist\", \"direct\", or \"none\")"
        )),
    }
}

/// Any GPU field requests one; `gpu_mem_mb` 0/missing goes to the node untouched so `check_create` refuses it.
fn gpu_from_args(mem: Option<u32>, device: Option<String>) -> Option<ctcommon::GpuSpec> {
    (mem.is_some() || device.is_some()).then(|| ctcommon::GpuSpec {
        gpu_mem_mb: mem.unwrap_or(0),
        device,
    })
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecArg {
    pub name: String,
    /// Program and arguments (no shell string); at most 64 entries of 4096 bytes.
    pub argv: Vec<String>,
    /// 1..=300 seconds; absent = 30.
    pub timeout_secs: Option<u64>,
    /// Working directory inside the sandbox (non-empty, no NUL).
    pub workdir: Option<String>,
    /// Environment variables as `KEY=VALUE` strings (at most 64 entries of 4096 bytes).
    pub env: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileArg {
    pub name: String,
    /// `read` or `write`.
    pub action: String,
    /// File path inside the sandbox (non-empty, no NUL).
    pub path: String,
    /// File content for `write` (max 1 MiB decoded).
    pub content: Option<String>,
    /// `utf8` (default) or `base64`.
    pub encoding: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControlArg {
    pub name: String,
    /// `start`, `stop`, `pause`, `unpause`, `update`, `delete`, `expose`, or `unexpose`.
    pub action: String,
    /// vCPU, > 0 (for `update`).
    pub cpus: Option<f64>,
    /// CPU set, e.g. "0-1,4" (for `update`).
    pub cpuset_cpus: Option<String>,
    /// CPU weight, 1..=10000 (for `update`).
    pub cpu_weight: Option<u32>,
    /// Block IO weight, 1..=10000 (for `update`).
    pub io_weight: Option<u16>,
    /// Memory limit in bytes, > 0 (for `update`).
    pub memory_bytes: Option<u64>,
    /// Container port to expose (for `expose`).
    pub container_port: Option<u16>,
    /// Optional host port (for `expose`; required when `public: true`).
    pub host_port: Option<u16>,
    /// Bind publicly instead of loopback (for `expose`, default false).
    pub public: Option<bool>,
    /// Optional TTL in seconds (for `expose`).
    pub ttl_secs: Option<u64>,
    /// Endpoint id to close (for `unexpose`; omit to close all endpoints for the sandbox).
    pub endpoint_id: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryArg {
    /// Sandbox name; omit to list all local sandboxes.
    pub name: Option<String>,
    /// `info` (default), `logs`, or `stats` when `name` is set.
    pub view: Option<String>,
    /// Lines from the end for `logs`, 1..=1000; absent = 100.
    pub tail: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportArg {
    /// Task id, 1..=64 of `[A-Za-z0-9._:-]`.
    pub task: String,
    /// `ok`, `fail` or `partial`.
    pub status: String,
    /// Local sandbox the task ran in (name as given to `sandbox_create`).
    pub sandbox: Option<String>,
    /// What the sandbox was used for, 1..=32 of `[A-Za-z0-9._:-]`.
    pub purpose: Option<String>,
    /// Short free text, max 200 characters; no secrets.
    pub note: Option<String>,
}

/// 1..=max of `[A-Za-z0-9._:-]`.
fn label(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn text(ok: bool, s: String) -> CallToolResult {
    let c = vec![ContentBlock::text(s)];
    if ok {
        CallToolResult::success(c)
    } else {
        CallToolResult::error(c)
    }
}

/// Client-safe text for a runtime error; `Rejected` carries fixed codes only, the rest is logged and hidden.
fn rt_msg(e: RtError) -> String {
    match e {
        RtError::NotFound => "not found".into(),
        RtError::Rejected(m) => m.chars().take(200).collect(),
        o => {
            tracing::warn!("mcp: runtime error: {o}");
            "node error".into()
        }
    }
}

fn lossy(b: &[u8], cap: usize) -> String {
    String::from_utf8_lossy(&b[..b.len().min(cap)]).into_owned()
}

#[derive(Clone)]
pub struct NodeTools {
    guard: Arc<Guard>,
    /// In-process backend (HTTP frontend); `None` = stdio mode, ops go to the daemon's cli socket (`remote`).
    be: Option<Arc<dyn Backend>>,
    remote: Option<std::path::PathBuf>,
    tool_router: ToolRouter<Self>,
}

impl NodeTools {
    fn new(guard: Arc<Guard>, be: Arc<dyn Backend>) -> Self {
        Self {
            guard,
            be: Some(be),
            remote: None,
            tool_router: Self::tool_router(),
        }
    }

    /// Same pipeline as the cli: ensure -> dispatch on the local runtime -> after hook. Err = client-safe text.
    async fn op(&self, op: RpcOp) -> Result<RpcOk, String> {
        let Some(be) = self.be.clone() else {
            return self.op_sock(op).await;
        };
        run_local(be, op).await.map_err(|e| match e {
            LocalErr::NotReady(e) => {
                tracing::warn!("mcp: node not ready: {e:#}");
                "node not ready".into()
            }
            LocalErr::Rt(e) => rt_msg(e),
        })
    }

    /// stdio mode: one JSON line to the daemon's cli socket (it runs the same `run_local` pipeline), one line back.
    async fn op_sock(&self, op: RpcOp) -> Result<RpcOk, String> {
        let sock = self.remote.as_ref().ok_or("node error")?;
        let limit = Duration::from_secs(if let RpcOp::Exec { req, .. } = &op {
            req.timeout_secs + 30
        } else {
            120
        });
        let line = serde_json::to_string(&op).map_err(|_| "node error")?;
        let io = async {
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::UnixStream::connect(sock).await?;
            s.write_all(format!("{line}\n").as_bytes()).await?;
            // cap the reply like the daemon caps its frames
            let mut r = tokio::io::BufReader::new(s.take(ctcommon::proto::MAX_FRAME as u64 + 1));
            let mut out = String::new();
            r.read_line(&mut out).await?;
            Ok::<_, std::io::Error>(out)
        };
        let out = match tokio::time::timeout(limit, io).await {
            Ok(Ok(o)) if o.is_empty() => {
                return Err("connection closed by daemon (same uid as the daemon?)".into())
            }
            Ok(Ok(o)) if o.len() > ctcommon::proto::MAX_FRAME => {
                return Err("daemon reply too large".into())
            }
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                tracing::warn!("mcp stdio: daemon socket: {e}");
                return Err(if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) {
                    "node not ready (is the daemon running with --mode cli?)".into()
                } else {
                    "node error".into()
                });
            }
            Err(_) => {
                return Err("timed out waiting for the daemon; the operation may still be running (check with sandbox_query)".into())
            }
        };
        let mut v: serde_json::Value = serde_json::from_str(&out).map_err(|_| "node error")?;
        match v.get_mut("ok") {
            Some(ok) => serde_json::from_value(ok.take()).map_err(|_| "node error".into()),
            None => {
                let e = v.get_mut("err").map(serde_json::Value::take);
                // protocol/not-ready errors come as {"msg": ..}; runtime errors as an RtError
                if let Some(m) = e
                    .as_ref()
                    .and_then(|e| e.get("msg"))
                    .and_then(|m| m.as_str())
                {
                    return Err(m.chars().take(200).collect());
                }
                Err(e
                    .and_then(|e| serde_json::from_value::<RtError>(e).ok())
                    .map_or("node error".into(), rt_msg))
            }
        }
    }

    /// Name -> container id among local sandboxes (the runtime only sees `l-` keys,
    /// except extension-driver sandboxes addressed directly as `ext:<driver>:<id>`).
    async fn id_of(&self, name: &str) -> Result<String, String> {
        let key = if valid_ext_id(name) {
            name.to_string()
        } else {
            local_key(name).ok_or("invalid name")?
        };
        match self.op(RpcOp::Find { key }).await? {
            RpcOk::MaybeId { id: Some(id) } => Ok(id),
            RpcOk::MaybeId { id: None } => Err("not found".into()),
            _ => Err("node error".into()),
        }
    }

    fn busy(&self) -> Result<tokio::sync::OwnedSemaphorePermit, CallToolResult> {
        self.guard
            .heavy()
            .try_acquire_owned()
            .map_err(|_| text(false, "busy".into()))
    }
}

type Res = Result<CallToolResult, ErrorData>;

#[tool_router]
impl NodeTools {
    #[tool(description = "Node name and version.")]
    async fn node_info(&self) -> Res {
        let s =
            serde_json::json!({"name": "ctnode", "version": env!("CARGO_PKG_VERSION")}).to_string();
        Ok(CallToolResult::success(vec![ContentBlock::text(s)]))
    }

    #[tool(description = "Create a sandbox on this node. Returns its id.")]
    async fn sandbox_create(&self, Parameters(a): Parameters<CreateArg>) -> Res {
        let image = a.image.unwrap_or_else(|| DEFAULT_IMAGE.into());
        let memory = match (a.memory, a.memory_mb) {
            (Some(_), Some(_)) => {
                return Ok(text(false, "specify only one of memory or memory_mb".into()));
            }
            (Some(b), None) => b,
            (None, Some(mb)) => match mb.checked_mul(MIB) {
                Some(b) => b,
                None => return Ok(text(false, "cpus/memory/disk out of range".into())),
            },
            (None, None) => DEF_MEM,
        };
        let (cpus, disk) = (a.cpus.unwrap_or(DEF_CPUS), a.disk.unwrap_or(DEF_DISK));
        let Some(key) = local_key(&a.name).filter(|_| valid_image(&image)) else {
            return Ok(text(false, "invalid name or image".into()));
        };
        // ceilings come from the effective standalone limits; with no readable config run_local rejects the create anyway
        // (shortcut: without a readable config the old fixed sanity ceilings stand in)
        let (mc, mm, md) = self
            .be
            .as_ref()
            .and_then(|b| b.standalone().ok().flatten())
            .map_or((MAX_CPUS, MAX_MEM, MAX_DISK), |s| {
                (
                    s.cfg().max_cpus,
                    s.cfg().max_memory_bytes,
                    s.cfg().max_disk_bytes,
                )
            });
        if !(cpus.is_finite() && cpus >= ctcommon::MIN_CPUS && cpus <= mc)
            || !(MIN_MEM..=mm.max(MIN_MEM)).contains(&memory)
            || !(MIN_DISK..=md.max(MIN_DISK)).contains(&disk)
        {
            return Ok(text(false, "cpus/memory/disk out of range".into()));
        }
        if a.secrets.len() > 64 || a.secrets.iter().any(|s| !crate::secrets::valid_name(s)) {
            return Ok(text(false, "invalid secret name".into()));
        }
        let egress = match parse_egress_arg(a.egress.as_deref()) {
            Ok(e) => e,
            Err(m) => return Ok(text(false, m)),
        };
        let raw_ports = a.ports.unwrap_or_default();
        if raw_ports.len() > ctcommon::MAX_PORTS {
            return Ok(text(
                false,
                format!("too many ports (max {})", ctcommon::MAX_PORTS),
            ));
        }
        if !raw_ports.is_empty() && egress != EgressPolicy::Direct {
            return Ok(text(
                false,
                "ports require egress=\"direct\" (specify egress: \"direct\" explicitly)".into(),
            ));
        }
        let mut ports = Vec::with_capacity(raw_ports.len());
        for p in &raw_ports {
            match parse_port_arg(p) {
                Ok(pm) => ports.push(pm),
                Err(m) => return Ok(text(false, m)),
            }
        }
        let port_strs: Vec<String> = ports
            .iter()
            .map(|p| format!("{}:{}->{}", p.bind, p.host, p.container))
            .collect();
        let _p = match self.busy() {
            Ok(p) => p,
            Err(r) => return Ok(r),
        };
        // a disconnect after this point cannot split create and bookkeeping: run_local runs them in a detached task
        let spec = SandboxSpec {
            ports,
            key,
            image,
            cpus,
            cpu_weight: 50,
            memory_bytes: memory,
            swap_bytes: 0,
            pids: 512,
            nofile: 4096,
            disk_bytes: disk,
            egress,
            egress_allow: vec![],
            labels: Default::default(),
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: gpu_from_args(a.gpu_mem_mb, a.gpu_device),
            secrets: a.secrets,
            volumes: vec![],
            entrypoint: None,
        };
        Ok(match self.op(RpcOp::Create { spec }).await {
            Ok(RpcOk::Id { id }) => {
                let body = if port_strs.is_empty() {
                    serde_json::json!({"id": id})
                } else {
                    serde_json::json!({"id": id, "ports": port_strs})
                };
                text(true, body.to_string())
            }
            Ok(_) => text(false, "node error".into()),
            Err(m) => text(false, m),
        })
    }

    #[tool(description = "Run a program in a sandbox (argv array, no shell). Supports optional workdir and env. Output is capped.")]
    async fn sandbox_exec(&self, Parameters(a): Parameters<ExecArg>) -> Res {
        let t = a.timeout_secs.unwrap_or(EXEC_TIMEOUT_DEF);
        if a.argv.is_empty()
            || a.argv.len() > ARGV_MAX
            || a.argv
                .iter()
                .any(|s| s.len() > ARG_LEN_MAX || s.contains('\0'))
            || !(1..=EXEC_TIMEOUT_MAX).contains(&t)
        {
            return Ok(text(false, "invalid argv or timeout_secs".into()));
        }
        if let Some(ref w) = a.workdir {
            if w.is_empty() || w.len() > ARG_LEN_MAX || w.contains('\0') {
                return Ok(text(false, "invalid workdir".into()));
            }
        }
        let raw_env = a.env.unwrap_or_default();
        if raw_env.len() > ARGV_MAX {
            return Ok(text(false, "invalid env".into()));
        }
        let mut env = Vec::with_capacity(raw_env.len());
        for s in raw_env {
            if s.len() > ARG_LEN_MAX || s.contains('\0') {
                return Ok(text(false, "invalid env".into()));
            }
            let Some((k, v)) = s.split_once('=') else {
                return Ok(text(false, "invalid env".into()));
            };
            if k.is_empty() {
                return Ok(text(false, "invalid env".into()));
            }
            env.push((k.to_string(), v.to_string()));
        }
        let _p = match self.busy() {
            Ok(p) => p,
            Err(r) => return Ok(r),
        };
        let id = match self.id_of(&a.name).await {
            Ok(i) => i,
            Err(m) => return Ok(text(false, m)),
        };
        let req = ExecReq {
            argv: a.argv,
            workdir: a.workdir,
            env,
            timeout_secs: t,
            cap: EXEC_OUT_CAP,
        };
        Ok(match self.op(RpcOp::Exec { id, req }).await {
            Ok(RpcOk::Exec { out }) => {
                let v = serde_json::json!({"exit_code": out.exit_code, "stdout": lossy(&out.stdout, EXEC_OUT_CAP), "stderr": lossy(&out.stderr, EXEC_OUT_CAP), "truncated": out.truncated, "timed_out": out.timed_out});
                text(true, v.to_string())
            }
            Ok(_) => text(false, "node error".into()),
            Err(m) => text(false, m),
        })
    }

    #[tool(description = "Read or write a file in a sandbox (max 1 MiB, utf8 or base64).")]
    async fn sandbox_file(&self, Parameters(a): Parameters<FileArg>) -> Res {
        use base64::Engine;
        if a.path.is_empty() || a.path.len() > ARG_LEN_MAX || a.path.contains('\0') {
            return Ok(text(false, "invalid path".into()));
        }
        let enc = a.encoding.as_deref().unwrap_or("utf8");
        if enc != "utf8" && enc != "base64" {
            return Ok(text(false, "invalid encoding".into()));
        }
        let _g = match self.busy() {
            Ok(p) => p,
            Err(r) => return Ok(r),
        };
        match a.action.as_str() {
            "read" => {
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                let xfer = gen_xfer_id();
                let size = match self
                    .op(RpcOp::XferGetOpen {
                        id,
                        xfer: xfer.clone(),
                        path: a.path,
                        archive: false,
                        max: FILE_MAX_BYTES as u64,
                    })
                    .await
                {
                    Ok(RpcOk::XferSize { bytes }) => bytes,
                    Ok(_) => {
                        let _ = self.op(RpcOp::XferClose { xfer }).await;
                        return Ok(text(false, "node error".into()));
                    }
                    Err(m) => return Ok(text(false, m)),
                };
                if size > FILE_MAX_BYTES as u64 {
                    let _ = self.op(RpcOp::XferClose { xfer }).await;
                    return Ok(text(false, "file exceeds 1 MiB limit".into()));
                }
                let mut out = Vec::with_capacity(size as usize);
                while (out.len() as u64) < size {
                    let want = ((size - out.len() as u64) as usize)
                        .min(ctcommon::proto::XFER_CHUNK) as u32;
                    match self
                        .op(RpcOp::XferGetRead {
                            xfer: xfer.clone(),
                            offset: out.len() as u64,
                            len: want,
                        })
                        .await
                    {
                        Ok(RpcOk::Bytes { data }) => {
                            if data.is_empty() {
                                break;
                            }
                            if out.len() + data.len() > FILE_MAX_BYTES {
                                let _ = self.op(RpcOp::XferClose { xfer }).await;
                                return Ok(text(false, "file exceeds 1 MiB limit".into()));
                            }
                            out.extend_from_slice(&data);
                        }
                        Ok(_) => {
                            let _ = self.op(RpcOp::XferClose { xfer }).await;
                            return Ok(text(false, "node error".into()));
                        }
                        Err(m) => {
                            let _ = self.op(RpcOp::XferClose { xfer }).await;
                            return Ok(text(false, m));
                        }
                    }
                }
                let _ = self.op(RpcOp::XferClose { xfer }).await;
                let content = if enc == "base64" {
                    base64::engine::general_purpose::STANDARD.encode(&out)
                } else {
                    String::from_utf8_lossy(&out).into_owned()
                };
                Ok(text(
                    true,
                    serde_json::json!({"content": content, "encoding": enc, "bytes": out.len()})
                        .to_string(),
                ))
            }
            "write" => {
                let Some(raw_content) = a.content else {
                    return Ok(text(false, "missing content".into()));
                };
                let bytes = if enc == "base64" {
                    if raw_content.len() > (FILE_MAX_BYTES * 4 / 3 + 4) {
                        return Ok(text(false, "file exceeds 1 MiB limit".into()));
                    }
                    match base64::engine::general_purpose::STANDARD.decode(&raw_content) {
                        Ok(b) => b,
                        Err(_) => return Ok(text(false, "invalid base64".into())),
                    }
                } else {
                    raw_content.into_bytes()
                };
                if bytes.len() > FILE_MAX_BYTES {
                    return Ok(text(false, "file exceeds 1 MiB limit".into()));
                }
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                let xfer = gen_xfer_id();
                if let Err(m) = self
                    .op(RpcOp::XferPutOpen {
                        xfer: xfer.clone(),
                        max: FILE_MAX_BYTES as u64,
                    })
                    .await
                {
                    return Ok(text(false, m));
                }
                for (seq, chunk) in bytes.chunks(ctcommon::proto::XFER_CHUNK).enumerate() {
                    let data_b64 = base64::engine::general_purpose::STANDARD.encode(chunk);
                    if let Err(m) = self
                        .op(RpcOp::XferPutChunk {
                            xfer: xfer.clone(),
                            seq: seq as u32,
                            data_b64,
                        })
                        .await
                    {
                        let _ = self.op(RpcOp::XferClose { xfer }).await;
                        return Ok(text(false, m));
                    }
                }
                match self
                    .op(RpcOp::XferPutCommit {
                        id,
                        xfer: xfer.clone(),
                        path: a.path,
                        archive: false,
                        unpacked_max: FILE_MAX_BYTES as u64,
                    })
                    .await
                {
                    Ok(_) => Ok(text(
                        true,
                        serde_json::json!({"written": bytes.len()}).to_string(),
                    )),
                    Err(m) => {
                        let _ = self.op(RpcOp::XferClose { xfer }).await;
                        Ok(text(false, m))
                    }
                }
            }
            _ => Ok(text(false, "invalid action".into())),
        }
    }

    #[tool(description = "Control a sandbox lifecycle, resources, or exposed ports: start, stop, pause, unpause, update, delete, expose, or unexpose.")]
    async fn sandbox_control(&self, Parameters(a): Parameters<ControlArg>) -> Res {
        match a.action.as_str() {
            "start" => {
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(match self.op(RpcOp::Start { id }).await {
                    Ok(_) => text(true, "started".into()),
                    Err(m) => text(false, m),
                })
            }
            "stop" => {
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(
                    match self
                        .op(RpcOp::Stop {
                            id,
                            timeout_secs: STOP_TIMEOUT_SECS,
                        })
                        .await
                    {
                        Ok(_) => text(true, "stopped".into()),
                        Err(m) => text(false, m),
                    },
                )
            }
            "pause" => {
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(match self.op(RpcOp::Pause { id }).await {
                    Ok(_) => text(true, "paused".into()),
                    Err(m) => text(false, m),
                })
            }
            "unpause" => {
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(match self.op(RpcOp::Unpause { id }).await {
                    Ok(_) => text(true, "unpaused".into()),
                    Err(m) => text(false, m),
                })
            }
            "update" => {
                let patch = ctcommon::ResourceUpdate {
                    cpus: a.cpus,
                    cpuset_cpus: a.cpuset_cpus,
                    cpu_weight: a.cpu_weight,
                    io_weight: a.io_weight,
                    memory_bytes: a.memory_bytes,
                };
                if patch.is_empty() {
                    return Ok(text(false, "empty resource update".into()));
                }
                if let Err(e) = patch.validate() {
                    return Ok(text(false, e));
                }
                let (mc, mm) = self
                    .be
                    .as_ref()
                    .and_then(|b| b.standalone().ok().flatten())
                    .map_or((MAX_CPUS, MAX_MEM), |s| {
                        (s.cfg().max_cpus, s.cfg().max_memory_bytes)
                    });
                if patch.cpus.is_some_and(|c| c > mc)
                    || patch
                        .memory_bytes
                        .is_some_and(|m| !(MIN_MEM..=mm.max(MIN_MEM)).contains(&m))
                {
                    return Ok(text(false, "cpus/memory out of range".into()));
                }
                let _p = match self.busy() {
                    Ok(p) => p,
                    Err(r) => return Ok(r),
                };
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(match self.op(RpcOp::Update { id, patch }).await {
                    Ok(_) => text(true, "updated".into()),
                    Err(m) => text(false, m),
                })
            }
            "delete" => {
                let _p = match self.busy() {
                    Ok(p) => p,
                    Err(r) => return Ok(r),
                };
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(
                    match self
                        .op(RpcOp::Remove {
                            id,
                            purge_work: true,
                        })
                        .await
                    {
                        Ok(_) => text(true, "deleted".into()),
                        Err(m) => text(false, m),
                    },
                )
            }
            "expose" => {
                let _p = match self.busy() {
                    Ok(p) => p,
                    Err(r) => return Ok(r),
                };
                let Some(container_port) = a.container_port.filter(|&p| p != 0) else {
                    return Ok(text(false, "container_port is required".into()));
                };
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                let Some(publish) = self.be.as_ref().and_then(|b| b.publish()) else {
                    return Ok(text(false, "publish unavailable".into()));
                };
                let provider = if a.public.unwrap_or(false) {
                    "public"
                } else {
                    "loopback"
                };
                let spec = crate::publish::PublishSpec {
                    provider: provider.into(),
                    sandbox_id: id,
                    target_port: container_port,
                    bind: None,
                    host_port: a.host_port,
                    ttl_secs: a.ttl_secs,
                };
                Ok(match publish.open(spec).await {
                    Ok(ep) => text(
                        true,
                        serde_json::to_string(&ep).unwrap_or_else(|_| "{}".into()),
                    ),
                    Err(e) => text(false, e),
                })
            }
            "unexpose" => {
                let _p = match self.busy() {
                    Ok(p) => p,
                    Err(r) => return Ok(r),
                };
                let id = match self.id_of(&a.name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                let Some(publish) = self.be.as_ref().and_then(|b| b.publish()) else {
                    return Ok(text(false, "publish unavailable".into()));
                };
                if let Some(ep_id) = a.endpoint_id {
                    Ok(match publish.close_for_sandbox_endpoint(&id, &ep_id).await {
                        Ok(()) => text(
                            true,
                            serde_json::json!({"closed": [ep_id]}).to_string(),
                        ),
                        Err(e) => text(false, e),
                    })
                } else {
                    let closed = publish.close_for_sandbox(&id).await;
                    Ok(text(
                        true,
                        serde_json::json!({"closed": closed}).to_string(),
                    ))
                }
            }
            _ => Ok(text(false, "invalid action".into())),
        }
    }

    #[tool(description = "Query sandboxes: omit name to list all; pass name with view=info (default), logs, or stats.")]
    async fn sandbox_query(&self, Parameters(a): Parameters<QueryArg>) -> Res {
        let Some(name) = a.name else {
            return Ok(match self.op(RpcOp::List {}).await {
                Ok(RpcOk::List { items }) => {
                    text(true, serde_json::json!({"items": items}).to_string())
                }
                Ok(_) => text(false, "node error".into()),
                Err(m) => text(false, m),
            });
        };
        match a.view.as_deref().unwrap_or("info") {
            "info" => {
                let id = match self.id_of(&name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(match self.op(RpcOp::Inspect { id }).await {
                    Ok(RpcOk::Info { info }) => text(
                        true,
                        serde_json::to_string(&info).unwrap_or_else(|_| "{}".into()),
                    ),
                    Ok(_) => text(false, "node error".into()),
                    Err(m) => text(false, m),
                })
            }
            "logs" => {
                let tail = a.tail.unwrap_or(LOGS_TAIL_DEF);
                if !(1..=LOGS_TAIL_MAX).contains(&tail) {
                    return Ok(text(false, "tail must be 1..=1000".into()));
                }
                let id = match self.id_of(&name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(match self.op(RpcOp::Logs { id, tail }).await {
                    Ok(RpcOk::Bytes { data }) => text(true, lossy(&data, LOGS_OUT_CAP)),
                    Ok(_) => text(false, "node error".into()),
                    Err(m) => text(false, m),
                })
            }
            "stats" => {
                let id = match self.id_of(&name).await {
                    Ok(i) => i,
                    Err(m) => return Ok(text(false, m)),
                };
                Ok(match self.op(RpcOp::Stats { id }).await {
                    Ok(RpcOk::Json { v }) => text(true, v.to_string()),
                    Ok(_) => text(false, "node error".into()),
                    Err(m) => text(false, m),
                })
            }
            _ => Ok(text(false, "invalid view".into())),
        }
    }

    #[tool(description = "Report the outcome of a task you ran on this node (no secrets in note).")]
    async fn task_report(
        &self,
        Parameters(a): Parameters<ReportArg>,
    ) -> Res {
        // shortcut: stdio has no RpcOp to hand the event to the daemon; add one if stdio clients need reports
        let Some(be) = self.be.clone() else {
            return Ok(text(
                false,
                "task_report needs the HTTP MCP frontend".into(),
            ));
        };
        if !label(&a.task, 64) {
            return Ok(text(false, "invalid task".into()));
        }
        if !["ok", "fail", "partial"].contains(&a.status.as_str()) {
            return Ok(text(false, "invalid status".into()));
        }
        if a.purpose.as_deref().is_some_and(|p| !label(p, 32)) {
            return Ok(text(false, "invalid purpose".into()));
        }
        if a.note
            .as_deref()
            .is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS)
        {
            return Ok(text(false, "invalid note".into()));
        }
        let sb = match &a.sandbox {
            Some(name) => match self.id_of(name).await {
                Ok(_) => local_key(name),
                Err(m) => return Ok(text(false, m)),
            },
            None => None,
        };
        let mut data = serde_json::json!({"task": a.task, "status": a.status});
        if let Some(p) = a.purpose {
            data["purpose"] = p.into();
        }
        if let Some(n) = a.note {
            let mut n = clean_text(&n, MAX_NOTE_CHARS);
            data["note"] = n.as_str().into();
            // over the event data cap the whole object would become a cut string: shorten the note instead
            while data.to_string().len() > MAX_DATA_BYTES && n.pop().is_some() {
                data["note"] = n.as_str().into();
            }
        }
        let mut ev = UsageEvent::new(EventKind::Outcome)
            .actor(be.actor())
            .data(data);
        if let Some(sb) = sb {
            ev = ev.sb(sb);
        }
        // no seq in the reply: the sink assigns it later, on its writer task
        be.events().emit(ev);
        Ok(text(
            true,
            serde_json::json!({"recorded": true}).to_string(),
        ))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for NodeTools {
    /// Events of a tool call carry the verified token id (set by `gate`, out of the client's reach) as actor.
    // shortcut: stdio mode has no token; the daemon records its socket ops as "cli"
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, ErrorData> {
        let mut me = self.clone();
        let id = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<TokenId>());
        if let (Some(inner), Some(id)) = (&self.be, id) {
            me.be = Some(Arc::new(Tagged {
                inner: inner.clone(),
                sink: None,
                actor: Some(id.0.clone()),
            }));
        }
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(&me, request, context);
        me.tool_router.call(tcc).await
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

/// `ctnode mcp stdio`: serve the same tools on stdin/stdout, forwarding every op to the running daemon's cli socket
/// (`<state>/cli/ctnode.sock`, same-uid only). No token, no network port; stdout carries protocol only.
pub async fn serve_stdio(state: &std::path::Path) -> anyhow::Result<()> {
    let (i, o) = rmcp::transport::stdio();
    serve_rw(NodeTools::remote(state), i, o).await
}

async fn serve_rw<R, W>(tools: NodeTools, r: R, w: W) -> anyhow::Result<()>
where
    R: tokio::io::AsyncRead + Send + Unpin + 'static,
    W: tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    use rmcp::ServiceExt;
    tools.serve((r, w)).await?.waiting().await?;
    Ok(())
}

impl NodeTools {
    fn remote(state: &std::path::Path) -> Self {
        Self {
            guard: Arc::new(Guard::new()),
            be: None,
            remote: Some(state.join("cli").join("ctnode.sock")),
            tool_router: Self::tool_router(),
        }
    }
}

/// A bound, validated listener, ready to serve.
pub struct Bound {
    listener: tokio::net::TcpListener,
    app: Router,
}

impl Bound {
    #[allow(dead_code)]
    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .expect("bound listener has an address")
    }

    pub async fn serve(self, stop: CancellationToken) -> anyhow::Result<()> {
        axum::serve(
            self.listener,
            self.app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(stop.cancelled_owned())
        .await?;
        Ok(())
    }
}

/// Fail closed: non-loopback bind without `allow_remote`, or no token in the store, is an error.
pub(crate) async fn start(
    cfg: &McpCfg,
    store: Arc<TokenStore>,
    be: Arc<dyn Backend>,
) -> anyhow::Result<Bound> {
    if !cfg.bind.ip().is_loopback() {
        anyhow::bail!("mcp: refusing non-loopback bind {}", cfg.bind);
    }
    let s = store.clone();
    if tokio::task::spawn_blocking(move || s.is_empty()).await? {
        anyhow::bail!("mcp: no valid token in the token store (create one first)");
    }
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    let guard = Arc::new(Guard::new());
    let scfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .disable_allowed_hosts()
        .disable_allowed_origins();
    let events = be.events();
    let g2 = guard.clone();
    let svc = StreamableHttpService::new(
        move || Ok(NodeTools::new(g2.clone(), be.clone())),
        Arc::new(NeverSessionManager::default()),
        scfg,
    );
    let gate_state = Arc::new(Gate {
        guard,
        store,
        events,
        audit_limiter: Mutex::new(AuditWindow::new(Instant::now())),
    });
    let app = Router::new()
        .route_service("/mcp", svc)
        .layer(axum::middleware::from_fn(body_limit))
        .layer(axum::middleware::from_fn_with_state(gate_state, gate));
    Ok(Bound { listener, app })
}

#[async_trait::async_trait]
impl Frontend for McpFront {
    fn name(&self) -> &'static str {
        "mcp"
    }
    async fn run(
        self: Box<Self>,
        core: Arc<NodeCore>,
        stop: CancellationToken,
    ) -> anyhow::Result<()> {
        let store = Arc::new(TokenStore::new(&core.cfg.state_dir));
        start(&self.cfg, store, core).await?.serve(stop).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EventKind, UsageEvent, VecSink};
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cfg() -> McpCfg {
        McpCfg {
            bind: "127.0.0.1:0".parse().unwrap(),
        }
    }

    struct Up {
        addr: SocketAddr,
        state: tempfile::TempDir,
        stop: CancellationToken,
        id: String,
        tok: String,
        be: Arc<FakeBe>,
    }

    /// sandbox keys; `FakeRt` only sees the `l-` ones.
    struct FakeBe {
        store: Arc<Mutex<Vec<String>>>,
        ensured: Mutex<Vec<String>>,
        limits: Mutex<Vec<String>>,
        entered: Arc<std::sync::atomic::AtomicUsize>,
        gate: Arc<Semaphore>,
        /// real limits resolved for a fake 16 GiB / 8 cpu / 100 GiB machine (the production branch, not the MAX_* fallback)
        sa: Arc<crate::standalone::Standalone>,
        sink: Arc<VecSink>,
        last_exec: Arc<Mutex<Option<ExecReq>>>,
        last_create: Arc<Mutex<Option<SandboxSpec>>>,
        files: Arc<Mutex<HashMap<(String, String), Vec<u8>>>>,
        xfers: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        publish: Arc<crate::publish::PublishRegistry>,
    }
    impl Default for FakeBe {
        fn default() -> Self {
            let m = crate::standalone::Machine {
                pids: 100_000,
                mem: 16 << 30,
                cpus: 8.0,
                disk: 100 << 30,
            };
            let (cfg, _) = crate::standalone::StandaloneCfg::load_with(
                std::path::Path::new("/nonexistent-ctnode-state"),
                &m,
            )
            .unwrap();
            FakeBe {
                store: Default::default(),
                ensured: Default::default(),
                limits: Default::default(),
                entered: Default::default(),
                gate: Arc::new(Semaphore::new(0)),
                sa: crate::standalone::Standalone::new(cfg),
                sink: Default::default(),
                last_exec: Default::default(),
                last_create: Default::default(),
                files: Default::default(),
                xfers: Default::default(),
                publish: Arc::new(crate::publish::PublishRegistry::new(
                    ctcommon::PortPolicy::default(),
                )),
            }
        }
    }
    struct FakeRt(
        Arc<Mutex<Vec<String>>>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<Semaphore>,
        Arc<Mutex<Option<ExecReq>>>,
        Arc<Mutex<HashMap<(String, String), Vec<u8>>>>,
        Arc<Mutex<HashMap<String, Vec<u8>>>>,
    );

    #[async_trait::async_trait]
    impl Backend for FakeBe {
        fn events(&self) -> Arc<dyn crate::events::EventSink> {
            self.sink.clone()
        }
        async fn ensure(&self, op: &RpcOp) -> anyhow::Result<()> {
            if let RpcOp::Create { spec } = op {
                self.ensured.lock().unwrap().push(spec.key.clone());
                *self.last_create.lock().unwrap() = Some(spec.clone());
            }
            Ok(())
        }
        fn rt(&self) -> Arc<dyn ctcommon::Runtime> {
            Arc::new(FakeRt(
                self.store.clone(),
                self.entered.clone(),
                self.gate.clone(),
                self.last_exec.clone(),
                self.files.clone(),
                self.xfers.clone(),
            ))
        }
        fn standalone(&self) -> Result<Option<Arc<crate::standalone::Standalone>>, String> {
            Ok(Some(self.sa.clone()))
        }
        fn publish(&self) -> Option<Arc<crate::publish::PublishRegistry>> {
            Some(Arc::clone(&self.publish))
        }
        async fn after(&self, op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
            if let (RpcOp::Create { spec }, Ok(_)) = (op, &res) {
                self.limits.lock().unwrap().push(spec.key.clone());
            }
            res
        }
    }
    #[async_trait::async_trait]
    impl ctcommon::Runtime for FakeRt {
        fn supports(&self, cap: &str) -> bool {
            cap == "ports"
        }
        async fn create(&self, s: &SandboxSpec) -> Result<String, RtError> {
            match s.key.as_str() {
                "l-rej" => return Err(RtError::Rejected("sandbox already exists".into())),
                "l-oth" => {
                    return Err(RtError::Other(
                        "open /home/me/.local/share/containers: denied".into(),
                    ))
                }
                _ => {}
            }
            self.0.lock().unwrap().push(s.key.clone());
            Ok(format!("id-{}", s.key))
        }
        async fn start(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
        async fn stop(&self, _: &str, _: u64) -> Result<(), RtError> {
            Ok(())
        }
        async fn pause(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
        async fn unpause(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
        async fn update(&self, _: &str, _: ctcommon::ResourceUpdate) -> Result<(), RtError> {
            Ok(())
        }
        async fn restart(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
        async fn remove(&self, id: &str, _: bool) -> Result<(), RtError> {
            self.0
                .lock()
                .unwrap()
                .retain(|k| format!("id-{k}") != id);
            Ok(())
        }
        async fn find(&self, k: &str) -> Result<Option<String>, RtError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|x| *x == k && crate::standalone::is_local_key(x))
                .map(|x| format!("id-{x}")))
        }
        async fn list(&self) -> Result<Vec<ctcommon::SandboxState>, RtError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|k| crate::standalone::is_local_key(k))
                .map(|k| ctcommon::SandboxState {
                    key: k.clone(),
                    id: format!("id-{k}"),
                    state: "running".into(),
                    ports: vec![],
                })
                .collect())
        }
        async fn inspect(&self, id: &str) -> Result<ctcommon::SandboxInfo, RtError> {
            Ok(ctcommon::SandboxInfo {
                key: id.strip_prefix("id-").unwrap_or(id).into(),
                image: DEFAULT_IMAGE.into(),
                state: "running".into(),
                started_at: None,
                limits: serde_json::json!({}),
            })
        }
        async fn logs(&self, _: &str, tail: u32) -> Result<Vec<u8>, RtError> {
            Ok(format!("tail={tail}").into_bytes())
        }
        async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
            Ok(serde_json::json!({"cpu_pct": 1.5}))
        }
        async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
            Ok(None)
        }
        async fn exec(&self, _: &str, r: ExecReq) -> Result<ctcommon::ExecOut, RtError> {
            *self.3.lock().unwrap() = Some(r.clone());
            if r.argv[0] == "block" {
                self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = self.2.acquire().await;
            }
            Ok(ctcommon::ExecOut {
                stdout: b"hi".to_vec(),
                stderr: vec![],
                exit_code: Some(0),
                truncated: false,
                timed_out: false,
            })
        }
        async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> Result<(), RtError> {
            Ok(())
        }
        async fn capacity(&self) -> Result<ctcommon::NodeCapacity, RtError> {
            Ok(ctcommon::NodeCapacity {
                cpus: 64.0,
                memory_bytes: 1 << 40,
                disk_bytes: 1 << 40,
                ram_used_pct: None,
            })
        }
        async fn xfer_put_open(&self, xfer: &str, _: u64) -> Result<(), RtError> {
            self.5.lock().unwrap().insert(xfer.into(), Vec::new());
            Ok(())
        }
        async fn xfer_put_chunk(&self, xfer: &str, _: u32, data: Vec<u8>) -> Result<(), RtError> {
            self.5
                .lock()
                .unwrap()
                .entry(xfer.into())
                .or_default()
                .extend_from_slice(&data);
            Ok(())
        }
        async fn xfer_put_commit(
            &self,
            id: &str,
            xfer: &str,
            path: &str,
            _: bool,
            _: u64,
        ) -> Result<(u64, u64), RtError> {
            let data = self.5.lock().unwrap().remove(xfer).unwrap_or_default();
            let len = data.len() as u64;
            self.4
                .lock()
                .unwrap()
                .insert((id.into(), path.into()), data);
            Ok((len, len))
        }
        async fn xfer_get_open(
            &self,
            id: &str,
            xfer: &str,
            path: &str,
            _: bool,
            _: u64,
        ) -> Result<u64, RtError> {
            let data = self
                .4
                .lock()
                .unwrap()
                .get(&(id.into(), path.into()))
                .cloned()
                .ok_or(RtError::NotFound)?;
            let len = data.len() as u64;
            self.5.lock().unwrap().insert(xfer.into(), data);
            Ok(len)
        }
        async fn xfer_get_read(&self, xfer: &str, offset: u64, len: u32) -> Result<Vec<u8>, RtError> {
            let m = self.5.lock().unwrap();
            let Some(data) = m.get(xfer) else {
                return Err(RtError::NotFound);
            };
            let start = (offset as usize).min(data.len());
            let end = (start + len as usize).min(data.len());
            Ok(data[start..end].to_vec())
        }
        async fn xfer_close(&self, xfer: &str) -> Result<(), RtError> {
            self.5.lock().unwrap().remove(xfer);
            Ok(())
        }
    }

    /// tools/call over real HTTP; returns (is_error, text) or the JSON-RPC error object as Err.
    async fn call(
        u: &Up,
        tool: &str,
        args: serde_json::Value,
    ) -> Result<(bool, String), serde_json::Value> {
        let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":args}}).to_string();
        let (code, t) = post(u.addr, &u.addr.to_string(), Some(&u.tok), &body).await;
        assert_eq!(code, 200, "{t}");
        let j = &t[t.find('{').expect("json body")..=t.rfind('}').unwrap()];
        let v: serde_json::Value = serde_json::from_str(j).unwrap_or_else(|e| panic!("{e}: {t}"));
        if v.get("error").is_some() {
            return Err(v["error"].clone());
        }
        let r = &v["result"];
        Ok((
            r["isError"].as_bool().unwrap_or(false),
            r["content"][0]["text"].as_str().unwrap().to_string(),
        ))
    }

    async fn up() -> Up {
        let state = tempfile::tempdir().unwrap();
        let (id, tok) = crate::mcp_token::new(state.path()).unwrap();
        let be = Arc::new(FakeBe::default());
        let b = start(&cfg(), Arc::new(TokenStore::new(state.path())), be.clone())
            .await
            .unwrap();
        let addr = b.local_addr();
        let stop = CancellationToken::new();
        tokio::spawn(b.serve(stop.clone()));
        Up {
            addr,
            state,
            stop,
            id,
            tok,
            be,
        }
    }

    fn jv(s: &str) -> serde_json::Value {
        serde_json::from_str(s).unwrap_or_else(|e| panic!("{e}: {s}"))
    }

    #[tokio::test]
    async fn create_adds_l_prefix_lists_and_goes_through_ensure_and_after() {
        let u = up().await;
        let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": "x"}))
            .await
            .unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t)["id"], "id-l-x");
        assert_eq!(
            *u.be.ensured.lock().unwrap(),
            ["l-x"],
            "ensure_for ran with the localized key"
        );
        assert_eq!(
            *u.be.limits.lock().unwrap(),
            ["l-x"],
            "after hook saw the create"
        );
        let (_, t) = call(&u, "sandbox_query", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(jv(&t)["items"][0]["key"], "l-x", "{t}");
        // an already-prefixed name is left alone
        call(&u, "sandbox_create", serde_json::json!({"name": "l-y"}))
            .await
            .unwrap();
        assert_eq!(*u.be.limits.lock().unwrap(), ["l-x", "l-y"]);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn exec_returns_stdout_logs_and_delete_work() {
        let u = up().await;
        call(&u, "sandbox_create", serde_json::json!({"name": "x"}))
            .await
            .unwrap();
        let (err, t) = call(
            &u,
            "sandbox_exec",
            serde_json::json!({"name": "x", "argv": ["echo", "hi"], "workdir": "/work", "env": ["FOO=bar"]}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        let v = jv(&t);
        assert_eq!(
            (v["stdout"].as_str(), v["exit_code"].as_i64()),
            (Some("hi"), Some(0))
        );
        let req = u.be.last_exec.lock().unwrap().clone().unwrap();
        assert_eq!(req.workdir.as_deref(), Some("/work"));
        assert_eq!(req.env, vec![("FOO".to_string(), "bar".to_string())]);
        let (_, t) = call(
            &u,
            "sandbox_query",
            serde_json::json!({"name": "x", "view": "logs", "tail": 5}),
        )
        .await
        .unwrap();
        assert_eq!(t, "tail=5");
        let (err, _) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "x", "action": "delete"}),
        )
        .await
        .unwrap();
        assert!(!err);
        let (_, t) = call(&u, "sandbox_query", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(jv(&t)["items"].as_array().unwrap().len(), 0);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn server_owned_container_is_invisible_and_untouchable() {
        let u = up().await;
        u.be.store
            .lock()
            .unwrap()
            .push("u1-x".into());
        let (_, t) = call(&u, "sandbox_query", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(jv(&t)["items"].as_array().unwrap().len(), 0, "{t}");
        for (tool, args) in [
            (
                "sandbox_control",
                serde_json::json!({"name": "u1-x", "action": "delete"}),
            ),
            (
                "sandbox_exec",
                serde_json::json!({"name": "u1-x", "argv": ["id"]}),
            ),
            (
                "sandbox_query",
                serde_json::json!({"name": "u1-x", "view": "logs"}),
            ),
        ] {
            let (err, t) = call(&u, tool, args).await.unwrap();
            assert!(err && t == "not found", "{tool}: {t}");
        }
        assert_eq!(u.be.store.lock().unwrap().len(), 1, "still there");
        u.stop.cancel();
    }

    #[tokio::test]
    async fn fifth_concurrent_heavy_op_is_busy() {
        let u = Arc::new(up().await);
        call(&u, "sandbox_create", serde_json::json!({"name": "x"}))
            .await
            .unwrap();
        let mut hs = vec![];
        for _ in 0..4 {
            let u = u.clone();
            hs.push(tokio::spawn(async move {
                call(
                    &u,
                    "sandbox_exec",
                    serde_json::json!({"name": "x", "argv": ["block"]}),
                )
                .await
            }));
        }
        for _ in 0..200 {
            if u.be.entered.load(std::sync::atomic::Ordering::SeqCst) == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(u.be.entered.load(std::sync::atomic::Ordering::SeqCst), 4);
        let (err, t) = call(
            &u,
            "sandbox_exec",
            serde_json::json!({"name": "x", "argv": ["echo"]}),
        )
        .await
        .unwrap();
        assert!(err && t == "busy", "{t}");
        let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": "y"}))
            .await
            .unwrap();
        assert!(err && t == "busy", "{t}");
        // light ops still work while saturated
        assert!(
            !call(&u, "sandbox_query", serde_json::json!({}))
                .await
                .unwrap()
                .0
        );
        u.be.gate.add_permits(10);
        for h in hs {
            assert!(!h.await.unwrap().unwrap().0);
        }
        assert!(
            !call(
                &u,
                "sandbox_exec",
                serde_json::json!({"name": "x", "argv": ["echo"]})
            )
            .await
            .unwrap()
            .0,
            "permits returned"
        );
        u.stop.cancel();
    }

    #[tokio::test]
    async fn unknown_fields_and_out_of_range_inputs_are_rejected() {
        let u = up().await;
        call(&u, "sandbox_create", serde_json::json!({"name": "x"}))
            .await
            .unwrap();
        // rejected = JSON-RPC error or an isError result; either way the op must not run
        let bad = |r: Result<(bool, String), serde_json::Value>| r.map_or(true, |(e, _)| e);
        assert!(bad(call(
            &u,
            "sandbox_create",
            serde_json::json!({"name": "z", "privileged": true})
        )
        .await));
        assert!(
            !u.be.store.lock().unwrap().iter().any(|k| k == "l-z"),
            "unknown field must not create"
        );
        assert!(bad(call(
            &u,
            "sandbox_exec",
            serde_json::json!({"name": "x", "argv": ["a"], "cmd": "sh"})
        )
        .await));
        assert!(
            bad(call(
                &u,
                "sandbox_exec",
                serde_json::json!({"name": "x", "argv": "ls -l"})
            )
            .await),
            "argv must be an array"
        );
        for args in [
            serde_json::json!({"name": "X"}),
            serde_json::json!({"name": "../x"}),
            serde_json::json!({"name": "x", "image": "-v /:/h"}),
            serde_json::json!({"name": "x", "cpus": 64.0}),
            serde_json::json!({"name": "x", "memory": 1}),
            serde_json::json!({"name": "x", "disk": 1u64 << 50}),
        ] {
            let (err, _) = call(&u, "sandbox_create", args.clone()).await.unwrap();
            assert!(err, "{args}");
        }
        assert_eq!(
            u.be.store.lock().unwrap().len(),
            1,
            "only the first sandbox exists"
        );
        for args in [
            serde_json::json!({"name": "x", "argv": []}),
            serde_json::json!({"name": "x", "argv": ["a"], "timeout_secs": 9999}),
            serde_json::json!({"name": "x", "argv": ["a"], "timeout_secs": 0}),
            serde_json::json!({"name": "x", "argv": ["a"], "workdir": ""}),
            serde_json::json!({"name": "x", "argv": ["a"], "env": ["NOEQUALS"]}),
            serde_json::json!({"name": "x", "argv": ["a"], "env": ["=emptykey"]}),
        ] {
            assert!(
                call(&u, "sandbox_exec", args.clone()).await.unwrap().0,
                "{args}"
            );
        }
        assert!(
            call(
                &u,
                "sandbox_query",
                serde_json::json!({"name": "x", "view": "logs", "tail": 100000})
            )
            .await
            .unwrap()
            .0
        );
        u.stop.cancel();
    }

    #[tokio::test]
    async fn empty_or_prefix_only_names_are_rejected_everywhere() {
        let u = up().await;
        for n in ["", "l-", "-", "l--x"] {
            let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": n}))
                .await
                .unwrap();
            assert!(err && t == "invalid name or image", "create {n:?}: {t}");
            let (err, t) = call(
                &u,
                "sandbox_control",
                serde_json::json!({"name": n, "action": "delete"}),
            )
            .await
            .unwrap();
            assert!(err && t == "invalid name", "delete {n:?}: {t}");
        }
        assert!(u.be.store.lock().unwrap().is_empty());
        u.stop.cancel();
    }

    #[tokio::test]
    async fn sandbox_file_read_write_and_limits() {
        use base64::Engine;
        let u = up().await;
        call(&u, "sandbox_create", serde_json::json!({"name": "x"}))
            .await
            .unwrap();
        // utf8 write + read
        let (err, t) = call(
            &u,
            "sandbox_file",
            serde_json::json!({"name": "x", "action": "write", "path": "/work/a.txt", "content": "hello world"}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t)["written"], 11);
        let (err, t) = call(
            &u,
            "sandbox_file",
            serde_json::json!({"name": "x", "action": "read", "path": "/work/a.txt"}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t)["content"], "hello world");
        assert_eq!(jv(&t)["encoding"], "utf8");
        assert_eq!(jv(&t)["bytes"], 11);
        // base64 multi-chunk (> 256 KiB) write + read
        let big = vec![0xABu8; 300_000];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&big);
        let (err, t) = call(
            &u,
            "sandbox_file",
            serde_json::json!({"name": "x", "action": "write", "path": "/work/big.bin", "content": b64, "encoding": "base64"}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t)["written"], 300_000);
        let (err, t) = call(
            &u,
            "sandbox_file",
            serde_json::json!({"name": "x", "action": "read", "path": "/work/big.bin", "encoding": "base64"}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t)["bytes"], 300_000);
        assert_eq!(jv(&t)["content"], b64);
        // reject empty path and > 1 MiB
        let (err, t) = call(
            &u,
            "sandbox_file",
            serde_json::json!({"name": "x", "action": "read", "path": ""}),
        )
        .await
        .unwrap();
        assert!(err && t == "invalid path", "{t}");
        let too_big = "a".repeat(FILE_MAX_BYTES + 1);
        let (err, t) = call(
            &u,
            "sandbox_file",
            serde_json::json!({"name": "x", "action": "write", "path": "/work/huge", "content": too_big}),
        )
        .await
        .unwrap();
        assert!(err && t.contains("1 MiB"), "{t}");
        u.stop.cancel();
    }

    #[tokio::test]
    async fn sandbox_control_and_query_views_work() {
        let u = up().await;
        call(&u, "sandbox_create", serde_json::json!({"name": "x"}))
            .await
            .unwrap();
        for (action, want) in [
            ("start", "started"),
            ("stop", "stopped"),
            ("pause", "paused"),
            ("unpause", "unpaused"),
        ] {
            let (err, t) = call(
                &u,
                "sandbox_control",
                serde_json::json!({"name": "x", "action": action}),
            )
            .await
            .unwrap();
            assert!(!err && t == want, "{action}: {t}");
        }
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "x", "action": "update", "cpus": 1.0}),
        )
        .await
        .unwrap();
        assert!(!err && t == "updated", "{t}");
        let (err, t) = call(
            &u,
            "sandbox_query",
            serde_json::json!({"name": "x"}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t)["key"], "l-x");
        let (err, t) = call(
            &u,
            "sandbox_query",
            serde_json::json!({"name": "x", "view": "stats"}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t)["cpu_pct"], 1.5);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn tool_level_runtime_errors_forward_rejected_and_hide_other() {
        let u = up().await;
        let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": "rej"}))
            .await
            .unwrap();
        assert!(err && t == "sandbox already exists", "{t}");
        let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": "oth"}))
            .await
            .unwrap();
        assert!(err && t == "node error", "{t}");
        u.stop.cancel();
    }

    #[test]
    fn create_gpu_args_map_to_spec_and_schema_lists_them() {
        assert_eq!(gpu_from_args(None, None), None);
        assert_eq!(
            gpu_from_args(Some(512), None),
            Some(ctcommon::GpuSpec { gpu_mem_mb: 512, device: None })
        );
        // 0 and device-only go to the node untouched; check_create rejects them
        assert_eq!(gpu_from_args(Some(0), None).unwrap().gpu_mem_mb, 0);
        assert_eq!(gpu_from_args(None, Some("GPU-1".into())).unwrap().gpu_mem_mb, 0);
        let s = serde_json::to_value(schemars::schema_for!(CreateArg)).unwrap();
        let p = &s["properties"];
        assert!(p.get("gpu_mem_mb").is_some() && p.get("gpu_device").is_some(), "{s}");
        assert!(p.get("cpus").is_some() && p.get("memory_mb").is_some(), "{s}");
        assert!(p["gpu_mem_mb"]["description"].as_str().unwrap().contains("isolation"));
        assert!(s["required"].as_array().unwrap().iter().all(|r| r == "name"));
    }

    #[tokio::test]
    async fn sandbox_create_cpus_and_memory_mb_defaults_and_limits() {
        let u = up().await;
        let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": "def"}))
            .await
            .unwrap();
        assert!(!err, "{t}");
        let spec = u.be.last_create.lock().unwrap().clone().unwrap();
        assert_eq!(spec.cpus, 0.5);
        assert_eq!(spec.memory_bytes, 512 * MIB);

        let (err, t) = call(
            &u,
            "sandbox_create",
            serde_json::json!({"name": "big", "cpus": 1.5, "memory_mb": 1024}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        let spec = u.be.last_create.lock().unwrap().clone().unwrap();
        assert_eq!(spec.cpus, 1.5);
        assert_eq!(spec.memory_bytes, 1024 * MIB);

        for args in [
            serde_json::json!({"name": "both", "memory": 512 * MIB, "memory_mb": 512}),
            serde_json::json!({"name": "tinycpu", "cpus": 0.05}),
            serde_json::json!({"name": "tinymem", "memory_mb": 32}),
            serde_json::json!({"name": "ovf", "memory_mb": u64::MAX}),
        ] {
            let (err, _) = call(&u, "sandbox_create", args.clone()).await.unwrap();
            assert!(err, "{args}");
        }
        assert_eq!(u.be.store.lock().unwrap().len(), 2);
        u.stop.cancel();
    }

    #[test]
    fn runtime_errors_do_not_leak_details() {
        assert_eq!(
            rt_msg(RtError::Other(
                "open /home/me/.local/share/containers: denied".into()
            )),
            "node error"
        );
        assert_eq!(
            rt_msg(RtError::Unavailable(
                "podman at /run/user/1000/podman.sock".into()
            )),
            "node error"
        );
        assert_eq!(rt_msg(RtError::Rejected("busy".into())), "busy");
    }

    /// Raw HTTP/1.1 POST /mcp; returns (status, body).
    async fn post(addr: SocketAddr, host: &str, tok: Option<&str>, body: &str) -> (u16, String) {
        post_raw(
            addr,
            host,
            tok.map(|t| format!("Bearer {t}")).as_deref(),
            body,
        )
        .await
    }

    /// `auth` is the raw Authorization header value.
    async fn post_raw(
        addr: SocketAddr,
        host: &str,
        auth: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let auth = auth
            .map(|t| format!("Authorization: {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        let t = String::from_utf8_lossy(&out).to_string();
        let code = t
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, t)
    }

    const CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"node_info","arguments":{}}}"#;

    #[tokio::test]
    async fn no_token_401_and_valid_token_calls_tool() {
        let u = up().await;
        let h = u.addr.to_string();
        assert_eq!(post(u.addr, &h, None, CALL).await.0, 401);
        assert_eq!(post(u.addr, &h, Some("nope"), CALL).await.0, 401);
        let (c, body) = post(u.addr, &h, Some(&u.tok), CALL).await;
        assert_eq!(c, 200, "{body}");
        assert!(body.contains("ctnode"), "{body}");
        u.stop.cancel();
    }

    #[tokio::test]
    async fn revoked_token_401_on_next_request() {
        let u = up().await;
        let h = u.addr.to_string();
        let (_, tok2) = crate::mcp_token::new(u.state.path()).unwrap();
        assert_eq!(post(u.addr, &h, Some(&u.tok), CALL).await.0, 200);
        assert!(crate::mcp_token::revoke(u.state.path(), &u.id).unwrap());
        assert_eq!(post(u.addr, &h, Some(&u.tok), CALL).await.0, 401);
        assert_eq!(post(u.addr, &h, Some(&tok2), CALL).await.0, 200);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn foreign_host_403_localhost_ok() {
        let u = up().await;
        assert_eq!(
            post(u.addr, "evil.example.com", Some(&u.tok), CALL).await.0,
            403
        );
        assert_eq!(
            post(
                u.addr,
                &format!("localhost:{}", u.addr.port()),
                Some(&u.tok),
                CALL
            )
            .await
            .0,
            200
        );
        assert_eq!(
            post(
                u.addr,
                &format!("[::1]:{}", u.addr.port()),
                Some(&u.tok),
                CALL
            )
            .await
            .0,
            200
        );
        u.stop.cancel();
    }

    #[tokio::test]
    async fn non_loopback_bind_is_refused() {
        let state = tempfile::tempdir().unwrap();
        crate::mcp_token::new(state.path()).unwrap();
        let store = Arc::new(TokenStore::new(state.path()));
        for a in ["0.0.0.0:0", "[::]:0"] {
            let bad = McpCfg {
                bind: a.parse().unwrap(),
            };
            assert!(
                start(&bad, store.clone(), Arc::new(FakeBe::default()))
                    .await
                    .is_err(),
                "{a}"
            );
        }
    }

    #[tokio::test]
    async fn empty_store_fails_closed() {
        let state = tempfile::tempdir().unwrap();
        let e = start(
            &cfg(),
            Arc::new(TokenStore::new(state.path())),
            Arc::new(FakeBe::default()),
        )
        .await
        .err()
        .expect("must fail");
        assert!(e.to_string().contains("token"), "{e}");
    }

    #[tokio::test]
    async fn rate_limit_429_after_burst() {
        let u = up().await;
        let h = u.addr.to_string();
        let mut codes = vec![];
        for _ in 0..25 {
            codes.push(post(u.addr, &h, Some(&u.tok), CALL).await.0);
        }
        assert!(codes[..20].iter().all(|c| *c == 200), "{codes:?}");
        assert!(codes[20..].contains(&429), "{codes:?}");
        u.stop.cancel();
    }

    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

    #[tokio::test]
    async fn non_call_requests_do_not_spend_call_budget() {
        let u = up().await;
        let h = u.addr.to_string();
        for _ in 0..25 {
            assert_ne!(post(u.addr, &h, Some(&u.tok), INIT).await.0, 429);
        }
        let mut codes = vec![];
        let mut last = String::new();
        for _ in 0..30 {
            let (c, t) = post(u.addr, &h, Some(&u.tok), CALL).await;
            codes.push(c);
            last = t;
        }
        assert!(codes[..20].iter().all(|c| *c == 200), "{codes:?}");
        assert!(codes[20..].contains(&429), "{codes:?}");
        assert!(last.to_ascii_lowercase().contains("retry-after"), "{last}");
        u.stop.cancel();
    }

    #[tokio::test]
    async fn flood_of_non_call_requests_hits_general_cap() {
        let u = up().await;
        let h = u.addr.to_string();
        let mut got429 = false;
        for _ in 0..130 {
            got429 |= post(u.addr, &h, Some(&u.tok), INIT).await.0 == 429;
        }
        assert!(got429);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn batch_counts_each_call_and_bad_body_counts_as_call() {
        let u = up().await;
        let h = u.addr.to_string();
        let c = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"node_info","arguments":{}}}"#;
        let n = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let batch = |k: usize| {
            format!(
                "[{}]",
                std::iter::repeat_n(c, k)
                    .chain([n])
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        // refill is 1 token/s, so margins below are several seconds wide
        // 19 calls (+1 notification) spend 19 of 20; a second batch of 10 does not fit (429 with Retry-After)
        assert_ne!(post(u.addr, &h, Some(&u.tok), &batch(19)).await.0, 429);
        let (c10, t10) = post(u.addr, &h, Some(&u.tok), &batch(10)).await;
        assert_eq!(c10, 429);
        assert!(t10.to_ascii_lowercase().contains("retry-after"), "{t10}");
        // unparsable bodies count as calls: the bucket drains within a few of them
        let mut codes = vec![];
        for _ in 0..25 {
            codes.push(post(u.addr, &h, Some(&u.tok), "{not json").await.0);
        }
        assert!(codes.contains(&429), "{codes:?}");
        u.stop.cancel();
    }

    #[tokio::test]
    async fn batch_larger_than_burst_is_413_not_endless_429() {
        let u = up().await;
        let h = u.addr.to_string();
        let c = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"node_info","arguments":{}}}"#;
        let b = format!(
            "[{}]",
            std::iter::repeat_n(c, 21).collect::<Vec<_>>().join(",")
        );
        let (code, t) = post(u.addr, &h, Some(&u.tok), &b).await;
        assert_eq!(code, 413, "{t}");
        assert!(t.contains("max 20"), "{t}");
        u.stop.cancel();
    }

    #[test]
    fn count_calls_is_fail_closed() {
        assert_eq!(
            count_calls(br#"{"method":"tools/call","method":"ping"}"#),
            1
        );
        assert_eq!(
            count_calls(br#"{"method":"ping","method":"tools/call"}"#),
            1
        );
        assert_eq!(count_calls(br#"{"method":"tools\/call"}"#), 1);
        assert_eq!(count_calls(br#"{"method":"ping"}"#), 0);
        assert_eq!(
            count_calls(br#"{"method":"ping"}"#),
            0,
            "escapes are decoded"
        );
        assert_eq!(count_calls(br#"[{"method":"ping"},{"method":"tools/call","method":"ping"},{"method":"tools/call"}]"#), 2);
        assert_eq!(count_calls(b"{not json"), 1);
        assert_eq!(count_calls(b"5"), 1);
        assert_eq!(count_calls(br#"{"id":1}"#), 1);
    }

    #[tokio::test]
    async fn bad_auth_locks_ip_before_verify() {
        let u = up().await;
        let h = u.addr.to_string();
        for _ in 0..21 {
            let _ = post(u.addr, &h, Some("wrong"), CALL).await;
        }
        assert_eq!(post(u.addr, &h, Some("wrong"), CALL).await.0, 429);
        assert_eq!(post(u.addr, &h, None, CALL).await.0, 429);
        assert_eq!(post(u.addr, &h, Some(&u.tok), CALL).await.0, 429);
        u.stop.cancel();
    }

    #[test]
    fn origin_check_allows_empty_and_loopback_only() {
        let g = Gate {
            guard: Arc::new(Guard::new()),
            store: Arc::new(TokenStore::new(std::path::Path::new("/nonexistent"))),
            events: Arc::new(crate::events::NoopSink),
            audit_limiter: Mutex::new(AuditWindow::new(Instant::now())),
        };
        for ok in [
            "",
            "http://127.0.0.1",
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://localhost:3000",
            "http://[::1]",
            "http://[::1]:9090",
            "HTTP://LOCALHOST:1234",
        ] {
            assert!(g.origin_ok(ok), "expected allowed origin: {ok:?}");
        }
        for bad in [
            "null",
            "https://127.0.0.1:8080",
            "http://evil.com",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "http://127.0.0.1@evil.com",
            "http://[::1]evil",
            "http://localhost:99999",
            "http://localhost:abc",
            "http://127.0.0.1/path",
        ] {
            assert!(!g.origin_ok(bad), "expected rejected origin: {bad:?}");
        }
    }

    #[test]
    fn buckets_map_is_pruned_and_capped() {
        let g = Guard::new();
        let t0 = Instant::now();
        for i in 0..MAX_BUCKETS {
            assert!(g.take_at(format!("old:{i}"), 1.0, 60.0, 20.0, t0));
        }
        let t1 = t0 + BUCKET_TTL + Duration::from_secs(1);
        assert!(g.take_at("fresh".into(), 1.0, 60.0, 20.0, t1));
        assert_eq!(g.buckets.lock().unwrap().len(), 1);
        for i in 0..(MAX_BUCKETS + 200) {
            assert!(g.take_at(format!("live:{i}"), 1.0, 60.0, 20.0, t1));
        }
        assert!(g.buckets.lock().unwrap().len() <= MAX_BUCKETS);
    }

    #[tokio::test]
    async fn gate_emits_audit_events_for_host_origin_auth_and_ratelimit() {
        let u = up().await;
        let h = u.addr.to_string();
        assert_eq!(post(u.addr, "evil.example.com", Some(&u.tok), CALL).await.0, 403);
        let mut s = tokio::net::TcpStream::connect(u.addr).await.unwrap();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {h}\r\nOrigin: http://evil.example\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{CALL}",
            u.tok,
            CALL.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 403"));
        assert_eq!(post(u.addr, &h, Some("bad-secret-tok"), CALL).await.0, 401);
        for _ in 0..25 {
            let _ = post(u.addr, &h, Some(&u.tok), CALL).await;
        }
        let actions: Vec<String> = u
            .be
            .sink
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == EventKind::Audit)
            .filter_map(|e| e.data.get("action").and_then(|a| a.as_str()).map(String::from))
            .collect();
        for want in [
            "mcp_rejected_host",
            "mcp_rejected_origin",
            "mcp_auth_failed",
            "mcp_rate_limited",
        ] {
            assert!(actions.contains(&want.to_string()), "missing {want} in {actions:?}");
        }
        let serialized = format!("{:?}", *u.be.sink.0.lock().unwrap());
        assert!(!serialized.contains("bad-secret-tok"));
        assert!(!serialized.contains(&u.tok));
        u.stop.cancel();
    }

    #[tokio::test]
    async fn gate_rate_limits_audit_events_and_resets() {
        let sink = Arc::new(crate::events::VecSink::default());
        let g = Gate {
            guard: Arc::new(Guard::new()),
            store: Arc::new(TokenStore::new(std::path::Path::new("/nonexistent"))),
            events: sink.clone(),
            audit_limiter: Mutex::new(AuditWindow::new(Instant::now())),
        };
        let t0 = Instant::now();
        for _ in 0..(AUDIT_MAX_PER_SEC + 30) {
            g.audit_at("mcp", serde_json::json!({ "action": "mcp_rejected_host" }), t0);
        }
        assert_eq!(sink.0.lock().unwrap().len(), AUDIT_MAX_PER_SEC as usize);
        g.audit_at(
            "mcp",
            serde_json::json!({ "action": "mcp_rejected_host" }),
            t0 + AUDIT_WINDOW,
        );
        assert_eq!(sink.0.lock().unwrap().len(), AUDIT_MAX_PER_SEC as usize + 1);

        let u = up().await;
        for _ in 0..(AUDIT_MAX_PER_SEC + 20) {
            assert_eq!(post(u.addr, "evil.example.com", Some(&u.tok), CALL).await.0, 403);
        }
        let audit_count = u
            .be
            .sink
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == EventKind::Audit)
            .count();
        assert_eq!(audit_count, AUDIT_MAX_PER_SEC as usize);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn missing_header_does_not_count_toward_lockout() {
        let u = up().await;
        let h = u.addr.to_string();
        for _ in 0..40 {
            assert_eq!(post(u.addr, &h, None, CALL).await.0, 401);
        }
        // counter untouched: one wrong token is still a plain 401
        assert_eq!(post(u.addr, &h, Some("wrong"), CALL).await.0, 401);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn authorization_tolerates_tabs_and_extra_spaces() {
        let u = up().await;
        let h = u.addr.to_string();
        for v in [
            format!("Bearer \t {}", u.tok),
            format!("bearer   {}", u.tok),
            format!("Bearer\t{}", u.tok),
        ] {
            assert_eq!(post_raw(u.addr, &h, Some(&v), CALL).await.0, 200, "{v:?}");
        }
        assert_eq!(
            post_raw(u.addr, &h, Some(&format!("Bearer {} extra", u.tok)), CALL)
                .await
                .0,
            401
        );
        assert_eq!(
            post_raw(u.addr, &h, Some(&format!("Basic {}", u.tok)), CALL)
                .await
                .0,
            401
        );
        u.stop.cancel();
    }

    #[test]
    fn window_slides_and_lock_expires() {
        let g = Guard::new();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..19 {
            assert!(!g.reject_at(ip, true, t0));
        }
        // the 19 old failures aged out of the 10 min window: this one is only #1
        let t1 = t0 + FAIL_WINDOW + Duration::from_secs(1);
        assert!(!g.reject_at(ip, true, t1));
        assert!(!g.reject_at(ip, false, t1));
        // reach the limit, lock, then let the lock expire
        for _ in 0..19 {
            assert!(!g.reject_at(ip, true, t1));
        }
        assert!(g.reject_at(ip, false, t1));
        assert!(!g.reject_at(ip, false, t1 + LOCK_FOR + Duration::from_secs(1)));
    }

    #[test]
    fn ipv6_tracked_per_slash_64() {
        let g = Guard::new();
        let t = Instant::now();
        for i in 0..20u16 {
            let ip: IpAddr = format!("2001:db8:1:2::{:x}", i + 1).parse().unwrap();
            g.reject_at(ip, true, t);
        }
        let other: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        assert!(g.reject_at(other, false, t));
        let diff: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(!g.reject_at(diff, false, t));
    }

    #[test]
    fn fail_map_is_capped() {
        let g = Guard::new();
        for i in 0..(MAX_TRACKED_IPS as u32 + 500) {
            g.reject(IpAddr::from(std::net::Ipv4Addr::from(i + 1)), true);
        }
        assert!(g.fails.lock().unwrap().len() <= MAX_TRACKED_IPS);
    }

    #[test]
    fn heavy_semaphore_has_four_permits() {
        assert_eq!(Guard::new().heavy().available_permits(), 4);
    }

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
        type Writer = Buf;
        fn make_writer(&'a self) -> Buf {
            self.clone()
        }
    }

    #[tokio::test]
    async fn logs_never_contain_token() {
        // global subscriber (set once): scoped ones race with callsites other tests cached as disabled
        static BUF: std::sync::OnceLock<Buf> = std::sync::OnceLock::new();
        let buf = BUF.get_or_init(Buf::default).clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();
        tracing::subscriber::set_global_default(sub)
            .expect("no other global subscriber in this test binary");
        let u = up().await;
        let h = u.addr.to_string();
        assert_eq!(post(u.addr, &h, Some(&u.tok), CALL).await.0, 200);
        assert_eq!(
            post(u.addr, &h, Some("supersecretwrongtoken"), CALL)
                .await
                .0,
            401
        );
        let log = String::from_utf8_lossy(&buf.0.lock().unwrap()).to_string();
        assert!(log.contains("auth failed"), "{log}");
        assert!(
            !log.contains(&u.tok) && !log.contains("supersecretwrongtoken"),
            "{log}"
        );
        u.stop.cancel();
    }

    /// The daemon's `{"err":{"msg":..}}` (not-ready, protocol errors) reaches the stdio client verbatim.
    #[tokio::test]
    async fn stdio_passes_daemon_msg_errors_through() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("cli");
        std::fs::create_dir_all(&dir).unwrap();
        let l = tokio::net::UnixListener::bind(dir.join("ctnode.sock")).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut s = BufReader::new(s);
            let mut line = String::new();
            s.read_line(&mut line).await.unwrap();
            s.get_mut()
                .write_all(b"{\"err\":{\"msg\":\"node not ready\"}}\n")
                .await
                .unwrap();
        });
        let t = NodeTools::remote(state.path());
        assert_eq!(
            t.op_sock(RpcOp::List {}).await.unwrap_err(),
            "node not ready"
        );
    }

    /// stdio mode against a fake daemon on a unix socket: initialize -> tools/list -> a call that must reach the daemon.
    #[tokio::test]
    async fn stdio_forwards_tools_to_the_daemon_socket() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("cli");
        std::fs::create_dir_all(&dir).unwrap();
        let l = tokio::net::UnixListener::bind(dir.join("ctnode.sock")).unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let mut s = BufReader::new(s);
                let mut line = String::new();
                s.read_line(&mut line).await.unwrap();
                assert!(line.contains("\"list\""), "{line}");
                let reply = b"{\"ok\":{\"items\":[],\"r\":\"list\"}}\n";
                s.get_mut().write_all(reply).await.unwrap();
            }
        });
        let (cr, sw) = tokio::io::duplex(65536);
        let (sr, mut cw) = tokio::io::duplex(65536);
        tokio::spawn(serve_rw(NodeTools::remote(state.path()), sr, sw));
        let mut cr = BufReader::new(cr);
        let mut out = String::new();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
        cw.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        cr.read_line(&mut out).await.unwrap();
        assert!(out.contains("\"result\""), "{out}");
        let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        cw.write_all(format!("{note}\n").as_bytes()).await.unwrap();
        let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        cw.write_all(format!("{list}\n").as_bytes()).await.unwrap();
        out.clear();
        cr.read_line(&mut out).await.unwrap();
        for t in [
            "node_info",
            "sandbox_create",
            "sandbox_exec",
            "sandbox_file",
            "sandbox_control",
            "sandbox_query",
            "task_report",
        ] {
            assert!(out.contains(t), "{t} missing: {out}");
        }
        let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_query","arguments":{}}}"#;
        cw.write_all(format!("{call}\n").as_bytes()).await.unwrap();
        out.clear();
        cr.read_line(&mut out).await.unwrap();
        assert!(
            out.contains("items") && !out.contains("\"isError\":true"),
            "{out}"
        );
    }

    fn outcomes(u: &Up) -> Vec<UsageEvent> {
        let all = u.be.sink.0.lock().unwrap();
        all.iter()
            .filter(|e| e.kind == EventKind::Outcome)
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn lifecycle_and_exec_events_carry_the_token_id() {
        let u = up().await;
        for (tool, args) in [
            (
                "sandbox_create",
                serde_json::json!({"name": "x"}),
            ),
            (
                "sandbox_exec",
                serde_json::json!({"name": "x", "argv": ["true"]}),
            ),
            (
                "sandbox_control",
                serde_json::json!({"name": "x", "action": "delete"}),
            ),
        ] {
            call(&u, tool, args).await.unwrap();
        }
        let got = u.be.sink.0.lock().unwrap().clone();
        assert_eq!(got.len(), 3, "{got:?}");
        for e in &got {
            assert_eq!(e.actor.as_deref(), Some(u.id.as_str()), "{:?}", e.kind);
        }
    }

    #[tokio::test]
    async fn task_report_records_outcome_with_token_id_and_clean_note() {
        let u = up().await;
        call(&u, "sandbox_create", serde_json::json!({"name": "x"}))
            .await
            .unwrap();
        let args = serde_json::json!({"task": "ctnode-0021.t3", "status": "ok", "sandbox": "x", "purpose": "build", "note": "a\nb\u{1b}c"});
        let (err, t) = call(&u, "task_report", args).await.unwrap();
        assert!(!err, "{t}");
        assert_eq!(jv(&t), serde_json::json!({"recorded": true}));
        // the longest multibyte note must not push task/status out of the bounded data
        let task = "t".repeat(64);
        let args = serde_json::json!({"task": task, "status": "partial", "note": "ệ".repeat(200)});
        let (err, t) = call(&u, "task_report", args).await.unwrap();
        assert!(!err, "{t}");
        let got = outcomes(&u);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].sb.as_deref(), Some("l-x"));
        assert_eq!(got[0].actor.as_deref(), Some(u.id.as_str()));
        assert_eq!(
            got[0].data,
            serde_json::json!({"task": "ctnode-0021.t3", "status": "ok", "purpose": "build", "note": "abc"})
        );
        assert_eq!(got[1].sb, None);
        assert_eq!(got[1].data["task"], task.as_str());
        assert_eq!(got[1].data["status"], "partial");
        assert!(got[1].data["note"].as_str().unwrap().starts_with('ệ'));
        u.stop.cancel();
    }

    #[tokio::test]
    async fn task_report_rejects_bad_input_and_foreign_sandboxes() {
        let u = up().await;
        u.be.store
            .lock()
            .unwrap()
            .extend([
                "u1-x".into(),
            ]);
        let base = serde_json::json!({"task": "t", "status": "ok"});
        for (k, v) in [
            ("task", serde_json::json!("")),
            ("task", serde_json::json!("a b")),
            ("task", serde_json::json!("t".repeat(65))),
            ("status", serde_json::json!("done")),
            ("purpose", serde_json::json!("")),
            ("purpose", serde_json::json!("p".repeat(33))),
            ("note", serde_json::json!("n".repeat(201))),
        ] {
            let mut args = base.clone();
            args[k] = v;
            let (err, t) = call(&u, "task_report", args.clone()).await.unwrap();
            assert!(err && t.starts_with("invalid "), "{args}: {t}");
        }
        for name in ["nope", "u1-x", "y"] {
            let mut args = base.clone();
            args["sandbox"] = name.into();
            let (err, t) = call(&u, "task_report", args).await.unwrap();
            assert_eq!((err, t.as_str()), (true, "not found"), "{name}");
        }
        assert!(outcomes(&u).is_empty());
        u.stop.cancel();
    }

    #[tokio::test]
    async fn task_report_spends_the_call_budget() {
        let u = up().await;
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"task_report","arguments":{"task":"t","status":"ok"}}}"#;
        let mut codes = vec![];
        for _ in 0..=RATE_BURST as usize {
            codes.push(post(u.addr, &u.addr.to_string(), Some(&u.tok), body).await.0);
        }
        assert_eq!(codes.pop(), Some(429));
        assert!(codes.iter().all(|c| *c == 200), "{codes:?}");
        assert_eq!(outcomes(&u).len(), RATE_BURST as usize);
        u.stop.cancel();
    }

    #[tokio::test]
    async fn stdio_lists_seven_tools_and_refuses_task_report() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let state = tempfile::tempdir().unwrap();
        let (cr, sw) = tokio::io::duplex(65536);
        let (sr, mut cw) = tokio::io::duplex(65536);
        tokio::spawn(serve_rw(NodeTools::remote(state.path()), sr, sw));
        let mut cr = BufReader::new(cr);
        let mut out = String::new();
        for m in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        ] {
            cw.write_all(format!("{m}\n").as_bytes()).await.unwrap();
            if m.contains("\"id\"") {
                out.clear();
                cr.read_line(&mut out).await.unwrap();
            }
        }
        assert_eq!(jv(&out)["result"]["tools"].as_array().unwrap().len(), 7);
        let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"task_report","arguments":{"task":"t","status":"ok"}}}"#;
        cw.write_all(format!("{call}\n").as_bytes()).await.unwrap();
        out.clear();
        cr.read_line(&mut out).await.unwrap();
        assert!(out.contains("needs the HTTP MCP frontend"), "{out}");
    }

    #[test]
    fn valid_ext_id_rejects_traversal_and_malformed() {
        assert!(valid_ext_id("ext:app:firefox"));
        assert!(valid_ext_id("ext:app:my-app_1.2"));
        let max_part = "a".repeat(64);
        assert!(valid_ext_id(&format!("ext:{max_part}:{max_part}")));

        let too_long = "a".repeat(65);
        for bad in [
            "ext:app:..",
            "ext:..:.",
            "ext:.:app",
            "ext:app:.",
            "ext:app:",
            "ext::a",
            "ext:app:---",
            "ext:app:...",
            "ext:app:a:b",
            "ext:app",
            "app:firefox",
            &format!("ext:{too_long}:a"),
            &format!("ext:app:{too_long}"),
        ] {
            assert!(!valid_ext_id(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn parse_port_arg_formats() {
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();

        let auto = parse_port_arg("3000").unwrap();
        assert_eq!(auto.bind, loopback);
        assert!(auto.host >= 1024, "expected port >= 1024, got {}", auto.host);
        assert_eq!(auto.container, 3000);

        let auto_zero = parse_port_arg("0:3000").unwrap();
        assert_eq!(auto_zero.bind, loopback);
        assert!(auto_zero.host >= 1024);
        assert_eq!(auto_zero.container, 3000);

        let mapped = parse_port_arg("8080:3000").unwrap();
        assert_eq!(
            mapped,
            PortMap {
                host: 8080,
                container: 3000,
                bind: loopback,
            }
        );

        let bound = parse_port_arg("0.0.0.0:20000:3000").unwrap();
        assert_eq!(
            bound,
            PortMap {
                host: 20000,
                container: 3000,
                bind: "0.0.0.0".parse().unwrap(),
            }
        );

        assert!(parse_port_arg("not-a-port").is_err());
        assert!(parse_port_arg("0").is_err());
        assert!(parse_port_arg("0:0").is_err());
    }

    #[tokio::test]
    async fn sandbox_create_rejects_too_many_ports() {
        let u = up().await;
        let ports: Vec<String> = (0..=ctcommon::MAX_PORTS)
            .map(|i| format!("{}:{}", 20000 + i, 3000 + i))
            .collect();
        let (err, t) = call(
            &u,
            "sandbox_create",
            serde_json::json!({
                "name": "p-many",
                "egress": "direct",
                "ports": ports,
            }),
        )
        .await
        .unwrap();
        assert!(err, "{t}");
        assert!(t.contains("too many ports"), "{t}");
        u.stop.cancel();
    }

    #[tokio::test]
    async fn sandbox_create_ports_requires_direct_egress_and_returns_ports() {
        let u = up().await;

        let (err, t) = call(
            &u,
            "sandbox_create",
            serde_json::json!({"name": "p1", "ports": ["8080:3000"]}),
        )
        .await
        .unwrap();
        assert!(err, "{t}");
        assert_eq!(
            t,
            "ports require egress=\"direct\" (specify egress: \"direct\" explicitly)"
        );

        let (err, t) = call(
            &u,
            "sandbox_create",
            serde_json::json!({"name": "p1", "egress": "bogus"}),
        )
        .await
        .unwrap();
        assert!(err, "{t}");
        assert!(t.contains("invalid egress"), "{t}");

        let (err, t) = call(
            &u,
            "sandbox_create",
            serde_json::json!({
                "name": "p2",
                "egress": "direct",
                "ports": ["3000", "8080:3000"]
            }),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        let v = jv(&t);
        assert!(v["id"].as_str().is_some(), "{v}");
        let ports = v["ports"].as_array().expect("ports array in response");
        assert_eq!(ports.len(), 2, "{ports:?}");
        let first = ports[0].as_str().unwrap();
        assert!(
            first.starts_with("127.0.0.1:") && first.ends_with("->3000"),
            "{first}"
        );
        assert_eq!(ports[1].as_str().unwrap(), "127.0.0.1:8080->3000");
        u.stop.cancel();
    }

    #[tokio::test]
    async fn sandbox_control_expose_and_unexpose() {
        let u = up().await;

        let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": "exp1"}))
            .await
            .unwrap();
        assert!(!err, "{t}");

        // missing container_port fails
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp1", "action": "expose"}),
        )
        .await
        .unwrap();
        assert!(err, "{t}");
        assert!(t.contains("container_port"), "{t}");

        // expose loopback (auto host_port)
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp1", "action": "expose", "container_port": 8080, "ttl_secs": 60}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        let ep1 = jv(&t);
        let ep1_id = ep1["id"].as_str().expect("endpoint id").to_string();
        assert!(
            ep1["url"].as_str().unwrap().starts_with("http://127.0.0.1:"),
            "{ep1}"
        );
        assert_eq!(ep1["target_port"].as_u64(), Some(8080));
        assert!(ep1["expires_at"].as_u64().is_some());

        // public expose rejected under default loopback-only policy
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp1", "action": "expose", "container_port": 3000, "host_port": 20005, "public": true}),
        )
        .await
        .unwrap();
        assert!(err, "{t}");

        // cross-sandbox unexpose is rejected
        let (err, t) = call(&u, "sandbox_create", serde_json::json!({"name": "exp2"}))
            .await
            .unwrap();
        assert!(!err, "{t}");
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp2", "action": "unexpose", "endpoint_id": ep1_id}),
        )
        .await
        .unwrap();
        assert!(err, "{t}");
        assert!(t.contains("does not belong to sandbox"), "{t}");

        // unexpose by endpoint_id
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp1", "action": "unexpose", "endpoint_id": ep1_id}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        let v = jv(&t);
        assert_eq!(v["closed"].as_array().unwrap().len(), 1);

        // expose two endpoints, then unexpose all for sandbox
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp1", "action": "expose", "container_port": 8001}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp1", "action": "expose", "container_port": 8002}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");

        let (err, t) = call(
            &u,
            "sandbox_control",
            serde_json::json!({"name": "exp1", "action": "unexpose"}),
        )
        .await
        .unwrap();
        assert!(!err, "{t}");
        let v = jv(&t);
        assert_eq!(v["closed"].as_array().unwrap().len(), 2);

        u.stop.cancel();
    }
}
