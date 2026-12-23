//! Node agent: WS client (two-way auth), RPC dispatch onto a `Runtime`, monitor + egress wiring.
use crate::egress::proxy::{SystemResolver, TcpConnector};
use crate::join::NodeCreds;
use crate::guards::NodeGuards;
#[cfg(feature = "runtime-podman")]
use crate::local::LocalPodman;
use crate::monitor::{LimitStore, MonitorCfg};
use crate::pkgcache::{
    metrics::Metrics, serve_bound, server::ServerCfg, store::Store, upstream::UpstreamCfg,
};
use crate::pty_table::{PtyBackend, PtyTable};
use crate::recipe::NodeRecipe;
use crate::spec::{aptroot_cfg_dir, aptroot_cfg_files, pkgcache_cfg_dir, pkgcache_cfg_files};
#[cfg(test)]
use crate::wire::Applier;
use crate::wire::SandboxTable;
#[cfg(feature = "runtime-podman")]
use crate::wire::{self, Egress};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ctcommon::proto::{
    decode, encode, node_proof_msg, normalize_server_url, NodeEvent, NodeMsg, ProtoError, RpcOk,
    RpcOp, ServerMsg, MAX_FRAME, PROTO_VERSION,
};
use ctcommon::{EgressPolicy, NodeCapacity, RtError, Runtime};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, protocol::WebSocketConfig, Message,
};

pub struct AgentCfg {
    pub creds: NodeCreds,
    pub recipe: NodeRecipe,
    pub sock: PathBuf,
    pub monitor: MonitorCfg,
    /// limits.json lives here
    pub state_dir: PathBuf,
    /// loopback connect target (validated by `join::check_dial`); identity/proof still use creds.server
    pub dial: Option<url::Url>,
    /// Node roles advertised in Hello.features (empty = all roles)
    pub roles: Vec<ctcommon::NodeRole>,
    /// Node capacity tier advertised in Hello.features
    pub tier: ctcommon::NodeTier,
    /// Sandbox runtime driver (default: podman)
    pub driver: crate::driver::DriverKind,
    /// Node container topology (default: nested)
    pub topology: crate::recipe::Topology,
    /// Host path corresponding to `state_dir` when `topology == Topology::Sibling`
    pub host_state_dir: Option<PathBuf>,
    /// Optional directory containing extension manifests (`*.toml`)
    pub ext_dir: Option<PathBuf>,
    /// Minisign pubkeys (base64) the node owner trusts for extension binaries; never read from manifests
    pub ext_trusted_keys: Vec<String>,
}

pub async fn dispatch(rt: &dyn Runtime, op: RpcOp) -> Result<RpcOk, RtError> {
    Ok(match op {
        RpcOp::Create { spec } => RpcOk::Id {
            id: rt.create(&spec).await?,
        },
        RpcOp::Start { id } => unit(rt.start(&id).await)?,
        RpcOp::Stop { id, timeout_secs } => unit(rt.stop(&id, timeout_secs).await)?,
        RpcOp::Pause { id } => unit(rt.pause(&id).await)?,
        RpcOp::Unpause { id } => unit(rt.unpause(&id).await)?,
        RpcOp::Update { id, patch } => unit(rt.update(&id, patch).await)?,
        RpcOp::Restart { id } => unit(rt.restart(&id).await)?,
        RpcOp::Remove { id, purge_work } => unit(rt.remove(&id, purge_work).await)?,
        RpcOp::Find { key } => RpcOk::MaybeId {
            id: rt.find(&key).await?,
        },
        RpcOp::List {} => RpcOk::List {
            items: rt.list().await?,
        },
        RpcOp::Inspect { id } => RpcOk::Info {
            info: rt.inspect(&id).await?,
        },
        RpcOp::Logs { id, tail } => RpcOk::Bytes {
            data: rt.logs(&id, tail).await?,
        },
        RpcOp::Stats { id } => RpcOk::Json {
            v: rt.stats(&id).await?,
        },
        RpcOp::DiskUsed { id } => RpcOk::Disk {
            bytes: rt.disk_used(&id).await?,
        },
        RpcOp::Exec { id, req } => RpcOk::Exec {
            out: rt.exec(&id, req).await?,
        },
        RpcOp::ArchivePut { id, dir, tar_b64 } => {
            let tar = STANDARD
                .decode(tar_b64.as_bytes())
                .map_err(|_| RtError::Rejected("bad base64".into()))?;
            unit(rt.archive_put(&id, &dir, tar).await)?
        }
        RpcOp::Capacity {} => RpcOk::Capacity {
            cap: rt.capacity().await?,
        },
        // answered by `Hooks::local` (needs the node-side cache handle), never by the runtime
        RpcOp::PkgCacheStats {} | RpcOp::PkgCacheSet { .. } => {
            return Err(RtError::Rejected("unsupported_op".into()))
        }
        RpcOp::XferPutOpen { xfer, max } => unit(rt.xfer_put_open(&xfer, max).await)?,
        RpcOp::XferPutChunk {
            xfer,
            seq,
            data_b64,
        } => {
            let data = STANDARD
                .decode(data_b64.as_bytes())
                .map_err(|_| RtError::Rejected("bad base64".into()))?;
            unit(rt.xfer_put_chunk(&xfer, seq, data).await)?
        }
        RpcOp::XferPutCommit {
            id,
            xfer,
            path,
            archive,
            unpacked_max,
        } => {
            let (bytes, unpacked) = rt
                .xfer_put_commit(&id, &xfer, &path, archive, unpacked_max)
                .await?;
            RpcOk::XferDone { bytes, unpacked }
        }
        RpcOp::XferGetOpen {
            id,
            xfer,
            path,
            archive,
            max,
        } => RpcOk::XferSize {
            bytes: rt.xfer_get_open(&id, &xfer, &path, archive, max).await?,
        },
        RpcOp::XferGetRead { xfer, offset, len } => RpcOk::Bytes {
            data: rt.xfer_get_read(&xfer, offset, len).await?,
        },
        RpcOp::XferClose { xfer } => unit(rt.xfer_close(&xfer).await)?,
        RpcOp::DataSnapshot {
            id,
            vol,
            url,
            max,
            pause,
        } => {
            let (bytes, sha256) = rt.data_snapshot(&id, &vol, &url, max, pause).await?;
            RpcOk::SnapDone { bytes, sha256 }
        }
        RpcOp::DataRestore {
            vol,
            url,
            unpacked_max,
        } => {
            let (bytes, sha256) = rt.data_restore(&vol, &url, unpacked_max).await?;
            RpcOk::SnapDone { bytes, sha256 }
        }
        RpcOp::DataPurge { vol } => unit(rt.data_purge(&vol).await)?,
    })
}
fn unit(r: Result<(), RtError>) -> Result<RpcOk, RtError> {
    r.map(|_| RpcOk::Unit {})
}

/// Side effects around an RPC (egress table, limits). May turn a success into an error (fail closed).
#[async_trait::async_trait]
pub trait Hooks: Send + Sync {
    async fn after(&self, _op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
        res
    }
    /// Ops answered locally by the node (not the runtime); None = not mine.
    async fn local(&self, _op: &RpcOp) -> Option<Result<RpcOk, RtError>> {
        None
    }
    /// Extra Hello capability tags.
    fn features(&self) -> Vec<String> {
        vec![]
    }
    /// Resolves when the Hello features changed (a late gVisor PASS): the session ends so the next Hello carries them.
    async fn changed(&self) {
        std::future::pending::<()>().await
    }
}
pub struct NoHooks;
impl Hooks for NoHooks {}

/// Minimum disk delta required before `LiveCapacity::update` triggers a reconnect.
/// When hard disk quotas are unavailable (`quota_ready=false`), advertised disk tracks free host
/// space which fluctuates continuously; ignoring deltas below 256 MiB avoids reconnect churn.
pub const DISK_CHANGE_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;

/// Tracks the last advertised `NodeCapacity` and notifies waiters when schedulable capacity changes
/// (used so `--mode link` re-advertises headroom cleanly after local `cli`/`mcp` creates or removes).
#[derive(Clone)]
pub struct LiveCapacity {
    last: Arc<Mutex<Option<NodeCapacity>>>,
    version: Arc<std::sync::atomic::AtomicU64>,
    changed: Arc<Notify>,
}

impl LiveCapacity {
    pub fn new(changed: Arc<Notify>) -> Self {
        Self {
            last: Arc::new(Mutex::new(None)),
            version: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            changed,
        }
    }

    /// Record the initial capacity without incrementing version or notifying waiters.
    pub fn record(&self, cap: NodeCapacity) {
        *self.last.lock().unwrap() = Some(cap);
    }

    /// Update the live capacity snapshot. Returns `true` and notifies active waiters only when
    /// `cpus`, `memory_bytes` changed or `disk_bytes` shifted by at least
    /// `DISK_CHANGE_THRESHOLD_BYTES` (ignoring volatile `ram_used_pct` and small free-disk jitter).
    /// Uses `notify_waiters()` so updates during an active reconnect never leave a stale permit.
    pub fn update(&self, cap: NodeCapacity) -> bool {
        let mut g = self.last.lock().unwrap();
        let changed = match g.as_ref() {
            None => true,
            Some(prev) => !capacity_eq(prev, &cap),
        };
        if changed {
            *g = Some(cap);
            drop(g);
            self.version
                .fetch_add(1, std::sync::atomic::Ordering::Release);
            self.changed.notify_waiters();
        }
        changed
    }

    pub fn current(&self) -> Option<NodeCapacity> {
        self.last.lock().unwrap().clone()
    }

    pub fn version(&self) -> u64 {
        self.version.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn changed(&self) -> Arc<Notify> {
        self.changed.clone()
    }
}

/// Compare schedulable capacity fields, ignoring volatile `ram_used_pct` jitter and small
/// free-disk fluctuations (< `DISK_CHANGE_THRESHOLD_BYTES`).
pub fn capacity_eq(a: &NodeCapacity, b: &NodeCapacity) -> bool {
    a.cpus.to_bits() == b.cpus.to_bits()
        && a.memory_bytes == b.memory_bytes
        && a.disk_bytes.abs_diff(b.disk_bytes) < DISK_CHANGE_THRESHOLD_BYTES
}

/// Periodically polls `rt.capacity()` and notifies `live` whenever schedulable capacity shifts.
pub async fn watch_capacity(
    rt: Arc<dyn Runtime>,
    live: LiveCapacity,
    interval: Duration,
    stop: tokio_util::sync::CancellationToken,
) {
    if live.current().is_none() {
        if let Ok(cap) = rt.capacity().await {
            live.record(cap);
        }
    }
    let mut tick = tokio::time::interval(interval);
    // first tick fires immediately; skip it because we just seeded (or Hello reads initial capacity on connect)
    tick.tick().await;
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tick.tick() => {
                if let Ok(cap) = rt.capacity().await {
                    if live.update(cap) {
                        tracing::debug!(version = live.version(), "live capacity changed; scheduling link refresh");
                    }
                }
            }
        }
    }
}

/// Events from the monitor, kept across reconnects (bounded, drop-oldest) and flushed by the live session.
#[derive(Default)]
pub struct EventQueue {
    q: Mutex<VecDeque<NodeEvent>>,
    notify: Notify,
}
pub type Outbox = Arc<EventQueue>;
const EVENT_CAP: usize = 256;
const MAX_INFLIGHT: usize = 32;

impl EventQueue {
    pub fn push(&self, ev: NodeEvent) {
        let mut q = self.q.lock().unwrap();
        if q.len() >= EVENT_CAP {
            q.pop_front();
            tracing::warn!("event queue full: dropped the oldest event");
        }
        q.push_back(ev);
        drop(q);
        self.notify.notify_one();
    }
    pub fn peek(&self) -> Option<NodeEvent> {
        self.q.lock().unwrap().front().cloned()
    }
    pub fn pop(&self) {
        self.q.lock().unwrap().pop_front();
    }
    pub fn drain(&self) -> Vec<NodeEvent> {
        self.q.lock().unwrap().drain(..).collect()
    }
    pub fn len(&self) -> usize {
        self.q.lock().unwrap().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Clone, Copy)]
pub struct Backoff {
    pub min: Duration,
    pub max: Duration,
}
impl Default for Backoff {
    fn default() -> Self {
        Self {
            min: Duration::from_secs(1),
            max: Duration::from_secs(60),
        }
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Constant-time check of the server's HMAC proof. `server_url` = normalized `creds.server` (the identity), not the `--dial` URL.
pub fn verify_proof(
    secret: &str,
    server_url: &str,
    node_id: &str,
    nonce: &str,
    proof_hex: &str,
) -> bool {
    let Some(want) = hex_decode(proof_hex) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(node_proof_msg(server_url, node_id, nonce).as_bytes());
    mac.verify_slice(&want).is_ok()
}

fn ws_url(server: &url::Url) -> Result<String> {
    let mut u = server.clone();
    u.set_scheme(if matches!(server.scheme(), "https" | "wss") {
        "wss"
    } else {
        "ws"
    })
    .map_err(|_| anyhow!("scheme"))?;
    let p = format!("{}/ws", u.path().trim_end_matches('/'));
    u.set_path(&p);
    Ok(u.to_string())
}

/// (url to connect to, normalized identity URL for the HMAC proof). The proof ALWAYS binds to creds.server;
/// `dial` (loopback only, see `join::check_dial`) changes only where the socket goes.
pub fn dial_target(server: &url::Url, dial: Option<&url::Url>) -> Result<(String, String)> {
    let ident = ws_url(server)?;
    let server_norm = normalize_server_url(&ident).map_err(|e| anyhow!(e))?;
    let connect = match dial {
        Some(d) => {
            crate::join::check_dial(d)?;
            ws_url(d)?
        }
        None => ident,
    };
    Ok((connect, server_norm))
}

fn wire_text(m: &NodeMsg) -> Option<String> {
    match encode(m) {
        Ok(s) => Some(s),
        Err(e) => {
            // never send > MAX_FRAME: answer with a small error instead
            let NodeMsg::Resp { id, .. } = m else {
                return None;
            };
            let msg = if matches!(e, ProtoError::TooLarge { .. }) {
                "response too large"
            } else {
                "response not encodable"
            };
            encode(&NodeMsg::Resp {
                id: *id,
                result: Err(RtError::Other(msg.into())),
            })
            .ok()
        }
    }
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn send_msg(ws: &mut Ws, m: &NodeMsg) -> Result<()> {
    if let Some(s) = wire_text(m) {
        ws.send(Message::text(s)).await?;
    }
    Ok(())
}

/// One connection: connect, authenticate both ways, serve RPC until the socket closes.
/// At most `MAX_INFLIGHT` requests are read ahead: the read loop owns a permit BEFORE it spawns.
/// Returns Ok(true) if the session authenticated (used to reset the backoff).
pub async fn session(
    creds: &NodeCreds,
    rt: Arc<dyn Runtime>,
    hooks: Arc<dyn Hooks>,
    outbox: &Outbox,
) -> Result<bool> {
    session_with(creds, rt, hooks, outbox, None, None).await
}

/// `pty`: when set, the node advertises "pty1" and serves PTY sessions; all die with this connection.
pub async fn session_with(
    creds: &NodeCreds,
    rt: Arc<dyn Runtime>,
    hooks: Arc<dyn Hooks>,
    outbox: &Outbox,
    pty: Option<Arc<dyn PtyBackend>>,
    dial: Option<&url::Url>,
) -> Result<bool> {
    let (connect, server_norm) = dial_target(&creds.server, dial)?;
    let mut req = connect.into_client_request()?;
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", creds.node_token).parse()?,
    );
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let (mut ws, _) = tokio::time::timeout(
        Duration::from_secs(20),
        tokio_tungstenite::connect_async_with_config(req, Some(cfg), false),
    )
    .await
    .context("ws connect timeout")??;
    let nonce: String = (0..16)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect();
    let cap = rt.capacity().await.unwrap_or(NodeCapacity {
        cpus: 0.0,
        memory_bytes: 0,
        disk_bytes: 0,
        ram_used_pct: None,
    });
    let hello = NodeMsg::Hello {
        node_id: creds.node_id.clone(),
        version: PROTO_VERSION,
        nonce: nonce.clone(),
        capacity: cap,
        features: {
            let mut f = if pty.is_some() {
                vec!["pty1".to_string()]
            } else {
                vec![]
            };
            for tag in hooks.features() {
                if !f.contains(&tag) {
                    f.push(tag);
                }
            }
            f
        },
    };
    send_msg(&mut ws, &hello).await?;
    // server proof (constant-time) before anything else is accepted
    let proof = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(t))) => return Ok(decode::<ServerMsg>(t.as_str()).ok()),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(_)) | None => return Ok(None),
                Some(Err(e)) => return Err(anyhow::Error::from(e)),
            }
        }
    })
    .await
    .context("proof timeout")??;
    let ok = matches!(&proof, Some(ServerMsg::Proof { hmac }) if verify_proof(&creds.server_secret, &server_norm, &creds.node_id, &nonce, hmac));
    if !ok {
        if let Err(e) = send_msg(&mut ws, &NodeMsg::Auth { ok: false }).await {
            tracing::debug!("auth(false) not delivered: {e}");
        }
        if let Err(e) = ws.close(None).await {
            tracing::debug!("close: {e}");
        }
        bail!("server proof rejected");
    }
    send_msg(&mut ws, &NodeMsg::Auth { ok: true }).await?;

    let (tx, mut rx) = mpsc::channel::<NodeMsg>(64);
    // dropped when this fn returns (any path): kills every PTY session of this connection
    let ptys = pty.map(|b| PtyTable::new(b, tx.clone()));
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT));
    let mut permit: Option<tokio::sync::OwnedSemaphorePermit> = None;
    // late gVisor PASS: reconnect (fresh Hello) only once this session is idle; re-checked every 30s while busy
    let mut reconnect = false;
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        // peek, send, pop: an event survives a failed send
        while let Some(ev) = outbox.peek() {
            send_msg(&mut ws, &NodeMsg::Event { ev }).await?;
            outbox.pop();
        }
        let inflight = MAX_INFLIGHT - sem.available_permits() - usize::from(permit.is_some());
        if reconnect && session_idle(inflight, rx.len(), ptys.as_ref().map_or(0, |t| t.len())) {
            if let Err(e) = ws.close(None).await {
                tracing::debug!("close: {e}");
            }
            return Ok(true);
        }
        if permit.is_none() {
            // shortcut: while all MAX_INFLIGHT RPC slots are busy, PTY frames wait too (the socket is not read); fine for 32 slots, revisit if RPCs get long
            // no free slot: stop reading requests, keep draining replies/events
            tokio::select! {
                p = sem.clone().acquire_owned() => permit = Some(p?),
                Some(m) = rx.recv() => send_msg(&mut ws, &m).await?,
                _ = outbox.notify.notified() => {}
                _ = hooks.changed(), if !reconnect => reconnect = true,
                _ = tick.tick(), if reconnect => {}
            }
            continue;
        }
        tokio::select! {
            Some(m) = rx.recv() => send_msg(&mut ws, &m).await?,
            _ = outbox.notify.notified() => {}
            _ = hooks.changed(), if !reconnect => reconnect = true,
            _ = tick.tick(), if reconnect => {}
            m = ws.next() => match m {
                Some(Ok(Message::Text(t))) => match decode::<ServerMsg>(t.as_str()) {
                    Ok(ServerMsg::Req { id, op }) => {
                        let p = permit.take().expect("permit held");
                        let (rt, hooks, tx) = (rt.clone(), hooks.clone(), tx.clone());
                        tokio::spawn(async move {
                            let res = match hooks.local(&op).await {
                                Some(r) => r,
                                None => hooks.after(&op, dispatch(&*rt, op.clone()).await).await,
                            };
                            if tx.send(NodeMsg::Resp { id, result: res }).await.is_err() {
                                tracing::debug!("session gone before reply {id}");
                            }
                            drop(p);
                        });
                    }
                    Ok(ServerMsg::Ping { n }) => send_msg(&mut ws, &NodeMsg::Pong { n }).await?,
                    Ok(ServerMsg::Pty { sid, op }) => match &ptys {
                        Some(t) => t.handle(sid, op).await,
                        None => bail!("unexpected frame from server"),
                    },
                    Ok(ServerMsg::Proof { .. }) => bail!("unexpected frame from server"),
                    // A message this build cannot decode (newer server, e.g. an unknown RpcOp): answer the
                    // request by id when readable, else warn and skip. The session stays up (forward-compat).
                    Err(_) => match req_id(t.as_str()) {
                        Some(id) => send_msg(&mut ws, &NodeMsg::Resp { id, result: Err(RtError::Rejected("unsupported_op".into())) }).await?,
                        None => tracing::warn!("undecodable frame from server ignored"),
                    },
                },
                Some(Ok(Message::Close(_))) | None => return Ok(true),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(_)) => bail!("binary frame from server"),
                Some(Err(e)) => return Err(e.into()),
            }
        }
    }
}

/// A session may be cut for a feature re-advertise only with no RPC in flight, no queued reply and no PTY.
pub fn session_idle(inflight: usize, queued_replies: usize, ptys: usize) -> bool {
    inflight == 0 && queued_replies == 0 && ptys == 0
}

/// Reconnects forever with exponential backoff (reset after an authenticated session).
pub async fn run_loop(
    creds: NodeCreds,
    rt: Arc<dyn Runtime>,
    hooks: Arc<dyn Hooks>,
    outbox: Outbox,
    bo: Backoff,
) {
    run_loop_with(creds, rt, hooks, outbox, bo, None, None).await
}

pub async fn run_loop_with(
    creds: NodeCreds,
    rt: Arc<dyn Runtime>,
    hooks: Arc<dyn Hooks>,
    outbox: Outbox,
    bo: Backoff,
    pty: Option<Arc<dyn PtyBackend>>,
    dial: Option<url::Url>,
) {
    let mut delay = bo.min;
    loop {
        match session_with(
            &creds,
            rt.clone(),
            hooks.clone(),
            &outbox,
            pty.clone(),
            dial.as_ref(),
        )
        .await
        {
            Ok(_) => delay = bo.min,
            Err(e) => tracing::warn!("session ended: {e:#}"),
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(bo.max);
    }
}

/// Direct egress needs the node-side filter: only an applier command that worked enables it.
pub fn gate_direct(recipe: &mut NodeRecipe, applied: bool) {
    recipe.direct_egress_ready = applied;
}

/// The creating handle must carry the probed recipe (gvisor_ready gate used by check_create).
#[cfg(all(test, feature = "runtime-podman"))]
pub(crate) fn with_recipe(mut lp: LocalPodman, recipe: &NodeRecipe) -> Arc<LocalPodman> {
    lp.recipe = recipe.clone();
    Arc::new(lp)
}

/// Hard disk cap bring-up (no-op when `[disk_quota]` is off): ping the helper until it answers prjquota=true, then mark the
/// feature ready (`disk-hard` in the next Hello, forced by `changed`) and re-apply the cap to existing containers that have no
/// confirmed record. Until then (or if a re-apply fails) those keys stay under the soft monitor.
#[cfg(feature = "runtime-podman")]
pub(crate) fn start_disk_quota(lp: Arc<LocalPodman>, changed: Arc<tokio::sync::Notify>) {
    let Some(dq) = crate::disk_quota::DiskQuota::from_cfg(&lp.recipe.disk_quota) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            match dq.ping().await {
                Ok(()) => break,
                Err(e) => tracing::warn!("disk quota helper not ready: {e}; soft monitor stays on"),
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        lp.quota_state().set_ready(true);
        lp.reapply_disk_quota().await;
        changed.notify_one();
    });
}

/// Per-sandbox limits bookkeeping (egress state lives in `Egress`, driven by LocalPodman).
pub(crate) struct NodeHooks {
    pub(crate) guards: NodeGuards,
    /// Runtime of the active driver, already owner-scoped by the caller; there is no unscoped fallback.
    pub(crate) rt: Arc<dyn Runtime>,
    pub(crate) limits: Arc<LimitStore>,
    pub(crate) pk: Option<Arc<PkgCacheHandle>>,
    /// gVisor probe tags (`gvisor` or `gvisor-err:<code>`); replaced by a late PASS.
    pub(crate) gv: Arc<RwLock<Vec<String>>>,
    /// Signalled when `gv` changes after startup.
    pub(crate) gv_changed: Arc<tokio::sync::Notify>,
    pub(crate) roles: Vec<ctcommon::NodeRole>,
    pub(crate) tier: ctcommon::NodeTier,
    pub(crate) topology: crate::recipe::Topology,
    pub(crate) ext_features: Vec<String>,
}
#[async_trait::async_trait]
impl Hooks for NodeHooks {
    async fn local(&self, op: &RpcOp) -> Option<Result<RpcOk, RtError>> {
        local_pkgcache(self.pk.as_deref(), op)
    }
    fn features(&self) -> Vec<String> {
        let mut f = pkgcache_features(self.pk.as_deref());
        if self.guards.staging().is_some() {
            f.push("xfer1".to_string());
        }
        f.extend(self.gv.read().unwrap().clone());
        // only after a ping answered prjquota=true (see `start_disk_quota`)
        if self.guards.quota_state().is_ready() {
            f.push("disk-hard".to_string());
        }
        for tag in ctcommon::capability_tags(&self.roles, self.tier) {
            if !f.contains(&tag) {
                f.push(tag);
            }
        }
        let topo_tag = self.topology.feature_tag().to_string();
        if !f.contains(&topo_tag) {
            f.push(topo_tag);
        }
        for tag in &self.ext_features {
            if tag.starts_with("ext:") && !f.contains(tag) {
                f.push(tag.clone());
            }
        }
        f
    }
    async fn changed(&self) {
        self.gv_changed.notified().await
    }
    async fn after(&self, op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
        match (op, &res) {
            (RpcOp::Create { spec }, Ok(_)) => {
                self.limits.set(
                    &spec.key,
                    spec.disk_bytes,
                    spec.egress == EgressPolicy::ProxyAllowlist,
                );
                if spec.key.starts_with("l-") {
                    self.gv_changed.notify_waiters();
                }
            }
            (RpcOp::Remove { id, .. }, Ok(_)) => {
                // shortcut: `rt` is the server-owner list, so limits of local sandboxes (crun, Podman server view)
                // are dropped here too; predates the owner filter. Fix: diff against an unscoped list.
                match self.rt.list().await {
                    Ok(l) => {
                        let live: Vec<_> = l.iter().map(|s| s.key.clone()).collect();
                        for k in self.limits.snapshot().keys().filter(|k| !live.contains(k)) {
                            self.limits.remove(k);
                        }
                        // Only notify on local removals (do not diff shared `limits` against a server-scoped list).
                        if id.starts_with("l-") {
                            self.gv_changed.notify_waiters();
                        }
                    }
                    Err(e) => tracing::warn!("limits cleanup after remove: {e}"),
                }
            }
            _ => {}
        }
        res
    }
}

/// Startup egress: state from container labels first, then ONE apply; on failure nothing was applied.
// shortcut: Podman-only (egress rebuild reads container labels).
#[cfg(feature = "runtime-podman")]
pub async fn bring_up(egress: &Egress, lp: &LocalPodman) -> Result<Vec<wire::Found>> {
    egress
        .rebuild(lp)
        .await
        .context("egress state rebuild/apply")
}

/// Running package cache: bound address, its store/metrics, and the listener task.
pub struct PkgCacheHandle {
    /// Server override, memory only (the server re-sends after every Hello); false => pass-through (no store).
    pub enabled: Arc<std::sync::atomic::AtomicBool>,
    pub addr: std::net::SocketAddr,
    pub store: Arc<Store>,
    pub metrics: Arc<Metrics>,
    pub serve: tokio::task::JoinHandle<()>,
}

impl PkgCacheHandle {
    /// Aggregate counters + store totals only (no names, keys or paths).
    pub fn stats_json(&self) -> serde_json::Value {
        let mut v = self.metrics.snapshot();
        let s = self.store.stats();
        v["entries"] = s.entries.into();
        v["bytes"] = s.total_bytes.into();
        v
    }
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Writes the apt root-sandbox-user config that cache-off sandboxes mount (spec.rs mounts it only if the file exists).
/// Each step is attempted independently; failures are logged, never fatal.
pub fn write_aptroot_cfg(recipe: &NodeRecipe) {
    use std::os::unix::fs::PermissionsExt;
    let d = aptroot_cfg_dir(recipe);
    let (name, body) = aptroot_cfg_files();
    let f = d.join(&name);
    if let Err(e) = std::fs::create_dir_all(&d) {
        tracing::error!("aptroot cfg: mkdir {}: {e}", d.display());
        return;
    }
    if let Err(e) = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)) {
        tracing::error!("aptroot cfg: chmod dir {}: {e}", d.display());
    }
    if let Err(e) = std::fs::write(&f, body) {
        tracing::error!("aptroot cfg: write {}: {e}", f.display());
        return;
    }
    if let Err(e) = std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)) {
        tracing::error!("aptroot cfg: chmod {}: {e}", f.display());
    }
}

/// Starts the package cache if enabled, binding `0.0.0.0:<port>`. None when disabled, or on a setup/bind error (the cache is optional).
pub async fn start_pkgcache(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
) -> Option<PkgCacheHandle> {
    start_pkgcache_on(recipe, table, host_public, [0, 0, 0, 0]).await
}

/// Starts the package cache if enabled, binding `bind_ip:<port>`.
pub async fn start_pkgcache_on(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    bind_ip: [u8; 4],
) -> Option<PkgCacheHandle> {
    start_pkgcache_with_bind(
        recipe,
        table,
        host_public,
        Arc::new(SystemResolver),
        bind_ip,
    )
    .await
}

/// `start_pkgcache` with an injectable upstream resolver (tests must not touch real DNS/network).
#[cfg(test)]
async fn start_pkgcache_with(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    resolver: Arc<dyn crate::egress::proxy::Resolver>,
) -> Option<PkgCacheHandle> {
    start_pkgcache_with_bind(recipe, table, host_public, resolver, [0, 0, 0, 0]).await
}

async fn start_pkgcache_with_bind(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    resolver: Arc<dyn crate::egress::proxy::Resolver>,
    bind_ip: [u8; 4],
) -> Option<PkgCacheHandle> {
    let pk = recipe.pkg_cache.clone();
    write_aptroot_cfg(recipe);
    if !pk.enabled {
        return None;
    }
    let res: Result<PkgCacheHandle> = async {
        let store = Arc::new(
            Store::open(std::path::Path::new(&pk.dir), pk.clone()).context("pkgcache store")?,
        );
        // exactly the dir spec.rs mounts at /etc/ctcache (sibling of pkg_cache.dir; default dir = <state>/pkgcache)
        let cfgdir = pkgcache_cfg_dir(recipe);
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&cfgdir)?;
        std::fs::set_permissions(&cfgdir, std::fs::Permissions::from_mode(0o755))?;
        // shortcut: written in place (same inode). New sandboxes get their own copy at create time (spec::write_cfgs); the
        // in-place rewrite only matters for sandboxes created before that, which still bind-mount this dir/file;
        // a reader racing a node restart may briefly see an empty file.
        for (name, body) in pkgcache_cfg_files(pk.port) {
            let f = cfgdir.join(name);
            std::fs::write(&f, body)?;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644))?;
            // umask 077 must not hide them
        }
        let mut up = UpstreamCfg::new(resolver, Arc::new(TcpConnector));
        up.host_public = host_public;
        let metrics = Arc::new(Metrics::default());
        let scfg = ServerCfg::new(std::net::SocketAddr::from((bind_ip, pk.port)), pk);
        let enabled = scfg.enabled.clone();
        let (addr, serve) = serve_bound(scfg, store.clone(), table, Arc::new(up), metrics.clone())
            .await
            .context("pkgcache bind")?;
        Ok(PkgCacheHandle {
            enabled,
            addr,
            store,
            metrics,
            serve,
        })
    }
    .await;
    match res {
        Ok(h) => Some(h),
        Err(e) => {
            tracing::error!("pkgcache disabled: {e:#}");
            None
        }
    }
}

/// Hello tag: only when the cache is actually running.
pub fn pkgcache_features(h: Option<&PkgCacheHandle>) -> Vec<String> {
    if h.is_some() {
        vec!["pkgcache1".into()]
    } else {
        vec![]
    }
}

/// PkgCacheStats/PkgCacheSet; None when the cache is not running (or the op is not a cache op).
pub fn local_pkgcache(h: Option<&PkgCacheHandle>, op: &RpcOp) -> Option<Result<RpcOk, RtError>> {
    match (op, h) {
        (RpcOp::PkgCacheStats {}, Some(h)) => Some(Ok(RpcOk::Json { v: h.stats_json() })),
        (RpcOp::PkgCacheSet { enabled }, Some(h)) => {
            h.set_enabled(*enabled);
            Some(Ok(RpcOk::Unit {}))
        }
        (RpcOp::PkgCacheStats {} | RpcOp::PkgCacheSet { .. }, None) => {
            Some(Err(RtError::Rejected("pkgcache_off".into())))
        }
        _ => None,
    }
}

/// Full node: core (proxy, firewall, monitor) + the `link` frontend (WS loop), supervised.
pub async fn run(cfg: AgentCfg) -> Result<()> {
    let core = crate::core::NodeCore::start(cfg).await?;
    core.stop_below_floor().await;
    let fronts: Vec<Box<dyn crate::front::Frontend>> = vec![Box::new(crate::front::link::Link)];
    crate::front::supervise(core, fronts, tokio_util::sync::CancellationToken::new()).await
}

/// Request id of a `{"t":"req","id":N,..}` frame whose `op` this build cannot decode.
fn req_id(t: &str) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_str(t).ok()?;
    if v["t"] != "req" {
        return None;
    }
    v["id"].as_u64()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::{ExecOut, ExecReq, SandboxInfo, SandboxSpec, SandboxState};

    #[test]
    fn dial_changes_target_not_identity() {
        let server: url::Url = "https://sandbox.example.com/node".parse().unwrap();
        let dial: url::Url = "http://127.0.0.1:8080/node".parse().unwrap();
        let (c0, id0) = dial_target(&server, None).unwrap();
        let (c1, id1) = dial_target(&server, Some(&dial)).unwrap();
        assert_eq!(c0, "wss://sandbox.example.com/node/ws");
        assert_eq!(c1, "ws://127.0.0.1:8080/node/ws");
        assert_eq!(id0, id1, "proof identity must stay bound to creds.server");
        assert!(id1.contains("sandbox.example.com"));
        let bad: url::Url = "http://10.0.0.1/node".parse().unwrap();
        assert!(dial_target(&server, Some(&bad)).is_err());
    }

    /// Records the op name; every call answers with a fixed value.
    struct Fake(Mutex<Vec<&'static str>>);
    impl Fake {
        fn n(&self, s: &'static str) {
            self.0.lock().unwrap().push(s)
        }
    }
    #[async_trait::async_trait]
    impl Runtime for Fake {
        async fn create(&self, _: &SandboxSpec) -> Result<String, RtError> {
            self.n("create");
            Ok("c1".into())
        }
        async fn start(&self, _: &str) -> Result<(), RtError> {
            self.n("start");
            Ok(())
        }
        async fn stop(&self, _: &str, _: u64) -> Result<(), RtError> {
            self.n("stop");
            Ok(())
        }
        async fn restart(&self, _: &str) -> Result<(), RtError> {
            self.n("restart");
            Ok(())
        }
        async fn remove(&self, _: &str, _: bool) -> Result<(), RtError> {
            self.n("remove");
            Ok(())
        }
        async fn find(&self, _: &str) -> Result<Option<String>, RtError> {
            self.n("find");
            Ok(Some("c1".into()))
        }
        async fn list(&self) -> Result<Vec<SandboxState>, RtError> {
            self.n("list");
            Ok(vec![])
        }
        async fn inspect(&self, _: &str) -> Result<SandboxInfo, RtError> {
            self.n("inspect");
            Ok(SandboxInfo {
                key: "k".into(),
                image: "i".into(),
                state: "running".into(),
                started_at: None,
                limits: serde_json::json!({}),
            })
        }
        async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
            self.n("logs");
            Ok(b"x".to_vec())
        }
        async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
            self.n("stats");
            Ok(serde_json::json!({"a":1}))
        }
        async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
            self.n("disk");
            Ok(Some(7))
        }
        async fn exec(&self, _: &str, _: ExecReq) -> Result<ExecOut, RtError> {
            self.n("exec");
            Ok(ExecOut {
                stdout: vec![1],
                stderr: vec![],
                exit_code: Some(0),
                truncated: false,
                timed_out: false,
            })
        }
        async fn archive_put(&self, _: &str, _: &str, t: Vec<u8>) -> Result<(), RtError> {
            self.n("archive");
            assert_eq!(t, b"hi");
            Ok(())
        }
        async fn capacity(&self) -> Result<NodeCapacity, RtError> {
            self.n("cap");
            Ok(NodeCapacity {
                cpus: 1.0,
                memory_bytes: 2,
                disk_bytes: 3,
                ram_used_pct: None,
            })
        }
        async fn xfer_put_open(&self, x: &str, m: u64) -> Result<(), RtError> {
            self.n("xput_open");
            assert_eq!((x, m), ("a", 9));
            Ok(())
        }
        async fn xfer_put_chunk(&self, _: &str, q: u32, d: Vec<u8>) -> Result<(), RtError> {
            self.n("xput_chunk");
            assert_eq!((q, d.as_slice()), (2, &b"hi"[..]));
            Ok(())
        }
        async fn xfer_put_commit(
            &self,
            _: &str,
            _: &str,
            _: &str,
            ar: bool,
            _: u64,
        ) -> Result<(u64, u64), RtError> {
            self.n("xput_commit");
            Ok((5, if ar { 6 } else { 0 }))
        }
        async fn xfer_get_open(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: bool,
            _: u64,
        ) -> Result<u64, RtError> {
            self.n("xget_open");
            Ok(4)
        }
        async fn xfer_get_read(&self, _: &str, o: u64, l: u32) -> Result<Vec<u8>, RtError> {
            self.n("xget_read");
            assert_eq!((o, l), (3, 4));
            Ok(b"zz".to_vec())
        }
        async fn xfer_close(&self, _: &str) -> Result<(), RtError> {
            self.n("xclose");
            Ok(())
        }
    }

    #[tokio::test]
    async fn dispatch_routes_xfer_ops() {
        let f = Fake(Default::default());
        let ops = vec![
            (
                RpcOp::XferPutOpen {
                    xfer: "a".into(),
                    max: 9,
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::XferPutChunk {
                    xfer: "a".into(),
                    seq: 2,
                    data_b64: STANDARD.encode(b"hi"),
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::XferPutCommit {
                    id: "i".into(),
                    xfer: "a".into(),
                    path: "/w".into(),
                    archive: true,
                    unpacked_max: 1,
                },
                RpcOk::XferDone {
                    bytes: 5,
                    unpacked: 6,
                },
            ),
            (
                RpcOp::XferGetOpen {
                    id: "i".into(),
                    xfer: "a".into(),
                    path: "/w".into(),
                    archive: false,
                    max: 1,
                },
                RpcOk::XferSize { bytes: 4 },
            ),
            (
                RpcOp::XferGetRead {
                    xfer: "a".into(),
                    offset: 3,
                    len: 4,
                },
                RpcOk::Bytes {
                    data: b"zz".to_vec(),
                },
            ),
            (RpcOp::XferClose { xfer: "a".into() }, RpcOk::Unit {}),
        ];
        for (op, want) in ops {
            assert_eq!(dispatch(&f, op.clone()).await.unwrap(), want, "{op:?}");
        }
        assert_eq!(f.0.lock().unwrap().len(), 6);
        let bad = RpcOp::XferPutChunk {
            xfer: "a".into(),
            seq: 0,
            data_b64: "!!".into(),
        };
        assert!(matches!(dispatch(&f, bad).await, Err(RtError::Rejected(_))));
    }

    fn test_guards() -> NodeGuards {
        NodeGuards::new(Arc::new(crate::monitor::WorkMeter::new(
            "/nonexistent".into(),
            Duration::from_secs(10),
        )))
    }

    #[tokio::test]
    async fn hooks_run_on_guards_and_any_runtime() {
        let d = tempfile::tempdir().unwrap();
        let qs = Arc::new(crate::disk_quota::QuotaState::open(d.path().join("q.json")));
        let rt = Arc::new(Fake(Default::default()));
        let hooks = NodeHooks {
            guards: test_guards()
                .with_staging(d.path().join("xfer"))
                .with_quota_state(qs.clone()),
            rt: rt.clone(),
            limits: Arc::new(LimitStore::open(d.path().join("l.json"))),
            pk: None,
            gv: Default::default(),
            gv_changed: Default::default(),
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            topology: crate::recipe::Topology::Nested,
            ext_features: vec![],
        };
        let has = |t: &str| hooks.features().iter().any(|f| f == t);
        assert!(has("xfer1") && !has("disk-hard"));
        qs.set_ready(true);
        assert!(has("disk-hard"));
        hooks.limits.set("gone", 1, false);
        let rm = RpcOp::Remove {
            id: "c1".into(),
            purge_work: false,
        };
        hooks.after(&rm, Ok(RpcOk::Unit {})).await.unwrap();
        assert_eq!(*rt.0.lock().unwrap(), ["list"]);
        assert!(!hooks.limits.snapshot().contains_key("gone"));
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn hello_features_xfer1_only_with_staging() {
        let d = tempfile::tempdir().unwrap();
        let mk = |lp: LocalPodman| NodeHooks {
            guards: lp.guards().clone(),
            rt: Arc::new(Fake(Default::default())),
            limits: Arc::new(LimitStore::open(d.path().join("l.json"))),
            pk: None,
            gv: Arc::new(RwLock::new(vec![])),
            gv_changed: Default::default(),
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            topology: crate::recipe::Topology::Nested,
            ext_features: vec![],
        };
        assert!(!mk(LocalPodman::new("/x".into(), NodeRecipe::default()))
            .features()
            .iter()
            .any(|f| f == "xfer1"));
        let lp = LocalPodman::new("/x".into(), NodeRecipe::default())
            .with_staging(d.path().join("xfer"));
        let f = mk(lp).features();
        assert!(f.iter().any(|t| t == "xfer1"));
        assert!(f.iter().any(|t| t == "role:compute") && f.iter().any(|t| t == "tier:burst"));
    }

    fn spec() -> SandboxSpec {
        SandboxSpec {
            key: "k".into(),
            image: "i".into(),
            cpus: 1.0,
            cpu_weight: 1,
            memory_bytes: 1,
            swap_bytes: 1,
            pids: 1,
            nofile: 1,
            disk_bytes: 1,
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

    #[tokio::test]
    async fn dispatch_maps_all_ops() {
        let f = Fake(Default::default());
        let ereq = ExecReq {
            argv: vec![],
            workdir: None,
            env: vec![],
            timeout_secs: 1,
            cap: 1,
        };
        let ops = vec![
            (
                RpcOp::Create { spec: spec() },
                RpcOk::Id { id: "c1".into() },
            ),
            (RpcOp::Start { id: "a".into() }, RpcOk::Unit {}),
            (
                RpcOp::Stop {
                    id: "a".into(),
                    timeout_secs: 1,
                },
                RpcOk::Unit {},
            ),
            (RpcOp::Restart { id: "a".into() }, RpcOk::Unit {}),
            (
                RpcOp::Remove {
                    id: "a".into(),
                    purge_work: true,
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::Find { key: "k".into() },
                RpcOk::MaybeId {
                    id: Some("c1".into()),
                },
            ),
            (RpcOp::List {}, RpcOk::List { items: vec![] }),
            (
                RpcOp::Logs {
                    id: "a".into(),
                    tail: 1,
                },
                RpcOk::Bytes {
                    data: b"x".to_vec(),
                },
            ),
            (
                RpcOp::Stats { id: "a".into() },
                RpcOk::Json {
                    v: serde_json::json!({"a":1}),
                },
            ),
            (
                RpcOp::DiskUsed { id: "a".into() },
                RpcOk::Disk { bytes: Some(7) },
            ),
            (
                RpcOp::ArchivePut {
                    id: "a".into(),
                    dir: "/w".into(),
                    tar_b64: STANDARD.encode(b"hi"),
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::Capacity {},
                RpcOk::Capacity {
                    cap: NodeCapacity {
                        cpus: 1.0,
                        memory_bytes: 2,
                        disk_bytes: 3,
                        ram_used_pct: None,
                    },
                },
            ),
        ];
        for (op, want) in ops {
            assert_eq!(dispatch(&f, op.clone()).await.unwrap(), want, "{op:?}");
        }
        assert!(matches!(
            dispatch(&f, RpcOp::Inspect { id: "a".into() })
                .await
                .unwrap(),
            RpcOk::Info { .. }
        ));
        assert!(matches!(
            dispatch(
                &f,
                RpcOp::Exec {
                    id: "a".into(),
                    req: ereq
                }
            )
            .await
            .unwrap(),
            RpcOk::Exec { .. }
        ));
        assert_eq!(f.0.lock().unwrap().len(), 14);
        let bad = RpcOp::ArchivePut {
            id: "a".into(),
            dir: "/w".into(),
            tar_b64: "!!".into(),
        };
        assert!(matches!(dispatch(&f, bad).await, Err(RtError::Rejected(_))));
    }

    /// Upstream that fails instantly: these tests check routing/policy, not a real registry fetch.
    struct NoDns;
    #[async_trait::async_trait]
    impl crate::egress::proxy::Resolver for NoDns {
        async fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::IpAddr>> {
            Err(std::io::Error::other("no upstream in test"))
        }
    }

    fn pk_recipe(enabled: bool, port: u16, state: &std::path::Path) -> NodeRecipe {
        let mut r = NodeRecipe::default();
        r.pkg_cache.enabled = enabled;
        r.pkg_cache.port = port;
        r.pkg_cache.dir = state.join("pkgcache").to_string_lossy().into();
        r
    }

    #[tokio::test]
    async fn pkgcache_enabled_writes_cfg_and_denies_unknown_source() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = tempfile::tempdir().unwrap();
        let hp = Arc::new(RwLock::new(vec![]));
        let h = start_pkgcache(
            &pk_recipe(true, 0, d.path()),
            Arc::new(SandboxTable::default()),
            hp,
        )
        .await
        .expect("handle");
        let c = std::fs::read_to_string(d.path().join("pkgcache-cfg/cargo.toml")).unwrap();
        assert!(c.contains("replace-with = \"ctcache\""));
        assert!(
            std::fs::read_to_string(d.path().join("pkgcache-cfg/apt.conf"))
                .unwrap()
                .contains("deb.debian.org")
        );
        assert!(d.path().join("pkgcache/objects").is_dir()); // store at pkg_cache.dir; cfg in its sibling
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", h.addr.port()))
            .await
            .unwrap();
        s.write_all(b"GET /npm/x HTTP/1.1\r\nHost: ctcache\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        h.serve.abort();
    }

    #[tokio::test]
    async fn pkgcache_known_source_is_not_forbidden() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(SandboxTable::default());
        table.set("k", EgressPolicy::ProxyAllowlist, &[]);
        table.bind("k", "127.0.0.1".parse().unwrap());
        let h = start_pkgcache_with(
            &pk_recipe(true, 0, d.path()),
            table,
            Arc::new(RwLock::new(vec![])),
            Arc::new(NoDns),
        )
        .await
        .expect("handle");
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", h.addr.port()))
            .await
            .unwrap();
        s.write_all(b"GET /npm/x HTTP/1.1\r\nHost: ctcache\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
        assert!(
            out.starts_with("HTTP/1.1 ") && !out.starts_with("HTTP/1.1 403"),
            "{out}"
        );
        h.serve.abort();
    }

    async fn raw_status(port: u16) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        s.write_all(b"GET /npm/x HTTP/1.1\r\nHost: ctcache\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
        out.lines().next().unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn pkgcache_rpc_stats_keys_set_override_and_hello_tag() {
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(SandboxTable::default());
        table.set("k", EgressPolicy::ProxyAllowlist, &[]);
        table.bind("k", "127.0.0.1".parse().unwrap());
        let h = start_pkgcache_with(
            &pk_recipe(true, 0, d.path()),
            table,
            Arc::new(RwLock::new(vec![])),
            Arc::new(NoDns),
        )
        .await
        .expect("handle");
        assert_eq!(pkgcache_features(Some(&h)), vec!["pkgcache1".to_string()]);
        assert!(pkgcache_features(None).is_empty());
        let Some(Ok(RpcOk::Json { v })) = local_pkgcache(Some(&h), &RpcOp::PkgCacheStats {}) else {
            panic!()
        };
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        let mut want: Vec<String> = [
            "hits",
            "misses",
            "stale_served",
            "revalidated",
            "passthrough",
            "verify_fail",
            "upstream_err",
            "denied",
            "bytes_served",
            "bytes_upstream",
            "stored_bytes",
            "objects",
            "evictions",
            "store_skipped_low_disk",
            "hit_rate",
            "entries",
            "bytes",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        want.sort();
        assert_eq!(keys, want);
        assert_eq!(
            local_pkgcache(Some(&h), &RpcOp::PkgCacheSet { enabled: false }),
            Some(Ok(RpcOk::Unit {}))
        );
        assert!(!h.enabled.load(std::sync::atomic::Ordering::Relaxed));
        assert!(
            !raw_status(h.addr.port()).await.contains(" 503"),
            "disabled = pass-through, never 503"
        );
        assert_eq!(
            local_pkgcache(Some(&h), &RpcOp::PkgCacheSet { enabled: true }),
            Some(Ok(RpcOk::Unit {}))
        );
        assert!(!raw_status(h.addr.port()).await.contains(" 503"));
        assert!(matches!(
            local_pkgcache(None, &RpcOp::PkgCacheStats {}),
            Some(Err(RtError::Rejected(_)))
        ));
        assert!(local_pkgcache(Some(&h), &RpcOp::Capacity {}).is_none());
        h.serve.abort();
    }

    #[tokio::test]
    async fn pkgcache_disabled_is_none_and_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let hp = Arc::new(RwLock::new(vec![]));
        assert!(start_pkgcache(
            &pk_recipe(false, 0, d.path()),
            Arc::new(SandboxTable::default()),
            hp
        )
        .await
        .is_none());
        // no cache files; only the apt root-sandbox-user config for cache-off sandboxes
        let names: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("aptroot-cfg")]);
        assert_eq!(
            std::fs::read_to_string(d.path().join("aptroot-cfg/apt.conf")).unwrap(),
            "APT::Sandbox::User \"root\";\n"
        );
    }

    #[test]
    fn reconnect_only_when_session_idle() {
        assert!(session_idle(0, 0, 0));
        assert!(!session_idle(1, 0, 0), "rpc in flight");
        assert!(!session_idle(0, 1, 0), "reply queued");
        assert!(!session_idle(0, 0, 1), "pty open");
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn late_probe_pass_opens_the_create_gate() {
        use crate::gvisor::fakes::{C, V};
        let mut bad = NodeRecipe::default();
        let f = crate::gvisor::startup(&mut bad, Arc::new(V(false)), &C).await;
        assert_eq!(f, vec!["gvisor-err:hash".to_string()]);
        let lp = with_recipe(LocalPodman::new("/x".into(), NodeRecipe::default()), &bad);
        let mut s = spec();
        s.egress = EgressPolicy::ProxyAllowlist;
        assert!(!lp.effective_recipe().gvisor_ready);
        let mut good = bad.clone();
        let f = crate::gvisor::startup(&mut good, Arc::new(V(true)), &C).await;
        assert_eq!(f, vec!["gvisor".to_string()]);
        lp.set_gvisor(&good);
        assert!(lp.effective_recipe().gvisor_ready);
        assert!(crate::spec::check_create(&s, &lp.effective_recipe()).is_ok());
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn hello_features_keep_pkgcache_and_add_gvisor_tags() {
        use crate::gvisor::fakes::{C, V};
        let d = tempfile::tempdir().unwrap();
        let hp = Arc::new(RwLock::new(vec![]));
        let h = start_pkgcache(
            &pk_recipe(true, 0, d.path()),
            Arc::new(SandboxTable::default()),
            hp,
        )
        .await
        .map(Arc::new);
        for (ok, want) in [(true, "gvisor"), (false, "gvisor-err:hash")] {
            let mut r = NodeRecipe::default();
            let gv = crate::gvisor::startup(&mut r, Arc::new(V(ok)), &C).await;
            let lp = with_recipe(LocalPodman::new("/x".into(), NodeRecipe::default()), &r);
            let hooks = NodeHooks {
                guards: lp.guards().clone(),
                rt: Arc::new(Fake(Default::default())),
                limits: Arc::new(LimitStore::open(d.path().join("l.json"))),
                pk: h.clone(),
                gv: Arc::new(RwLock::new(gv)),
                gv_changed: Default::default(),
                roles: vec![],
                tier: ctcommon::NodeTier::Burst,
                topology: crate::recipe::Topology::Nested,
                ext_features: vec![],
            };
            let f = hooks.features();
            assert_eq!(&f[..2], &["pkgcache1".to_string(), want.to_string()]);
            // the recipe LocalPodman uses for check_create carries the gate (fails if with_recipe stops assigning)
            let mut s = spec();
            s.egress = EgressPolicy::ProxyAllowlist;
            assert_eq!(lp.recipe.gvisor_ready, ok);
            assert_eq!(crate::spec::check_create(&s, &lp.recipe).is_ok(), ok);
        }
        h.unwrap().serve.abort();
    }

    #[test]
    fn direct_egress_refused_without_applier() {
        let mut r = NodeRecipe {
            direct_egress_ready: true,
            ..Default::default()
        };
        assert!(r.egress_apply_cmd.is_none());
        gate_direct(&mut r, false); // what run() does when no applier ran
        let mut s = spec();
        s.egress = EgressPolicy::Direct;
        assert!(crate::spec::check_create(&s, &r).is_err());
        gate_direct(&mut r, true);
        assert!(r.direct_egress_ready);
    }

    #[test]
    fn proof_check_and_ws_url() {
        use hmac::Mac;
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(b"sec").unwrap();
        m.update(node_proof_msg("wss://h/node/ws", "n", "x").as_bytes());
        let hex: String = m
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(verify_proof("sec", "wss://h/node/ws", "n", "x", &hex));
        assert!(
            !verify_proof("sec", "wss://evil/node/ws", "n", "x", &hex),
            "proof is bound to the dialed server"
        );
        assert!(!verify_proof("sec", "wss://h/node/ws", "n", "y", &hex));
        assert!(!verify_proof("other", "wss://h/node/ws", "n", "x", &hex));
        assert!(!verify_proof("sec", "wss://h/node/ws", "n", "x", "zz"));
        assert_eq!(
            ws_url(&"https://h/node".parse().unwrap()).unwrap(),
            "wss://h/node/ws"
        );
        assert_eq!(
            ws_url(&"http://127.0.0.1:9/n/".parse().unwrap()).unwrap(),
            "ws://127.0.0.1:9/n/ws"
        );
    }

    #[test]
    fn event_queue_bounded_drop_oldest() {
        let q = EventQueue::default();
        for i in 0..(EVENT_CAP + 5) {
            q.push(NodeEvent::Stopped {
                key: format!("k{i}"),
            });
        }
        assert_eq!(q.len(), EVENT_CAP);
        let d = q.drain();
        assert_eq!(d[0], NodeEvent::Stopped { key: "k5".into() });
        assert!(q.is_empty());
    }

    struct CountApply(Mutex<usize>);
    #[async_trait::async_trait]
    impl Applier for CountApply {
        async fn apply(&self, _: &str) -> Result<()> {
            *self.0.lock().unwrap() += 1;
            Ok(())
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn startup_failed_rebuild_applies_nothing() {
        let a = Arc::new(CountApply(Mutex::new(0)));
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(a.clone()));
        let lp = LocalPodman::new("/nonexistent/podman.sock".into(), NodeRecipe::default());
        assert!(bring_up(&eg, &lp).await.is_err());
        assert_eq!(
            *a.0.lock().unwrap(),
            0,
            "an empty ruleset must never replace the kernel rules"
        );
    }

    #[test]
    fn event_stays_queued_until_popped() {
        let q = EventQueue::default();
        q.push(NodeEvent::Stopped { key: "a".into() });
        assert_eq!(q.peek(), Some(NodeEvent::Stopped { key: "a".into() }));
        assert_eq!(q.len(), 1, "peek (a failed send) must not lose the event");
        q.pop();
        assert!(q.is_empty());
    }

    #[test]
    fn oversize_reply_becomes_small_error() {
        let big = NodeMsg::Resp {
            id: 5,
            result: Ok(RpcOk::Bytes {
                data: vec![0; MAX_FRAME],
            }),
        };
        let s = wire_text(&big).unwrap();
        assert!(s.len() < 200 && s.contains("response too large"), "{s}");
        assert!(wire_text(&NodeMsg::Pong { n: 1 }).is_some());
    }

    #[test]
    fn hooks_features_advertise_topology_and_extensions() {
        let d = tempfile::tempdir().unwrap();
        let hooks = NodeHooks {
            guards: test_guards(),
            rt: Arc::new(Fake(Default::default())),
            limits: Arc::new(LimitStore::open(d.path().join("l.json"))),
            pk: None,
            gv: Arc::new(RwLock::new(vec!["gvisor".into()])),
            gv_changed: Default::default(),
            roles: vec![ctcommon::NodeRole::Compute],
            tier: ctcommon::NodeTier::Dedicated,
            topology: crate::recipe::Topology::Sibling,
            ext_features: vec![
                "ext:gpu-helper".into(),
                "gvisor".into(),
                "disk-hard".into(),
                "tier:dedicated".into(),
                "role:gpu".into(),
            ],
        };
        let f = hooks.features();
        assert!(f.contains(&"topology:sibling".to_string()), "{f:?}");
        assert!(f.contains(&"ext:gpu-helper".to_string()), "{f:?}");
        assert!(
            !f.contains(&"role:gpu".to_string()),
            "non-ext: feature must be filtered: {f:?}"
        );
        assert!(
            !f.contains(&"disk-hard".to_string()),
            "non-ext: feature must be filtered: {f:?}"
        );
        assert!(f.contains(&"gvisor".to_string()), "{f:?}");
    }

    #[tokio::test]
    async fn live_capacity_watcher_and_local_hooks_notify_on_change() {
        use std::sync::atomic::{AtomicU64, Ordering};

        struct DynamicCapRt(Arc<AtomicU64>);
        #[async_trait::async_trait]
        impl Runtime for DynamicCapRt {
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
            async fn list(&self) -> Result<Vec<SandboxState>, RtError> {
                Ok(vec![])
            }
            async fn inspect(&self, _: &str) -> Result<SandboxInfo, RtError> {
                unimplemented!()
            }
            async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
                unimplemented!()
            }
            async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
                unimplemented!()
            }
            async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
                unimplemented!()
            }
            async fn exec(&self, _: &str, _: ExecReq) -> Result<ExecOut, RtError> {
                unimplemented!()
            }
            async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> Result<(), RtError> {
                unimplemented!()
            }
            async fn capacity(&self) -> Result<NodeCapacity, RtError> {
                Ok(NodeCapacity {
                    cpus: 4.0,
                    memory_bytes: self.0.load(Ordering::Relaxed),
                    disk_bytes: 20_000,
                    ram_used_pct: Some(10),
                })
            }
        }

        let mem = Arc::new(AtomicU64::new(8_000));
        let rt: Arc<dyn Runtime> = Arc::new(DynamicCapRt(mem.clone()));
        let notify = Arc::new(Notify::new());
        let live = LiveCapacity::new(notify.clone());
        let stop = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(watch_capacity(
            rt.clone(),
            live.clone(),
            Duration::from_millis(15),
            stop.clone(),
        ));

        // Wait for initial seed, then register waiter before changing capacity
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(live.version(), 0);
        let wait_cap = notify.notified();
        tokio::pin!(wait_cap);
        wait_cap.as_mut().enable();
        mem.store(6_000, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(1), wait_cap)
            .await
            .expect("watch_capacity must notify on capacity drop");
        assert_eq!(live.version(), 1);
        assert_eq!(live.current().unwrap().memory_bytes, 6_000);
        stop.cancel();
        let _ = task.await;

        // NodeHooks::after notifies on local (l-*) create/remove, not server create/remove
        let d = tempfile::tempdir().unwrap();
        let gv_changed = Arc::new(Notify::new());
        let hooks = NodeHooks {
            guards: test_guards(),
            rt,
            limits: Arc::new(LimitStore::open(d.path().join("l.json"))),
            pk: None,
            gv: Default::default(),
            gv_changed: gv_changed.clone(),
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            topology: crate::recipe::Topology::Nested,
            ext_features: vec![],
        };
        let mk_spec = |key: &str| SandboxSpec {
            key: key.into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 1_000,
            swap_bytes: 0,
            pids: 64,
            nofile: 1024,
            disk_bytes: 1_000,
            egress: EgressPolicy::Direct,
            egress_allow: vec![],
            labels: Default::default(),
            data: None,
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
        };
        let wait_srv = gv_changed.notified();
        tokio::pin!(wait_srv);
        wait_srv.as_mut().enable();
        hooks
            .after(
                &RpcOp::Create {
                    spec: mk_spec("srv-1"),
                },
                Ok(RpcOk::Id { id: "c1".into() }),
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), wait_srv)
                .await
                .is_err(),
            "server create must not trigger local capacity reconnect"
        );
        let wait_local_create = gv_changed.notified();
        tokio::pin!(wait_local_create);
        wait_local_create.as_mut().enable();
        hooks
            .after(
                &RpcOp::Create {
                    spec: mk_spec("l-one"),
                },
                Ok(RpcOk::Id { id: "c2".into() }),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), wait_local_create)
            .await
            .expect("local create must notify gv_changed");

        // Server remove when shared `limits` holds `l-one` and server-scoped `rt.list()` is empty
        // must NOT trigger a false-positive local capacity reconnect.
        let wait_srv_rm = gv_changed.notified();
        tokio::pin!(wait_srv_rm);
        wait_srv_rm.as_mut().enable();
        hooks
            .after(
                &RpcOp::Remove {
                    id: "srv-c1".into(),
                    purge_work: false,
                },
                Ok(RpcOk::Unit {}),
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), wait_srv_rm)
                .await
                .is_err(),
            "server remove must not trigger false-positive local capacity reconnect"
        );

        let wait_local_rm = gv_changed.notified();
        tokio::pin!(wait_local_rm);
        wait_local_rm.as_mut().enable();
        hooks
            .after(
                &RpcOp::Remove {
                    id: "l-one".into(),
                    purge_work: false,
                },
                Ok(RpcOk::Unit {}),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), wait_local_rm)
            .await
            .expect("local remove must notify gv_changed");
    }
}
