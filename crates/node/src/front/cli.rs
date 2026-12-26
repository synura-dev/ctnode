//! `cli` frontend: JSON-line RPC on a Unix socket `<state>/ctnode.sock` (owner = local). Always compiled in.
//! Protocol: one `RpcOp` JSON per line in; one line out, `{"ok": RpcOk}` or `{"err": RtError}` (or `{"err":{"msg":..}}`
//! for protocol errors). Lines are capped at `MAX_FRAME` (the biggest legal op is an `ArchivePut` of `MAX_BLOB` raw bytes
//! in base64); a longer line gets an error and the connection is closed.
//! Security: socket `<state>/cli/ctnode.sock` 0600 in its own 0700 dir, SO_PEERCRED uid must equal the daemon's euid (no
//! allow-list; root is not special); at most `MAX_CONNS` connections; a connection idle for `IDLE` is closed (a
//! `Shell` connection is not: it lives as long as its shell, at most `MAX_SHELLS` per sandbox). The
//! stale-socket cleanup never follows a symlink and never removes a non-socket. It assumes the daemon already holds the
//! `ctnode.lock` flock (task 8), so a socket found at startup is never a live peer's.
//! Limits bookkeeping: every result goes through `Backend::after` (`NodeHooks::after`), so created `l-*`
//! sandboxes enter the LimitStore (disk quota/monitor) and removed ones are cleaned.
//! Keys: the local namespace is `l-*`. A key given without the `l-` prefix gets it added (create/find), so `ctnode`
//! users write plain names; a key that already has `l-` is left alone. Container ids are never touched.
use crate::crun_direct::SHELL_PAUSED;
use crate::front::fdpass::TmpFile;
use super::{fdpass, Frontend};
use crate::agent::{dispatch, Hooks, NodeHooks};
use crate::core::NodeCore;
use crate::events::{kind_of_op, EventKind, EventSink, UsageEvent};
use crate::standalone::{local_key, Standalone};
use anyhow::{bail, Context, Result};
use ctcommon::proto::{RpcOk, RpcOp, MAX_FRAME};
use ctcommon::{RtError, Runtime};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Interest};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Child;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const MAX_CONNS: usize = 16;
/// Open shells on the whole daemon: each holds a connection slot, the rest stay free for admin ops.
const MAX_SHELL_TOTAL: usize = MAX_CONNS - 4;
const IDLE: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_SHELLS: usize = 8;
/// Open shells per sandbox id.
type Shells = Arc<Mutex<BTreeMap<String, usize>>>;

/// One of the `MAX_SHELLS` of a sandbox; given back on drop.
struct ShellSlot(Shells, String);

impl ShellSlot {
    fn take(shells: &Shells, id: &str) -> Option<ShellSlot> {
        let mut m = shells.lock().unwrap_or_else(|e| e.into_inner());
        if m.values().sum::<usize>() >= MAX_SHELL_TOTAL {
            return None;
        }
        let n = m.entry(id.to_string()).or_default();
        if *n >= MAX_SHELLS {
            return None;
        }
        *n += 1;
        Some(ShellSlot(shells.clone(), id.to_string()))
    }
}

impl Drop for ShellSlot {
    fn drop(&mut self) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

pub struct Cli {
    sock: PathBuf,
}

impl Cli {
    pub fn new(state_dir: &Path) -> Self {
        Cli {
            sock: state_dir.join("cli").join("ctnode.sock"),
        }
    }
}

/// What the cli needs from the node (tests substitute a fake).
#[async_trait::async_trait]
pub(crate) trait Backend: Send + Sync {
    async fn ensure(&self, op: &RpcOp) -> Result<()>;
    fn rt(&self) -> Arc<dyn Runtime>;
    /// Bookkeeping after the runtime answered (limits store); may turn a success into an error.
    async fn after(&self, op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError>;
    /// Standalone limits (image policy, ceilings, reservation); `None` = unlimited (fakes). Err = unreadable config (fail closed).
    fn standalone(&self) -> Result<Option<Arc<Standalone>>, String> {
        Ok(None)
    }
    /// Usage event sink of this node (default: discard).
    fn events(&self) -> Arc<dyn crate::events::EventSink> {
        Arc::new(crate::events::NoopSink)
    }
    /// Actor label recorded in usage events.
    fn actor(&self) -> &str {
        "cli"
    }
    /// Node port-publishing policy (default: loopback-only).
    fn port_policy(&self) -> ctcommon::PortPolicy {
        ctcommon::PortPolicy::default()
    }
    /// Publish registry for exposing sandbox ports (default: None for mock backends).
    fn publish(&self) -> Option<Arc<crate::publish::PublishRegistry>> {
        None
    }
    /// A shell on a new PTY inside sandbox `id`: (PTY master, process that ends with the shell, its pid file).
    async fn shell(
        &self,
        _id: &str,
        _argv: Vec<String>,
        _term: &str,
        _size: (u16, u16),
    ) -> Result<(OwnedFd, Child, TmpFile), RtError> {
        Err(RtError::Rejected("shell unsupported".into()))
    }
}

/// `inner` with another event sink (one-shot cli) and/or actor label (MCP token id).
pub(crate) struct Tagged {
    pub(crate) inner: Arc<dyn Backend>,
    pub(crate) sink: Option<Arc<dyn EventSink>>,
    pub(crate) actor: Option<String>,
}

#[async_trait::async_trait]
impl Backend for Tagged {
    async fn ensure(&self, op: &RpcOp) -> Result<()> {
        self.inner.ensure(op).await
    }
    fn rt(&self) -> Arc<dyn Runtime> {
        self.inner.rt()
    }
    async fn after(&self, op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
        self.inner.after(op, res).await
    }
    fn standalone(&self) -> Result<Option<Arc<Standalone>>, String> {
        self.inner.standalone()
    }
    fn events(&self) -> Arc<dyn EventSink> {
        self.sink.clone().unwrap_or_else(|| self.inner.events())
    }
    fn actor(&self) -> &str {
        self.actor.as_deref().unwrap_or_else(|| self.inner.actor())
    }
    fn port_policy(&self) -> ctcommon::PortPolicy {
        self.inner.port_policy()
    }
    fn publish(&self) -> Option<Arc<crate::publish::PublishRegistry>> {
        self.inner.publish()
    }
}

/// Why `run_local` did not produce a runtime answer.
pub(crate) enum LocalErr {
    NotReady(anyhow::Error),
    Rt(RtError),
}

const MAX_ID_KEYS: usize = 4096;
/// Container id -> sandbox key, learnt from Create/Find answers, so events of id-carrying ops name the sandbox.
// shortcut: process-global, cleared when full; an unknown id is recorded as is
static ID_KEYS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

fn learn_id(op: &RpcOp, res: &Result<RpcOk, RtError>) {
    let (id, key) = match (op, res) {
        (RpcOp::Create { spec }, Ok(RpcOk::Id { id })) => (id, &spec.key),
        (RpcOp::Find { key }, Ok(RpcOk::MaybeId { id: Some(id) })) => (id, key),
        _ => return,
    };
    let mut m = ID_KEYS.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= MAX_ID_KEYS {
        m.clear();
    }
    m.insert(id.clone(), key.clone());
}

/// Test probe: ns spent building and emitting usage events on the op path (`real_g2_interleaved`).
#[cfg(test)]
pub(crate) static TELEMETRY_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
struct Probe(Instant);
#[cfg(test)]
impl Drop for Probe {
    fn drop(&mut self) {
        let ns = self.0.elapsed().as_nanos() as u64;
        TELEMETRY_NS.fetch_add(ns, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The one usage event of a logged op; holds only kind, sandbox and actor (never argv/env/output/error text).
struct Rec {
    sink: Arc<dyn EventSink>,
    actor: String,
    kind: EventKind,
    sb: Option<String>,
    start: Instant,
}

impl Rec {
    /// `None` for read-only ops.
    fn new(be: &dyn Backend, op: &RpcOp) -> Option<Rec> {
        #[cfg(test)]
        let _probe = Probe(Instant::now());
        let kind = kind_of_op(op)?;
        let sb = match op {
            RpcOp::Create { spec } => local_key(&spec.key),
            RpcOp::Start { id }
            | RpcOp::Stop { id, .. }
            | RpcOp::Pause { id }
            | RpcOp::Unpause { id }
            | RpcOp::Update { id, .. }
            | RpcOp::Restart { id }
            | RpcOp::Remove { id, .. }
            | RpcOp::Exec { id, .. }
            | RpcOp::Shell { id, .. } => {
                let m = ID_KEYS.lock().unwrap_or_else(|e| e.into_inner());
                Some(m.get(id).unwrap_or(id).clone())
            }
            _ => None,
        };
        Some(Rec {
            sink: be.events(),
            actor: be.actor().to_string(),
            kind,
            sb,
            start: Instant::now(),
        })
    }

    fn emit(self, kind: EventKind, ok: bool, data: Value) {
        let mut ev = UsageEvent::new(kind)
            .actor(self.actor)
            .ok(ok)
            .dur_ms(self.start.elapsed().as_millis() as u64)
            .data(data);
        if let Some(sb) = self.sb {
            ev = ev.sb(sb);
        }
        self.sink.emit(ev);
    }

    /// `class` is the `RtError` variant name: the message may hold paths or images and is never recorded.
    fn fail(self, class: &str) {
        let op = self.kind;
        self.emit(EventKind::OpError, false, json!({"class": class, "op": op}));
    }

    fn done(self, res: &Result<RpcOk, RtError>) {
        #[cfg(test)]
        let _probe = Probe(Instant::now());
        let data = match res {
            Ok(RpcOk::Exec { out }) => json!({
                "exit_code": out.exit_code,
                "timed_out": out.timed_out,
                "truncated": out.truncated,
                "out_bytes": out.stdout.len() + out.stderr.len(),
            }),
            Ok(_) => Value::Null,
            Err(e) => return self.fail(rt_class(e)),
        };
        let kind = self.kind;
        self.emit(kind, true, data);
    }
}

fn rt_class(e: &RtError) -> &'static str {
    match e {
        RtError::NotFound => "NotFound",
        RtError::Unavailable(_) => "Unavailable",
        RtError::Rejected(_) => "Rejected",
        RtError::Other(_) => "Other",
    }
}

/// THE pipeline of every owner=Local op (cli and mcp): localize keys -> (create: image + ceilings) -> ensure ->
/// (create: reservation) -> dispatch on the Local-scoped runtime -> after hook (-> remove: recount).
/// Create and Remove run in a detached task from dispatch to after+commit/recount: a caller that disconnects cannot
/// leave a container created but its slot released (or the reverse).
/// Every logged op emits exactly one usage event: inside `work` once dispatched, here when refused before that.
pub(crate) async fn run_local(be: Arc<dyn Backend>, op: RpcOp) -> Result<RpcOk, LocalErr> {
    let mut rec = Rec::new(&*be, &op);
    let out = pipeline(be, op, &mut rec).await;
    if let (Some(rec), Err(e)) = (rec, &out) {
        rec.fail(match e {
            LocalErr::NotReady(_) => "NotReady",
            LocalErr::Rt(e) => rt_class(e),
        });
    }
    out
}

async fn pipeline(
    be: Arc<dyn Backend>,
    op: RpcOp,
    rec: &mut Option<Rec>,
) -> Result<RpcOk, LocalErr> {
    let mut op = localize(op).map_err(LocalErr::Rt)?;
    let is_create = matches!(op, RpcOp::Create { .. });
    let is_update = matches!(op, RpcOp::Update { .. });
    // an unreadable config blocks Create/Update (fail closed); List/Remove/Stop keep working
    let sa = match be.standalone() {
        Ok(s) => s,
        Err(e) if is_create || is_update => {
            return Err(LocalErr::Rt(RtError::Rejected(format!(
                "standalone config: {e}"
            ))))
        }
        Err(e) => {
            tracing::warn!("standalone config: {e}");
            None
        }
    };
    if let (Some(sa), RpcOp::Create { spec }) = (&sa, &mut op) {
        spec.image = sa.check_image(&spec.image).map_err(LocalErr::Rt)?;
        sa.check_caps(spec).map_err(LocalErr::Rt)?;
    }
    if let (Some(sa), RpcOp::Update { patch, .. }) = (&sa, &op) {
        if let Some(c) = patch.cpus {
            if !(c.is_finite() && c > 0.0 && c <= sa.cfg().max_cpus) {
                return Err(LocalErr::Rt(RtError::Rejected(
                    "cpus out of standalone cap".into(),
                )));
            }
        }
        if let Some(m) = patch.memory_bytes {
            let max_m = sa.cfg().max_memory_bytes.max(crate::standalone::MIN_MEM);
            if !(crate::standalone::MIN_MEM..=max_m).contains(&m) {
                return Err(LocalErr::Rt(RtError::Rejected(
                    "memory_bytes out of standalone cap".into(),
                )));
            }
        }
    }
    be.ensure(&op).await.map_err(LocalErr::NotReady)?;
    let rt = be.rt();
    let mut rsv: Option<crate::standalone::Reservation> = None;
    if let (Some(sa), RpcOp::Create { spec }) = (&sa, &op) {
        rsv = Some(sa.reserve(&*rt, spec).await.map_err(LocalErr::Rt)?);
    }
    let is_remove = matches!(op, RpcOp::Remove { .. });
    let mut rec = rec.take();
    let work = async move {
        if let Some(r) = &mut rec {
            r.start = Instant::now(); // dur_ms = dispatch + bookkeeping, not the node's cold start
        }
        let res = crate::agent::dispatch_with_policy(&*rt, op.clone(), &be.port_policy()).await;
        if let (Some(r), Ok(_)) = (rsv.take(), &res) {
            r.commit(); // on Err the guard drop frees the slot
        }
        let out = be.after(&op, res).await;
        if let (Some(sa), true) = (&sa, is_remove) {
            sa.resync(&*rt).await; // also when the id was already gone
        }
        learn_id(&op, &out);
        if let Some(rec) = rec {
            rec.done(&out);
        }
        out
    };
    let out = if is_create || is_remove {
        tokio::spawn(work)
            .await
            .map_err(|e| LocalErr::Rt(RtError::Other(format!("task: {e}"))))?
    } else {
        work.await
    };
    out.map_err(LocalErr::Rt)
}

#[async_trait::async_trait]
impl Backend for NodeCore {
    async fn ensure(&self, op: &RpcOp) -> Result<()> {
        self.ensure_for(op).await
    }
    async fn after(&self, op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
        // built here: a remove must not start the proxy/gvisor; `after` only reads `rt` + `limits`.
        let h = NodeHooks {
            rt: self.active_runtime(),
            limits: self.limits.clone(),
            pk: None,
        };
        let out = h.after(op, res).await;
        let close_id = match (op, &out) {
            (RpcOp::Stop { id, .. }, Ok(_))
            | (RpcOp::Remove { id, .. }, Ok(_) | Err(RtError::NotFound)) => Some(id.as_str()),
            _ => None,
        };
        if let Some(id) = close_id {
            self.publish.close_for_sandbox(id).await;
            let remaining = self.publish.list_for_sandbox(id).await;
            if !remaining.is_empty() {
                tracing::warn!(
                    sandbox = id,
                    remaining = remaining.len(),
                    "some published endpoints failed to close"
                );
            }
        }
        out
    }
    fn rt(&self) -> Arc<dyn Runtime> {
        self.active_runtime()
    }
    fn standalone(&self) -> Result<Option<Arc<Standalone>>, String> {
        NodeCore::standalone(self).map(Some)
    }
    fn events(&self) -> Arc<dyn EventSink> {
        NodeCore::events(self)
    }
    fn port_policy(&self) -> ctcommon::PortPolicy {
        self.cfg.recipe.port_policy()
    }
    fn publish(&self) -> Option<Arc<crate::publish::PublishRegistry>> {
        Some(Arc::clone(&self.publish))
    }
    async fn shell(
        &self,
        id: &str,
        argv: Vec<String>,
        term: &str,
        size: (u16, u16),
    ) -> Result<(OwnedFd, Child, TmpFile), RtError> {
        let crun = self.active_driver.crun_handle().ok_or_else(|| {
            RtError::Rejected("shell needs the crun-direct runtime".into())
        })?;
        crun.exec_tty(id, argv, term, size).await
    }
}

#[async_trait::async_trait]
impl Frontend for Cli {
    fn name(&self) -> &'static str {
        "cli"
    }
    async fn run(self: Box<Self>, core: Arc<NodeCore>, stop: CancellationToken) -> Result<()> {
        // SAFETY: geteuid has no preconditions
        let daemon = unsafe { libc::geteuid() };
        serve(&self.sock, daemon, core, stop, IDLE).await
    }
}

pub(crate) fn uid_allowed(peer: u32, daemon: u32) -> bool {
    peer == daemon
}

/// Parent dir 0700 (created if missing), stale socket removed only when it is a socket (lstat: no symlink walk).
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
            std::fs::remove_file(sock).context("remove stale socket")?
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
    let l = UnixListener::bind(sock); // chmod right after; the 0700 parent dir covers the gap
    let l = l.with_context(|| format!("bind {}", sock.display()))?;
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

pub(crate) async fn serve(
    sock: &Path,
    daemon: u32,
    be: Arc<dyn Backend>,
    stop: CancellationToken,
    idle: std::time::Duration,
) -> Result<()> {
    let l = bind(sock)?;
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let shells = Shells::default();
    tracing::info!("cli socket {}", sock.display());
    loop {
        let (mut s, _) = tokio::select! {
            r = l.accept() => match r { Ok(x) => x, Err(e) => { tracing::warn!("cli accept: {e}"); tokio::time::sleep(std::time::Duration::from_millis(100)).await; continue } },
            _ = stop.cancelled() => break,
        };
        match s.peer_cred() {
            Ok(c) if uid_allowed(c.uid(), daemon) => {}
            Ok(c) => {
                tracing::warn!("cli: rejected peer uid {}", c.uid());
                continue; // dropped = closed
            }
            Err(e) => {
                tracing::warn!("cli: no peer cred: {e}");
                continue;
            }
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            let _ = s
                .write_all(b"{\"err\":{\"msg\":\"too many connections\"}}\n")
                .await;
            continue;
        };
        let (be, stop, shells) = (be.clone(), stop.clone(), shells.clone());
        tokio::spawn(async move {
            tokio::select! { _ = conn(s, be, idle, shells) => {}, _ = stop.cancelled() => {} }
            drop(permit);
        });
    }
    // best effort: the next start also removes a stale socket
    let _ = std::fs::remove_file(sock);
    Ok(())
}

/// Reads one line of at most `cap` bytes (without the newline). Ok(None) = EOF; Err = too long / io.
async fn read_line<R: AsyncBufReadExt + Unpin>(
    r: &mut R,
    cap: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = (&mut *r)
        .take(cap as u64 + 1)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Some(buf));
    }
    if buf.len() > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "line too long",
        ));
    }
    Ok(Some(buf)) // last line without newline
}

async fn conn(s: UnixStream, be: Arc<dyn Backend>, idle: std::time::Duration, shells: Shells) {
    let (rd, mut wr) = s.into_split();
    let mut rd = BufReader::new(rd);
    loop {
        // one whole line must arrive within `idle`, else the connection (and its slot) is released
        let out = match tokio::time::timeout(idle, read_line(&mut rd, MAX_FRAME)).await {
            Err(_) => return,
            Ok(Ok(None)) => return,
            // a shell takes over the connection: no idle limit from here on, same MAX_CONNS slot
            Ok(Ok(Some(l))) => match serde_json::from_slice::<RpcOp>(&l) {
                Ok(op @ RpcOp::Shell { .. }) => return shell(rd, wr, be, op, &shells).await,
                Ok(op) => respond(&be, op).await,
                Err(e) => err_msg(&format!("bad request: {e}")),
            },
            Ok(Err(e)) => {
                let _ = wr
                    .write_all(format!("{}\n", json!({"err": {"msg": e.to_string()}})).as_bytes())
                    .await;
                return; // oversize / io: close
            }
        };
        if wr.write_all(out.as_bytes()).await.is_err() || wr.write_all(b"\n").await.is_err() {
            return;
        }
    }
}

/// Serves `RpcOp::Shell`: the reply line carries the PTY master, so the daemon is not in the data
/// path; `{"exit":code}` follows. A client that closes the connection gets its shell a SIGHUP.
async fn shell(
    mut rd: BufReader<OwnedReadHalf>,
    mut wr: OwnedWriteHalf,
    be: Arc<dyn Backend>,
    op: RpcOp,
    shells: &Shells,
) {
    let mut rec = Rec::new(&*be, &op);
    let ready = be.ensure(&op).await;
    let RpcOp::Shell {
        id,
        argv,
        rows,
        cols,
        term,
    } = op
    else {
        return;
    };
    let slot = ShellSlot::take(shells, &id);
    let started = match (&ready, &slot) {
        (Err(e), _) => Err(RtError::Unavailable(format!("node not ready: {e:#}"))),
        (_, None) => Err(RtError::Rejected("too many shells open".into())),
        _ => match be.shell(&id, argv.clone(), &term, (rows, cols)).await {
            // thawed by the normal op path (hooks, usage event), then opened again
            Err(RtError::Rejected(m)) if m == SHELL_PAUSED => {
                match run_local(be.clone(), RpcOp::Unpause { id: id.clone() }).await {
                    Ok(_) => be.shell(&id, argv, &term, (rows, cols)).await,
                    Err(LocalErr::Rt(e)) => Err(e),
                    Err(LocalErr::NotReady(e)) => Err(RtError::Unavailable(format!("{e:#}"))),
                }
            }
            r => r,
        },
    };
    let (master, mut child, pid) = match started {
        Ok(x) => x,
        Err(e) => {
            if let Some(rec) = rec.take() {
                rec.fail(rt_class(&e));
            }
            let _ = wr
                .write_all(format!("{}\n", json!({"err": e})).as_bytes())
                .await;
            return;
        }
    };
    let line = format!("{}\n", json!({"ok": RpcOk::Unit {}}));
    let s: &UnixStream = wr.as_ref();
    let sent = s
        .async_io(Interest::WRITABLE, || {
            fdpass::send(s.as_raw_fd(), line.as_bytes(), master.as_raw_fd())
        })
        .await;
    drop(master); // the client holds the only copy: its close hangs the shell up
    if !matches!(sent, Ok(n) if n == line.len()) {
        return;
    }
    let mut ignored = [0u8; 64];
    let code = tokio::select! {
        st = child.wait() => st.ok().and_then(|s| s.code().or_else(|| s.signal().map(|n| 128 + n))),
        _ = async { while matches!(rd.read(&mut ignored).await, Ok(1..)) {} } => {
            // killing `crun exec` leaves the shell running: hang it up first
            pid.hangup();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), child.wait()).await;
            None
        }
    };
    drop(slot);
    if let Some(rec) = rec {
        let kind = rec.kind;
        rec.emit(kind, true, json!({"exit_code": code}));
    }
    if let Some(code) = code {
        let _ = wr
            .write_all(format!("{}\n", json!({"exit": code})).as_bytes())
            .await;
    }
}

/// Validate an extension-driver sandbox identifier (`ext:<driver>:<id>`).
pub(crate) fn valid_ext_id(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("ext:") else {
        return false;
    };
    let Some((drv, id)) = rest.split_once(':') else {
        return false;
    };
    let ok_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s != "."
            && s != ".."
            && s.bytes().any(|b| b.is_ascii_alphanumeric())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    ok_part(drv) && ok_part(id)
}

/// `l-` prefix on every key an op carries (idempotent); an empty or invalid name is rejected.
/// Extension-driver identifiers (`ext:<driver>:<id>`) pass through untouched on `Find`.
pub(crate) fn localize(op: RpcOp) -> Result<RpcOp, RtError> {
    let key = |k: String| local_key(&k).ok_or_else(|| RtError::Rejected("invalid name".into()));
    Ok(match op {
        RpcOp::Create { mut spec } => {
            spec.key = key(spec.key)?;
            RpcOp::Create { spec }
        }
        RpcOp::Find { key: k } => {
            let key = if valid_ext_id(&k) { k } else { key(k)? };
            RpcOp::Find { key }
        }
        o => o,
    })
}

// shortcut: pkgcache ops are not offered to the cli
fn supported(op: &RpcOp) -> bool {
    !matches!(op, RpcOp::PkgCacheStats {} | RpcOp::PkgCacheSet { .. })
}

/// Largest file moved over the cli socket (`sb cp`).
pub(crate) const XFER_MAX_BYTES: u64 = crate::crun_direct::ops::DEFAULT_ARCHIVE_MAX_BYTES;

/// The client's transfer ceilings and read length are not trusted (0 = unlimited in the store).
fn clamp_xfer(mut op: RpcOp) -> RpcOp {
    if let RpcOp::XferPutOpen { max, .. }
    | RpcOp::XferGetOpen { max, .. }
    | RpcOp::XferPutCommit {
        unpacked_max: max, ..
    } = &mut op
    {
        if *max == 0 || *max > XFER_MAX_BYTES {
            *max = XFER_MAX_BYTES;
        }
    }
    if let RpcOp::XferGetRead { len, .. } = &mut op {
        *len = (*len).min(ctcommon::proto::XFER_CHUNK as u32);
    }
    op
}

fn err_msg(m: &str) -> String {
    json!({"err": {"msg": m}}).to_string()
}

pub(crate) async fn handle(be: &Arc<dyn Backend>, line: &[u8]) -> String {
    let op: RpcOp = match serde_json::from_slice(line) {
        Ok(o) => o,
        Err(e) => return err_msg(&format!("bad request: {e}")),
    };
    respond(be, op).await
}

async fn respond(be: &Arc<dyn Backend>, op: RpcOp) -> String {
    if !supported(&op) {
        return err_msg("unsupported over cli");
    }
    let v: Value = match run_local(be.clone(), clamp_xfer(op)).await {
        Ok(ok) => json!({"ok": ok}),
        Err(LocalErr::NotReady(e)) => return err_msg(&format!("node not ready: {e:#}")),
        Err(LocalErr::Rt(e)) => json!({"err": e}),
    };
    let s = v.to_string();
    if s.len() > MAX_FRAME {
        return err_msg("response too large");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::{ExecOut, ExecReq, NodeCapacity, SandboxInfo, SandboxSpec, SandboxState};
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;

    /// key -> owner label; `rt(owner)` only sees its owner's entries.
    #[derive(Default)]
    /// .1 capacity override, .2 create fails, .3 create takes 200 ms, .4 limits json per sandbox id (inspect)
    struct Store(
        Mutex<Vec<String>>,
        Mutex<Option<NodeCapacity>>,
        std::sync::atomic::AtomicBool,
        std::sync::atomic::AtomicBool,
        Mutex<std::collections::HashMap<String, Value>>,
    );
    struct FakeRt(Arc<Store>);
    struct FakeBe(Arc<Store>, Mutex<Vec<&'static str>>, Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl Backend for FakeBe {
        /// The "PTY" is one end of a socket pair that the script holds as stdin/stdout.
        async fn shell(
            &self,
            id: &str,
            argv: Vec<String>,
            _: &str,
            _: (u16, u16),
        ) -> Result<(OwnedFd, Child, TmpFile), RtError> {
            if !matches!(id, "id-l-a" | "id-l-b" | "id-l-frozen") {
                return Err(RtError::NotFound);
            }
            if id == "id-l-frozen" && !self.1.lock().unwrap().contains(&"unpaused") {
                return Err(RtError::Rejected(SHELL_PAUSED.into()));
            }
            let (master, inside) = std::os::unix::net::UnixStream::pair().unwrap();
            let child = tokio::process::Command::new("sh")
                .args(["-c", &argv[0]])
                .stdin(OwnedFd::from(inside.try_clone().unwrap()))
                .stdout(OwnedFd::from(inside))
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let name = format!("ctn-sh-{}-{seq}", std::process::id());
            let pid = TmpFile::fresh(std::env::temp_dir().join(name)).unwrap();
            std::fs::write(&pid.0, child.id().unwrap().to_string()).unwrap();
            Ok((master.into(), child, pid))
        }
        async fn ensure(&self, op: &RpcOp) -> Result<()> {
            if matches!(op, RpcOp::Create { .. }) {
                self.1.lock().unwrap().push("ensure_create");
            }
            Ok(())
        }
        fn rt(&self) -> Arc<dyn Runtime> {
            Arc::new(FakeRt(self.0.clone()))
        }
        // mirrors NodeHooks::after: create -> limits.set(key); remove -> drop keys no longer live
        async fn after(&self, op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
            if matches!(op, RpcOp::Unpause { .. }) {
                self.1.lock().unwrap().push("unpaused");
            }
            match (op, &res) {
                (RpcOp::Create { spec }, Ok(_)) => self.2.lock().unwrap().push(spec.key.clone()),
                (RpcOp::Remove { .. }, Ok(_)) => {
                    let live: Vec<_> = self
                        .0
                         .0
                        .lock()
                        .unwrap()
                        .iter()
                        .cloned()
                        .collect();
                    self.2.lock().unwrap().retain(|k| live.contains(k));
                }
                _ => {}
            }
            res
        }
    }
    #[async_trait::async_trait]
    impl Runtime for FakeRt {
        async fn unpause(&self, _: &str) -> Result<(), RtError> {
            Ok(())
        }
        async fn create(&self, s: &SandboxSpec) -> Result<String, RtError> {
            use std::sync::atomic::Ordering::SeqCst;
            tokio::task::yield_now().await;
            if self.0 .3.load(SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            if self.0 .2.load(SeqCst) {
                return Err(RtError::Other("boom".into()));
            }
            self.0 .0.lock().unwrap().push(s.key.clone());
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
        async fn remove(&self, id: &str, _: bool) -> Result<(), RtError> {
            self.0
                 .0
                .lock()
                .unwrap()
                .retain(|k| format!("id-{k}") != id);
            Ok(())
        }
        async fn find(&self, k: &str) -> Result<Option<String>, RtError> {
            Ok(self
                .0
                 .0
                .lock()
                .unwrap()
                .iter()
                .find(|x| *x == k && crate::standalone::is_local_key(x))
                .map(|x| format!("id-{x}")))
        }
        async fn list(&self) -> Result<Vec<SandboxState>, RtError> {
            Ok(self
                .0
                 .0
                .lock()
                .unwrap()
                .iter()
                .filter(|k| crate::standalone::is_local_key(k))
                .map(|k| SandboxState {
                    key: k.clone(),
                    id: format!("id-{k}"),
                    state: "running".into(),
                    ports: vec![],
                })
                .collect())
        }
        async fn inspect(&self, id: &str) -> Result<SandboxInfo, RtError> {
            let l = self
                .0
                 .4
                .lock()
                .unwrap()
                .get(id)
                .cloned()
                .ok_or(RtError::NotFound)?;
            Ok(SandboxInfo {
                key: id.into(),
                image: "i".into(),
                state: "running".into(),
                started_at: None,
                limits: l,
            })
        }
        async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
            Ok(vec![])
        }
        async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
            Ok(json!({}))
        }
        async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
            Ok(None)
        }
        async fn exec(&self, _: &str, _: ExecReq) -> Result<ExecOut, RtError> {
            Ok(ExecOut {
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
        async fn capacity(&self) -> Result<NodeCapacity, RtError> {
            Ok(self.0 .1.lock().unwrap().clone().unwrap_or(NodeCapacity {
                cpus: 1.0,
                memory_bytes: 2,
                disk_bytes: 3,
                ram_used_pct: None,
            }))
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

    fn spec(key: &str) -> Value {
        json!({"key": key, "image": "i", "cpus": 1.0, "cpu_weight": 1, "memory_bytes": 1, "swap_bytes": 1, "pids": 1, "nofile": 1, "disk_bytes": 1, "egress": "proxy_allowlist", "egress_allow": [], "labels": {}})
    }

    struct Up {
        _d: tempfile::TempDir,
        sock: PathBuf,
        stop: CancellationToken,
        store: Arc<Store>,
        be: Arc<FakeBe>,
    }
    async fn up() -> Up {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("state").join("cli").join("ctnode.sock");
        let store = Arc::new(Store::default());
        let be = Arc::new(FakeBe(
            store.clone(),
            Default::default(),
            Default::default(),
        ));
        let stop = CancellationToken::new();
        let (s2, b2, st2) = (sock.clone(), be.clone(), stop.clone());
        let me = unsafe { libc::geteuid() };
        tokio::spawn(async move {
            serve(&s2, me, b2, st2, std::time::Duration::from_millis(1000))
                .await
                .unwrap()
        });
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Up {
            _d: d,
            sock,
            stop,
            store,
            be,
        }
    }
    async fn ask(sock: &Path, line: &str) -> Value {
        let mut s = UnixStream::connect(sock).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        s.write_all(b"\n").await.unwrap();
        let mut r = BufReader::new(s);
        let mut out = String::new();
        r.read_line(&mut out).await.unwrap();
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out:?}"))
    }

    #[tokio::test]
    async fn socket_is_0600_in_0700_dir_and_removed_on_stop() {
        let u = up().await;
        let m = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(m(&u.sock), 0o600);
        assert_eq!(m(u.sock.parent().unwrap()), 0o700);
        u.stop.cancel();
        for _ in 0..100 {
            if !u.sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(!u.sock.exists());
    }

    #[tokio::test]
    async fn create_list_find_exec_work_with_l_keys_and_prefix_is_added() {
        let u = up().await;
        let r = ask(
            &u.sock,
            &json!({"op": "create", "spec": spec("l-a")}).to_string(),
        )
        .await;
        assert_eq!(r["ok"]["id"], "id-l-a", "{r}");
        let r = ask(
            &u.sock,
            &json!({"op": "create", "spec": spec("b")}).to_string(),
        )
        .await;
        assert_eq!(r["ok"]["id"], "id-l-b", "plain key gets l-: {r}");
        assert_eq!(
            u.be.1.lock().unwrap().len(),
            2,
            "ensure_for ran before dispatch"
        );
        let r = ask(&u.sock, r#"{"op":"list"}"#).await;
        let keys: Vec<_> = r["ok"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["key"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(keys, ["l-a", "l-b"]);
        assert_eq!(
            ask(&u.sock, r#"{"op":"find","key":"b"}"#).await["ok"]["id"],
            "id-l-b"
        );
        let r = ask(&u.sock, &json!({"op": "exec", "id": "id-l-a", "req": {"argv": ["echo"], "workdir": null, "env": [], "timeout_secs": 5, "cap": 100}}).to_string()).await;
        assert!(r["ok"]["out"].is_object(), "{r}");
    }

    #[tokio::test]
    async fn create_and_remove_go_through_the_after_hook() {
        let u = up().await;
        ask(
            &u.sock,
            &json!({"op": "create", "spec": spec("b")}).to_string(),
        )
        .await;
        assert_eq!(
            *u.be.2.lock().unwrap(),
            ["l-b"],
            "limits get the localized key"
        );
        let r = ask(
            &u.sock,
            r#"{"op":"remove","id":"id-l-b","purge_work":true}"#,
        )
        .await;
        assert!(r["ok"].is_object(), "{r}");
        assert!(
            u.be.2.lock().unwrap().is_empty(),
            "limits cleaned after remove"
        );
    }

    /// Sends a shell request; returns the connection, the first reply line and the fd it carried.
    async fn shell(sock: &Path, id: &str, script: &str) -> (UnixStream, Value, Option<OwnedFd>) {
        use std::os::fd::AsRawFd;
        let mut s = UnixStream::connect(sock).await.unwrap();
        let req = json!({"op": "shell", "id": id, "argv": [script], "rows": 30, "cols": 90, "term": "vt100"});
        s.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, fd) = loop {
            s.readable().await.unwrap();
            match s.try_io(tokio::io::Interest::READABLE, || {
                crate::front::fdpass::recv(s.as_raw_fd(), &mut buf)
            }) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                r => break r.unwrap(),
            }
        };
        let line = buf[..n].split(|b| *b == b'\n').next().unwrap();
        (s, serde_json::from_slice(line).unwrap(), fd)
    }
    async fn line_of(s: &mut UnixStream) -> Value {
        let mut out = String::new();
        let mut r = BufReader::new(s);
        tokio::time::timeout(std::time::Duration::from_secs(10), r.read_line(&mut out))
            .await
            .expect("a line")
            .unwrap();
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out:?}"))
    }

    #[tokio::test]
    async fn shell_hands_over_the_pty_and_idle_does_not_cut_it() {
        use std::io::{Read, Write};
        let u = up().await; // idle = 1 s
        let (mut s, first, fd) = shell(&u.sock, "id-l-a", "read x; echo $x; sleep 2; exit 3").await;
        assert!(first["ok"].is_object(), "{first}");
        let mut pty = std::os::unix::net::UnixStream::from(fd.expect("pty fd"));
        pty.write_all(b"hi\n").unwrap();
        let mut got = [0u8; 3];
        pty.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hi\n");
        assert_eq!(line_of(&mut s).await, json!({"exit": 3}));
    }

    #[tokio::test]
    async fn shell_of_unknown_or_missing_id_is_an_error() {
        let u = up().await;
        let (_s, r, fd) = shell(&u.sock, "id-l-zz", "true").await;
        assert!(r.get("err").is_some() && fd.is_none(), "{r}");
        let r = ask(&u.sock, r#"{"op":"shell"}"#).await;
        assert!(r["err"]["msg"].as_str().unwrap().contains("bad request"), "{r}");
    }

    #[tokio::test]
    async fn shell_ninth_of_a_sandbox_is_refused_and_slots_come_back() {
        let u = up().await;
        let mut open = Vec::new();
        for _ in 0..8 {
            let (s, r, fd) = shell(&u.sock, "id-l-a", "sleep 20").await;
            assert!(r["ok"].is_object(), "{r}");
            open.push((s, fd));
        }
        let (_s, r, fd) = shell(&u.sock, "id-l-a", "sleep 20").await;
        assert!(r.to_string().contains("too many shells") && fd.is_none(), "{r}");
        open.clear(); // clients gone: processes killed, slots freed
        for i in 0.. {
            let (_s, r, _fd) = shell(&u.sock, "id-l-a", "true").await;
            if r["ok"].is_object() {
                break;
            }
            assert!(i < 100, "{r}");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn open_shells_leave_connections_for_admin_ops() {
        let u = up().await;
        let mut open = Vec::new();
        for i in 0..16 {
            let (s, r, fd) = shell(&u.sock, ["id-l-a", "id-l-b"][i % 2], "sleep 20").await;
            if r["ok"].is_object() {
                open.push((s, fd));
            }
        }
        let r = ask(&u.sock, r#"{"op":"list"}"#).await;
        assert!(r["ok"].is_object(), "{r}");
        assert_eq!(open.len(), 12);
    }

    #[tokio::test]
    async fn shell_of_a_closed_client_gets_sighup() {
        let u = up().await;
        let d = tempfile::tempdir().unwrap();
        let (ready, hup) = (d.path().join("up"), d.path().join("hup"));
        let script = format!(
            "trap 'touch {}; exit' HUP; touch {}; sleep 5 >/dev/null 2>&1 & wait",
            hup.display(),
            ready.display()
        );
        let wait_for = |p: PathBuf| async move {
            for _ in 0..100 {
                if p.exists() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            p.exists()
        };
        let (s, r, fd) = shell(&u.sock, "id-l-a", &script).await;
        assert!(r["ok"].is_object(), "{r}");
        assert!(wait_for(ready).await);
        drop(s); // the PTY stays open: only the connection is closed
        assert!(wait_for(hup).await, "shell not hung up");
        drop(fd);
    }

    #[tokio::test]
    async fn shell_of_a_frozen_sandbox_goes_through_the_unpause_op() {
        let u = up().await;
        let (mut s, r, _fd) = shell(&u.sock, "id-l-frozen", "exit 0").await;
        assert!(r["ok"].is_object(), "{r}");
        assert_eq!(*u.be.1.lock().unwrap(), ["unpaused"], "the after hook saw it");
        assert_eq!(line_of(&mut s).await, json!({"exit": 0}));
    }

    #[tokio::test]
    async fn shell_of_another_uid_is_rejected() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("cli").join("ctnode.sock");
        let be = Arc::new(FakeBe(Default::default(), Default::default(), Default::default()));
        let (s2, stop) = (sock.clone(), CancellationToken::new());
        let st2 = stop.clone();
        let other = unsafe { libc::geteuid() } + 1;
        tokio::spawn(async move {
            serve(&s2, other, be, st2, IDLE).await.unwrap()
        });
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mut s = UnixStream::connect(&sock).await.unwrap();
        let _ = s
            .write_all(b"{\"op\":\"shell\",\"id\":\"id-l-a\",\"argv\":[\"true\"]}\n")
            .await;
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        assert!(out.is_empty(), "closed without a reply");
        stop.cancel();
    }

    #[tokio::test]
    async fn idle_connection_is_closed() {
        let u = up().await;
        let s = UnixStream::connect(&u.sock).await.unwrap();
        let mut r = BufReader::new(s);
        let mut out = String::new();
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_line(&mut out))
            .await
            .expect("server closed it")
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn server_owned_container_is_invisible() {
        let u = up().await;
        u.store
            .0
            .lock()
            .unwrap()
            .push("u1-x".into());
        let r = ask(&u.sock, r#"{"op":"list"}"#).await;
        assert_eq!(r["ok"]["items"].as_array().unwrap().len(), 0, "{r}");
        assert!(ask(&u.sock, r#"{"op":"find","key":"u1-x"}"#).await["ok"]["id"].is_null());
    }

    #[tokio::test]
    async fn oversize_line_is_rejected_and_connection_closed() {
        let u = up().await;
        let mut s = UnixStream::connect(&u.sock).await.unwrap();
        let big = vec![b'a'; MAX_FRAME + 10];
        let _ = s.write_all(&big).await; // peer may close early
        let mut r = BufReader::new(s);
        let mut out = String::new();
        let _ = r.read_line(&mut out).await;
        assert!(out.contains("too long"), "{out:?}");
        let mut rest = String::new();
        assert_eq!(r.read_line(&mut rest).await.unwrap_or(0), 0, "closed");
    }

    #[tokio::test]
    async fn unsupported_and_bad_ops_answer_errors() {
        let u = up().await;
        let r = ask(&u.sock, r#"{"op":"pkg_cache_stats"}"#).await;
        assert_eq!(r["err"]["msg"], "unsupported over cli");
        assert!(ask(&u.sock, "not json").await["err"]["msg"]
            .as_str()
            .unwrap()
            .starts_with("bad request"));
    }

    #[test]
    fn supported_xfer() {
        for line in [
            r#"{"op":"xfer_put_open","xfer":"a","max":1}"#,
            r#"{"op":"xfer_put_chunk","xfer":"a","seq":0,"data_b64":""}"#,
            r#"{"op":"xfer_put_commit","id":"l-a","xfer":"a","path":"f","archive":false,"unpacked_max":0}"#,
            r#"{"op":"xfer_get_open","id":"l-a","xfer":"a","path":"f","archive":false,"max":0}"#,
            r#"{"op":"xfer_get_read","xfer":"a","offset":0,"len":1}"#,
            r#"{"op":"xfer_close","xfer":"a"}"#,
        ] {
            let op: RpcOp = serde_json::from_str(line).unwrap();
            assert!(supported(&op), "{line}");
        }
    }

    #[test]
    fn supported_xfer_caps_are_set_by_the_server() {
        for asked in [0, u64::MAX] {
            let op = RpcOp::XferPutOpen {
                xfer: "a".into(),
                max: asked,
            };
            let RpcOp::XferPutOpen { max, .. } = clamp_xfer(op) else {
                panic!()
            };
            assert_eq!(max, XFER_MAX_BYTES);
        }
        let op = RpcOp::XferGetOpen {
            id: "l-a".into(),
            xfer: "a".into(),
            path: "f".into(),
            archive: false,
            max: 7,
        };
        assert!(matches!(clamp_xfer(op), RpcOp::XferGetOpen { max: 7, .. }));
    }

    #[test]
    fn supported_xfer_read_len_is_capped_at_one_chunk() {
        let op = RpcOp::XferGetRead {
            xfer: "a".into(),
            offset: 0,
            len: u32::MAX,
        };
        let RpcOp::XferGetRead { len, .. } = clamp_xfer(op) else {
            panic!()
        };
        assert_eq!(len as usize, ctcommon::proto::XFER_CHUNK);
    }

    #[test]
    fn peer_uid_check() {
        assert!(uid_allowed(1000, 1000));
        assert!(!uid_allowed(1001, 1000));
    }

    #[test]
    fn stale_socket_removed_but_symlink_and_files_are_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        prepare(&sock).unwrap(); // stale socket: removed
        assert!(!sock.exists());
        let target = d.path().join("precious");
        std::fs::write(&target, "x").unwrap();
        symlink(&target, &sock).unwrap();
        assert!(prepare(&sock).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "x");
        assert!(
            std::fs::symlink_metadata(&sock).is_ok(),
            "symlink left in place"
        );
        let plain = d.path().join("p.sock");
        std::fs::write(&plain, "y").unwrap();
        assert!(prepare(&plain).is_err() && plain.exists());
    }

    // ---- standalone limits through the shared `run_local` pipeline (cli and mcp both call it) ----
    use std::sync::atomic::Ordering::SeqCst;
    const MIB: u64 = 1 << 20;

    struct LimBe(
        Arc<Store>,
        Arc<Standalone>,
        Mutex<Option<String>>,
        std::sync::atomic::AtomicUsize,
    );
    #[async_trait::async_trait]
    impl Backend for LimBe {
        async fn ensure(&self, _: &RpcOp) -> Result<()> {
            self.3.fetch_add(1, SeqCst);
            Ok(())
        }
        fn rt(&self) -> Arc<dyn Runtime> {
            Arc::new(FakeRt(self.0.clone()))
        }
        async fn after(&self, _: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
            res
        }
        fn standalone(&self) -> Result<Option<Arc<Standalone>>, String> {
            self.2
                .lock()
                .unwrap()
                .clone()
                .map_or(Ok(Some(self.1.clone())), Err)
        }
    }
    fn lim(max: usize) -> (Arc<Store>, Arc<LimBe>) {
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        });
        let cfg = crate::standalone::StandaloneCfg {
            max_sandboxes: Some(max),
            ..Default::default()
        };
        (
            st.clone(),
            Arc::new(LimBe(
                st,
                Standalone::new(cfg),
                Default::default(),
                Default::default(),
            )),
        )
    }
    fn sp(key: &str, image: &str, mem_mib: u64) -> SandboxSpec {
        SandboxSpec {
            ports: vec![],
            key: key.into(),
            image: image.into(),
            cpus: 1.0,
            cpu_weight: 1,
            memory_bytes: mem_mib * MIB,
            swap_bytes: 0,
            pids: 1,
            nofile: 1,
            disk_bytes: 256 * MIB,
            egress: ctcommon::EgressPolicy::ProxyAllowlist,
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
    async fn mk(be: &Arc<LimBe>, key: &str) -> Result<RpcOk, LocalErr> {
        run_local(
            be.clone(),
            RpcOp::Create {
                spec: sp(key, "alpine", 64),
            },
        )
        .await
    }
    fn rejected(r: &Result<RpcOk, LocalErr>) -> bool {
        matches!(r, Err(LocalErr::Rt(RtError::Rejected(_))))
    }

    #[tokio::test]
    async fn two_parallel_creates_with_one_slot_left_exactly_one_is_rejected() {
        let (_s, be) = lim(1);
        let (a, b) = tokio::join!(mk(&be, "a"), mk(&be, "b"));
        assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|x| **x).count(), 1);
        assert!(rejected(&a) ^ rejected(&b));
    }

    #[tokio::test]
    async fn failed_create_frees_the_slot() {
        let (s, be) = lim(1);
        s.2.store(true, SeqCst);
        assert!(matches!(
            mk(&be, "a").await,
            Err(LocalErr::Rt(RtError::Other(_)))
        ));
        s.2.store(false, SeqCst);
        assert!(mk(&be, "a").await.is_ok());
    }

    #[tokio::test]
    async fn cancelled_caller_still_completes_the_create_and_keeps_the_slot() {
        let (s, be) = lim(1);
        s.3.store(true, SeqCst); // create takes 200 ms
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), mk(&be, "a"))
                .await
                .is_err(),
            "caller gave up"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(s.0.lock().unwrap().len(), 1, "the create finished anyway");
        s.3.store(false, SeqCst);
        assert!(rejected(&mk(&be, "b").await), "its slot is still counted");
    }

    #[tokio::test]
    async fn remove_gives_the_slot_back() {
        let (_s, be) = lim(1);
        assert!(mk(&be, "a").await.is_ok());
        assert!(rejected(&mk(&be, "b").await));
        assert!(run_local(
            be.clone(),
            RpcOp::Remove {
                id: "id-l-a".into(),
                purge_work: true
            }
        )
        .await
        .is_ok());
        assert!(mk(&be, "b").await.is_ok());
    }

    #[tokio::test]
    async fn image_policy_applies_to_every_local_create_and_runs_before_ensure() {
        let (s, be) = lim(100);
        for bad in ["10.0.0.5:5000/x", "localhost/x", "myreg/x", "quay.io/x"] {
            let r = run_local(
                be.clone(),
                RpcOp::Create {
                    spec: sp("a", bad, 64),
                },
            )
            .await;
            assert!(rejected(&r), "{bad}");
        }
        assert_eq!(
            be.3.load(SeqCst),
            0,
            "rejected before ensure (no node start)"
        );
        for good in ["alpine", "docker.io/library/alpine:3.22"] {
            assert!(
                run_local(
                    be.clone(),
                    RpcOp::Create {
                        spec: sp("a", good, 64)
                    }
                )
                .await
                .is_ok(),
                "{good}"
            );
            s.0.lock().unwrap().clear();
            be.1.resync(&*be.rt()).await;
        }
    }

    /// 0.1 + 0.1 + ... must not drift above the limit: 15 x 0.1 cpu fits exactly in 1.5.
    #[tokio::test]
    async fn fractional_cpus_add_up_exactly() {
        let (st, _) = lim(100);
        let cfg = crate::standalone::StandaloneCfg {
            total_cpus: 1.5,
            max_sandboxes: None,
            ..Default::default()
        };
        let be = Arc::new(LimBe(
            st,
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ));
        for i in 0..16 {
            let mut spec = sp(&format!("a{i}"), "alpine", 64);
            spec.cpus = 0.1;
            let r = run_local(be.clone(), RpcOp::Create { spec }).await;
            assert_eq!(r.is_ok(), i < 15, "sandbox {i}: {}", rejected(&r));
        }
    }

    /// Limits may sum to `overcommit_ratio` x the usable RAM, not beyond.
    #[tokio::test]
    async fn memory_limits_may_be_overcommitted_up_to_the_ratio() {
        let (st, _) = lim(100);
        let cfg = crate::standalone::StandaloneCfg {
            total_memory_bytes: 100 * MIB,
            max_sandboxes: None,
            overcommit_ratio: 3.0,
            ..Default::default()
        };
        let be = Arc::new(LimBe(
            st,
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ));
        for key in ["a", "b", "c", "d"] {
            assert!(mk(&be, key).await.is_ok(), "{key}: up to 256 MiB <= 300 MiB");
        }
        let Err(LocalErr::Rt(RtError::Rejected(e))) = mk(&be, "e").await else {
            panic!("320 MiB > 300 MiB must be rejected")
        };
        assert!(
            e.contains("limit 300 MiB") && e.contains("3x overcommit"),
            "{e}"
        );
    }

    /// Declared limits fit, but the real RAM is nearly gone.
    #[tokio::test]
    async fn create_is_refused_when_real_memory_is_nearly_exhausted() {
        let (st, _) = lim(100);
        let mut sa = Standalone::new(Default::default());
        Arc::get_mut(&mut sa).unwrap().read = |p| {
            (p == "/proc/meminfo")
                .then(|| "MemTotal: 8388608 kB\nMemAvailable: 1024 kB\n".into())
        };
        let be = Arc::new(LimBe(st, sa, Default::default(), Default::default()));
        let Err(LocalErr::Rt(RtError::Rejected(e))) = mk(&be, "a").await else {
            panic!("must be rejected")
        };
        assert!(e.contains("memory nearly exhausted"), "{e}");
    }

    #[tokio::test]
    async fn total_memory_over_node_capacity_is_rejected() {
        let (s, be) = lim(10);
        *s.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 100 * MIB,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        });
        assert!(run_local(
            be.clone(),
            RpcOp::Create {
                spec: sp("a", "alpine", 64)
            }
        )
        .await
        .is_ok());
        assert!(rejected(
            &run_local(
                be.clone(),
                RpcOp::Create {
                    spec: sp("b", "alpine", 64)
                }
            )
            .await
        ));
    }

    #[tokio::test]
    async fn total_memory_over_the_usable_machine_is_rejected_even_if_the_node_reports_more() {
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        });
        let cfg = crate::standalone::StandaloneCfg {
            total_memory_bytes: 100 * MIB,
            ..Default::default()
        };
        let be = Arc::new(LimBe(
            st,
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ));
        assert!(mk(&be, "a").await.is_ok());
        assert!(
            rejected(&mk(&be, "b").await),
            "64 + 64 MiB > 100 MiB usable"
        );
    }

    #[tokio::test]
    async fn unreadable_existing_sandboxes_are_charged_the_per_sandbox_ceiling() {
        // fail closed: what inspect cannot tell is charged at the owner's per-sandbox ceiling, never a share of capacity
        let (s, be) = lim(4);
        *s.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 400 * MIB,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        });
        for i in 0..3 {
            s.0.lock()
                .unwrap()
                .push(format!("l-old{i}"));
        }
        assert!(
            rejected(&mk(&be, "a").await),
            "3 x 8 GiB ceiling > 400 MiB node"
        );
        // no count ceiling must not shrink the charge: 2 existing x 400 MiB disk ceiling + 256 MiB > 1000 MiB
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 1000 * MIB,
            ram_used_pct: None,
        });
        let cfg = crate::standalone::StandaloneCfg {
            max_sandboxes: None,
            max_disk_bytes: 400 * MIB,
            ..Default::default()
        };
        let be = Arc::new(LimBe(
            st.clone(),
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ));
        for i in 0..2 {
            st.0.lock()
                .unwrap()
                .push(format!("l-big{i}"));
        }
        assert!(
            rejected(&mk(&be, "a").await),
            "disk of existing sandboxes is unreadable: charged 400 MiB each"
        );
    }

    #[tokio::test]
    async fn server_owned_containers_are_not_counted() {
        let (s, be) = lim(1);
        for i in 0..5 {
            s.0.lock().unwrap().push(format!("u1-{i}"));
        }
        assert!(mk(&be, "a").await.is_ok());
    }

    fn seeded(cap: Value) -> Arc<LimBe> {
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 600 * MIB,
            ram_used_pct: None,
        });
        st.0.lock().unwrap().push("l-old".into());
        st.4.lock()
            .unwrap()
            .insert("id-l-old".into(), json!({"cap": cap}));
        let cfg = crate::standalone::StandaloneCfg {
            max_sandboxes: None,
            max_disk_bytes: 1 << 40,
            ..Default::default()
        };
        Arc::new(LimBe(
            st,
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ))
    }

    #[tokio::test]
    async fn recorded_cap_labels_are_what_an_existing_sandbox_is_charged() {
        // 256 MiB recorded + 256 MiB new fits a 600 MiB disk; the 1 TiB ceiling would not
        let be = seeded(
            json!({"cpus": "500", "mem": (64 * MIB).to_string(), "disk": (256 * MIB).to_string()}),
        );
        assert!(mk(&be, "a").await.is_ok());
    }

    #[tokio::test]
    async fn forged_or_broken_cap_labels_fail_closed() {
        let over = (2u64 << 40).to_string(); // above the 1 TiB ceiling
        for bad in [
            "0",
            "abc",
            "-5",
            "1e3",
            " 5",
            "",
            "99999999999999999999999",
            over.as_str(),
        ] {
            let be = seeded(json!({"cpus": "500", "mem": (64 * MIB).to_string(), "disk": bad}));
            assert!(
                rejected(&mk(&be, "a").await),
                "disk label {bad:?} must not shrink the charge"
            );
        }
        let be = seeded(json!({"disk": 256 * MIB})); // number, not the string the node writes
        assert!(rejected(&mk(&be, "a").await));
        let be = seeded(json!({}));
        assert!(
            rejected(&mk(&be, "a").await),
            "old sandbox without labels: fail closed"
        );
    }

    #[tokio::test]
    async fn a_recorded_label_above_the_current_ceiling_is_still_charged_in_full() {
        // config lowered after the sandbox was made (256 MiB recorded, ceiling now 100 MiB): 256 + 256 > 400 MiB node disk
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 400 * MIB,
            ram_used_pct: None,
        });
        st.0.lock().unwrap().push("l-old".into());
        st.4.lock().unwrap().insert("id-l-old".into(), json!({"cap": {"cpus": "500", "mem": (64 * MIB).to_string(), "disk": (256 * MIB).to_string(), "pids": "128"}}));
        let cfg = crate::standalone::StandaloneCfg {
            max_sandboxes: None,
            max_disk_bytes: 100 * MIB,
            ..Default::default()
        };
        let be = Arc::new(LimBe(
            st,
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ));
        assert!(rejected(&mk(&be, "a").await));
    }

    #[tokio::test]
    async fn a_sandbox_without_labels_is_charged_the_disk_and_pids_of_its_meta() {
        // crun-direct: inspect returns meta.json flat; 256 + 256 MiB fits, the 1 TiB ceiling would not
        let be = seeded(Value::Null);
        be.0 .4.lock().unwrap().insert(
            "id-l-old".into(),
            json!({"cpus": 0.5, "memory_bytes": 64 * MIB, "disk_bytes": 256 * MIB, "pids": 128}),
        );
        assert!(mk(&be, "a").await.is_ok());
    }

    fn pids_be(total: u64, cap: Value) -> Arc<LimBe> {
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        });
        if !cap.is_null() {
            st.0.lock().unwrap().push("l-old".into());
            st.4.lock()
                .unwrap()
                .insert("id-l-old".into(), json!({"cap": cap}));
        }
        let cfg = crate::standalone::StandaloneCfg {
            max_sandboxes: None,
            total_pids: total,
            ..Default::default()
        };
        Arc::new(LimBe(
            st,
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ))
    }

    #[tokio::test]
    async fn total_pids_exhausted_is_rejected_for_capacity() {
        let be = pids_be(300, Value::Null); // each create is charged max(1, 128) = 128 pids
        assert!(mk(&be, "a").await.is_ok());
        assert!(mk(&be, "b").await.is_ok());
        match mk(&be, "c").await {
            Err(LocalErr::Rt(RtError::Rejected(m))) => assert!(m.contains("capacity"), "{m}"),
            o => panic!("expected capacity rejection, got ok={}", o.is_ok()),
        }
    }

    #[tokio::test]
    async fn existing_sandboxes_are_charged_their_recorded_pids_and_fail_closed_without_the_label()
    {
        let full = |p: Option<&str>| {
            let mut c = json!({"cpus": "500", "mem": (64 * MIB).to_string(), "disk": (256 * MIB).to_string()});
            if let Some(p) = p {
                c["pids"] = json!(p);
            }
            c
        };
        assert!(
            mk(&pids_be(300, full(Some("100"))), "a").await.is_ok(),
            "100 + 128 <= 300"
        );
        assert!(
            rejected(&mk(&pids_be(300, full(Some("200"))), "a").await),
            "200 + 128 > 300"
        );
        assert!(
            rejected(&mk(&pids_be(300, full(None)), "a").await),
            "no pids label: charged the 4096 ceiling"
        );
        assert!(
            rejected(&mk(&pids_be(300, full(Some("0x10"))), "a").await),
            "invalid pids label: charged the ceiling"
        );
    }

    #[tokio::test]
    async fn without_max_sandboxes_only_the_hardware_stops_creates_and_an_explicit_count_still_blocks(
    ) {
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 64.0,
            memory_bytes: 1 << 40,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        });
        let cfg = crate::standalone::StandaloneCfg {
            max_sandboxes: None,
            total_memory_bytes: 300 * MIB,
            ..Default::default()
        };
        let be = Arc::new(LimBe(
            st,
            Standalone::new(cfg),
            Default::default(),
            Default::default(),
        ));
        for i in 0..4 {
            assert!(
                mk(&be, &format!("s{i}")).await.is_ok(),
                "{i}: 64 MiB each fits 300 MiB"
            );
        }
        match mk(&be, "s4").await {
            Err(LocalErr::Rt(RtError::Rejected(m))) => assert!(
                m.contains("capacity"),
                "rejected for capacity, not count: {m}"
            ),
            o => panic!("expected capacity rejection, got ok={}", o.is_ok()),
        }
        let (_s, be) = lim(1);
        assert!(mk(&be, "a").await.is_ok());
        match mk(&be, "b").await {
            Err(LocalErr::Rt(RtError::Rejected(m))) => assert!(m.contains("limit reached"), "{m}"),
            o => panic!("expected count rejection, got ok={}", o.is_ok()),
        }
    }

    #[tokio::test]
    async fn unreadable_config_blocks_only_create_and_bad_names_are_rejected() {
        let (_s, be) = lim(5);
        *be.2.lock().unwrap() = Some("corrupt".into());
        assert!(rejected(&mk(&be, "a").await));
        assert!(matches!(
            run_local(be.clone(), RpcOp::List {}).await,
            Ok(RpcOk::List { .. })
        ));
        assert!(run_local(
            be.clone(),
            RpcOp::Remove {
                id: "id-l-x".into(),
                purge_work: true
            }
        )
        .await
        .is_ok());
        *be.2.lock().unwrap() = None;
        for n in ["", "l-", "A b"] {
            assert!(rejected(&mk(&be, n).await), "{n:?}");
        }
    }

    // ---- usage events ----
    use crate::events::VecSink;

    struct TelBe(Arc<Store>, Arc<VecSink>, Arc<Standalone>);
    #[async_trait::async_trait]
    impl Backend for TelBe {
        async fn ensure(&self, _: &RpcOp) -> Result<()> {
            Ok(())
        }
        fn rt(&self) -> Arc<dyn Runtime> {
            Arc::new(FakeRt(self.0.clone()))
        }
        async fn after(&self, _: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
            res
        }
        fn standalone(&self) -> Result<Option<Arc<Standalone>>, String> {
            Ok(Some(self.2.clone()))
        }
        fn events(&self) -> Arc<dyn EventSink> {
            self.1.clone()
        }
        fn actor(&self) -> &'static str {
            "tel-test"
        }
    }
    fn tel() -> (Arc<Store>, Arc<VecSink>, Arc<TelBe>) {
        let (st, lim) = lim(1);
        let sink = Arc::new(VecSink::default());
        let be = Arc::new(TelBe(st.clone(), sink.clone(), lim.1.clone()));
        (st, sink, be)
    }
    fn take(s: &VecSink) -> Vec<UsageEvent> {
        std::mem::take(&mut *s.0.lock().unwrap())
    }
    fn create_op(key: &str) -> RpcOp {
        RpcOp::Create {
            spec: sp(key, "alpine", 64),
        }
    }

    #[tokio::test]
    async fn every_logged_op_emits_exactly_one_event_without_payload() {
        let (_st, sink, be) = tel();
        let id = || "id-l-tela".to_string();
        let exec = RpcOp::Exec {
            id: id(),
            req: ExecReq {
                argv: vec!["MARK_ARGV".into()],
                workdir: Some("/MARK_DIR".into()),
                env: vec![("K".into(), "MARK_ENV".into())],
                timeout_secs: 1,
                cap: 100,
            },
        };
        let ops = [
            (create_op("tela"), EventKind::SbCreate),
            (RpcOp::Pause { id: id() }, EventKind::OpError), // FakeRt cannot pause
            (exec, EventKind::Exec),
            (
                RpcOp::Remove {
                    id: id(),
                    purge_work: true,
                },
                EventKind::SbRemove,
            ),
        ];
        for (op, kind) in ops {
            let _ = run_local(be.clone(), op).await;
            let ev = take(&sink);
            assert_eq!(ev.len(), 1, "{kind:?}");
            let e = &ev[0];
            assert_eq!(e.kind, kind);
            assert_eq!(e.sb.as_deref(), Some("l-tela"), "{kind:?}");
            assert_eq!(e.actor.as_deref(), Some("tel-test"));
            assert_eq!(e.ok, Some(kind != EventKind::OpError));
            assert!(e.dur_ms.is_some());
            let s = serde_json::to_string(e).unwrap();
            assert!(!s.contains("MARK_") && !s.contains("\"hi\""), "{s}");
            if kind == EventKind::Exec {
                assert_eq!(
                    e.data,
                    json!({"exit_code": 0, "timed_out": false, "truncated": false, "out_bytes": 2})
                );
            }
        }
    }

    #[tokio::test]
    async fn read_only_ops_emit_nothing() {
        let (_st, sink, be) = tel();
        for op in [
            RpcOp::List {},
            RpcOp::Find { key: "telr".into() },
            RpcOp::Logs {
                id: "x".into(),
                tail: 1,
            },
            RpcOp::Stats { id: "x".into() },
        ] {
            let _ = run_local(be.clone(), op).await;
        }
        assert!(take(&sink).is_empty());
    }

    #[tokio::test]
    async fn failures_are_op_error_with_class_only() {
        let (st, sink, be) = tel();
        st.2.store(true, SeqCst);
        assert!(run_local(be.clone(), create_op("telf")).await.is_err());
        let ev = take(&sink);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::OpError);
        assert_eq!(ev[0].data, json!({"class": "Other", "op": "sb_create"}));
        assert!(!serde_json::to_string(&ev[0]).unwrap().contains("boom"));
        // refused by standalone before dispatch
        st.2.store(false, SeqCst);
        let mut spec = sp("telg", "alpine", 64);
        spec.cpus = 1e9;
        assert!(run_local(be.clone(), RpcOp::Create { spec }).await.is_err());
        let ev = take(&sink);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].sb.as_deref(), Some("l-telg"));
        assert_eq!(ev[0].data["class"], "Rejected");
        assert_eq!(ev[0].ok, Some(false));
    }


    /// 1 GiB host = 512 MiB usable; each sandbox also costs its network overhead.
    #[tokio::test]
    async fn admission_counts_network_overhead_per_sandbox() {
        let d = tempfile::tempdir().unwrap();
        let m = crate::standalone::Machine {
            mem: 1 << 30,
            cpus: 8.0,
            disk: 100 << 30,
            pids: 32768,
        };
        let (mut cfg, _) = crate::standalone::StandaloneCfg::load_with(d.path(), &m).unwrap();
        cfg.overcommit_ratio = 1.0; // this test measures the overhead charge, not the overcommit default
        let st = Arc::new(Store::default());
        *st.1.lock().unwrap() = Some(NodeCapacity {
            cpus: 8.0,
            memory_bytes: 1 << 40,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        });
        // how many of 6 new 128 MiB sandboxes fit next to `old` (inspect limits of an existing one)
        let admitted = |egress: &'static str, old: Option<Value>| {
            let (sa, st) = (Standalone::new(cfg.clone()), st.clone());
            async move {
                st.0.lock().unwrap().clear();
                if let Some(l) = old {
                    st.0.lock().unwrap().push("l-old".into());
                    st.4.lock().unwrap().insert("id-l-old".into(), l);
                }
                let rt = FakeRt(st);
                let (mut held, mut last) = (Vec::new(), String::new());
                for i in 0..6 {
                    let mut v = spec(&format!("l-{i}"));
                    v["cpus"] = json!(0.1);
                    v["memory_bytes"] = json!(128 << 20);
                    v["egress"] = json!(egress);
                    match sa.reserve(&rt, &serde_json::from_value(v).unwrap()).await {
                        Ok(r) => held.push(r),
                        Err(e) => last = e.to_string(),
                    }
                }
                (held.len(), last)
            }
        };
        let (n, why) = admitted("direct", None).await;
        assert_eq!(n, 3, "{why}");
        assert!(why.contains("96 MiB"), "overhead is reported: {why}");
        assert_eq!(admitted("none", None).await.0, 3);
        // existing 102 MiB sandbox: recorded "none" costs 105, unknown egress the largest overhead (126)
        let cap = json!({"cpus": "100", "mem": "106954752", "disk": "134217728", "pids": "16"});
        let known = json!({"cap": cap, "egress": "none"});
        assert_eq!(admitted("none", Some(known)).await.0, 3);
        assert_eq!(admitted("none", Some(json!({"cap": cap}))).await.0, 2);
    }

    #[test]
    fn localize_passes_through_valid_ext_id_on_find() {
        let op = localize(RpcOp::Find {
            key: "ext:app:firefox".into(),
        })
        .expect("valid ext id should pass through localize");
        match op {
            RpcOp::Find { key } => assert_eq!(key, "ext:app:firefox"),
            other => panic!("unexpected op: {other:?}"),
        }
        assert!(localize(RpcOp::Find {
            key: "ext:app:..".into(),
        })
        .is_err());
    }
}
