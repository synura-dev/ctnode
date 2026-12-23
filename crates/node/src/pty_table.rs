//! Node PTY sessions (spec 5.1/5.3): sid -> task. Each session owns its PTY stream; the table only routes ops.
//! Backend is a trait so the logic is testable without podman. No lock is held across `.await`.
#[cfg(feature = "runtime-podman")]
use crate::podman::Podman;
use ctcommon::proto::{
    NodeMsg, PtyEv, PtyOp, PTY_CHUNK, PTY_COLS_MAX, PTY_INPUT_MAX, PTY_ROWS_MAX, PTY_WINDOW,
};
use ctcommon::RtError;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify};

/// Max concurrent sessions per node (the server enforces its own limits; this is the safety net).
pub const MAX_SESSIONS: usize = 32;
/// Grace after `max_secs` before the node kills the session itself.
pub const GRACE: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SECS_CAP: u64 = 4 * 3600;
const CMD_QUEUE: usize = 64;

pub type Reader = Box<dyn AsyncRead + Send + Unpin>;
pub type Writer = Box<dyn AsyncWrite + Send + Unpin>;

/// Control side of one PTY: resize and kill (kill must stop the shell and its descendants).
#[async_trait::async_trait]
pub trait PtyCtl: Send + Sync {
    async fn resize(&self, cols: u16, rows: u16);
    async fn kill(&self);
}

pub struct PtyConn {
    pub reader: Reader,
    pub writer: Writer,
    pub ctl: Arc<dyn PtyCtl>,
}

#[async_trait::async_trait]
pub trait PtyBackend: Send + Sync {
    async fn open(&self, id: &str, cols: u16, rows: u16) -> Result<PtyConn, RtError>;
}

enum Cmd {
    Input(Vec<u8>),
    Resize(u16, u16),
    Ack(u32),
}

/// `cancel` bypasses the bounded cmd queue: a full queue must never stop us ending a session.
struct Ent {
    tx: mpsc::Sender<Cmd>,
    cancel: Arc<Notify>,
}

struct Inner {
    sessions: Mutex<HashMap<u64, Ent>>,
    down: watch::Sender<bool>,
}

pub struct PtyTable {
    inner: Arc<Inner>,
    backend: Arc<dyn PtyBackend>,
    out: mpsc::Sender<NodeMsg>,
    cap: usize,
    grace: Duration,
}

impl PtyTable {
    pub fn new(backend: Arc<dyn PtyBackend>, out: mpsc::Sender<NodeMsg>) -> Self {
        Self::with_limits(backend, out, MAX_SESSIONS, GRACE)
    }

    pub fn with_limits(
        backend: Arc<dyn PtyBackend>,
        out: mpsc::Sender<NodeMsg>,
        cap: usize,
        grace: Duration,
    ) -> Self {
        let (down, _) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                sessions: Mutex::new(HashMap::new()),
                down,
            }),
            backend,
            out,
            cap,
            grace,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.sessions.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Kills every session (server connection lost). Sessions end asynchronously; new opens are refused afterwards.
    pub fn close_all(&self) {
        let _ = self.inner.down.send(true);
    }

    /// Routes one server op. Unknown sid (other than `open`) is ignored; an invalid op ends that session with an error.
    pub async fn handle(&self, sid: u64, op: PtyOp) {
        match op {
            PtyOp::Open {
                id,
                cols,
                rows,
                max_secs,
            } => self.open(sid, id, cols, rows, max_secs).await,
            op => {
                let Some((tx, cancel)) = self
                    .inner
                    .sessions
                    .lock()
                    .unwrap()
                    .get(&sid)
                    .map(|e| (e.tx.clone(), e.cancel.clone()))
                else {
                    return;
                };
                let cmd = match op {
                    PtyOp::Input { data } if data.len() <= PTY_INPUT_MAX => Cmd::Input(data),
                    PtyOp::Input { .. } => return self.reject(sid, &cancel, "internal"),
                    PtyOp::Resize { cols, rows } => {
                        Cmd::Resize(cols.clamp(1, PTY_COLS_MAX), rows.clamp(1, PTY_ROWS_MAX))
                    }
                    PtyOp::Ack { bytes } => Cmd::Ack(bytes),
                    PtyOp::Close {} => return cancel.notify_one(),
                    PtyOp::Open { .. } => unreachable!(),
                };
                // queue full = the peer outruns us: end the session rather than buffer without bound
                if tx.try_send(cmd).is_err() {
                    self.reject(sid, &cancel, "internal");
                }
            }
        }
    }

    fn reject(&self, sid: u64, cancel: &Notify, code: &str) {
        cancel.notify_one();
        self.ev(
            sid,
            PtyEv::Error {
                e: RtError::Rejected(code.into()),
            },
        );
    }

    /// Never blocks the caller (the loop that drains `out`) and never loses the event: on a full queue a task delivers it.
    fn ev(&self, sid: u64, ev: PtyEv) {
        let m = NodeMsg::Pty { sid, ev };
        if let Err(e) = self.out.try_send(m) {
            let (out, m) = (self.out.clone(), e.into_inner());
            tokio::spawn(async move {
                let _ = out.send(m).await;
            });
        }
    }

    async fn open(&self, sid: u64, id: String, cols: u16, rows: u16, max_secs: u64) {
        let valid = !id.is_empty() && (1..=MAX_SECS_CAP).contains(&max_secs);
        let (tx, rx) = mpsc::channel(CMD_QUEUE);
        let cancel = Arc::new(Notify::new());
        let (cols, rows) = (cols.clamp(1, PTY_COLS_MAX), rows.clamp(1, PTY_ROWS_MAX));
        let err = {
            let mut s = self.inner.sessions.lock().unwrap();
            if !valid || s.contains_key(&sid) {
                Some("internal")
            } else if s.len() >= self.cap || *self.inner.down.borrow() {
                Some("limit_session")
            } else {
                s.insert(
                    sid,
                    Ent {
                        tx,
                        cancel: cancel.clone(),
                    },
                );
                None
            }
        };
        if let Some(code) = err {
            return self.ev(
                sid,
                PtyEv::Error {
                    e: RtError::Rejected(code.into()),
                },
            );
        }
        let task = Session {
            sid,
            id,
            cols,
            rows,
            cancel,
            life: Duration::from_secs(max_secs) + self.grace,
            backend: self.backend.clone(),
            out: self.out.clone(),
            inner: self.inner.clone(),
        };
        tokio::spawn(task.run(rx));
    }
}

impl Drop for PtyTable {
    fn drop(&mut self) {
        self.close_all();
    }
}

struct Session {
    sid: u64,
    id: String,
    cols: u16,
    rows: u16,
    cancel: Arc<Notify>,
    life: Duration,
    backend: Arc<dyn PtyBackend>,
    out: mpsc::Sender<NodeMsg>,
    inner: Arc<Inner>,
}

enum End {
    Silent,
    Ev(PtyEv),
}

impl Session {
    async fn send(&self, ev: PtyEv) -> bool {
        self.out
            .send(NodeMsg::Pty { sid: self.sid, ev })
            .await
            .is_ok()
    }

    async fn run(self, mut rx: mpsc::Receiver<Cmd>) {
        let mut down = self.inner.down.subscribe();
        let deadline = tokio::time::sleep(self.life);
        tokio::pin!(deadline);
        // never abandon an in-flight open: the exec may start after we stop waiting. Wait it out, then kill if cancelled.
        let conn = match self.backend.open(&self.id, self.cols, self.rows).await {
            Ok(c) => c,
            Err(e) => {
                let e = match e {
                    RtError::NotFound => e,
                    RtError::Rejected(ref s)
                        if s == "sandbox_stopped" || s == UNSUPPORTED_CODE =>
                    {
                        e
                    }
                    _ => RtError::Other("internal".into()),
                };
                self.send(PtyEv::Error { e }).await;
                return self.forget();
            }
        };
        let PtyConn {
            mut reader,
            mut writer,
            ctl,
        } = conn;
        let mut end = End::Silent;
        let live = !*down.borrow() && !deadline.is_elapsed();
        if live && self.send(PtyEv::Opened {}).await {
            let mut unacked: usize = 0;
            let mut buf = vec![0u8; PTY_CHUNK];
            end = loop {
                // never read past the window: unacked stays <= PTY_WINDOW exactly
                let room = PTY_WINDOW.saturating_sub(unacked).min(PTY_CHUNK);
                if *down.borrow() {
                    break End::Silent;
                }
                tokio::select! {
                    _ = down.changed() => break End::Silent,
                    _ = self.cancel.notified() => break End::Silent,
                    _ = &mut deadline => break End::Ev(PtyEv::Error { e: RtError::Rejected("max_duration".into()) }),
                    cmd = rx.recv() => match cmd {
                        None => break End::Silent,
                        Some(Cmd::Resize(c, r)) => ctl.resize(c, r).await,
                        Some(Cmd::Ack(n)) => unacked = unacked.saturating_sub(n as usize),
                        Some(Cmd::Input(d)) => {
                            // cancellable: a stuck PTY must not hold the session past close/disconnect
                            tokio::select! {
                                r = tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(&d)) => {
                                    if !matches!(r, Ok(Ok(()))) {
                                        break End::Ev(PtyEv::Exit { code: None });
                                    }
                                }
                                _ = self.cancel.notified() => break End::Silent,
                                _ = down.changed() => break End::Silent,
                            }
                        }
                    },
                    // backpressure: stop reading while a full window is unacked
                    n = reader.read(&mut buf[..room]), if room > 0 => match n {
                        Ok(n) if n > 0 => {
                            unacked += n;
                            if !self.send(PtyEv::Output { data: buf[..n].to_vec() }).await {
                                break End::Silent;
                            }
                        }
                        _ => break End::Ev(PtyEv::Exit { code: None }),
                    },
                }
            };
        }
        // dropping the stream first lets the shell see EOF; kill takes the descendants too
        drop((reader, writer));
        ctl.kill().await;
        if let End::Ev(ev) = end {
            self.send(ev).await;
        }
        self.forget();
    }

    fn forget(&self) {
        self.inner.sessions.lock().unwrap().remove(&self.sid);
    }
}

#[cfg(feature = "runtime-podman")]
/// Podman failure -> allowlisted code (never the raw message): 404 container missing, 409 not running.
fn map_open_err(e: &anyhow::Error) -> RtError {
    match e
        .downcast_ref::<crate::podman::PodmanError>()
        .map(|p| p.status)
    {
        Some(404) => RtError::NotFound,
        Some(409) => RtError::Rejected("sandbox_stopped".into()),
        _ => RtError::Other("internal".into()),
    }
}

/// Server-side allowlisted code (ctmgr `PTY_CODES`); anything else reaches the browser as `internal`.
const UNSUPPORTED_CODE: &str = "terminal_unsupported";

/// Backend for drivers without a PTY path: every open fails closed (never falls back to Podman).
// shortcut: runsc-direct PTY (`runsc exec -t`) is not implemented yet.
pub struct UnsupportedPty(String);

impl UnsupportedPty {
    pub fn new(driver: impl std::fmt::Display) -> Self {
        Self(driver.to_string())
    }
}

#[async_trait::async_trait]
impl PtyBackend for UnsupportedPty {
    async fn open(&self, _id: &str, _cols: u16, _rows: u16) -> Result<PtyConn, RtError> {
        tracing::warn!("pty unsupported: {}", self.0); // driver name stays in the node log
        Err(RtError::Rejected(UNSUPPORTED_CODE.into()))
    }
}

/// Real backend: libpod exec with a TTY.
#[cfg(feature = "runtime-podman")]
pub struct PodmanBackend(pub Arc<crate::local::LocalPodman>);

#[cfg(feature = "runtime-podman")]
struct PodmanCtl {
    p: Podman,
    id: String,
    eid: String,
    nonce: String,
}

#[cfg(feature = "runtime-podman")]
#[async_trait::async_trait]
impl PtyCtl for PodmanCtl {
    async fn resize(&self, cols: u16, rows: u16) {
        if let Err(e) = self.p.pty_resize(&self.eid, cols, rows).await {
            tracing::debug!("pty resize: {e:#}");
        }
    }
    async fn kill(&self) {
        self.p.kill_nonce(&self.id, &self.nonce).await;
    }
}

#[cfg(feature = "runtime-podman")]
#[async_trait::async_trait]
impl PtyBackend for PodmanBackend {
    async fn open(&self, id: &str, cols: u16, rows: u16) -> Result<PtyConn, RtError> {
        let (id, _) = self.0.managed(id).await?; // foreign/canary/other-owner -> NotFound
        let id = id.as_str();
        let h = self
            .0
            .podman()
            .exec_pty(id, cols, rows, &[])
            .await
            .map_err(|e| {
                tracing::warn!("exec_pty: {e:#}");
                map_open_err(&e)
            })?;
        let (reader, writer, eid, nonce) = h.into_parts();
        let ctl = Arc::new(PodmanCtl {
            p: self.0.podman().clone(),
            id: id.to_string(),
            eid,
            nonce,
        });
        Ok(PtyConn {
            reader: Box::new(reader),
            writer: Box::new(writer),
            ctl,
        })
    }
}

/// Direct PTY backend for `CrunDirectDriver`: allocates a host PTY via `libc::openpty`
/// and spawns `crun --root <root> exec -t <id> /bin/sh`.
pub struct CrunPtyBackend {
    crun_bin: std::path::PathBuf,
    crun_root: std::path::PathBuf,
    /// As `CrunDirectCfg::refuse_server`: PTYs are server-only, so none opens.
    refuse_server: bool,
}

impl CrunPtyBackend {
    pub(crate) fn refusing_server(mut self, yes: bool) -> Self {
        self.refuse_server = yes;
        self
    }

    pub fn new(crun_bin: std::path::PathBuf, crun_root: std::path::PathBuf) -> Self {
        Self {
            crun_bin,
            crun_root,
            refuse_server: false,
        }
    }
}

struct CrunPtyMaster(Arc<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>);

impl AsyncRead for CrunPtyMaster {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::os::fd::AsRawFd;
        loop {
            let mut guard = match self.0.poll_read_ready(cx) {
                std::task::Poll::Ready(Ok(g)) => g,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };
            let dst = buf.initialize_unfilled();
            let n = unsafe {
                libc::read(
                    self.0.get_ref().as_raw_fd(),
                    dst.as_mut_ptr() as *mut libc::c_void,
                    dst.len(),
                )
            };
            if n >= 0 {
                buf.advance(n as usize);
                return std::task::Poll::Ready(Ok(()));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            // Linux PTY master returns EIO when the slave side closes; treat as clean EOF.
            if err.raw_os_error() == Some(libc::EIO) {
                return std::task::Poll::Ready(Ok(()));
            }
            return std::task::Poll::Ready(Err(err));
        }
    }
}

impl AsyncWrite for CrunPtyMaster {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::os::fd::AsRawFd;
        loop {
            let mut guard = match self.0.poll_write_ready(cx) {
                std::task::Poll::Ready(Ok(g)) => g,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };
            let n = unsafe {
                libc::write(
                    self.0.get_ref().as_raw_fd(),
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                )
            };
            if n >= 0 {
                return std::task::Poll::Ready(Ok(n as usize));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return std::task::Poll::Ready(Err(err));
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

struct CrunPtyCtl {
    master: Mutex<Option<Arc<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>>>,
    child: Mutex<Option<std::process::Child>>,
}

impl Drop for CrunPtyCtl {
    fn drop(&mut self) {
        if let Ok(mut m) = self.master.lock() {
            m.take();
        }
        if let Ok(mut g) = self.child.lock() {
            if let Some(mut c) = g.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

#[async_trait::async_trait]
impl PtyCtl for CrunPtyCtl {
    async fn resize(&self, cols: u16, rows: u16) {
        use std::os::fd::AsRawFd;
        let master = self.master.lock().unwrap().clone();
        let Some(master) = master else {
            return;
        };
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(master.get_ref().as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        if rc != 0 {
            tracing::debug!("crun pty resize: {}", std::io::Error::last_os_error());
        }
    }

    async fn kill(&self) {
        // Drop master fd handle first so the container process sees SIGHUP before SIGKILL.
        let _ = self.master.lock().unwrap().take();
        let child = self.child.lock().unwrap().take();
        if let Some(mut c) = child {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = c.kill();
                let _ = c.wait();
            })
            .await;
        }
    }
}

#[async_trait::async_trait]
impl PtyBackend for CrunPtyBackend {
    async fn open(&self, id: &str, cols: u16, rows: u16) -> Result<PtyConn, RtError> {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;

        crate::crun_direct::validate_name(id)?;
        // bypasses the driver; only the server link opens PTYs, so local sandboxes are invisible here
        let state_root = self.crun_root.parent().unwrap_or(&self.crun_root);
        if crate::crun_direct::sandbox_owner(state_root, id) != Some(crate::front::Owner::Server) {
            return Err(RtError::NotFound);
        }
        if self.refuse_server {
            return Err(RtError::Rejected(crate::crun_direct::BELOW_FLOOR.into()));
        }

        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws as *const libc::winsize as *mut libc::winsize,
            )
        };
        if rc != 0 {
            return Err(RtError::Other(format!(
                "openpty failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // Wrap immediately so any early return closes both descriptors.
        let master_owned = unsafe { OwnedFd::from_raw_fd(master_fd) };
        let slave_owned = unsafe { OwnedFd::from_raw_fd(slave_fd) };

        // Set FD_CLOEXEC and O_NONBLOCK on master.
        unsafe {
            libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(master_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let slave_in = slave_owned
            .try_clone()
            .map_err(|e| RtError::Other(format!("dup pty slave stdin: {e}")))?;
        let slave_out = slave_owned
            .try_clone()
            .map_err(|e| RtError::Other(format!("dup pty slave stdout: {e}")))?;

        let mut cmd = std::process::Command::new(&self.crun_bin);
        cmd.arg("--root")
            .arg(&self.crun_root)
            .arg("exec")
            .arg("-t")
            .arg(id)
            .arg("/bin/sh")
            .stdin(std::process::Stdio::from(slave_in))
            .stdout(std::process::Stdio::from(slave_out))
            .stderr(std::process::Stdio::from(slave_owned));

        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| RtError::Unavailable(format!("spawn crun exec pty: {e}")))?;

        let async_master = match tokio::io::unix::AsyncFd::new(master_owned) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RtError::Other(format!("register pty master fd: {e}")));
            }
        };
        let master = Arc::new(async_master);

        Ok(PtyConn {
            reader: Box::new(CrunPtyMaster(master.clone())),
            writer: Box::new(CrunPtyMaster(master.clone())),
            ctl: Arc::new(CrunPtyCtl {
                master: Mutex::new(Some(master)),
                child: Mutex::new(Some(child)),
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{duplex, DuplexStream};

    /// The test end of a fake PTY plus counters.
    struct Peer {
        io: DuplexStream,
    }

    #[derive(Default)]
    struct Fake {
        peers: Mutex<Vec<Peer>>,
        kills: Arc<AtomicUsize>,
        resizes: Arc<Mutex<Vec<(u16, u16)>>>,
        fail: bool,
        pipe: Option<usize>,
        delay: Duration,
    }

    struct FCtl(Arc<AtomicUsize>, Arc<Mutex<Vec<(u16, u16)>>>);
    #[async_trait::async_trait]
    impl PtyCtl for FCtl {
        async fn resize(&self, c: u16, r: u16) {
            self.1.lock().unwrap().push((c, r));
        }
        async fn kill(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl PtyBackend for Fake {
        async fn open(&self, _id: &str, _c: u16, _r: u16) -> Result<PtyConn, RtError> {
            if self.fail {
                return Err(RtError::Unavailable("boom secret".into()));
            }
            tokio::time::sleep(self.delay).await;
            let (a, b) = duplex(self.pipe.unwrap_or(1 << 20));
            let (rd, wr) = tokio::io::split(a);
            self.peers.lock().unwrap().push(Peer { io: b });
            Ok(PtyConn {
                reader: Box::new(rd),
                writer: Box::new(wr),
                ctl: Arc::new(FCtl(self.kills.clone(), self.resizes.clone())),
            })
        }
    }

    fn setup(
        fake: Fake,
        cap: usize,
        grace: Duration,
    ) -> (PtyTable, Arc<Fake>, mpsc::Receiver<NodeMsg>) {
        let f = Arc::new(fake);
        let (tx, rx) = mpsc::channel(1024);
        (PtyTable::with_limits(f.clone(), tx, cap, grace), f, rx)
    }

    fn open(id: &str, secs: u64) -> PtyOp {
        PtyOp::Open {
            id: id.into(),
            cols: 80,
            rows: 24,
            max_secs: secs,
        }
    }

    async fn next(rx: &mut mpsc::Receiver<NodeMsg>) -> (u64, PtyEv) {
        let m = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("event timeout")
            .expect("closed");
        let NodeMsg::Pty { sid, ev } = m else {
            panic!("not pty: {m:?}")
        };
        (sid, ev)
    }

    async fn wait_until(mut f: impl FnMut() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached");
    }

    fn take_peer(f: &Fake) -> Peer {
        f.peers.lock().unwrap().remove(0)
    }

    #[tokio::test]
    async fn open_echo_and_chunking() {
        let (t, f, mut rx) = setup(Fake::default(), 32, GRACE);
        t.handle(1, open("c1", 60)).await;
        assert_eq!(next(&mut rx).await, (1, PtyEv::Opened {}));
        let mut p = take_peer(&f);
        t.handle(
            1,
            PtyOp::Input {
                data: b"ls\n".to_vec(),
            },
        )
        .await;
        let mut got = [0u8; 3];
        tokio::io::AsyncReadExt::read_exact(&mut p.io, &mut got)
            .await
            .unwrap();
        assert_eq!(&got, b"ls\n");
        p.io.write_all(&vec![7u8; PTY_CHUNK * 2 + 5]).await.unwrap();
        let mut total = 0;
        while total < PTY_CHUNK * 2 + 5 {
            let (_, PtyEv::Output { data }) = next(&mut rx).await else {
                panic!()
            };
            assert!(data.len() <= PTY_CHUNK);
            total += data.len();
        }
    }

    #[tokio::test]
    async fn stops_reading_at_window_and_resumes_on_ack() {
        let (t, f, mut rx) = setup(Fake::default(), 32, GRACE);
        t.handle(1, open("c1", 60)).await;
        next(&mut rx).await;
        let mut p = take_peer(&f);
        p.io.write_all(&vec![1u8; PTY_WINDOW + PTY_CHUNK * 4])
            .await
            .unwrap();
        let mut total = 0;
        while total < PTY_WINDOW {
            let (_, PtyEv::Output { data }) = next(&mut rx).await else {
                panic!()
            };
            total += data.len();
        }
        assert_eq!(total, PTY_WINDOW);
        // window full: nothing more is read/sent
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            rx.try_recv().is_err(),
            "output beyond the window without ack"
        );
        t.handle(
            1,
            PtyOp::Ack {
                bytes: PTY_CHUNK as u32,
            },
        )
        .await;
        let (_, PtyEv::Output { data }) = next(&mut rx).await else {
            panic!()
        };
        assert!(!data.is_empty());
    }

    #[tokio::test]
    async fn cap_and_duplicate_sid_are_errors() {
        let (t, _f, mut rx) = setup(Fake::default(), 2, GRACE);
        t.handle(1, open("c", 60)).await;
        t.handle(2, open("c", 60)).await;
        next(&mut rx).await;
        next(&mut rx).await;
        t.handle(3, open("c", 60)).await;
        assert_eq!(
            next(&mut rx).await,
            (
                3,
                PtyEv::Error {
                    e: RtError::Rejected("limit_session".into())
                }
            )
        );
        t.handle(1, open("c", 60)).await;
        assert_eq!(
            next(&mut rx).await,
            (
                1,
                PtyEv::Error {
                    e: RtError::Rejected("internal".into())
                }
            )
        );
        assert_eq!(t.len(), 2);
    }

    #[tokio::test]
    async fn close_kills_and_frees_slot() {
        let (t, f, mut rx) = setup(Fake::default(), 1, GRACE);
        t.handle(1, open("c", 60)).await;
        next(&mut rx).await;
        t.handle(1, PtyOp::Close {}).await;
        wait_until(|| f.kills.load(Ordering::SeqCst) == 1 && t.is_empty()).await;
        t.handle(2, open("c", 60)).await;
        assert_eq!(next(&mut rx).await, (2, PtyEv::Opened {}));
    }

    #[tokio::test]
    async fn disconnect_kills_all_sessions() {
        let (t, f, mut rx) = setup(Fake::default(), 32, GRACE);
        for sid in 1..=3 {
            t.handle(sid, open("c", 60)).await;
            next(&mut rx).await;
        }
        t.close_all();
        wait_until(|| f.kills.load(Ordering::SeqCst) == 3 && t.is_empty()).await;
        t.handle(9, open("c", 60)).await;
        assert_eq!(
            next(&mut rx).await,
            (
                9,
                PtyEv::Error {
                    e: RtError::Rejected("limit_session".into())
                }
            )
        );
    }

    #[tokio::test]
    async fn drop_table_kills_sessions() {
        let (t, f, mut rx) = setup(Fake::default(), 32, GRACE);
        t.handle(1, open("c", 60)).await;
        next(&mut rx).await;
        drop(t);
        wait_until(|| f.kills.load(Ordering::SeqCst) == 1).await;
    }

    #[tokio::test]
    async fn max_secs_plus_grace_kills_with_error() {
        let (t, f, mut rx) = setup(Fake::default(), 32, Duration::ZERO);
        t.handle(1, open("c", 1)).await;
        next(&mut rx).await;
        let t0 = std::time::Instant::now();
        assert_eq!(
            next(&mut rx).await,
            (
                1,
                PtyEv::Error {
                    e: RtError::Rejected("max_duration".into())
                }
            )
        );
        assert!(t0.elapsed() >= Duration::from_millis(900));
        assert_eq!(f.kills.load(Ordering::SeqCst), 1);
        wait_until(|| t.is_empty()).await;
    }

    #[tokio::test]
    async fn pty_eof_sends_exit_and_kills() {
        let (t, f, mut rx) = setup(Fake::default(), 32, GRACE);
        t.handle(1, open("c", 60)).await;
        next(&mut rx).await;
        drop(take_peer(&f));
        assert_eq!(next(&mut rx).await, (1, PtyEv::Exit { code: None }));
        wait_until(|| f.kills.load(Ordering::SeqCst) == 1 && t.is_empty()).await;
        // server may still send Close for a sid the node already ended: ignored, no event
        t.handle(1, PtyOp::Close {}).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err());
        assert_eq!(f.kills.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn invalid_ops_are_rejected_defensively() {
        let (t, f, mut rx) = setup(Fake::default(), 32, GRACE);
        for (cols, rows, secs, id) in [(80, 24, 0, "c"), (80, 24, u64::MAX, "c"), (80, 24, 60, "")]
        {
            t.handle(
                5,
                PtyOp::Open {
                    id: id.into(),
                    cols,
                    rows,
                    max_secs: secs,
                },
            )
            .await;
            assert_eq!(
                next(&mut rx).await,
                (
                    5,
                    PtyEv::Error {
                        e: RtError::Rejected("internal".into())
                    }
                )
            );
        }
        assert!(t.is_empty());
        // oversized input ends that session
        t.handle(1, open("c", 60)).await;
        next(&mut rx).await;
        t.handle(
            1,
            PtyOp::Input {
                data: vec![0; PTY_INPUT_MAX + 1],
            },
        )
        .await;
        assert_eq!(
            next(&mut rx).await,
            (
                1,
                PtyEv::Error {
                    e: RtError::Rejected("internal".into())
                }
            )
        );
        wait_until(|| f.kills.load(Ordering::SeqCst) == 1 && t.is_empty()).await;
        // ops for an unknown sid are ignored (no event, no panic)
        t.handle(77, PtyOp::Input { data: vec![1] }).await;
        t.handle(77, PtyOp::Close {}).await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn resize_is_clamped() {
        let (t, f, mut rx) = setup(Fake::default(), 32, GRACE);
        t.handle(1, open("c", 60)).await;
        next(&mut rx).await;
        t.handle(
            1,
            PtyOp::Resize {
                cols: 9999,
                rows: 0,
            },
        )
        .await;
        wait_until(|| !f.resizes.lock().unwrap().is_empty()).await;
        assert_eq!(f.resizes.lock().unwrap()[0], (500, 1));
    }

    #[tokio::test]
    async fn slow_open_then_drop_still_kills() {
        let (t, f, _rx) = setup(
            Fake {
                delay: Duration::from_millis(300),
                ..Default::default()
            },
            32,
            GRACE,
        );
        t.handle(1, open("c", 60)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(t); // while backend.open is still in flight
        wait_until(|| f.kills.load(Ordering::SeqCst) == 1).await;
    }

    #[tokio::test]
    async fn error_survives_full_out_queue() {
        let f = Arc::new(Fake::default());
        let (tx, mut rx) = mpsc::channel(1);
        let t = PtyTable::with_limits(f.clone(), tx, 32, GRACE);
        t.handle(1, open("c", 60)).await; // its Opened fills the queue
        tokio::time::sleep(Duration::from_millis(50)).await;
        t.handle(1, open("c", 60)).await; // duplicate -> Error, queue full
        assert_eq!(next(&mut rx).await, (1, PtyEv::Opened {}));
        assert_eq!(
            next(&mut rx).await,
            (
                1,
                PtyEv::Error {
                    e: RtError::Rejected("internal".into())
                }
            )
        );
    }

    #[tokio::test]
    async fn full_cmd_queue_still_cancels_session() {
        // pty never drains: the writer blocks, so inputs pile up in the bounded cmd queue
        let (t, f, mut rx) = setup(
            Fake {
                pipe: Some(1),
                ..Default::default()
            },
            32,
            GRACE,
        );
        t.handle(1, open("c", 60)).await;
        next(&mut rx).await;
        for _ in 0..CMD_QUEUE + 10 {
            t.handle(1, PtyOp::Input { data: vec![1; 100] }).await;
        }
        assert_eq!(
            next(&mut rx).await,
            (
                1,
                PtyEv::Error {
                    e: RtError::Rejected("internal".into())
                }
            )
        );
        wait_until(|| f.kills.load(Ordering::SeqCst) == 1 && t.is_empty()).await;
    }

    #[tokio::test]
    async fn unsupported_backend_reports_the_driver_to_the_peer() {
        let (tx, mut rx) = mpsc::channel(8);
        let t = PtyTable::new(Arc::new(UnsupportedPty::new("runsc-direct")), tx);
        t.handle(7, open("c1", 60)).await;
        let want = RtError::Rejected("terminal_unsupported".into());
        assert_eq!(next(&mut rx).await, (7, PtyEv::Error { e: want }));
        wait_until(|| t.is_empty()).await;
    }

    #[cfg(feature = "runtime-podman")]
    #[test]
    fn open_errors_map_to_allowlisted_codes() {
        #[cfg(feature = "runtime-podman")]
        use crate::podman::PodmanError;
        let pe = |status| {
            anyhow::Error::new(PodmanError {
                status,
                message: "secret".into(),
            })
        };
        assert_eq!(map_open_err(&pe(404)), RtError::NotFound);
        assert_eq!(
            map_open_err(&pe(409)),
            RtError::Rejected("sandbox_stopped".into())
        );
        assert_eq!(map_open_err(&pe(500)), RtError::Other("internal".into()));
        assert_eq!(
            map_open_err(&anyhow::anyhow!("x")),
            RtError::Other("internal".into())
        );
    }

    #[tokio::test]
    async fn open_dims_are_clamped_not_rejected() {
        let (t, _f, mut rx) = setup(Fake::default(), 32, GRACE);
        t.handle(
            1,
            PtyOp::Open {
                id: "c".into(),
                cols: 9999,
                rows: 0,
                max_secs: 60,
            },
        )
        .await;
        assert_eq!(next(&mut rx).await, (1, PtyEv::Opened {}));
    }

    #[tokio::test]
    async fn backend_failure_hides_detail_and_frees_slot() {
        let (t, _f, mut rx) = setup(
            Fake {
                fail: true,
                ..Default::default()
            },
            32,
            GRACE,
        );
        t.handle(1, open("c", 60)).await;
        assert_eq!(
            next(&mut rx).await,
            (
                1,
                PtyEv::Error {
                    e: RtError::Other("internal".into())
                }
            )
        );
        wait_until(|| t.is_empty()).await;
    }
}
