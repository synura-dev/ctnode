//! Rootless networking for `CrunDirectDriver` via `pasta`, `LoopbackPool`, and `LoopbackForwarder`.
//!
//! In `ProxyAllowlist` mode the sandbox netns has only `lo`, without `pasta`: the listeners of the
//! proxy (and optional pkgcache) ports are bound inside it and served by a `LoopbackForwarder`.
//! Each forwarder binds its outbound socket to a unique `127.10.x.y` loopback IP so `proxy::serve`
//! and `pkgcache` identify each sandbox by `peer_addr().ip()` via `SandboxTable`.

use crate::wire::SandboxTable;
use ctcommon::limits::{EgressPolicy, PortMap};
use ctcommon::runtime::{RtError, RtResult};
use std::fs::File;
use std::os::fd::{AsRawFd, RawFd};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket};
use tokio::process::{Child, Command};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Default maximum concurrent connections per `LoopbackForwarder`.
pub const DEFAULT_MAX_FORWARD_CONNS: usize = 256;

/// Default timeout waiting for `pasta` to write its `--pid` file.
pub const DEFAULT_PASTA_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Total usable host addresses in `127.10.0.1`..=`127.10.255.254` (skipping `.0` and `.255`).
const POOL_SUBNETS: u32 = 256;
const POOL_HOSTS_PER_SUBNET: u32 = 254;
const POOL_CAPACITY: u32 = POOL_SUBNETS * POOL_HOSTS_PER_SUBNET;

/// Effective networking mode for a `CrunDirectDriver` sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrunEgressMode {
    /// Isolated network namespace with no `pasta` attachment.
    None,
    /// Rootless NAT via `pasta --config-net`.
    Direct,
    /// Loopback only, plus listeners relayed to the host proxy/pkgcache.
    ProxyAllowlist,
}

/// Resolve the effective `CrunEgressMode` from sandbox policy, `pasta` availability, and optional override.
/// Fail-closed (`RtError::Unavailable`) if `Direct` is wanted but `pasta` is missing.
pub fn resolve_egress_mode(
    policy: EgressPolicy,
    pasta_bin: Option<&Path>,
    override_mode: Option<CrunEgressMode>,
) -> RtResult<CrunEgressMode> {
    // an override never gives a network to a sandbox that asked for none
    let mode = match policy {
        EgressPolicy::None => CrunEgressMode::None,
        EgressPolicy::Direct => override_mode.unwrap_or(CrunEgressMode::Direct),
        EgressPolicy::ProxyAllowlist => override_mode.unwrap_or(CrunEgressMode::ProxyAllowlist),
    };
    if mode == CrunEgressMode::Direct && pasta_bin.is_none() {
        return Err(RtError::Unavailable(
            "crun-direct: pasta binary not found for requested egress mode".into(),
        ));
    }
    Ok(mode)
}

#[derive(Default)]
struct PoolState {
    used: HashSet<Ipv4Addr>,
    cursor: u32,
}

/// Thread-safe allocator for unique loopback IPv4 addresses in `127.10.0.1`..=`127.10.255.254`.
/// Skips `.0` and `.255` in every `/24` subnet.
#[derive(Default)]
pub struct LoopbackPool {
    state: Mutex<PoolState>,
}

impl LoopbackPool {
    pub fn new() -> Self {
        Self::default()
    }

    fn index_to_ip(idx: u32) -> Ipv4Addr {
        let subnet = (idx / POOL_HOSTS_PER_SUBNET) as u8;
        let host = ((idx % POOL_HOSTS_PER_SUBNET) + 1) as u8;
        Ipv4Addr::new(127, 10, subnet, host)
    }

    /// Returns true if `ip` belongs to the managed `127.10.0.1`..=`127.10.255.254` range (excluding `.0`/`.255`).
    pub fn in_range(ip: Ipv4Addr) -> bool {
        let [a, b, _c, d] = ip.octets();
        a == 127 && b == 10 && (1..=254).contains(&d)
    }

    #[cfg(test)]
    pub(crate) fn is_used(&self, ip: Ipv4Addr) -> bool {
        self.state.lock().unwrap().used.contains(&ip)
    }

    /// Allocate the next available unique IPv4 address.
    pub fn alloc(&self) -> RtResult<Ipv4Addr> {
        let mut g = self.state.lock().unwrap();
        for _ in 0..POOL_CAPACITY {
            let idx = g.cursor;
            g.cursor = (g.cursor + 1) % POOL_CAPACITY;
            let ip = Self::index_to_ip(idx);
            if g.used.insert(ip) {
                return Ok(ip);
            }
        }
        Err(RtError::Unavailable(
            "crun-direct: loopback IP pool exhausted".into(),
        ))
    }

    /// Release a previously allocated IPv4 address back to the pool.
    pub fn release(&self, ip: Ipv4Addr) {
        if !Self::in_range(ip) {
            return;
        }
        let mut g = self.state.lock().unwrap();
        g.used.remove(&ip);
    }

    /// Number of currently allocated addresses.
    pub fn allocated_count(&self) -> usize {
        self.state.lock().unwrap().used.len()
    }
}

/// Shell command executed inside the `pasta`-created user+network namespace to hold it open.
/// Uses `exec sleep infinity` so there is no grandchild process left behind on `SIGKILL`.
const PASTA_HOLDER_CMD: [&str; 4] = ["--", "/bin/sh", "-c", "exec sleep infinity"];

/// Turn holder-mode arguments into arguments attaching `pasta` to existing user+network namespaces.
/// The namespace paths vanish once their transient holder exits, hence `--no-netns-quit`.
pub fn build_pasta_args_attach(
    holder_args: &[String],
    user_ns: &Path,
    net_ns: &Path,
) -> RtResult<Vec<String>> {
    let Some(base) = holder_args
        .len()
        .checked_sub(PASTA_HOLDER_CMD.len())
        .filter(|&n| holder_args[n..].iter().eq(PASTA_HOLDER_CMD.iter()))
    else {
        return Err(RtError::Other(
            "crun-direct: pasta arguments are not holder-mode arguments".into(),
        ));
    };
    let mut args = holder_args[..base].to_vec();
    args.push("--no-netns-quit".into());
    args.push("--userns".into());
    args.push(user_ns.to_string_lossy().into_owned());
    args.push("--netns".into());
    args.push(net_ns.to_string_lossy().into_owned());
    Ok(args)
}

/// Build CLI arguments for `pasta` in `Direct` mode (`--config-net`) spawning a namespace holder.
pub fn build_pasta_args_direct_holder(pid_file: &Path) -> Vec<String> {
    let flags = "--foreground --quiet --config-net --no-map-gw -T none -t none -u none -U none --pid";
    let mut args: Vec<String> = flags.split(' ').map(String::from).collect();
    args.push(pid_file.to_string_lossy().into_owned());
    args.extend(PASTA_HOLDER_CMD.iter().map(|s| (*s).to_string()));
    args
}

/// Replace `-t none` by one forward per published port, on its (loopback) bind address only.
pub fn publish_ports(args: &mut Vec<String>, ports: &[PortMap]) {
    if let Some(i) = args.iter().position(|a| a == "-t").filter(|_| !ports.is_empty()) {
        let forward = |p: &PortMap| ["-t".into(), format!("{}/{}:{}", p.bind, p.host, p.container)];
        args.splice(i..i + 2, ports.iter().flat_map(forward));
    }
}

/// Bind and release each host port: `pasta` would not say which one is taken.
pub fn check_ports_free(ports: &[PortMap]) -> RtResult<()> {
    for p in ports {
        std::net::TcpListener::bind((p.bind, p.host)).map_err(|e| {
            RtError::Rejected(format!("crun-direct: host port {} unavailable: {e}", p.host))
        })?;
    }
    Ok(())
}

/// Async TCP forwarder that accepts on a listener in the sandbox's netns and connects outbound to `127.0.0.1:<upstream_port>`
/// with its source IP bound to `sandbox_ip` (`127.10.x.y`).
pub struct LoopbackForwarder {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl LoopbackForwarder {
    /// Relay what `listener` accepts, up to `DEFAULT_MAX_FORWARD_CONNS` at a time.
    pub fn from_listener(
        listener: std::net::TcpListener,
        sandbox_ip: Ipv4Addr,
        upstream_port: u16,
    ) -> RtResult<Self> {
        let fail = |e| RtError::Other(format!("crun-direct: forwarder listener: {e}"));
        listener.set_nonblocking(true).map_err(fail)?;
        let listener = TcpListener::from_std(listener).map_err(fail)?;
        let local_addr = listener.local_addr().map_err(fail)?;
        let cancel = CancellationToken::new();
        let cancel_loop = cancel.clone();
        let sem = Arc::new(Semaphore::new(DEFAULT_MAX_FORWARD_CONNS));
        let upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), upstream_port);

        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                while conns.try_join_next().is_some() {}
                let accepted = tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    res = listener.accept() => res,
                };
                let (mut inbound, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::debug!("crun-direct: forwarder accept error: {e}");
                        tokio::select! {
                            biased;
                            _ = cancel_loop.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                        continue;
                    }
                };
                let permit = match sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::debug!(
                            "crun-direct: forwarder connection limit reached for {sandbox_ip}"
                        );
                        drop(inbound);
                        continue;
                    }
                };
                let conn_cancel = cancel_loop.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let socket = match TcpSocket::new_v4() {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::debug!("crun-direct: forwarder TcpSocket::new_v4: {e}");
                            return;
                        }
                    };
                    if let Err(e) = socket.bind(SocketAddr::new(IpAddr::V4(sandbox_ip), 0)) {
                        tracing::debug!(
                            "crun-direct: forwarder bind source {sandbox_ip}: {e}"
                        );
                        return;
                    }
                    let mut outbound = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => return,
                        res = tokio::time::timeout(
                            Duration::from_secs(10),
                            socket.connect(upstream),
                        ) => match res {
                            Ok(Ok(s)) => s,
                            Ok(Err(e)) => {
                                tracing::debug!(
                                    "crun-direct: forwarder connect {upstream} from {sandbox_ip}: {e}"
                                );
                                return;
                            }
                            Err(_) => {
                                tracing::debug!(
                                    "crun-direct: forwarder connect timeout {upstream} from {sandbox_ip}"
                                );
                                return;
                            }
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => {}
                        res = tokio::time::timeout(
                            Duration::from_secs(300),
                            tokio::io::copy_bidirectional(&mut inbound, &mut outbound),
                        ) => {
                            if res.is_err() {
                                tracing::debug!(
                                    "crun-direct: forwarder relay timeout {upstream} from {sandbox_ip}"
                                );
                            }
                        }
                    }
                });
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(Self {
            local_addr,
            cancel,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Cancel all active connections and stop the accept loop cleanly.
    pub async fn shutdown(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LoopbackForwarder {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn fd_path(f: &File) -> PathBuf {
    PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), f.as_raw_fd()))
}

/// Bytes `pasta` may write to any file, its `<bundle>/pasta.log` included.
const PASTA_LOG_CAP: libc::rlim_t = 64 * 1024;

/// A `pasta` child in a session of its own (and its namespace holder). Dropping it stops it unless
/// `keep_running` was called: a sandbox that came up keeps its network when the daemon goes.
pub struct PastaHandle {
    child: Child,
    pid_file: PathBuf,
    pasta_pid: Option<u32>,
    holder_pid: Option<u32>,
    holder_starttime: Option<u64>,
    /// Open `(user, net)` namespaces `pasta` was attached to (attach mode).
    pinned: Option<(File, File)>,
    keep: bool,
}

/// Who `pasta` is, kept in `<bundle>/pasta.json`; never its command line.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct PastaRecord {
    pub pid: u32,
    pub starttime: u64,
    pub comm: String,
    pub exe: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_starttime: Option<u64>,
}

/// `comm`, parent and start time (field 22) of `pid`, readable for any process.
fn proc_stat(pid: u32) -> Option<(String, u32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // the command name (field 2) may hold spaces and parentheses
    let (head, tail) = stat.rsplit_once(')')?;
    let mut fields = tail.split_whitespace();
    let ppid = fields.nth(1)?.parse().ok()?;
    let starttime = fields.nth(17)?.parse().ok()?;
    Some((head.split_once('(')?.1.into(), ppid, starttime))
}

/// `pasta` makes itself non-dumpable, so its `exe` link is usually closed to the daemon: the
/// record then names the binary that was run.
fn identify(pid: u32, pasta_bin: &Path) -> Option<PastaRecord> {
    let (comm, _, starttime) = proc_stat(pid)?;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).or_else(|_| pasta_bin.canonicalize());
    Some(PastaRecord {
        pid,
        starttime,
        comm,
        exe: exe.ok()?,
        holder_pid: None,
        holder_starttime: None,
    })
}

/// Whether the recorded process is still that `pasta_bin` process, not a reuse of its pid:
/// same start time and name, and the same `exe` wherever the kernel lets us read it.
pub fn verify_identity(rec: &PastaRecord, pasta_bin: &Path) -> bool {
    let Ok(bin) = pasta_bin.canonicalize() else {
        return false;
    };
    // the distribution's `pasta` re-executes an AVX2 sibling
    let mut avx2 = bin.clone().into_os_string();
    avx2.push(".avx2");
    // a record written before that re-exec names the process without the suffix
    let same_process = proc_stat(rec.pid).is_some_and(|(comm, _, starttime)| {
        starttime == rec.starttime
            && (comm == rec.comm || comm == format!("{}.avx2", rec.comm))
    });
    (rec.exe == bin || rec.exe.as_os_str() == avx2)
        && same_process
        && std::fs::read_link(format!("/proc/{}/exe", rec.pid)).map_or_else(
            |e| e.kind() == std::io::ErrorKind::PermissionDenied,
            |now| now == rec.exe,
        )
}

/// Stop the `pasta` recorded for `bundle` (an earlier daemon's), if that very process still runs.
/// The record stays unless that process is gone or was killed.
pub async fn kill_recorded(bundle: &Path, pasta_bin: Option<&Path>) {
    let file = bundle.join("pasta.json");
    let Ok(raw) = std::fs::read(&file) else {
        return;
    };
    let stopped = match serde_json::from_slice::<PastaRecord>(&raw) {
        Ok(rec) => {
            let pasta_stopped = match pasta_bin {
                Some(bin) => stop_pasta(&rec, bin).await,
                None => false,
            };
            let holder_stopped = match rec.holder_pid {
                Some(hpid) => stop_holder(hpid, rec.holder_starttime).await,
                None => true,
            };
            pasta_stopped && holder_stopped
        }
        Err(_) => false,
    };
    if stopped {
        let _ = std::fs::remove_file(file);
    } else {
        tracing::warn!(record = %file.display(), "crun-direct: pasta not stopped, record kept");
    }
}

async fn stop_pasta(rec: &PastaRecord, bin: &Path) -> bool {
    // the pidfd pins the process whose identity is checked
    let pidfd = match super::pidfd_open(rec.pid.into()) {
        Ok(fd) => fd,
        Err(e) => return e.raw_os_error() == Some(libc::ESRCH),
    };
    let fd = pidfd.as_raw_fd();
    // SAFETY: a plain syscall on a descriptor we own; no siginfo.
    let killed = verify_identity(rec, bin)
        && unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd, libc::SIGKILL, 0, 0) } == 0;
    if killed {
        // its published ports are free again only once it is gone
        for _ in 0..100 {
            if super::pidfd_exited(&pidfd) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    killed
}

/// Cgroup for every `pasta`, next to the daemon's unit: `KillMode=control-group` kills the whole
/// unit cgroup and `setsid` does not leave it. `own` is `/proc/self/cgroup`.
fn pasta_cgroup(fs_root: &Path, own: &str) -> Option<PathBuf> {
    let rel = Path::new(own.lines().find_map(|l| l.strip_prefix("0::/"))?);
    let unit = |p: &&Path| p.extension().is_some_and(|e| e == "service" || e == "scope");
    let inside = rel.ancestors().find(unit).unwrap_or(rel);
    Some(fs_root.join(inside.parent()?).join("ctnode-net"))
}

/// `cgroup.procs` of [`pasta_cgroup`], opened before the fork; a cgroup made here is capped
/// (best effort: a controller that is not enabled has no such file).
fn open_pasta_cgroup(fs_root: &Path, own: &str) -> std::io::Result<File> {
    let dir = pasta_cgroup(fs_root, own).ok_or(std::io::ErrorKind::Unsupported)?;
    match std::fs::create_dir(&dir) {
        Ok(()) => {
            let _ = std::fs::write(dir.join("pids.max"), "4096");
            let _ = std::fs::write(dir.join("memory.max"), "512M");
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    std::fs::OpenOptions::new().write(true).open(dir.join("cgroup.procs"))
}

/// Held from opening the cgroup to the fork, so it is not removed in between.
static PASTA_CGROUP: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `rmdir`: the kernel refuses while any process is in the cgroup.
fn remove_pasta_cgroup(fs_root: &Path, own: &str) {
    let _held = PASTA_CGROUP.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dir) = pasta_cgroup(fs_root, own) {
        let _ = std::fs::remove_dir(dir);
    }
}

/// Best effort, after a sandbox is gone.
pub(crate) fn remove_own_pasta_cgroup() {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    remove_pasta_cgroup(Path::new("/sys/fs/cgroup"), &own);
}

/// Why `pid` stays outside `ctnode-net`, after trying to move it there; a process that is gone is no news.
fn pasta_cgroup_warning(
    proc_cgroup: std::io::Result<String>,
    procs: Result<&File, &std::io::Error>,
    pid: u32,
) -> Option<String> {
    match proc_cgroup {
        Ok(c) if c.trim_end().ends_with("/ctnode-net") => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        _ => {}
    }
    match procs {
        Ok(mut f) => match std::io::Write::write_all(&mut f, pid.to_string().as_bytes()) {
            Err(e) if e.raw_os_error() != Some(libc::ESRCH) => Some(format!("write cgroup.procs: {e}")),
            _ => None,
        },
        Err(e) => Some(format!("open cgroup.procs: {e}")),
    }
}

/// Runs between fork and exec: `pasta` outlives the daemon (and the cgroup behind `procs`), and
/// its log cannot fill the disk.
fn detach(procs: Option<RawFd>) -> std::io::Result<()> {
    let cap = libc::rlimit {
        rlim_cur: PASTA_LOG_CAP,
        rlim_max: PASTA_LOG_CAP,
    };
    // SAFETY: async-signal-safe calls on valid arguments.
    unsafe {
        libc::setsid();
        // "0" is the writer; the parent checks where the child ended up
        if let Some(fd) = procs {
            libc::write(fd, b"0".as_ptr().cast(), 1);
        }
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        libc::setrlimit(libc::RLIMIT_FSIZE, &cap);
    }
    Ok(())
}

fn read_first_child_pid(parent_pid: u32) -> Option<u32> {
    let path = format!("/proc/{parent_pid}/task/{parent_pid}/children");
    let raw = std::fs::read_to_string(path).ok()?;
    raw.split_whitespace().next()?.parse::<u32>().ok()
}

/// Send SIGKILL to the holder process if its `starttime` still matches (pinned via `pidfd_open`),
/// returning the `pidfd` when a signal was sent so async callers can wait for exit.
fn signal_holder(hpid: u32, expected_starttime: Option<u64>) -> Result<Option<std::os::fd::OwnedFd>, ()> {
    let Some(st) = expected_starttime else {
        return Err(());
    };
    let pidfd = match super::pidfd_open(hpid.into()) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
        Err(_) => return Err(()),
    };
    if proc_stat(hpid).map(|(_, _, starttime)| starttime) != Some(st) {
        // PID was reused by another process; our original holder is already gone.
        return Ok(None);
    }
    // SAFETY: a plain syscall on a descriptor we own; no siginfo.
    if unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), libc::SIGKILL, 0, 0) }
        == 0
    {
        Ok(Some(pidfd))
    } else {
        Err(())
    }
}

async fn stop_holder(hpid: u32, expected_starttime: Option<u64>) -> bool {
    match signal_holder(hpid, expected_starttime) {
        Ok(None) => true,
        Ok(Some(pidfd)) => {
            for _ in 0..50 {
                if super::pidfd_exited(&pidfd) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            super::pidfd_exited(&pidfd)
        }
        Err(()) => false,
    }
}

impl PastaHandle {
    /// Start `pasta`, writing to `<bundle>/pasta.log`, record who it is, poll until `ready`.
    /// Every early return (or a cancelled caller) drops the handle and so stops `pasta`.
    async fn launch(
        pasta_bin: &Path,
        args: &[String],
        pid_file: PathBuf,
        ready_timeout: Duration,
        mut ready: impl FnMut(&mut Self) -> bool,
    ) -> RtResult<Self> {
        let _ = std::fs::remove_file(&pid_file);
        let log = pid_file.with_extension("log");
        let fail = |e| RtError::Unavailable(format!("crun-direct: spawn pasta: {e}"));
        let out = File::create(&log).map_err(fail)?;
        let mut cmd = Command::new(pasta_bin);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(out.try_clone().map_err(fail)?)
            .stderr(out);
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let (child, cgroup) = {
            let _held = PASTA_CGROUP.lock().unwrap_or_else(|e| e.into_inner());
            let cgroup = open_pasta_cgroup(Path::new("/sys/fs/cgroup"), &own);
            let procs = cgroup.as_ref().ok().map(AsRawFd::as_raw_fd);
            // SAFETY: `detach` only makes async-signal-safe calls; `cgroup` is open until the spawn.
            unsafe { cmd.pre_exec(move || detach(procs)) };
            (cmd.spawn().map_err(fail)?, cgroup)
        };
        let mut this = Self {
            child,
            pid_file,
            pasta_pid: None,
            holder_pid: None,
            holder_starttime: None,
            pinned: None,
            keep: false,
        };
        // recorded at once for a daemon that dies now, and again once it has re-executed
        this.record(pasta_bin)?;
        let deadline = Instant::now() + ready_timeout;
        while !ready(&mut this) {
            if let Ok(Some(status)) = this.child.try_wait() {
                let msg = std::fs::read_to_string(&log).unwrap_or_default();
                return Err(RtError::Other(format!(
                    "crun-direct: pasta exited early ({status}): {}",
                    msg.trim()
                )));
            }
            if Instant::now() >= deadline {
                this.shutdown().await;
                return Err(RtError::Other(format!(
                    "crun-direct: pasta not ready within {}ms",
                    ready_timeout.as_millis()
                )));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // `detach` cannot report: look at the real `pasta` and, in holder mode, the child it forked
        for pid in [this.pasta_pid.or(this.child.id()), this.holder_pid].into_iter().flatten() {
            let at = std::fs::read_to_string(format!("/proc/{pid}/cgroup"));
            if let Some(why) = pasta_cgroup_warning(at, cgroup.as_ref(), pid) {
                tracing::warn!(pid, %why, "crun-direct: pasta stays in the daemon's cgroup: stopping the daemon's service ends the sandbox network");
            }
        }
        this.record(pasta_bin)?;
        Ok(this)
    }

    fn record(&self, pasta_bin: &Path) -> RtResult<()> {
        let rec = self.child.id().and_then(|pid| identify(pid, pasta_bin)).map(|mut r| {
            r.holder_pid = self.holder_pid;
            r.holder_starttime = self.holder_starttime;
            r
        });
        rec.and_then(|r| serde_json::to_vec(&r).ok())
            .and_then(|r| std::fs::write(self.pid_file.with_extension("json"), r).ok())
            .ok_or_else(|| RtError::Other("crun-direct: cannot record pasta identity".into()))
    }

    /// Spawn `pasta` with the given arguments and wait until `pid_file` is written (or timeout).
    pub async fn spawn(
        pasta_bin: &Path,
        args: &[String],
        pid_file: PathBuf,
        ready_timeout: Duration,
    ) -> RtResult<Self> {
        Self::launch(pasta_bin, args, pid_file, ready_timeout, |h| {
            std::fs::metadata(&h.pid_file).is_ok_and(|m| m.len() > 0)
        })
        .await
    }

    /// Spawn `pasta` in holder mode (creating a new user+network namespace) and wait until
    /// both `pid_file` and the holder child's `/proc/<pid>/ns/{net,user}` are ready.
    pub async fn spawn_holder(
        pasta_bin: &Path,
        args: &[String],
        pid_file: PathBuf,
        ready_timeout: Duration,
    ) -> RtResult<Self> {
        Self::launch(pasta_bin, args, pid_file, ready_timeout, |h| {
            let raw = std::fs::read_to_string(&h.pid_file).unwrap_or_default();
            let pasta = raw.trim().parse::<u32>().ok();
            let Some((pasta, holder)) = pasta.and_then(|p| Some((p, read_first_child_pid(p)?)))
            else {
                return false;
            };
            let up = ["net", "user"]
                .iter()
                .all(|ns| std::fs::metadata(format!("/proc/{holder}/ns/{ns}")).is_ok());
            if up {
                (h.pasta_pid, h.holder_pid) = (Some(pasta), Some(holder));
                h.holder_starttime = proc_stat(holder).map(|(_, _, st)| st);
            }
            up
        })
        .await
    }

    /// Keep the attached `(user, net)` namespaces open for as long as this handle lives.
    pub fn pin_namespaces(&mut self, user_ns: File, net_ns: File) {
        self.pinned = Some((user_ns, net_ns));
    }

    /// Returns the `(net, user)` namespace paths `crun` should join: the pinned descriptors in
    /// attach mode, `/proc/<holder_pid>/ns/{net,user}` in holder mode.
    pub fn ns_paths(&self) -> Option<(PathBuf, PathBuf)> {
        if let Some((user_ns, net_ns)) = &self.pinned {
            return Some((fd_path(net_ns), fd_path(user_ns)));
        }
        let hpid = self.holder_pid?;
        Some((
            PathBuf::from(format!("/proc/{hpid}/ns/net")),
            PathBuf::from(format!("/proc/{hpid}/ns/user")),
        ))
    }

    fn kill(&mut self) {
        if let Some(hpid) = self.holder_pid.take() {
            let _ = signal_holder(hpid, self.holder_starttime.take());
        }
        // not reaped by anyone else while we hold `child`, so this cannot hit a reused pid
        let _ = self.child.start_kill();
        let _ = std::fs::remove_file(&self.pid_file);
        let _ = std::fs::remove_file(self.pid_file.with_extension("json"));
    }

    /// Terminate `pasta` (and its holder process, if any) and remove its pid files.
    pub async fn shutdown(&mut self) {
        self.kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
    }
}

impl Drop for PastaHandle {
    fn drop(&mut self) {
        if !self.keep {
            self.kill();
        }
    }
}

/// Lifecycle guard owning a sandbox's `pasta` process, `LoopbackForwarder`s,
/// `LoopbackPool` IP lease, and `SandboxTable` registration.
pub struct SandboxNetGuard {
    sandbox_id: String,
    pasta: Option<PastaHandle>,
    forwarders: Vec<LoopbackForwarder>,
    sandbox_ip: Option<Ipv4Addr>,
    pool: Option<Arc<LoopbackPool>>,
    table: Option<Arc<SandboxTable>>,
    /// `(user, net)` namespaces of a sandbox that has no `pasta`.
    pinned: Option<(File, File)>,
}

/// Alias matching the design plan naming.
pub type NetGuard = SandboxNetGuard;

impl SandboxNetGuard {
    pub fn new(
        sandbox_id: String,
        pasta: Option<PastaHandle>,
        forwarders: Vec<LoopbackForwarder>,
        sandbox_ip: Option<Ipv4Addr>,
        pool: Option<Arc<LoopbackPool>>,
        table: Option<Arc<SandboxTable>>,
    ) -> Self {
        Self {
            sandbox_id,
            pasta,
            forwarders,
            sandbox_ip,
            pool,
            table,
            pinned: None,
        }
    }

    pub fn pin_namespaces(&mut self, user_ns: File, net_ns: File) {
        self.pinned = Some((user_ns, net_ns));
    }

    /// The sandbox is up: from here only an explicit stop ends its `pasta`, never a drop.
    pub fn keep_running(&mut self) {
        if let Some(pasta) = &mut self.pasta {
            pasta.keep = true;
        }
    }

    /// Make this guard the owner of its loopback lease: dropping it releases the address.
    pub fn own_ip(&mut self, pool: Arc<LoopbackPool>) {
        self.pool = Some(pool);
    }

    pub fn add_forwarder(&mut self, forwarder: LoopbackForwarder) {
        self.forwarders.push(forwarder);
    }

    pub fn ns_paths(&self) -> Option<(PathBuf, PathBuf)> {
        match &self.pinned {
            Some((user_ns, net_ns)) => Some((fd_path(net_ns), fd_path(user_ns))),
            None => self.pasta.as_ref().and_then(PastaHandle::ns_paths),
        }
    }

    /// Disarm this guard so dropping it does not release the IP or forget from `SandboxTable`
    /// (used when ownership is transferred to a fully attached guard).
    pub fn disarm(&mut self) {
        self.sandbox_ip = None;
        self.pool = None;
        self.table = None;
    }

    /// Cleanly stop `pasta` and forwarders, release the loopback IP, and forget from `SandboxTable`.
    pub async fn shutdown(&mut self) {
        if let Some(mut pasta) = self.pasta.take() {
            pasta.shutdown().await;
        }
        for mut fwd in self.forwarders.drain(..) {
            fwd.shutdown().await;
        }
        self.pinned = None;
        if let (Some(ip), Some(pool)) = (self.sandbox_ip.take(), self.pool.take()) {
            pool.release(ip);
        }
        if let Some(table) = self.table.take() {
            table.forget(&self.sandbox_id);
        }
    }
}

impl Drop for SandboxNetGuard {
    fn drop(&mut self) {
        self.pasta.take();
        self.forwarders.clear();
        if let (Some(ip), Some(pool)) = (self.sandbox_ip.take(), self.pool.take()) {
            pool.release(ip);
        }
        if let Some(table) = self.table.take() {
            table.forget(&self.sandbox_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn loopback_pool_alloc_unique_skips_zero_and_255_and_reuses() {
        let pool = LoopbackPool::new();
        let mut seen = HashSet::new();
        let mut first_batch = Vec::new();
        for _ in 0..300 {
            let ip = pool.alloc().expect("alloc should succeed");
            let [a, b, _c, d] = ip.octets();
            assert_eq!(a, 127);
            assert_eq!(b, 10);
            assert!((1..=254).contains(&d), "unexpected host octet in {ip}");
            assert!(seen.insert(ip), "duplicate IP allocated: {ip}");
            first_batch.push(ip);
        }
        assert_eq!(first_batch[0], Ipv4Addr::new(127, 10, 0, 1));
        assert_eq!(first_batch[253], Ipv4Addr::new(127, 10, 0, 254));
        assert_eq!(first_batch[254], Ipv4Addr::new(127, 10, 1, 1));
        assert_eq!(pool.allocated_count(), 300);

        // Release and verify count drops cleanly; out-of-range release is a no-op.
        pool.release(Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(pool.allocated_count(), 300);

        for ip in &first_batch {
            pool.release(*ip);
        }
        assert_eq!(pool.allocated_count(), 0);
    }

    #[test]
    fn loopback_pool_exhaustion_and_reuse() {
        let pool = LoopbackPool::new();
        // Fill the pool's used set to capacity - 1, then verify last alloc + exhaustion + release reuse.
        {
            let mut g = pool.state.lock().unwrap();
            for idx in 1..POOL_CAPACITY {
                g.used.insert(LoopbackPool::index_to_ip(idx));
            }
            g.cursor = 0;
        }
        let last = pool.alloc().expect("last slot should allocate");
        assert_eq!(last, Ipv4Addr::new(127, 10, 0, 1));
        assert!(pool.alloc().is_err(), "exhausted pool must error");

        pool.release(last);
        let reused = pool.alloc().expect("released slot should be reused");
        assert_eq!(reused, last);
    }

    #[test]
    fn egress_none_needs_no_pasta_and_no_override_opens_it() {
        let wide = Some(CrunEgressMode::Direct);
        for o in [None, wide] {
            assert_eq!(resolve_egress_mode(EgressPolicy::None, None, o).unwrap(), CrunEgressMode::None);
        }
    }

    #[test]
    fn resolve_egress_mode_fail_closed_without_pasta() {
        let pasta = Path::new("/usr/bin/pasta");
        assert_eq!(
            resolve_egress_mode(EgressPolicy::Direct, Some(pasta), None).unwrap(),
            CrunEgressMode::Direct
        );
        assert_eq!(
            resolve_egress_mode(EgressPolicy::ProxyAllowlist, Some(pasta), None).unwrap(),
            CrunEgressMode::ProxyAllowlist
        );
        assert_eq!(
            resolve_egress_mode(
                EgressPolicy::ProxyAllowlist,
                None,
                Some(CrunEgressMode::None)
            )
            .unwrap(),
            CrunEgressMode::None
        );
        assert!(matches!(
            resolve_egress_mode(EgressPolicy::Direct, None, None),
            Err(RtError::Unavailable(_))
        ));
        // loopback only: no `pasta` involved
        assert_eq!(
            resolve_egress_mode(EgressPolicy::ProxyAllowlist, None, None).unwrap(),
            CrunEgressMode::ProxyAllowlist
        );
    }

    #[test]
    fn build_pasta_args_attach_rejects_non_holder_args() {
        let attach = |a: &[String]| build_pasta_args_attach(a, Path::new("/u"), Path::new("/n"));
        assert!(attach(&["--pid".to_string(), "4242".to_string()]).is_err());
        assert!(attach(&[]).is_err());
        let args = attach(&build_pasta_args_direct_holder(Path::new("/p"))).unwrap();
        assert!(!args.contains(&"--".to_string()), "{args:?}");
    }

    #[test]
    fn build_pasta_args_holder_formats() {
        let direct = build_pasta_args_direct_holder(Path::new("/tmp/bundle/pasta.pid"));
        assert_eq!(
            direct,
            vec![
                "--foreground",
                "--quiet",
                "--config-net",
                "--no-map-gw",
                "-T",
                "none",
                "-t",
                "none",
                "-u",
                "none",
                "-U",
                "none",
                "--pid",
                "/tmp/bundle/pasta.pid",
                "--",
                "/bin/sh",
                "-c",
                "exec sleep infinity",
            ]
        );
    }

    #[tokio::test]
    async fn loopback_forwarder_binds_unique_source_ip_and_relays_data() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, peer) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"pong").await.unwrap();
            peer.ip()
        });

        let sandbox_ip = Ipv4Addr::new(127, 10, 42, 7);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut fwd =
            LoopbackForwarder::from_listener(listener, sandbox_ip, upstream_port).unwrap();

        let mut client = TcpStream::connect(fwd.local_addr()).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        let observed_peer_ip = server.await.unwrap();
        assert_eq!(observed_peer_ip, IpAddr::V4(sandbox_ip));

        fwd.shutdown().await;
    }

    #[tokio::test]
    async fn sandbox_net_guard_drop_releases_ip_and_forgets_table() {
        let pool = Arc::new(LoopbackPool::new());
        let table = Arc::new(SandboxTable::default());
        let ip = pool.alloc().unwrap();
        table.set("sb-1", EgressPolicy::ProxyAllowlist, &["example.com".into()]);
        table.bind("sb-1", IpAddr::V4(ip));
        assert_eq!(pool.allocated_count(), 1);
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_some());

        let guard = SandboxNetGuard::new(
            "sb-1".into(),
            None,
            Vec::new(),
            Some(ip),
            Some(pool.clone()),
            Some(table.clone()),
        );
        drop(guard);

        assert_eq!(pool.allocated_count(), 0);
        assert!(crate::egress::proxy::PolicyLookup::policy_for(&*table, IpAddr::V4(ip)).is_none());
    }

    #[test]
    fn pasta_publish() {
        let ports = ["18080:8080", "[::1]:19000:90"].map(|p| p.parse().unwrap());
        let base = build_pasta_args_direct_holder(Path::new("/p"));
        let mut args = base.clone();
        publish_ports(&mut args, &[]);
        assert_eq!(args, base);
        publish_ports(&mut args, &ports);
        let s = args.join(" ");
        assert!(s.contains("-T none -t 127.0.0.1/18080:8080 -t ::1/19000:90 -u none"), "{s}");
        let attach = build_pasta_args_attach(&args, Path::new("/u"), Path::new("/n")).unwrap();
        assert!(attach.join(" ").contains("-t 127.0.0.1/18080:8080"), "{attach:?}");
    }

    async fn gone(pid: u32) -> bool {
        for _ in 0..100 {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"));
            if stat.map_or(true, |s| s.contains(") Z ")) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn pasta_identity_needs_the_same_binary_and_start_time() {
        // `sleep` stands in for pasta: a real binary, so `/proc/<pid>/exe` names it
        let bin = Path::new("/usr/bin/sleep");
        let mut child = Command::new(bin).arg("30").kill_on_drop(true).spawn().unwrap();
        let pid = child.id().unwrap();
        let rec = identify(pid, bin).unwrap();
        assert!(verify_identity(&rec, bin));
        assert!(!verify_identity(&rec, Path::new("/bin/sh")), "other binary");
        let older = PastaRecord { starttime: rec.starttime + 1, ..rec.clone() };
        assert!(!verify_identity(&older, bin), "other start time");
        let absent = PastaRecord { pid: i32::MAX as u32, ..rec.clone() };
        assert!(!verify_identity(&absent, bin), "no such pid");

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("pasta.json");
        std::fs::write(&file, serde_json::to_vec(&older).unwrap()).unwrap();
        kill_recorded(tmp.path(), Some(bin)).await;
        assert!(child.try_wait().unwrap().is_none(), "a reused pid was killed");
        assert!(file.exists(), "record of a process that was not stopped is kept");
        let reaped = PastaRecord { pid: i32::MAX as u32, ..rec.clone() };
        std::fs::write(&file, serde_json::to_vec(&reaped).unwrap()).unwrap();
        kill_recorded(tmp.path(), Some(bin)).await;
        assert!(!file.exists(), "no such process");
        std::fs::write(&file, serde_json::to_vec(&rec).unwrap()).unwrap();
        kill_recorded(tmp.path(), Some(bin)).await;
        assert!(gone(pid).await && !file.exists());
        let _ = child.wait().await;
    }

    /// `pasta` a symlink to `passt`, which re-executes `passt.avx2`: the name is not "pasta".
    #[tokio::test]
    async fn pasta_identity_through_a_symlink_to_another_name() {
        let tmp = tempfile::tempdir().unwrap();
        let (bin, avx2) = (tmp.path().join("pasta"), tmp.path().join("passt.avx2"));
        for link in [&bin, &avx2] {
            std::os::unix::fs::symlink("/usr/bin/sleep", link).unwrap();
        }
        let mut cmd = Command::new(&avx2);
        let mut child = cmd.arg0("sleep").arg("30").kill_on_drop(true).spawn().unwrap();
        let rec = identify(child.id().unwrap(), &bin).unwrap();
        assert!(verify_identity(&rec, &bin));
        child.kill().await.unwrap();
    }

    /// A daemon that dies while `pasta` is still starting must find its record.
    #[tokio::test]
    async fn pasta_identity_is_recorded_before_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let mut recorded = false;
        let args = ["30".to_string()];
        let pid_file = tmp.path().join("pasta.pid");
        let ready = DEFAULT_PASTA_READY_TIMEOUT;
        PastaHandle::launch(Path::new("/usr/bin/sleep"), &args, pid_file, ready, |h| {
            recorded = h.pid_file.with_extension("json").exists();
            true
        })
        .await
        .unwrap();
        assert!(recorded);
    }

    /// Like `pasta`, a non-dumpable process: nobody unprivileged can read its `exe` link.
    #[tokio::test]
    async fn pasta_identity_of_a_process_whose_exe_is_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().canonicalize().unwrap().join("pasta");
        std::fs::write(&bin, b"").unwrap();
        // SAFETY: the forked child only makes async-signal-safe calls.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_NAME, c"pasta".as_ptr());
                libc::prctl(libc::PR_SET_DUMPABLE, 0);
                libc::sleep(30);
                libc::_exit(0);
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let rec = identify(pid as u32, &bin).unwrap();
        let ok = verify_identity(&rec, &bin);
        let older = PastaRecord { starttime: rec.starttime + 1, ..rec.clone() };
        let stale = verify_identity(&older, &bin);
        // SAFETY: our own child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        assert_eq!(rec.exe, bin);
        assert!(ok && !stale);
    }

    #[test]
    fn pasta_leaves_the_daemon_unit_cgroup() {
        let at = |own| pasta_cgroup(Path::new("/cg"), own);
        let app = Some(PathBuf::from("/cg/u.slice/app.slice/ctnode-net"));
        assert_eq!(at("0::/u.slice/app.slice/d.service\n"), app);
        assert_eq!(at("0::/u.slice/app.slice/d.service/runtime\n"), app);
        assert_eq!(at("0::/u.slice/app.slice/x.scope\n"), app);
        assert_eq!(at("0::/a/b\n"), Some("/cg/a/ctnode-net".into()));
        assert_eq!(at("1:name=systemd:/x\n"), None);

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("app.slice/ctnode-net");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.procs"), "").unwrap();
        let file = open_pasta_cgroup(tmp.path(), "0::/app.slice/d.service\n").unwrap();
        let fd = file.as_raw_fd();
        let mut cmd = std::process::Command::new("/bin/true");
        // SAFETY: as in `launch`.
        unsafe { std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || detach(Some(fd))) };
        assert!(cmd.status().unwrap().success());
        assert_eq!(std::fs::read(dir.join("cgroup.procs")).unwrap(), b"0");
    }

    /// `ctnode-net` is capped when made and removed once empty.
    #[test]
    fn pasta_cgroup_is_capped_and_removed_when_empty() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("app.slice")).unwrap();
        let dir = tmp.path().join("app.slice/ctnode-net");
        let own = "0::/app.slice/d.service\n";
        let _ = open_pasta_cgroup(tmp.path(), own); // a plain directory has no `cgroup.procs`
        assert_eq!(std::fs::read_to_string(dir.join("pids.max")).unwrap(), "4096");
        assert_eq!(std::fs::read_to_string(dir.join("memory.max")).unwrap(), "512M");
        remove_pasta_cgroup(tmp.path(), own);
        assert!(dir.exists(), "not empty: kept");
        std::fs::remove_file(dir.join("pids.max")).unwrap();
        std::fs::remove_file(dir.join("memory.max")).unwrap();
        remove_pasta_cgroup(tmp.path(), own);
        assert!(!dir.exists());
    }

    #[test]
    fn pasta_cgroup_warning_tells_a_failed_move_from_a_gone_process() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let writable = std::fs::OpenOptions::new().write(true).open(tmp.path()).unwrap();
        let readonly = File::open(tmp.path()).unwrap();
        let err = |kind| Err(std::io::Error::from(kind));
        let outside = || Ok("0::/app.slice/d.service\n".to_string());
        let inside = Ok("0::/app.slice/ctnode-net\n".to_string());
        assert_eq!(pasta_cgroup_warning(inside, Ok(&readonly), 7), None);
        let gone = err(std::io::ErrorKind::NotFound);
        assert_eq!(pasta_cgroup_warning(gone, Ok(&readonly), 7), None);
        assert_eq!(pasta_cgroup_warning(outside(), Ok(&writable), 7), None);
        assert_eq!(std::fs::read(tmp.path()).unwrap(), b"7");
        assert!(pasta_cgroup_warning(outside(), Ok(&readonly), 7).is_some());
        let unopened = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(pasta_cgroup_warning(outside(), Err(&unopened), 7).is_some());
    }

    #[tokio::test]
    async fn pasta_identity_recorded_and_the_process_detached_until_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("pasta.pid");
        let script = r#"head -c 200000 /dev/zero >&2; echo $$ > "$1"; exec sleep 30"#;
        let args: Vec<String> = ["-c", script, "x", pid_file.to_str().unwrap()]
            .map(String::from)
            .to_vec();
        let spawn = || {
            let ready = DEFAULT_PASTA_READY_TIMEOUT;
            PastaHandle::spawn(Path::new("/bin/sh"), &args, pid_file.clone(), ready)
        };

        let pasta = spawn().await.unwrap();
        let pid = pasta.child.id().unwrap();
        // SAFETY: a plain syscall.
        assert_eq!(unsafe { libc::getsid(pid as libc::pid_t) }, pid as libc::pid_t);
        let log = tmp.path().join("pasta.log");
        assert_eq!(std::fs::read_link(format!("/proc/{pid}/fd/2")).unwrap(), log);
        assert!(std::fs::metadata(&log).unwrap().len() <= PASTA_LOG_CAP);
        let rec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join("pasta.json")).unwrap()).unwrap();
        let keys: Vec<&String> = rec.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["comm", "exe", "pid", "starttime"]);
        drop(pasta); // never committed to a sandbox
        assert!(gone(pid).await, "uncommitted pasta left running");

        let pasta = spawn().await.unwrap();
        let pid = pasta.child.id().unwrap();
        let mut guard = SandboxNetGuard::new("l-a".into(), Some(pasta), Vec::new(), None, None, None);
        guard.keep_running();
        drop(guard);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!gone(pid).await, "drop stopped a running sandbox's pasta");
        assert!(tmp.path().join("pasta.json").exists());
        // SAFETY: our own child, not reaped yet.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }

    #[tokio::test]
    async fn kill_recorded_kills_orphaned_holder_after_pasta_exits() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("pasta.pid");
        let script = r#"sleep 30 & echo $$ > "$1"; wait"#;
        let args: Vec<String> = ["-c", script, "x", pid_file.to_str().unwrap()]
            .map(String::from)
            .to_vec();
        let mut pasta = PastaHandle::spawn_holder(
            Path::new("/bin/sh"),
            &args,
            pid_file.clone(),
            DEFAULT_PASTA_READY_TIMEOUT,
        )
        .await
        .unwrap();
        let pasta_pid = pasta.pasta_pid.expect("pasta_pid");
        let holder_pid = pasta.holder_pid.expect("holder_pid");
        pasta.keep = true;
        drop(pasta);

        // Simulate pasta crashing/exiting before cleanup, leaving holder orphaned.
        unsafe { libc::kill(pasta_pid as libc::pid_t, libc::SIGKILL) };
        assert!(gone(pasta_pid).await, "fake pasta should exit");
        assert!(!gone(holder_pid).await, "holder should still be alive");

        kill_recorded(tmp.path(), Some(Path::new("/bin/sh"))).await;
        let dead = gone(holder_pid).await;
        if !dead {
            unsafe { libc::kill(holder_pid as libc::pid_t, libc::SIGKILL) };
        }
        assert!(dead, "kill_recorded must kill orphaned holder even after pasta exited");
    }

    #[test]
    fn legacy_pasta_json_without_holder_fields_deserializes() {
        let raw = r#"{"pid":123,"starttime":456,"comm":"pasta","exe":"/usr/bin/pasta"}"#;
        let rec: PastaRecord = serde_json::from_str(raw).unwrap();
        assert_eq!(rec.pid, 123);
        assert_eq!(rec.holder_pid, None);
        assert_eq!(rec.holder_starttime, None);
    }
}
