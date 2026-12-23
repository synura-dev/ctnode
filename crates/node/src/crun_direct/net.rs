//! Rootless networking for `CrunDirectDriver` via `pasta`, `LoopbackPool`, and `LoopbackForwarder`.
//!
//! In `ProxyAllowlist` mode, `pasta --splice-only` forwards only the proxy (and optional pkgcache)
//! ports from the sandbox loopback into per-sandbox `LoopbackForwarder` listeners on the host.
//! Each forwarder binds its outbound socket to a unique `127.10.x.y` loopback IP so `proxy::serve`
//! and `pkgcache` identify each sandbox by `peer_addr().ip()` via `SandboxTable`.

use crate::wire::SandboxTable;
use ctcommon::limits::EgressPolicy;
use ctcommon::runtime::{RtError, RtResult};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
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
    /// Splice-only loopback forwarding to host proxy/pkgcache via `pasta --splice-only`.
    ProxyAllowlist,
}

/// Resolve the effective `CrunEgressMode` from sandbox policy, `pasta` availability, and optional override.
/// Fail-closed (`RtError::Unavailable`) if networking is required but `pasta` is missing.
pub fn resolve_egress_mode(
    policy: EgressPolicy,
    pasta_bin: Option<&Path>,
    override_mode: Option<CrunEgressMode>,
) -> RtResult<CrunEgressMode> {
    let mode = match override_mode {
        Some(m) => m,
        None => match policy {
            EgressPolicy::Direct => CrunEgressMode::Direct,
            EgressPolicy::ProxyAllowlist => CrunEgressMode::ProxyAllowlist,
        },
    };
    if mode != CrunEgressMode::None && pasta_bin.is_none() {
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

    /// Allocate the next available unique IPv4 address.
    pub fn alloc(&self) -> RtResult<Ipv4Addr> {
        let mut g = self.state.lock().unwrap();
        if g.used.len() as u32 >= POOL_CAPACITY {
            return Err(RtError::Unavailable(
                "crun-direct: loopback IP pool exhausted".into(),
            ));
        }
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

/// Build CLI arguments for `pasta` in `Direct` mode (`--config-net`) attaching to an existing PID.
pub fn build_pasta_args_direct(pid_file: &Path, container_pid: u32) -> Vec<String> {
    vec![
        "--foreground".into(),
        "--quiet".into(),
        "--config-net".into(),
        "--no-map-gw".into(),
        "-T".into(),
        "none".into(),
        "-t".into(),
        "none".into(),
        "-u".into(),
        "none".into(),
        "-U".into(),
        "none".into(),
        "--pid".into(),
        pid_file.to_string_lossy().into_owned(),
        container_pid.to_string(),
    ]
}

/// Build CLI arguments for `pasta` in `Direct` mode (`--config-net`) spawning a namespace holder.
pub fn build_pasta_args_direct_holder(pid_file: &Path) -> Vec<String> {
    let mut args = vec![
        "--foreground".into(),
        "--quiet".into(),
        "--config-net".into(),
        "--no-map-gw".into(),
        "-T".into(),
        "none".into(),
        "-t".into(),
        "none".into(),
        "-u".into(),
        "none".into(),
        "-U".into(),
        "none".into(),
        "--pid".into(),
        pid_file.to_string_lossy().into_owned(),
    ];
    args.extend(PASTA_HOLDER_CMD.iter().map(|s| (*s).to_string()));
    args
}

/// Build CLI arguments for `pasta` in `ProxyAllowlist` mode (`--splice-only`).
/// Each entry in `forwards` is `(ns_port, host_fwd_port)` mapped via `-T <ns_port>:<host_fwd_port>`.
pub fn build_pasta_args_splice(
    pid_file: &Path,
    container_pid: u32,
    forwards: &[(u16, u16)],
) -> Vec<String> {
    let mut args = vec![
        "--foreground".into(),
        "--quiet".into(),
        "--splice-only".into(),
        "-t".into(),
        "none".into(),
        "-u".into(),
        "none".into(),
        "-U".into(),
        "none".into(),
    ];
    for &(ns_port, fwd_port) in forwards {
        args.push("-T".into());
        args.push(format!("{ns_port}:{fwd_port}"));
    }
    args.push("--pid".into());
    args.push(pid_file.to_string_lossy().into_owned());
    args.push(container_pid.to_string());
    args
}

/// Build CLI arguments for `pasta` in `ProxyAllowlist` mode (`--splice-only`) spawning a namespace holder.
pub fn build_pasta_args_splice_holder(pid_file: &Path, forwards: &[(u16, u16)]) -> Vec<String> {
    let mut args = vec![
        "--foreground".into(),
        "--quiet".into(),
        "--splice-only".into(),
        "-t".into(),
        "none".into(),
        "-u".into(),
        "none".into(),
        "-U".into(),
        "none".into(),
    ];
    for &(ns_port, fwd_port) in forwards {
        args.push("-T".into());
        args.push(format!("{ns_port}:{fwd_port}"));
    }
    args.push("--pid".into());
    args.push(pid_file.to_string_lossy().into_owned());
    args.extend(PASTA_HOLDER_CMD.iter().map(|s| (*s).to_string()));
    args
}

/// Async TCP forwarder that listens on `127.0.0.1:0` and connects outbound to `127.0.0.1:<upstream_port>`
/// with its source IP bound to `sandbox_ip` (`127.10.x.y`).
pub struct LoopbackForwarder {
    local_addr: SocketAddr,
    sandbox_ip: Ipv4Addr,
    upstream_port: u16,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl LoopbackForwarder {
    /// Start a forwarder with the default concurrency limit (`DEFAULT_MAX_FORWARD_CONNS`).
    pub async fn start(sandbox_ip: Ipv4Addr, upstream_port: u16) -> RtResult<Self> {
        Self::start_with_limit(sandbox_ip, upstream_port, DEFAULT_MAX_FORWARD_CONNS).await
    }

    /// Start a forwarder with an explicit maximum concurrent connection limit.
    pub async fn start_with_limit(
        sandbox_ip: Ipv4Addr,
        upstream_port: u16,
        max_conns: usize,
    ) -> RtResult<Self> {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .map_err(|e| RtError::Other(format!("crun-direct: forwarder bind: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| RtError::Other(format!("crun-direct: forwarder local_addr: {e}")))?;
        let cancel = CancellationToken::new();
        let cancel_loop = cancel.clone();
        let sem = Arc::new(Semaphore::new(max_conns.max(1)));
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
            sandbox_ip,
            upstream_port,
            cancel,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn sandbox_ip(&self) -> Ipv4Addr {
        self.sandbox_ip
    }

    pub fn upstream_port(&self) -> u16 {
        self.upstream_port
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

/// Manages a running `pasta` child process (and optional namespace holder child)
/// with `kill_on_drop(true)` and clean teardown.
pub struct PastaHandle {
    child: Child,
    pid_file: PathBuf,
    pasta_pid: Option<u32>,
    holder_pid: Option<u32>,
    /// Open `(user, net)` namespaces `pasta` was attached to (attach mode).
    pinned: Option<(File, File)>,
}

fn read_first_child_pid(parent_pid: u32) -> Option<u32> {
    let path = format!("/proc/{parent_pid}/task/{parent_pid}/children");
    let raw = std::fs::read_to_string(path).ok()?;
    raw.split_whitespace().next()?.parse::<u32>().ok()
}

fn read_ppid(pid: u32) -> Option<u32> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

fn kill_holder_if_owned(hpid: u32, expected_ppid: Option<u32>) {
    let Some(ppid) = expected_ppid else {
        return;
    };
    if read_ppid(hpid) != Some(ppid) {
        return;
    }
    unsafe {
        libc::kill(hpid as libc::pid_t, libc::SIGKILL);
    }
}

impl PastaHandle {
    /// Spawn `pasta` with the given arguments and wait until `pid_file` is written (or timeout).
    pub async fn spawn(
        pasta_bin: &Path,
        args: &[String],
        pid_file: PathBuf,
        ready_timeout: Duration,
    ) -> RtResult<Self> {
        let _ = std::fs::remove_file(&pid_file);
        let mut cmd = Command::new(pasta_bin);
        cmd.kill_on_drop(true)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| RtError::Unavailable(format!("crun-direct: spawn pasta: {e}")))?;

        let deadline = Instant::now() + ready_timeout;
        loop {
            if let Ok(meta) = std::fs::metadata(&pid_file) {
                if meta.len() > 0 {
                    return Ok(Self {
                        child,
                        pid_file,
                        pasta_pid: None,
                        holder_pid: None,
                        pinned: None,
                    });
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = Vec::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_end(&mut err_buf).await;
                }
                let msg = String::from_utf8_lossy(&err_buf).trim().to_string();
                return Err(RtError::Other(format!(
                    "crun-direct: pasta exited early ({status}): {msg}"
                )));
            }
            if Instant::now() >= deadline {
                let _ = child.start_kill();
                let _ = child.wait().await;
                let _ = std::fs::remove_file(&pid_file);
                return Err(RtError::Other(format!(
                    "crun-direct: pasta did not write pid file within {}ms",
                    ready_timeout.as_millis()
                )));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Spawn `pasta` in holder mode (creating a new user+network namespace) and wait until
    /// both `pid_file` and the holder child's `/proc/<pid>/ns/{net,user}` are ready.
    pub async fn spawn_holder(
        pasta_bin: &Path,
        args: &[String],
        pid_file: PathBuf,
        ready_timeout: Duration,
    ) -> RtResult<Self> {
        let _ = std::fs::remove_file(&pid_file);
        let mut cmd = Command::new(pasta_bin);
        cmd.kill_on_drop(true)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| RtError::Unavailable(format!("crun-direct: spawn pasta: {e}")))?;

        let deadline = Instant::now() + ready_timeout;
        loop {
            if let Ok(raw_pid) = std::fs::read_to_string(&pid_file) {
                if let Ok(pasta_pid) = raw_pid.trim().parse::<u32>() {
                    if let Some(hpid) = read_first_child_pid(pasta_pid) {
                        let net_ns = PathBuf::from(format!("/proc/{hpid}/ns/net"));
                        let user_ns = PathBuf::from(format!("/proc/{hpid}/ns/user"));
                        if std::fs::metadata(&net_ns).is_ok()
                            && std::fs::metadata(&user_ns).is_ok()
                        {
                            return Ok(Self {
                                child,
                                pid_file,
                                pasta_pid: Some(pasta_pid),
                                holder_pid: Some(hpid),
                                pinned: None,
                            });
                        }
                    }
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = Vec::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_end(&mut err_buf).await;
                }
                let msg = String::from_utf8_lossy(&err_buf).trim().to_string();
                return Err(RtError::Other(format!(
                    "crun-direct: pasta exited early ({status}): {msg}"
                )));
            }
            if Instant::now() >= deadline {
                let _ = child.start_kill();
                let _ = child.wait().await;
                let _ = std::fs::remove_file(&pid_file);
                return Err(RtError::Other(format!(
                    "crun-direct: pasta holder did not become ready within {}ms",
                    ready_timeout.as_millis()
                )));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn holder_pid(&self) -> Option<u32> {
        self.holder_pid
    }

    /// Keep the attached `(user, net)` namespaces open for as long as this handle lives.
    pub fn pin_namespaces(&mut self, user_ns: File, net_ns: File) {
        self.pinned = Some((user_ns, net_ns));
    }

    /// Returns the `(net, user)` namespace paths `crun` should join: the pinned descriptors in
    /// attach mode, `/proc/<holder_pid>/ns/{net,user}` in holder mode.
    pub fn ns_paths(&self) -> Option<(PathBuf, PathBuf)> {
        if let Some((user_ns, net_ns)) = &self.pinned {
            let fd = |f: &File| {
                PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), f.as_raw_fd()))
            };
            return Some((fd(net_ns), fd(user_ns)));
        }
        let hpid = self.holder_pid?;
        Some((
            PathBuf::from(format!("/proc/{hpid}/ns/net")),
            PathBuf::from(format!("/proc/{hpid}/ns/user")),
        ))
    }

    /// Terminate `pasta` (and its holder process, if any) and remove its pid file.
    pub async fn shutdown(&mut self) {
        if let Some(hpid) = self.holder_pid.take() {
            kill_holder_if_owned(hpid, self.pasta_pid);
        }
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        let _ = std::fs::remove_file(&self.pid_file);
    }
}

impl Drop for PastaHandle {
    fn drop(&mut self) {
        if let Some(hpid) = self.holder_pid.take() {
            kill_holder_if_owned(hpid, self.pasta_pid);
        }
        let _ = self.child.start_kill();
        let _ = std::fs::remove_file(&self.pid_file);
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
        }
    }

    pub fn sandbox_ip(&self) -> Option<Ipv4Addr> {
        self.sandbox_ip
    }

    pub fn ns_paths(&self) -> Option<(PathBuf, PathBuf)> {
        self.pasta.as_ref().and_then(PastaHandle::ns_paths)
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
        assert!(matches!(
            resolve_egress_mode(EgressPolicy::ProxyAllowlist, None, None),
            Err(RtError::Unavailable(_))
        ));
    }

    #[test]
    fn build_pasta_args_direct_format() {
        let args = build_pasta_args_direct(Path::new("/tmp/bundle/pasta.pid"), 4242);
        assert_eq!(
            args,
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
                "4242",
            ]
        );
    }

    #[test]
    fn build_pasta_args_splice_format() {
        let args = build_pasta_args_splice(
            Path::new("/tmp/bundle/pasta.pid"),
            4242,
            &[(3128, 41001), (3129, 41002)],
        );
        assert_eq!(
            args,
            vec![
                "--foreground",
                "--quiet",
                "--splice-only",
                "-t",
                "none",
                "-u",
                "none",
                "-U",
                "none",
                "-T",
                "3128:41001",
                "-T",
                "3129:41002",
                "--pid",
                "/tmp/bundle/pasta.pid",
                "4242",
            ]
        );
    }

    #[test]
    fn build_pasta_args_attach_rejects_non_holder_args() {
        let attach = |a: &[String]| build_pasta_args_attach(a, Path::new("/u"), Path::new("/n"));
        assert!(attach(&build_pasta_args_direct(Path::new("/p"), 4242)).is_err());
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

        let splice = build_pasta_args_splice_holder(
            Path::new("/tmp/bundle/pasta.pid"),
            &[(3128, 41001)],
        );
        assert!(splice.contains(&"-T".to_string()));
        assert!(splice.contains(&"3128:41001".to_string()));
        assert!(splice.contains(&"--".to_string()));
        assert!(splice.contains(&"/bin/sh".to_string()));
        assert!(splice.contains(&"exec sleep infinity".to_string()));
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
        let mut fwd = LoopbackForwarder::start(sandbox_ip, upstream_port)
            .await
            .unwrap();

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
}
