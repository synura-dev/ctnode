//! User namespaces made by `crun` (one made by ctnode itself is stripped of its capabilities by
//! AppArmor) and the hidden `ctnode __userns <op>` helper that runs inside them.
use super::image_store::{set_opaque, unpack_archive_into, IdLimits};
use super::{uidmap, CrunDirectDriver};
use ctcommon::runtime::{RtError, RtResult};
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const HELPER_TIMEOUT: Duration = Duration::from_secs(60);
/// A loaded small machine needs seconds just to start the helper.
const BIND_TIMEOUT: Duration = Duration::from_secs(10);
/// Proxy and pkgcache: never more.
const MAX_BIND_PORTS: usize = 2;
/// The daemon's layer store, given to the helper: its own environment may point elsewhere.
pub(crate) const LAYERS_ENV: &str = "CTNODE_USERNS_LAYERS_DIR";

/// Pinned namespaces: they live as long as these descriptors, with no process inside.
pub struct NsFds {
    pub user: OwnedFd,
    pub net: Option<OwnedFd>,
}

/// Create a holder, pin its namespaces and delete it.
pub async fn holder_fds(
    drv: &CrunDirectDriver,
    dir: &Path,
    name: &str,
    plan: &uidmap::IdMapPlan,
    with_net: bool,
) -> RtResult<NsFds> {
    let root = drv.cfg.state_root.join("netns-root");
    let opened = drv.open_holder(dir, &root, name, plan, with_net).await;
    drv.delete_ns_holder(&root, name).await;
    let _ = std::fs::remove_dir_all(dir);
    let (_, user, net) = opened?;
    Ok(NsFds {
        user: user.into(),
        net: net.map(Into::into),
    })
}

/// One user namespace for daemon housekeeping, with the same mapping as the sandboxes.
#[derive(Default)]
pub struct MaintUserns(tokio::sync::OnceCell<NsFds>);

impl MaintUserns {
    /// Made on first use; a failure is not cached.
    pub async fn get(&self, drv: &CrunDirectDriver) -> RtResult<&NsFds> {
        self.0
            .get_or_try_init(|| async {
                let plan = uidmap::detect_id_map_plan();
                if !plan.is_multi_uid() {
                    return Err(RtError::Unavailable(plan.doctor_line()));
                }
                let dir = drv.cfg.state_root.join("maint-holder");
                // the `-netns` suffix lets `sweep_netns_holders` collect a leftover
                holder_fds(drv, &dir, "maint-netns", &plan, false).await
            })
            .await
    }
}

/// `pre_exec` hook joining `user` then `net`. Only `setns`: async-signal-safe.
pub fn setns_pre_exec(
    user: RawFd,
    net: Option<RawFd>,
) -> impl FnMut() -> io::Result<()> + Send + Sync + 'static {
    move || {
        // SAFETY: plain syscalls on descriptors the parent keeps open across `spawn`.
        if unsafe { libc::setns(user, libc::CLONE_NEWUSER) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if let Some(net) = net {
            if unsafe { libc::setns(net, libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

impl CrunDirectDriver {
    /// Remove a tree the daemon owns; what sub-UIDs own is removed inside the maintenance userns.
    pub(crate) async fn remove_tree(&self, path: &Path) -> io::Result<()> {
        // overlayfs leaves it mode 000; empty, so `rmdir` needs no access to it
        let _ = std::fs::remove_dir(path.join("ovl_work/work"));
        let owned = path.to_path_buf();
        let first = tokio::task::spawn_blocking(move || uidmap::remove_dir_all_rootless(&owned))
            .await
            .map_err(io::Error::other)?;
        let denied = match first {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => e,
            other => return other,
        };
        let ns = match self.maint.get(self).await {
            Ok(ns) => ns,
            Err(e) => {
                tracing::warn!("crun-direct: maintenance userns unavailable: {e}");
                return Err(denied);
            }
        };
        self.run_helper(ns, "rm", path).await
    }

    /// Rewrite the fuse-overlayfs markers in `bundle/upper` the way kernel overlayfs reads them.
    pub(crate) async fn migrate_whiteouts(&self, bundle: &Path) -> RtResult<()> {
        let ns = self.maint.get(self).await?;
        self.run_helper(ns, "wh-migrate", bundle)
            .await
            .map_err(|e| RtError::Other(e.to_string()))
    }

    /// Listeners on `127.0.0.1:<port>` of the network namespace in `ns`, one per port, made by
    /// `ctnode __userns bind` and handed back over a socket pair on its stdin.
    pub(crate) async fn bind_in_netns(
        &self,
        ns: &NsFds,
        ports: &[u16],
    ) -> io::Result<Vec<std::net::TcpListener>> {
        #[cfg(test)]
        if let Some(fake) = &self.test_bind {
            return fake(ports);
        }
        // without a net fd the helper would listen on the host
        let net = ns.net.as_ref().ok_or_else(|| io::Error::other("no network namespace"))?;
        let (ours, theirs) = UnixStream::pair()?;
        let mut cmd = Command::new(&self.cfg.helper_bin);
        cmd.kill_on_drop(true)
            .args(["__userns", "bind"])
            .args(ports.iter().map(u16::to_string))
            .stdin(Stdio::from(OwnedFd::from(theirs)));
        // SAFETY: the hook only calls `setns`.
        unsafe { cmd.pre_exec(setns_pre_exec(ns.user.as_raw_fd(), Some(net.as_raw_fd()))) };
        let out = tokio::time::timeout(BIND_TIMEOUT, cmd.output())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "__userns bind timed out"))??;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "__userns bind ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        // the helper has exited: what it sent is queued, and nothing else may block us
        ours.set_nonblocking(true)?;
        let fds = recv_fds(&ours)?;
        if fds.len() != ports.len() {
            return Err(io::Error::other("__userns bind: wrong number of listeners"));
        }
        Ok(fds.into_iter().map(Into::into).collect())
    }

    /// `ctnode __userns <op> --root <state_root> <path>` inside `ns`.
    async fn run_helper(&self, ns: &NsFds, op: &str, path: &Path) -> io::Result<()> {
        let mut cmd = Command::new(&self.cfg.helper_bin);
        cmd.kill_on_drop(true)
            .args(["__userns", op, "--root"])
            .arg(&self.cfg.state_root)
            .arg(path)
            .env_remove(LAYERS_ENV)
            .stdin(Stdio::null());
        if let Some(layout) = &self.cfg.layout {
            cmd.env(LAYERS_ENV, layout.image_layers_v2_dir());
        }
        // SAFETY: the hook only calls `setns`.
        unsafe { cmd.pre_exec(setns_pre_exec(ns.user.as_raw_fd(), None)) };
        let out = tokio::time::timeout(HELPER_TIMEOUT, cmd.output())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("__userns {op} timed out")))??;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "__userns {op} ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }
}

/// Room for the control message of [`MAX_BIND_PORTS`] descriptors, aligned for `cmsghdr`.
type CmsgBuf = [u64; 8];

fn send_fds(sock: RawFd, fds: &[RawFd]) -> io::Result<()> {
    if fds.len() > MAX_BIND_PORTS {
        return Err(io::Error::other("too many descriptors"));
    }
    let len = std::mem::size_of_val(fds) as u32;
    let mut byte = [0u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut ctl: CmsgBuf = [0; 8];
    // SAFETY: `msg` points at buffers that outlive the call; `ctl` holds `MAX_BIND_PORTS` descriptors.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(len) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(len) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), len as usize);
        if libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) != 1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn recv_fds(sock: &UnixStream) -> io::Result<Vec<OwnedFd>> {
    let mut byte = [0u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut ctl: CmsgBuf = [0; 8];
    let mut fds = Vec::new();
    // SAFETY: `msg` points at buffers that outlive the call; each received descriptor is owned once.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of::<CmsgBuf>() as _;
        if libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                let n = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize)
                    / std::mem::size_of::<RawFd>();
                for i in 0..n {
                    fds.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    Ok(fds)
}

/// The ports of `bind <port> [<port>]`: numbers only, never 0.
fn parse_bind(args: &[OsString]) -> Option<Vec<u16>> {
    let (op, ports) = args.split_first()?;
    if op != "bind" || ports.is_empty() || ports.len() > MAX_BIND_PORTS {
        return None;
    }
    ports
        .iter()
        .map(|p| p.to_str()?.parse::<u16>().ok().filter(|&p| p != 0))
        .collect()
}

/// Runs inside the sandbox's namespaces; stdin is the daemon's socket.
fn helper_bind(ports: &[u16]) -> i32 {
    let mut listeners = Vec::with_capacity(ports.len());
    for &port in ports {
        match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
            Ok(l) => listeners.push(l),
            Err(e) => {
                eprintln!("__userns bind: port {port}: {e}");
                return 1;
            }
        }
    }
    let fds: Vec<RawFd> = listeners.iter().map(AsRawFd::as_raw_fd).collect();
    match send_fds(libc::STDIN_FILENO, &fds) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("__userns bind: send: {e}");
            1
        }
    }
}

/// `(state_root, path)` of `rm --root <state_root> <path>`.
fn parse_rm(args: &[OsString]) -> Option<(PathBuf, PathBuf)> {
    parse_root_path("rm", args)
}

fn parse_root_path(want: &str, args: &[OsString]) -> Option<(PathBuf, PathBuf)> {
    match args {
        [op, flag, root, path] if op == want && flag == "--root" => {
            Some((root.into(), path.into()))
        }
        _ => None,
    }
}

/// `(blob, media type, dest, max bytes)` of `unpack --blob .. --media .. --dest .. --max ..`.
fn parse_unpack(args: &[OsString]) -> Option<(PathBuf, String, PathBuf, u64)> {
    match args {
        [op, f1, blob, f2, media, f3, dest, f4, max]
            if op == "unpack"
                && f1 == "--blob"
                && f2 == "--media"
                && f3 == "--dest"
                && f4 == "--max" =>
        {
            Some((
                blob.into(),
                media.to_str()?.to_string(),
                dest.into(),
                max.to_str()?.parse().ok()?,
            ))
        }
        _ => None,
    }
}

/// An unpack target is a real `.tmp-*` directory directly in the layer store.
fn check_unpack_dest(layers: &Path, dest: &Path) -> Result<PathBuf, &'static str> {
    let meta = std::fs::symlink_metadata(dest).map_err(|_| "cannot stat dest")?;
    if !meta.is_dir() {
        return Err("dest is not a directory");
    }
    let real = std::fs::canonicalize(dest).map_err(|_| "cannot resolve dest")?;
    let store = std::fs::canonicalize(layers).map_err(|_| "cannot resolve layer store")?;
    let tmp = real
        .file_name()
        .is_some_and(|n| n.as_encoded_bytes().starts_with(b".tmp-"));
    if real.parent() != Some(store.as_path()) || !tmp {
        return Err("dest is not a temp dir of the layer store");
    }
    Ok(real)
}

/// The real path to remove: it must lie in a `bundles/l-*` of `state_root`, or in a layer
/// (`<sha256>`) or `.tmp-*` of the layer store. Root inside the userns is the user on the host, so nothing else is allowed.
fn check_rm_path(state_root: &Path, layers: &Path, path: &Path) -> Result<PathBuf, &'static str> {
    if path.components().any(|c| c == Component::ParentDir) {
        return Err("`..` in path");
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "cannot stat path")?;
    if meta.file_type().is_symlink() {
        return Err("path is a symlink");
    }
    let real = std::fs::canonicalize(path).map_err(|_| "cannot resolve path")?;
    // Below `base` the given path and the real one must be the same: no symlink was followed
    // (`l-link`, `upper/esc/`). `base` itself may sit behind the user's own symlinks.
    let first_below = |base: &Path, ours: fn(&str) -> bool| {
        let given = path.strip_prefix(base).ok()?;
        if real.strip_prefix(std::fs::canonicalize(base).ok()?).ok()? != given {
            return None;
        }
        let name = given.components().next()?.as_os_str().to_str()?;
        ours(name).then_some(())
    };
    let bundle = |n: &str| n.strip_prefix("l-").is_some_and(|r| !r.is_empty());
    let layer = |n: &str| {
        n.strip_prefix(".tmp-").is_some_and(|r| !r.is_empty())
            || super::image_store::validate_sha256_hex(n).is_ok()
    };
    if first_below(&state_root.join("bundles"), bundle)
        .or_else(|| first_below(layers, layer))
        .is_none()
    {
        return Err("outside local bundles and the layer store");
    }
    Ok(real)
}

/// The `upper` of a `bundles/l-*` of `state_root`, the only tree `wh-migrate` touches.
fn check_migrate_path(state_root: &Path, bundle: &Path) -> Result<PathBuf, &'static str> {
    let real = check_rm_path(state_root, Path::new(""), bundle)?;
    let bundles =
        std::fs::canonicalize(state_root.join("bundles")).map_err(|_| "cannot resolve bundles")?;
    if real.parent() != Some(bundles.as_path()) {
        return Err("not a bundle");
    }
    let upper = real.join("upper");
    let meta = std::fs::symlink_metadata(&upper).map_err(|_| "cannot stat upper")?;
    if !meta.is_dir() {
        return Err("upper is not a directory");
    }
    Ok(upper)
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

fn fuse_opaque(dir: &Path) -> io::Result<bool> {
    let p = c_path(dir)?;
    let mut value = [0u8; 2];
    // SAFETY: NUL-terminated strings and a buffer of the length given.
    let n = unsafe {
        libc::lgetxattr(
            p.as_ptr(),
            c"user.fuseoverlayfs.opaque".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if n >= 0 {
        return Ok(value[..n as usize] == *b"y");
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::ENODATA) | Some(libc::ERANGE) => Ok(false),
        _ => Err(e),
    }
}

/// What one directory of an old upper needs.
#[derive(Default)]
struct DirFix {
    dir: PathBuf,
    opaque: bool,
    /// opaque marker entries, removed once the xattr is set
    markers: Vec<PathBuf>,
    /// `.wh.X` entries
    whiteouts: Vec<(PathBuf, PathBuf)>,
}

/// Symlinks are never followed.
fn scan_upper(dir: &Path, fixes: &mut Vec<DirFix>) -> io::Result<()> {
    let mut fix = DirFix {
        dir: dir.to_path_buf(),
        opaque: fuse_opaque(dir)?,
        ..DirFix::default()
    };
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let (path, name) = (entry.path(), entry.file_name());
        if entry.file_type()?.is_dir() {
            scan_upper(&path, fixes)?;
        } else if name == ".wh..wh..opq" || name == ".wh..opq" {
            fix.opaque = true;
            fix.markers.push(path);
        } else if let Some(victim) = name.as_bytes().strip_prefix(b".wh.") {
            if !matches!(victim, b"" | b"." | b"..") && !victim.starts_with(b".wh.") {
                let victim = dir.join(OsStr::from_bytes(victim));
                fix.whiteouts.push((path, victim));
            }
        }
    }
    if fix.opaque || !fix.whiteouts.is_empty() {
        fixes.push(fix);
    }
    Ok(())
}

/// fuse-overlayfs markers -> kernel overlayfs ones; its 0/0 char whiteouts already match. The
/// whole tree is read before anything changes, and a second run finds nothing left to do.
fn migrate_upper(upper: &Path) -> io::Result<()> {
    let mut fixes = Vec::new();
    scan_upper(upper, &mut fixes)?;
    for fix in fixes {
        if fix.opaque {
            set_opaque(&fix.dir).map_err(|e| io::Error::other(format!("{:#}", e.root_cause())))?;
            for marker in &fix.markers {
                std::fs::remove_file(marker)?;
            }
        }
        for (marker, victim) in fix.whiteouts {
            match std::fs::symlink_metadata(&victim) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let p = c_path(&victim)?;
                    // SAFETY: NUL-terminated path; a 0/0 char device needs no privilege.
                    if unsafe { libc::mknod(p.as_ptr(), libc::S_IFCHR, 0) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Err(e) => return Err(e),
            }
            std::fs::remove_file(marker)?;
        }
    }
    Ok(())
}

/// Entry point of `ctnode __userns ...`. Exit 0 done, 1 operation failed, 2 refused.
pub fn helper_main(args: &[OsString]) -> i32 {
    // unset: an empty path resolves to nothing, so the layer store is off limits
    let layers = PathBuf::from(std::env::var_os(LAYERS_ENV).unwrap_or_default());
    if let Some(ports) = parse_bind(args) {
        return helper_bind(&ports);
    }
    if let Some((root, path)) = parse_rm(args) {
        return helper_rm(&root, &layers, &path);
    }
    if let Some((blob, media, dest, max)) = parse_unpack(args) {
        return helper_unpack(&layers, &blob, &media, &dest, max);
    }
    if let Some((root, bundle)) = parse_root_path("wh-migrate", args) {
        return helper_wh_migrate(&root, &bundle);
    }
    eprintln!("__userns: usage: rm --root <state_root> <path> | unpack --blob <p> --media <t> --dest <d> --max <n> | wh-migrate --root <state_root> <bundle> | bind <port> [<port>]");
    2
}

fn helper_rm(root: &Path, layers: &Path, path: &Path) -> i32 {
    let target = match check_rm_path(root, layers, path) {
        Ok(t) => t,
        Err(why) => {
            eprintln!("__userns rm: refused: {why}");
            return 2;
        }
    };
    match uidmap::remove_dir_all_rootless(&target) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("__userns rm: {e}");
            1
        }
    }
}

fn helper_wh_migrate(root: &Path, bundle: &Path) -> i32 {
    let upper = match check_migrate_path(root, bundle) {
        Ok(u) => u,
        Err(why) => {
            eprintln!("__userns wh-migrate: refused: {why}");
            return 2;
        }
    };
    match migrate_upper(&upper) {
        Ok(()) => 0,
        // no file names: the upper is the user's data
        Err(e) => {
            eprintln!("__userns wh-migrate: {e}");
            1
        }
    }
}

fn helper_unpack(layers: &Path, blob: &Path, media: &str, dest: &Path, max: u64) -> i32 {
    let dest = match check_unpack_dest(layers, dest) {
        Ok(d) => d,
        Err(why) => {
            eprintln!("__userns unpack: refused: {why}");
            return 2;
        }
    };
    let done = std::fs::read_to_string("/proc/self/uid_map")
        .and_then(|u| Ok((u, std::fs::read_to_string("/proc/self/gid_map")?)))
        .map_err(anyhow::Error::from)
        .and_then(|(u, g)| {
            let ids = IdLimits::from_maps(&u, &g);
            unpack_archive_into(blob, &dest, media, max, Some(&ids))
        });
    match done {
        Ok(()) => 0,
        Err(e) => {
            // the daemon cannot remove what sub-UIDs already own
            let _ = std::fs::remove_dir_all(&dest);
            eprintln!("__userns unpack: {e:#}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn os(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    /// Prefer `/tmp` when it supports `mknod` and `user.*` xattrs (host `/media` mounts may be
    /// NTFS/FUSE ignoring chmod 0); fall back beside the test binary for overlayfs `/tmp`.
    fn beside_binary() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let probe = dir.path().join(".wh-probe");
        let pc = c_path(&probe).unwrap();
        let dc = c_path(dir.path()).unwrap();
        let mknod_ok = unsafe { libc::mknod(pc.as_ptr(), libc::S_IFCHR | 0o600, 0) } == 0;
        let xattr_ok = unsafe {
            libc::lsetxattr(
                dc.as_ptr(),
                c"user.overlay.opaque".as_ptr(),
                b"y".as_ptr().cast(),
                1,
                0,
            )
        } == 0;
        let _ = std::fs::remove_file(&probe);
        if mknod_ok && xattr_ok {
            let _ = unsafe { libc::lremovexattr(dc.as_ptr(), c"user.overlay.opaque".as_ptr()) };
            return dir;
        }
        drop(dir);
        let exe = std::env::current_exe().unwrap();
        tempfile::tempdir_in(exe.parent().unwrap()).unwrap()
    }

    fn xattr(dir: &Path, name: &std::ffi::CStr) -> Option<Vec<u8>> {
        let p = c_path(dir).unwrap();
        let mut v = [0u8; 8];
        // SAFETY: NUL-terminated strings and a buffer of the length given.
        let n = unsafe {
            libc::lgetxattr(p.as_ptr(), name.as_ptr(), v.as_mut_ptr().cast(), v.len())
        };
        (n >= 0).then(|| v[..n as usize].to_vec())
    }

    #[test]
    fn bind_argv_takes_only_real_ports() {
        assert_eq!(parse_bind(&os(&["bind", "3128"])), Some(vec![3128]));
        assert_eq!(parse_bind(&os(&["bind", "3128", "3129"])), Some(vec![3128, 3129]));
        for bad in [
            &["bind"][..],
            &["bind", "0"],
            &["bind", "3128", "0"],
            &["bind", "x"],
            &["bind", "65536"],
            &["bind", "1", "2", "3"],
            &["rm", "3128"],
        ] {
            assert_eq!(parse_bind(&os(bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn listeners_survive_the_trip_through_a_socket_pair() {
        let listeners: Vec<_> = (0..MAX_BIND_PORTS)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let fds: Vec<RawFd> = listeners.iter().map(AsRawFd::as_raw_fd).collect();
        let (a, b) = UnixStream::pair().unwrap();
        send_fds(a.as_raw_fd(), &fds).unwrap();
        let got: Vec<std::net::TcpListener> =
            recv_fds(&b).unwrap().into_iter().map(Into::into).collect();
        let addr = |l: &std::net::TcpListener| l.local_addr().unwrap();
        assert_eq!(
            got.iter().map(addr).collect::<Vec<_>>(),
            listeners.iter().map(addr).collect::<Vec<_>>()
        );
    }

    fn set_fuse_opaque(dir: &Path) {
        let p = c_path(dir).unwrap();
        // SAFETY: NUL-terminated strings and a one byte value.
        let rc = unsafe {
            libc::lsetxattr(
                p.as_ptr(),
                c"user.fuseoverlayfs.opaque".as_ptr(),
                b"y".as_ptr().cast(),
                1,
                0,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    }

    fn is_whiteout(p: &Path) -> bool {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.file_type().is_char_device() && m.rdev() == 0)
    }

    #[test]
    fn old_fuse_upper_is_rewritten_for_kernel_overlayfs() {
        const OPQ: &std::ffi::CStr = c"user.overlay.opaque";
        let tmp = beside_binary();
        let upper = tmp.path().join("upper");
        for d in ["x/attr", "x/marker", "plain"] {
            std::fs::create_dir_all(upper.join(d)).unwrap();
        }
        set_fuse_opaque(&upper.join("x/attr"));
        for f in ["x/attr/.wh..wh..opq", "x/marker/.wh..opq", "x/.wh.gone", "plain/keep"] {
            std::fs::write(upper.join(f), "").unwrap();
        }
        symlink("/", upper.join("plain/root")).unwrap();
        for _ in 0..2 {
            migrate_upper(&upper).unwrap();
            for d in ["x/attr", "x/marker"] {
                assert_eq!(xattr(&upper.join(d), OPQ).as_deref(), Some(&b"y"[..]), "{d}");
                assert_eq!(std::fs::read_dir(upper.join(d)).unwrap().count(), 0, "{d}");
            }
            assert!(is_whiteout(&upper.join("x/gone")));
            assert!(!upper.join("x/.wh.gone").exists());
            assert_eq!(xattr(&upper.join("plain"), OPQ), None);
            assert!(upper.join("plain/keep").is_file());
        }
    }

    #[test]
    fn migrate_changes_nothing_when_the_upper_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let tmp = beside_binary();
        let upper = tmp.path().join("upper");
        std::fs::create_dir_all(upper.join("a")).unwrap();
        std::fs::create_dir_all(upper.join("locked")).unwrap();
        std::fs::write(upper.join("a/.wh.b"), "").unwrap();
        std::fs::write(upper.join(".wh..wh..opq"), "").unwrap();
        let mode = |m| {
            std::fs::set_permissions(upper.join("locked"), std::fs::Permissions::from_mode(m))
        };
        mode(0).unwrap();
        let err = migrate_upper(&upper);
        mode(0o700).unwrap();
        assert_eq!(err.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(upper.join("a/.wh.b").is_file() && upper.join(".wh..wh..opq").is_file());
        assert_eq!(xattr(&upper, c"user.overlay.opaque"), None);
    }

    #[test]
    fn migrate_is_limited_to_the_upper_of_a_local_bundle() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        for d in ["bundles/l-a/upper/l-b/upper", "bundles/other/upper", "bundles/l-link"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        symlink("/", base.join("bundles/l-link/upper")).unwrap();
        assert_eq!(
            check_migrate_path(&base, &base.join("bundles/l-a")),
            Ok(base.join("bundles/l-a/upper"))
        );
        for bad in ["bundles/other", "bundles/l-link", "bundles/l-a/upper/l-b", "bundles"] {
            assert!(check_migrate_path(&base, &base.join(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn rm_argv_is_parsed_strictly() {
        assert_eq!(
            parse_rm(&os(&["rm", "--root", "/s", "/s/bundles/l-a"])),
            Some(("/s".into(), "/s/bundles/l-a".into()))
        );
        for bad in [
            &["rm", "/s"][..],
            &["ls", "--root", "/s", "/p"],
            &["rm", "--root", "/s", "/p", "/q"],
        ] {
            assert_eq!(parse_rm(&os(bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn rm_path_is_limited_to_local_bundles_and_tmp_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (state, layers, outside) = (base.join("state"), base.join("layers"), base.join("out"));
        for d in ["bundles/l-a/upper", "bundles/other"] {
            std::fs::create_dir_all(state.join(d)).unwrap();
        }
        std::fs::create_dir_all(layers.join(".tmp-x")).unwrap();
        std::fs::create_dir_all(layers.join("abc")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, state.join("bundles/l-link")).unwrap();
        symlink(&outside, state.join("bundles/l-a/upper/esc")).unwrap();
        symlink(state.join("bundles/l-a"), state.join("bundles/l-alias")).unwrap();
        let check = |p: PathBuf| check_rm_path(&state, &layers, &p);

        for ok in [
            state.join("bundles/l-a"),
            state.join("bundles/l-a/upper"),
            layers.join(".tmp-x"),
        ] {
            assert_eq!(check(ok.clone()), Ok(ok));
        }
        // the state dir itself behind a symlink is fine
        let alias = base.join("alias");
        symlink(&state, &alias).unwrap();
        assert_eq!(
            check_rm_path(&alias, &layers, &alias.join("bundles/l-a")),
            Ok(state.join("bundles/l-a"))
        );
        for bad in [
            PathBuf::from("/etc"),
            outside.clone(),
            state.clone(),
            state.join("bundles"),
            state.join("bundles/other"),
            state.join("bundles/l-a/../other"),
            state.join("bundles/l-a/../../../out"),
            state.join("bundles/l-link"),
            state.join("bundles/l-alias"),
            state.join("bundles/l-a/upper/esc"),
            state.join("bundles/l-a/upper/esc/"),
            state.join("bundles/l-gone"),
            layers.clone(),
            layers.join("abc"),
        ] {
            assert!(check(bad.clone()).is_err(), "accepted {bad:?}");
        }
    }

    /// Host only (real crun + subuid): `CTNODE_IT_BIN=<ctnode> CTNODE_IT_DIR=<empty dir>`.
    #[tokio::test]
    #[ignore = "needs real crun, subuid ranges and a built ctnode"]
    async fn real_userns_rm_subuid_dir() {
        let env = |k: &str| {
            PathBuf::from(std::env::var_os(k).unwrap_or_else(|| panic!("{k} unset")))
        };
        let base = env("CTNODE_IT_DIR");
        let state = base.join("state");
        let mut cfg = super::super::CrunDirectCfg::new(state.clone(), base.join("rootfs"));
        cfg.helper_bin = env("CTNODE_IT_BIN");
        let drv = CrunDirectDriver::new(cfg);

        let bundle = state.join("bundles/l-it");
        let outside = base.join("outside");
        std::fs::create_dir_all(bundle.join("upper")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"k").unwrap();
        symlink(&outside, bundle.join("upper/esc")).unwrap();

        let ns = drv.maint.get(&drv).await.expect("maintenance userns");
        let mut sh = Command::new("/bin/sh");
        sh.args([
            "-c",
            "mkdir \"$1\" && echo x > \"$1/f\" && chown -R 999:999 \"$1\" && chmod 700 \"$1\"",
            "sh",
        ])
        .arg(bundle.join("upper/pg"));
        unsafe { sh.pre_exec(setns_pre_exec(ns.user.as_raw_fd(), None)) };
        assert!(sh.status().await.unwrap().success(), "chown in userns");

        let denied = std::fs::read_dir(bundle.join("upper/pg")).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);

        // refused by the helper itself, also from inside the userns
        for bad in [outside.clone(), bundle.join("upper/esc"), PathBuf::from("/etc")] {
            let mut h = Command::new(&drv.cfg.helper_bin);
            h.args(["__userns", "rm", "--root"]).arg(&state).arg(&bad);
            unsafe { h.pre_exec(setns_pre_exec(ns.user.as_raw_fd(), None)) };
            let out = h.output().await.unwrap();
            assert_eq!(out.status.code(), Some(2), "{bad:?}");
            println!("refused {bad:?}: {}", String::from_utf8_lossy(&out.stderr).trim());
        }

        let std_err = std::fs::remove_dir_all(&bundle).unwrap_err();
        println!("std alone: {std_err}");
        drv.remove_tree(&bundle).await.expect("remove_tree");
        assert!(!bundle.exists());
        assert!(outside.join("keep").exists(), "symlink was followed");
        println!("rm subuid dir ok");
    }

    #[test]
    fn rm_path_allows_only_entries_of_the_v2_layer_store() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (state, v2, v1) = (base.join("state"), base.join("layers_v2"), base.join("layers"));
        let hex = "a".repeat(64);
        for d in [v2.join(&hex).join("var"), v2.join(".tmp-1"), v1.join(&hex), v1.join(".tmp-1")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let check = |p: PathBuf| check_rm_path(&state, &v2, &p);
        for ok in [v2.join(&hex), v2.join(&hex).join("var"), v2.join(".tmp-1")] {
            assert_eq!(check(ok.clone()), Ok(ok));
        }
        for bad in [v2.clone(), v1.join(&hex), v1.join(".tmp-1"), base.clone()] {
            assert!(check(bad.clone()).is_err(), "accepted {bad:?}");
        }
        // no layer dir given: nothing outside the bundles is accepted
        assert!(check_rm_path(&state, Path::new(""), &v2.join(&hex)).is_err());
    }

    #[test]
    fn unpack_argv_and_dest_are_strict() {
        let good = ["unpack", "--blob", "/b", "--media", "", "--dest", "/d", "--max", "9"];
        assert_eq!(
            parse_unpack(&os(&good)),
            Some(("/b".into(), String::new(), "/d".into(), 9))
        );
        assert_eq!(parse_unpack(&os(&good[..7])), None);
        let mut bad = good;
        bad[8] = "x";
        assert_eq!(parse_unpack(&os(&bad)), None);

        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let store = base.join("layers_v2");
        for d in [".tmp-a/sub", "abc"] {
            std::fs::create_dir_all(store.join(d)).unwrap();
        }
        std::fs::create_dir_all(base.join(".tmp-out")).unwrap();
        symlink(base.join(".tmp-out"), store.join(".tmp-link")).unwrap();
        assert_eq!(
            check_unpack_dest(&store, &store.join(".tmp-a")),
            Ok(store.join(".tmp-a"))
        );
        for d in ["abc", ".tmp-a/sub", ".tmp-link", "../.tmp-out", ".tmp-gone"] {
            assert!(check_unpack_dest(&store, &store.join(d)).is_err(), "{d}");
        }
        assert!(check_unpack_dest(Path::new(""), &store.join(".tmp-a")).is_err());
    }

    /// Host only (real crun + subuid): `CTNODE_IT_BIN=<ctnode> CTNODE_IT_DIR=<empty dir>
    /// CTNODE_IT_HOME=<CTNODE_HOME copy with the blobs of `CTNODE_IT_IMAGE`>`.
    #[tokio::test]
    #[ignore = "needs real crun, subuid ranges, a built ctnode and local image blobs"]
    async fn real_userns_unpack_layers_v2() {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} unset"));
        let base = PathBuf::from(env("CTNODE_IT_DIR"));
        let home = PathBuf::from(env("CTNODE_IT_HOME"));
        let layout = crate::layout::HomeLayout::new(home.clone(), base.join("cache"), base.join("run"));
        let mut cfg = super::super::CrunDirectCfg::new(base.join("state"), base.join("rootfs"));
        cfg.helper_bin = env("CTNODE_IT_BIN").into();
        cfg.layout = Some(layout.clone());
        std::fs::create_dir_all(&cfg.state_root).unwrap();
        let drv = CrunDirectDriver::new(cfg);
        let store = super::super::image_store::ImageStore::new(layout.clone());

        let meta = drv
            .fetch_image(store.clone(), &env("CTNODE_IT_IMAGE"))
            .await
            .expect("unpack from local blobs");
        let layer = store.layer_dir(&meta.layers[0]).unwrap();
        let ns = drv.maint.get(&drv).await.unwrap();
        let in_ns = |script: &str, dir: &Path| {
            let mut sh = std::process::Command::new("/bin/sh");
            sh.args(["-c", script, "sh"]).arg(dir);
            let mut hook = setns_pre_exec(ns.user.as_raw_fd(), None);
            unsafe { std::os::unix::process::CommandExt::pre_exec(&mut sh, move || hook()) };
            String::from_utf8(sh.output().unwrap().stdout).unwrap()
        };
        println!(
            "image layer:\n{}",
            in_ns(
                "cd \"$1\" && stat -c '%u:%g %a %F %n' etc/shadow etc/passwd tmp root; \
                 echo non-root; find . \\( ! -uid 0 -o ! -gid 0 \\) -exec stat -c '%u:%g %a %n' {} +; \
                 echo setid; find . -type f -perm /6000 -exec stat -c '%u:%g %a %n' {} +",
                &layer
            )
        );

        // a layer with what alpine lacks: sub-uid private dir, setuid file, whiteouts
        let tar = |entries: &[(&str, bool, u32, u64)]| {
            let mut b = tar::Builder::new(Vec::new());
            for (path, is_dir, mode, id) in entries {
                let mut h = tar::Header::new_gnu();
                if *is_dir {
                    h.set_entry_type(tar::EntryType::Directory);
                }
                h.set_size(0);
                h.set_mode(*mode);
                h.set_uid(*id);
                h.set_gid(*id);
                b.append_data(&mut h, path, &b""[..]).unwrap();
            }
            b.into_inner().unwrap()
        };
        let put = |bytes: Vec<u8>| {
            use sha2::Digest;
            let hex: String = sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
            let blob = store.blob_path(&hex).unwrap();
            std::fs::write(&blob, bytes).unwrap();
            (hex, blob)
        };
        let userns = || ns.user.try_clone().unwrap();
        let unpacker = store.clone().with_userns(userns(), drv.cfg.helper_bin.clone());
        let (hex, blob) = put(tar(&[
            ("var/lib/pg", true, 0o700, 999),
            ("var/lib/pg/data", false, 0o600, 999),
            ("var/lib/pg/.wh.old", false, 0o644, 0),
            ("opq/.wh..wh..opq", false, 0o644, 0),
            ("bin/su", false, 0o4755, 0),
        ]));
        let dir = unpacker.unpack_layer(&blob, &hex, "").await.expect("unpack");
        println!(
            "synthetic layer:\n{}",
            in_ns(
                "cd \"$1\" && stat -c '%u:%g %a %F %t:%T %n' var/lib/pg var/lib/pg/data var/lib/pg/old bin/su; \
                 python3 -I -c 'import os; print(\"opq opaque\", os.getxattr(\"opq\", \"user.overlay.opaque\"))' 2>&1",
                &dir
            )
        );
        let denied = std::fs::read_dir(dir.join("var/lib/pg")).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);

        let (bad_hex, bad_blob) = put(tar(&[
            ("ok", true, 0o700, 999),
            ("ok/f", false, 0o644, 999),
            ("big", false, 0o644, 200_000),
        ]));
        let err = unpacker.unpack_layer(&bad_blob, &bad_hex, "").await.unwrap_err();
        println!("uid 200000: {err:#}");
        assert!(err.to_string().contains("uid 200000"));
        let left: Vec<_> = std::fs::read_dir(layout.image_layers_v2_dir())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");

        assert!(std::fs::remove_dir_all(&dir).is_err(), "std alone removed sub-uid dirs");
        drv.remove_tree(&dir).await.expect("remove_tree on a v2 layer");
        assert!(!dir.exists());
        println!("remove v2 layer ok; v1 kept: {}", layout.image_layers_dir().join(&meta.layers[0]).is_dir());
    }
}
