//! `ctnode quota-helper`: tiny ROOT service that sets XFS project quotas (hard disk cap) for the rootless node.
//! Protocol: Unix stream socket, one JSON object per line, one reply per line (max 4 KiB per request):
//!   {"op":"set","rel":"<path under --root>","project":1..=4000000000,"bytes":N}  -> projid + PROJINHERIT on the dir,
//!       projid on existing entries (no symlink follow), then Q_XSETQLIM bhard=bsoft=bytes
//!   {"op":"clear","project":N} -> limit 0 (removes)      {"op":"ping"} -> {"ok":true,"fs":"xfs","prjquota":bool}
//! Reply: {"ok":true} | {"ok":false,"err":"..."}. Only the tree under --root is ever touched.
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::json;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Kernel ABI sizes (spike-verified): a wrong layout would silently corrupt the ioctl/quotactl argument.
const _: () = assert!(std::mem::size_of::<Fsxattr>() == 28);
const _: () = assert!(std::mem::size_of::<FsDiskQuota>() == 112);

/// Requests handled at once (each can walk a big tree) and open connections; extra connections are closed at accept.
const MAX_WORKERS: usize = 2;
const MAX_CONNS: usize = 16;

pub const MAX_REQ: usize = 4096;
pub const DEFAULT_SOCKET: &str = "/run/ctnode-quota/quota.sock";
pub const MAX_PROJECT: u32 = 4_000_000_000;
const CONN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DEPTH: usize = 64;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Req {
    Set {
        rel: String,
        project: u32,
        bytes: u64,
    },
    Clear {
        project: u32,
    },
    Ping,
}

/// Components of a relative path; rejects empty, absolute, `.`/`..`, empty components and NUL.
pub fn rel_components(rel: &str) -> Result<Vec<&str>> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        bail!("bad rel");
    }
    let v: Vec<&str> = rel.split('/').collect();
    if v.iter().any(|c| c.is_empty() || *c == "." || *c == "..") {
        bail!("bad rel component");
    }
    Ok(v)
}

pub fn parse_req(line: &str) -> Result<Req> {
    if line.len() > MAX_REQ {
        bail!("request too large");
    }
    let r: Req = serde_json::from_str(line.trim()).map_err(|e| anyhow!("bad request: {e}"))?;
    match &r {
        Req::Set {
            rel,
            project,
            bytes,
        } => {
            rel_components(rel)?;
            check_project(*project)?;
            if *bytes == 0 {
                bail!("bytes must be > 0 (use clear)");
            }
        }
        Req::Clear { project } => check_project(*project)?,
        Req::Ping => {}
    }
    Ok(r)
}

fn check_project(p: u32) -> Result<()> {
    if p == 0 || p > MAX_PROJECT {
        bail!("project out of range 1..={MAX_PROJECT}");
    }
    Ok(())
}

/// Privileged operations, faked in tests.
pub trait Ops: Send + Sync {
    /// Set projid (+PROJINHERIT on dirs) on `root/comps` and everything below it.
    fn set_tree(&self, root: &Path, comps: &[&str], project: u32) -> Result<()>;
    /// Project block hard+soft limit on the filesystem of `root`; 0 removes.
    fn set_limit(&self, root: &Path, project: u32, bytes: u64) -> Result<()>;
    /// (fstype, prjquota mounted)
    fn fs_info(&self, root: &Path) -> Result<(String, bool)>;
}

/// One request line -> one reply line (no trailing newline).
pub fn handle(line: &str, ops: &dyn Ops, root: &Path) -> String {
    let res = parse_req(line).and_then(|r| match r {
        Req::Set {
            rel,
            project,
            bytes,
        } => {
            let comps = rel_components(&rel)?;
            ops.set_tree(root, &comps, project)?;
            ops.set_limit(root, project, bytes)?;
            Ok(json!({"ok": true}))
        }
        Req::Clear { project } => {
            ops.set_limit(root, project, 0)?;
            Ok(json!({"ok": true}))
        }
        Req::Ping => {
            let (fs, prj) = ops.fs_info(root)?;
            Ok(json!({"ok": true, "fs": fs, "prjquota": prj}))
        }
    });
    match res {
        Ok(v) => v.to_string(),
        Err(e) => json!({"ok": false, "err": format!("{e:#}")}).to_string(),
    }
}

/// (fstype, source, mount options + super options) of the mount with this `major:minor`.
pub fn parse_mountinfo(text: &str, majmin: &str) -> Option<(String, String, String)> {
    for l in text.lines() {
        let Some((pre, post)) = l.split_once(" - ") else {
            continue;
        };
        let p: Vec<&str> = pre.split_whitespace().collect();
        let q: Vec<&str> = post.split_whitespace().collect();
        if p.len() >= 6 && q.len() >= 3 && p[2] == majmin {
            return Some((
                q[0].to_string(),
                q[1].to_string(),
                format!("{},{}", p[5], q[2]),
            ));
        }
    }
    None
}

pub fn has_prjquota(opts: &str) -> bool {
    opts.split(',').any(|o| {
        matches!(
            o,
            "prjquota" | "pquota" | "prjquota_enforce" | "pqnoenforce" | "prjnoenforce"
        )
    })
}

// ---- real implementation ----
#[repr(C)]
#[derive(Default)]
struct Fsxattr {
    xflags: u32,
    extsize: u32,
    nextents: u32,
    projid: u32,
    cowextsize: u32,
    pad: [u8; 8],
}
const FS_IOC_FSGETXATTR: libc::c_ulong = 0x801c_581f;
const FS_IOC_FSSETXATTR: libc::c_ulong = 0x401c_5820;
const FS_XFLAG_PROJINHERIT: u32 = 0x200;

#[repr(C)]
#[derive(Default)]
struct FsDiskQuota {
    d_version: i8,
    d_flags: i8,
    d_fieldmask: u16,
    d_id: u32,
    d_blk_hardlimit: u64,
    d_blk_softlimit: u64,
    d_ino_hardlimit: u64,
    d_ino_softlimit: u64,
    d_bcount: u64,
    d_icount: u64,
    d_itimer: i32,
    d_btimer: i32,
    d_iwarns: u16,
    d_bwarns: u16,
    d_padding2: i32,
    d_rtb_hardlimit: u64,
    d_rtb_softlimit: u64,
    d_rtbcount: u64,
    d_rtbtimer: i32,
    d_rtbwarns: u16,
    d_padding3: i16,
    d_padding4: [u8; 8],
}
const Q_XSETQLIM_PRJ: libc::c_int = (0x5804 << 8) | 2; // QCMD(Q_XSETQLIM, XQM_PRJQUOTA)

pub struct SysOps;

fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| anyhow!("NUL in path"))
}

fn open_fd(r: libc::c_int) -> Result<OwnedFd> {
    if r < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(r) })
}

/// Open `root/comps` one component at a time with O_NOFOLLOW|O_DIRECTORY (never leaves root, no symlinks).
fn open_beneath(root: &Path, comps: &[&str]) -> Result<OwnedFd> {
    let c = CString::new(root.as_os_str().as_bytes()).map_err(|_| anyhow!("NUL in root"))?;
    let mut fd = open_fd(unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    })
    .context("open root")?;
    for comp in comps {
        let c = cstr(comp)?;
        fd = open_fd(unsafe {
            libc::openat(
                fd.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })
        .with_context(|| format!("open {comp} (missing, not a directory, or a symlink)"))?;
    }
    Ok(fd)
}

fn apply_projid(fd: &OwnedFd, project: u32, dir: bool) -> Result<()> {
    let mut x = Fsxattr::default();
    if unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            FS_IOC_FSGETXATTR as _,
            &mut x as *mut Fsxattr,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error()).context("FSGETXATTR");
    }
    x.projid = project;
    if dir {
        x.xflags |= FS_XFLAG_PROJINHERIT;
    }
    if unsafe { libc::ioctl(fd.as_raw_fd(), FS_IOC_FSSETXATTR as _, &x as *const Fsxattr) } < 0 {
        return Err(std::io::Error::last_os_error()).context("FSSETXATTR");
    }
    Ok(())
}

/// Per-request walk budget: a tree the node user controls must not pin the root helper (entries, wall time).
const WALK_MAX_ENTRIES: u64 = 5_000_000;
const WALK_MAX_TIME: Duration = Duration::from_secs(70); // < disk_quota::SET_TIMEOUT (75 s)

struct Walk<'a> {
    /// st_dev of the tree root: entries on another device (mounts inside the tree, e.g. overlay `merged`) are skipped
    root_dev: libc::dev_t,
    entries: u64,
    skipped: u64,
    max_entries: u64,
    deadline: Instant,
    /// (fd, is_dir): sets the projid (faked in tests; XFS only)
    apply: &'a dyn Fn(&OwnedFd, bool) -> Result<()>,
}

fn walk(dir: &OwnedFd, w: &mut Walk, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("tree too deep");
    }
    // lazy: the 5M entry cap applies while reading, a huge directory is never collected into memory
    let rd = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    for e in rd {
        let n = e?.file_name();
        w.entries += 1;
        if w.entries > w.max_entries || Instant::now() > w.deadline {
            bail!("walk limit");
        }
        let c = CString::new(n.as_bytes())?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            continue; // vanished
        }
        let kind = st.st_mode & libc::S_IFMT;
        if st.st_dev != w.root_dev {
            if kind != libc::S_IFDIR {
                w.skipped += 1; // a mount inside the tree is a directory; a file on another device means st_dev is unreliable here
            }
            continue; // other filesystem
        }
        match kind {
            libc::S_IFDIR => {
                let Ok(fd) = open_fd(unsafe {
                    libc::openat(
                        dir.as_raw_fd(),
                        c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                }) else {
                    continue;
                };
                if !same_object(&fd, libc::S_IFDIR, w.root_dev) {
                    continue; // swapped between stat and open
                }
                (w.apply)(&fd, true)?;
                walk(&fd, w, depth + 1)?;
            }
            libc::S_IFREG => {
                let Ok(fd) = open_fd(unsafe {
                    libc::openat(
                        dir.as_raw_fd(),
                        c.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                }) else {
                    continue;
                };
                if !same_object(&fd, libc::S_IFREG, w.root_dev) {
                    continue;
                }
                (w.apply)(&fd, false)?;
            }
            _ => {} // symlinks, fifos, devices, sockets: never opened
        }
    }
    if depth == 0 && w.skipped > 0 {
        bail!("{} non-directory entries on another device skipped: st_dev unreliable, refusing a partial cap", w.skipped);
    }
    Ok(())
}

/// After openat: the opened object still has the expected type and device (a rename race could swap it).
fn same_object(fd: &OwnedFd, kind: libc::mode_t, dev: libc::dev_t) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } == 0;
    ok && st.st_mode & libc::S_IFMT == kind && st.st_dev == dev
}

fn dev_of(fd: &OwnedFd) -> Result<libc::dev_t> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(std::io::Error::last_os_error()).context("fstat root of tree");
    }
    Ok(st.st_dev)
}

/// Block limit = `bytes`; inode limit = bytes/4096 (floor 4096) so empty files cannot exhaust the inodes of every tenant.
/// bytes == 0 (`clear`): every limit 0 = unlimited (no inode cap left behind).
fn limit_struct(project: u32, bytes: u64) -> FsDiskQuota {
    let blocks = bytes.div_ceil(512); // basic blocks
    let inodes = if bytes == 0 {
        0
    } else {
        (bytes / 4096).max(4096)
    };
    // fieldmask: FS_DQ_ISOFT|FS_DQ_IHARD (1|2) | FS_DQ_BSOFT|FS_DQ_BHARD (4|8)
    FsDiskQuota {
        d_version: 1,
        d_flags: 2,
        d_fieldmask: 1 | 2 | 4 | 8,
        d_id: project,
        d_blk_hardlimit: blocks,
        d_blk_softlimit: blocks,
        d_ino_hardlimit: inodes,
        d_ino_softlimit: inodes,
        ..Default::default()
    }
}

fn mount_of(root: &Path) -> Result<(String, String, String)> {
    let md = std::fs::metadata(root)?;
    let dev = std::os::unix::fs::MetadataExt::dev(&md);
    let mm = format!("{}:{}", libc::major(dev), libc::minor(dev));
    let t = std::fs::read_to_string("/proc/self/mountinfo")?;
    parse_mountinfo(&t, &mm).ok_or_else(|| anyhow!("mount {mm} not in mountinfo"))
}

impl Ops for SysOps {
    fn set_tree(&self, root: &Path, comps: &[&str], project: u32) -> Result<()> {
        let fd = open_beneath(root, comps)?;
        apply_projid(&fd, project, true)?;
        let apply = move |f: &OwnedFd, dir: bool| apply_projid(f, project, dir);
        let mut w = Walk {
            root_dev: dev_of(&fd)?,
            entries: 0,
            skipped: 0,
            max_entries: WALK_MAX_ENTRIES,
            deadline: Instant::now() + WALK_MAX_TIME,
            apply: &apply,
        };
        walk(&fd, &mut w, 0)
    }
    fn set_limit(&self, root: &Path, project: u32, bytes: u64) -> Result<()> {
        let (fs, src, opts) = mount_of(root)?;
        if fs != "xfs" || !has_prjquota(&opts) {
            bail!("{} is not an XFS mount with prjquota", root.display());
        }
        let q = limit_struct(project, bytes);
        let s = cstr(&src)?;
        if unsafe {
            libc::quotactl(
                Q_XSETQLIM_PRJ,
                s.as_ptr(),
                project as libc::c_int,
                &q as *const FsDiskQuota as *mut libc::c_char,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error()).context("quotactl Q_XSETQLIM");
        }
        Ok(())
    }
    fn fs_info(&self, root: &Path) -> Result<(String, bool)> {
        let (fs, _, opts) = mount_of(root)?;
        let prj = has_prjquota(&opts);
        Ok((fs, prj))
    }
}

fn resolve_group(g: &str) -> Result<u32> {
    if let Ok(n) = g.parse::<u32>() {
        return Ok(n);
    }
    let c = cstr(g)?;
    let p = unsafe { libc::getgrnam(c.as_ptr()) };
    if p.is_null() {
        bail!("unknown group {g}");
    }
    Ok(unsafe { (*p).gr_gid })
}

/// Resolves when the peer closed (EOF/error); pipelined extra bytes never resolve it.
async fn peer_gone<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) {
    use tokio::io::AsyncBufReadExt;
    match r.fill_buf().await {
        Ok(b) if !b.is_empty() => std::future::pending::<()>().await,
        _ => {}
    }
}

async fn conn(
    s: tokio::net::UnixStream,
    ops: Arc<dyn Ops>,
    root: Arc<PathBuf>,
    workers: Arc<Semaphore>,
    _slot: tokio::sync::OwnedSemaphorePermit,
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    loop {
        let mut buf = Vec::new();
        let n = match tokio::time::timeout(
            CONN_TIMEOUT,
            (&mut r)
                .take(MAX_REQ as u64 + 1)
                .read_until(b'\n', &mut buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            _ => return, // timeout or io error
        };
        if n == 0 {
            return;
        }
        let reply = if buf.len() > MAX_REQ + usize::from(buf.last() == Some(&b'\n')) {
            json!({"ok": false, "err": "request too large"}).to_string()
        } else {
            let line = String::from_utf8_lossy(&buf).into_owned();
            let (o, rt) = (ops.clone(), root.clone());
            let l2 = line.clone();
            // at most MAX_WORKERS requests run at once (the permit is held across the blocking walk)
            // a request whose peer already hung up (client timeout) is dropped instead of walking for nobody
            let permit = tokio::select! {
                p = workers.acquire() => p,
                _ = peer_gone(&mut r) => return,
            };
            let Ok(_permit) = permit else { return };
            let out = tokio::task::spawn_blocking(move || handle(&l2, o.as_ref(), &rt))
                .await
                .unwrap_or_else(|e| {
                    json!({"ok": false, "err": format!("internal: {e}")}).to_string()
                });
            eprintln!(
                "quota-helper: {} -> {}",
                line.trim().chars().take(200).collect::<String>(),
                out
            );
            out
        };
        if tokio::time::timeout(CONN_TIMEOUT, w.write_all(format!("{reply}\n").as_bytes()))
            .await
            .is_err()
        {
            return;
        }
        if buf.len() > MAX_REQ {
            return; // oversized line: stream is out of sync, drop it
        }
    }
}

/// Rate limit for the rejected-peer log: Some(dropped_since_last_line) when a line is due (at most 1 per 10 s), else count it.
fn reject_log_due(last: &mut Option<Instant>, quiet: &mut u64, now: Instant) -> Option<u64> {
    if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(10)) {
        *quiet += 1;
        return None;
    }
    *last = Some(now);
    Some(std::mem::take(quiet))
}

/// Only the node user (`--allow-uid`, required) may talk to the helper; an unknown peer is refused.
fn uid_allowed(peer: Option<u32>, allow: u32) -> bool {
    peer == Some(allow)
}

/// Run the helper until killed. Socket mode 0660; group from `--group` (name or gid), else root's.
pub async fn serve(
    root: PathBuf,
    socket: PathBuf,
    group: Option<String>,
    allow_uid: u32,
    ops: Arc<dyn Ops>,
) -> Result<()> {
    let root = root
        .canonicalize()
        .with_context(|| format!("root {}", root.display()))?;
    if !root.is_dir() {
        bail!("root {} is not a directory", root.display());
    }
    let gid = group.as_deref().map(resolve_group).transpose()?;
    if let Some(d) = socket.parent() {
        std::fs::create_dir_all(d)?;
    }
    let _ = std::fs::remove_file(&socket);
    // No process-wide umask change (it leaks to other threads/tests): bind, then chmod at once. Between the two the
    // socket has the umask mode, but every peer is still checked by uid (`uid_allowed`), so the window grants nothing.
    let l = tokio::net::UnixListener::bind(&socket)
        .with_context(|| format!("bind {}", socket.display()))?;
    std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o660))?;
    if let Some(g) = gid {
        let c = CString::new(socket.as_os_str().as_bytes())?;
        if unsafe { libc::chown(c.as_ptr(), u32::MAX, g) } < 0 {
            return Err(std::io::Error::last_os_error()).context("chown socket");
        }
    }
    eprintln!(
        "quota-helper: root={} socket={} gid={gid:?}",
        root.display(),
        socket.display()
    );
    let root = Arc::new(root);
    let workers = Arc::new(Semaphore::new(MAX_WORKERS));
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let (mut last_reject_log, mut rejected_quiet): (Option<Instant>, u64) = (None, 0);
    loop {
        // never leave the loop on an accept error (EMFILE, ECONNABORTED...): the cap helper must stay up
        let s = match l.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                eprintln!("quota-helper: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !uid_allowed(s.peer_cred().ok().map(|c| c.uid()), allow_uid) {
            let uid = s.peer_cred().ok().map(|c| c.uid());
            if let Some(n) =
                reject_log_due(&mut last_reject_log, &mut rejected_quiet, Instant::now())
            {
                eprintln!("quota-helper: peer uid {uid:?} not allowed, dropped (+{n} more since last log)");
            }
            continue;
        }
        match slots.clone().try_acquire_owned() {
            Ok(slot) => {
                tokio::spawn(conn(s, ops.clone(), root.clone(), workers.clone(), slot));
            }
            Err(_) => drop(s), // over the connection cap: closed immediately
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reject_log_is_rate_limited() {
        let (mut last, mut q) = (None, 0u64);
        let t0 = Instant::now();
        assert_eq!(reject_log_due(&mut last, &mut q, t0), Some(0));
        assert_eq!(
            reject_log_due(&mut last, &mut q, t0 + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            reject_log_due(&mut last, &mut q, t0 + Duration::from_secs(9)),
            None
        );
        assert_eq!(
            reject_log_due(&mut last, &mut q, t0 + Duration::from_secs(10)),
            Some(2)
        );
        assert_eq!(
            reject_log_due(&mut last, &mut q, t0 + Duration::from_secs(11)),
            None
        );
    }

    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        fail: bool,
    }
    impl Ops for Fake {
        fn set_tree(&self, _: &Path, c: &[&str], p: u32) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("tree {} {p}", c.join("/")));
            if self.fail {
                bail!("boom")
            }
            Ok(())
        }
        fn set_limit(&self, _: &Path, p: u32, b: u64) -> Result<()> {
            self.calls.lock().unwrap().push(format!("limit {p} {b}"));
            Ok(())
        }
        fn fs_info(&self, _: &Path) -> Result<(String, bool)> {
            Ok(("xfs".into(), true))
        }
    }

    #[test]
    fn rel_rules() {
        assert_eq!(rel_components("a/b").unwrap(), vec!["a", "b"]);
        for bad in ["", "/a", "a/../b", "..", "a//b", "./a", "a/", "a\0b"] {
            assert!(rel_components(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parse_validates() {
        assert_eq!(parse_req(r#"{"op":"ping"}"#).unwrap(), Req::Ping);
        assert_eq!(
            parse_req(r#"{"op":"clear","project":7}"#).unwrap(),
            Req::Clear { project: 7 }
        );
        assert!(parse_req(r#"{"op":"set","rel":"v/x","project":5,"bytes":1048576}"#).is_ok());
        for bad in [
            r#"{"op":"set","rel":"../x","project":5,"bytes":1}"#,
            r#"{"op":"set","rel":"/x","project":5,"bytes":1}"#,
            r#"{"op":"set","rel":"x","project":0,"bytes":1}"#,
            r#"{"op":"set","rel":"x","project":4000000001,"bytes":1}"#,
            r#"{"op":"set","rel":"x","project":5,"bytes":0}"#,
            r#"{"op":"clear","project":0}"#,
            r#"{"op":"nope"}"#,
            "not json",
        ] {
            assert!(parse_req(bad).is_err(), "{bad}");
        }
        assert!(parse_req(&format!(r#"{{"op":"ping","x":"{}"}}"#, "a".repeat(MAX_REQ))).is_err());
    }

    #[test]
    fn handle_set_clear_ping_and_errors() {
        let f = Fake::default();
        let r = Path::new("/r");
        assert_eq!(
            handle(
                r#"{"op":"set","rel":"a/b","project":9,"bytes":4096}"#,
                &f,
                r
            ),
            r#"{"ok":true}"#
        );
        assert_eq!(
            handle(r#"{"op":"clear","project":9}"#, &f, r),
            r#"{"ok":true}"#
        );
        assert_eq!(
            *f.calls.lock().unwrap(),
            vec!["tree a/b 9", "limit 9 4096", "limit 9 0"]
        );
        let v: serde_json::Value =
            serde_json::from_str(&handle(r#"{"op":"ping"}"#, &f, r)).unwrap();
        assert_eq!(v, json!({"ok": true, "fs": "xfs", "prjquota": true}));
        let e: serde_json::Value = serde_json::from_str(&handle(
            r#"{"op":"set","rel":"..","project":9,"bytes":1}"#,
            &f,
            r,
        ))
        .unwrap();
        assert_eq!(e["ok"], false);
        let f = Fake {
            fail: true,
            ..Default::default()
        };
        let e: serde_json::Value = serde_json::from_str(&handle(
            r#"{"op":"set","rel":"a","project":9,"bytes":1}"#,
            &f,
            r,
        ))
        .unwrap();
        assert_eq!(e["ok"], false);
        assert_eq!(
            f.calls.lock().unwrap().len(),
            1,
            "no limit after failed tree walk"
        );
    }

    #[test]
    fn mountinfo_lookup() {
        let t = "36 25 7:0 / /var/lib/ctnode/disk rw,relatime shared:1 - xfs /dev/loop0 rw,attr2,prjquota\n37 25 8:1 / / rw - ext4 /dev/sda1 rw\n";
        let (fs, src, opts) = parse_mountinfo(t, "7:0").unwrap();
        assert_eq!((fs.as_str(), src.as_str()), ("xfs", "/dev/loop0"));
        assert!(has_prjquota(&opts));
        let (_, _, o2) = parse_mountinfo(t, "8:1").unwrap();
        assert!(!has_prjquota(&o2));
        assert!(parse_mountinfo(t, "9:9").is_none());
    }

    #[test]
    fn mountinfo_skips_malformed_lines() {
        let t = "garbage without separator\n36 25 7:0 / /m rw - xfs\n37 25 8:1 / / rw - ext4 /dev/sda1 rw\n38 25 7:0 / /v rw,relatime shared:1 - xfs /dev/loop0 rw,prjquota\n";
        let (fs, src, _) = parse_mountinfo(t, "7:0").unwrap();
        assert_eq!((fs.as_str(), src.as_str()), ("xfs", "/dev/loop0"));
    }

    #[test]
    fn kernel_abi_sizes() {
        assert_eq!(std::mem::size_of::<Fsxattr>(), 28);
        assert_eq!(std::mem::size_of::<FsDiskQuota>(), 112);
    }

    /// Runs `walk` on `root` with a counting fake `apply`; returns (result, dirs, files).
    fn run_walk(
        root: &Path,
        max_entries: u64,
        dev_delta: libc::dev_t,
    ) -> (Result<()>, usize, usize) {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let c = CString::new(root.as_os_str().as_bytes()).unwrap();
        let fd = open_fd(unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })
        .unwrap();
        let (dirs, files) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let apply = |_: &OwnedFd, d: bool| {
            (if d { &dirs } else { &files }).fetch_add(1, SeqCst);
            Ok::<(), anyhow::Error>(())
        };
        let mut w = Walk {
            root_dev: dev_of(&fd).unwrap().wrapping_add(dev_delta),
            entries: 0,
            skipped: 0,
            max_entries,
            deadline: Instant::now() + Duration::from_secs(30),
            apply: &apply,
        };
        let r = walk(&fd, &mut w, 0);
        (r, dirs.load(SeqCst), files.load(SeqCst))
    }

    /// shortcut: some sandboxed kernels (gVisor on Colab) report a different st_dev for files than for dirs of the same
    /// tree; the st_dev logic cannot be exercised there, so those tests skip instead of failing.
    fn same_dev_for_files_and_dirs(dir: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::write(dir.join(".devprobe"), "x").unwrap();
        let ok = std::fs::metadata(dir.join(".devprobe")).unwrap().dev()
            == std::fs::metadata(dir).unwrap().dev();
        std::fs::remove_file(dir.join(".devprobe")).unwrap();
        ok
    }

    #[test]
    fn walk_does_not_follow_symlinks_or_open_fifos() {
        let t = tempfile::tempdir().unwrap();
        if !same_dev_for_files_and_dirs(t.path()) {
            return;
        }
        std::fs::create_dir_all(t.path().join("out")).unwrap();
        std::fs::write(t.path().join("out/secret"), "x").unwrap();
        let r = t.path().join("root");
        std::fs::create_dir_all(r.join("a")).unwrap();
        std::fs::write(r.join("a/f1"), "x").unwrap();
        std::fs::write(r.join("f2"), "x").unwrap();
        std::os::unix::fs::symlink("../out", r.join("link")).unwrap();
        std::os::unix::fs::symlink("../out/secret", r.join("flink")).unwrap();
        let fifo = CString::new(r.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (res, dirs, files) = run_walk(&r, 100, 0); // a FIFO that was opened would hang here
        res.unwrap();
        assert_eq!((dirs, files), (1, 2));
    }

    #[test]
    fn walk_stops_too_deep_and_at_the_entry_cap_and_skips_other_devices() {
        let t = tempfile::tempdir().unwrap();
        let deep = t.path().join("deep");
        std::fs::create_dir_all(deep.join(vec!["d"; MAX_DEPTH + 6].join("/"))).unwrap();
        assert!(run_walk(&deep, 10_000, 0)
            .0
            .unwrap_err()
            .to_string()
            .contains("too deep"));
        let r = t.path().join("wide");
        std::fs::create_dir_all(&r).unwrap();
        for i in 0..10 {
            std::fs::write(r.join(format!("f{i}")), "x").unwrap();
        }
        let (res, _, _) = run_walk(&r, 5, 0);
        assert!(res.unwrap_err().to_string().contains("walk limit"));
        if !same_dev_for_files_and_dirs(&r) {
            return;
        }
        let (res, dirs, files) = run_walk(&r, 100, 1); // every entry "on another device"
                                                       // nothing applied, and skipping files on another device is an error (st_dev unreliable: no silent partial cap)
        assert!(res.unwrap_err().to_string().contains("another device"));
        assert_eq!((dirs, files), (0, 0));
    }

    #[test]
    fn limit_struct_has_block_and_inode_limits() {
        let q = limit_struct(7, 1 << 30);
        assert_eq!(q.d_fieldmask, 0xf, "ISOFT|IHARD|BSOFT|BHARD");
        assert_eq!((q.d_blk_hardlimit, q.d_blk_softlimit), (2 << 20, 2 << 20));
        assert_eq!((q.d_ino_hardlimit, q.d_ino_softlimit), (1 << 18, 1 << 18));
        assert_eq!(limit_struct(7, 100).d_ino_hardlimit, 4096, "floor");
    }

    #[test]
    fn limit_struct_zero_is_unlimited() {
        let q = limit_struct(7, 0);
        assert_eq!(
            (
                q.d_blk_hardlimit,
                q.d_blk_softlimit,
                q.d_ino_hardlimit,
                q.d_ino_softlimit
            ),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn uid_check() {
        assert!(uid_allowed(Some(1000), 1000));
        assert!(!uid_allowed(Some(1001), 1000));
        assert!(!uid_allowed(None, 1000), "unknown peer is refused");
    }

    #[tokio::test]
    async fn socket_is_0660_and_umask_is_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("r");
        std::fs::create_dir(&root).unwrap();
        let sock = t.path().join("s.sock");
        // read via /proc: calling umask() would itself change process-wide state
        fn umask_line() -> String {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .find(|l| l.starts_with("Umask:"))
                .unwrap()
                .to_string()
        }
        let before = umask_line();
        tokio::spawn(serve(
            root,
            sock.clone(),
            None,
            unsafe { libc::getuid() },
            Arc::new(Fake::default()),
        ));
        let _c = connect(&sock).await;
        let m = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o660);
        assert_eq!(
            umask_line(),
            before,
            "serve must not leave the umask changed"
        );
    }

    #[tokio::test]
    async fn other_uid_is_dropped_without_reply() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("r");
        std::fs::create_dir(&root).unwrap();
        let sock = t.path().join("s.sock");
        let other = unsafe { libc::getuid() } + 1;
        tokio::spawn(serve(
            root,
            sock.clone(),
            None,
            other,
            Arc::new(Fake::default()),
        ));
        let mut c = connect(&sock).await;
        let _ = c.write_all(b"{\"op\":\"clear\",\"project\":1}\n").await;
        let mut b = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut b))
            .await
            .expect("closed, not hung");
        assert!(
            n.is_err() || b.is_empty(),
            "no reply for a foreign uid: {b:?}"
        );
    }

    #[tokio::test]
    async fn peer_gone_resolves_on_eof_only() {
        let (a, b) = tokio::io::duplex(64);
        let mut r = tokio::io::BufReader::new(a);
        drop(b);
        tokio::time::timeout(Duration::from_secs(2), peer_gone(&mut r))
            .await
            .expect("EOF resolves");
        let (a, mut b) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut b, b"x")
            .await
            .unwrap();
        let mut r = tokio::io::BufReader::new(a);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), peer_gone(&mut r))
                .await
                .is_err(),
            "pipelined bytes keep waiting"
        );
    }

    #[test]
    fn walk_deadline_in_the_past_is_a_walk_limit() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("f"), "x").unwrap();
        let c = CString::new(t.path().as_os_str().as_bytes()).unwrap();
        let fd = open_fd(unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })
        .unwrap();
        let apply = |_: &OwnedFd, _: bool| Ok::<(), anyhow::Error>(());
        let mut w = Walk {
            root_dev: dev_of(&fd).unwrap(),
            entries: 0,
            skipped: 0,
            max_entries: 10,
            deadline: Instant::now() - Duration::from_secs(1),
            apply: &apply,
        };
        assert!(walk(&fd, &mut w, 0)
            .unwrap_err()
            .to_string()
            .contains("walk limit"));
    }

    /// Needs ROOT and an XFS mount with prjquota: `CTNODE_XFS_DIR=/path/on/that/mount cargo test -p ctnode xfs_ -- --ignored`.
    /// Documents why the project is set on `overlay/<id>` (parent of diff AND work), not on `diff`: with PROJINHERIT,
    /// renaming work/f -> diff/f (overlayfs copy-up / whiteout) between dirs of different projects fails with EXDEV.
    #[test]
    #[ignore]
    fn xfs_overlay_copy_up_rename_needs_the_parent_dir_tagged() {
        let Ok(base) = std::env::var("CTNODE_XFS_DIR") else {
            return;
        };
        let base = PathBuf::from(base);
        let mk = |n: &str| {
            std::fs::create_dir_all(base.join(n).join("diff")).unwrap();
            std::fs::create_dir_all(base.join(n).join("work")).unwrap();
            std::fs::write(base.join(n).join("work/f"), "x").unwrap();
        };
        mk("ok");
        mk("bad");
        SysOps.set_tree(&base, &["ok"], 4242).unwrap(); // parent tagged: diff and work share the project
        std::fs::rename(base.join("ok/work/f"), base.join("ok/diff/f")).unwrap();
        SysOps.set_tree(&base, &["bad", "diff"], 4243).unwrap(); // only diff tagged
        let e = std::fs::rename(base.join("bad/work/f"), base.join("bad/diff/f")).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EXDEV), "{e}");
    }

    struct Slow {
        cur: std::sync::atomic::AtomicUsize,
        max: std::sync::atomic::AtomicUsize,
    }
    impl Ops for Slow {
        fn set_tree(&self, _: &Path, _: &[&str], _: u32) -> Result<()> {
            use std::sync::atomic::Ordering::SeqCst;
            let n = self.cur.fetch_add(1, SeqCst) + 1;
            self.max.fetch_max(n, SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            self.cur.fetch_sub(1, SeqCst);
            Ok(())
        }
        fn set_limit(&self, _: &Path, _: u32, _: u64) -> Result<()> {
            Ok(())
        }
        fn fs_info(&self, _: &Path) -> Result<(String, bool)> {
            Ok(("xfs".into(), true))
        }
    }

    async fn connect(sock: &Path) -> tokio::net::UnixStream {
        for _ in 0..100 {
            if let Ok(c) = tokio::net::UnixStream::connect(sock).await {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("helper did not come up");
    }

    #[tokio::test]
    async fn at_most_two_requests_run_at_once_and_extra_connections_are_closed() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("q.sock");
        let slow = Arc::new(Slow {
            cur: Default::default(),
            max: Default::default(),
        });
        tokio::spawn(serve(
            t.path().to_path_buf(),
            sock.clone(),
            None,
            unsafe { libc::getuid() },
            slow.clone(),
        ));
        let mut tasks = vec![];
        for _ in 0..6 {
            let sock = sock.clone();
            tasks.push(tokio::spawn(async move {
                let (r, mut w) = connect(&sock).await.into_split();
                w.write_all(b"{\"op\":\"set\",\"rel\":\"a\",\"project\":5,\"bytes\":1}\n")
                    .await
                    .unwrap();
                let mut l = String::new();
                BufReader::new(r).read_line(&mut l).await.unwrap();
                assert!(l.contains("\"ok\":true"), "{l}");
            }));
        }
        for h in tasks {
            h.await.unwrap();
        }
        let m = slow.max.load(std::sync::atomic::Ordering::SeqCst);
        assert!((1..=MAX_WORKERS).contains(&m), "max concurrent walks {m}");
        // connection cap: MAX_CONNS idle connections hold every slot, the next one is closed at accept
        tokio::time::sleep(Duration::from_millis(300)).await; // let the 6 finished connections release their slots
        let mut held = vec![];
        for _ in 0..MAX_CONNS {
            held.push(connect(&sock).await);
        }
        let extra = connect(&sock).await;
        let (r, mut w) = extra.into_split();
        let _ = w.write_all(b"{\"op\":\"ping\"}\n").await;
        let mut l = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), BufReader::new(r).read_line(&mut l))
            .await
            .expect("not closed")
            .unwrap_or(0);
        assert_eq!(n, 0, "extra connection got a reply: {l}");
        drop(held);
    }

    #[test]
    fn open_beneath_refuses_symlinks_and_files() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("a/b")).unwrap();
        std::fs::write(t.path().join("f"), "x").unwrap();
        std::os::unix::fs::symlink("/", t.path().join("a/link")).unwrap();
        assert!(open_beneath(t.path(), &["a", "b"]).is_ok());
        assert!(open_beneath(t.path(), &["a", "link"]).is_err());
        assert!(open_beneath(t.path(), &["f"]).is_err());
        assert!(open_beneath(t.path(), &["nope"]).is_err());
    }

    #[tokio::test]
    async fn socket_roundtrip_and_oversize() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("q.sock");
        let root = t.path().to_path_buf();
        tokio::spawn(serve(
            root,
            sock.clone(),
            None,
            unsafe { libc::getuid() },
            Arc::new(Fake::default()),
        ));
        let mut s = None;
        for _ in 0..50 {
            if let Ok(c) = tokio::net::UnixStream::connect(&sock).await {
                s = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (r, mut w) = s.unwrap().into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"{\"op\":\"ping\"}\n").await.unwrap();
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        assert!(l.contains("\"fs\":\"xfs\""), "{l}");
        w.write_all(&vec![b'a'; MAX_REQ + 10]).await.unwrap();
        w.write_all(b"\n").await.unwrap();
        l.clear();
        r.read_line(&mut l).await.unwrap();
        assert!(l.contains("too large"), "{l}");
    }
}
