//! Passing one file descriptor over a unix socket (`SCM_RIGHTS`), and receiving the console master of crun.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, Interest};
use tokio::process::{Child, Command};

/// `u64` elements keep the control buffer aligned for `cmsghdr`.
type Control = [u64; 8];

/// `sendmsg` of `data` with `fd` attached; returns the bytes of `data` sent (the fd goes with the first).
pub(crate) fn send(sock: RawFd, data: &[u8], fd: RawFd) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut ctl: Control = [0; 8];
    // SAFETY: msghdr is plain data; iov and ctl outlive the call and ctl holds CMSG_SPACE(4) bytes.
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
        libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL)
    };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// `recvmsg` into `buf`; at most one fd (close-on-exec). More than one, or a truncated control
/// message, is an error and every received fd is closed.
pub(crate) fn recv(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut ctl: Control = [0; 8];
    let mut fds = Vec::new();
    // SAFETY: as in `send`; every fd read from a SCM_RIGHTS message is new and owned by us.
    let (n, flags) = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of::<Control>() as _;
        let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let len = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                for i in 0..len / 4 {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        (n as usize, msg.msg_flags)
    };
    if fds.len() > 1 || flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected descriptors",
        ));
    }
    Ok((n, fds.pop()))
}

/// A file under the console dir (socket, pid file), removed on drop.
pub(crate) struct TmpFile(pub(crate) PathBuf, SystemTime);

impl TmpFile {
    /// Claims `path` before its writer starts: what a killed daemon left there goes away.
    pub(crate) fn fresh(path: PathBuf) -> io::Result<TmpFile> {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        // file times come from a coarser clock than `now`
        Ok(TmpFile(path, SystemTime::now() - Duration::from_millis(100)))
    }

    /// SIGHUP to the process whose pid the file holds (the shell inside the sandbox, a session leader).
    /// A file older than the claim holds someone else's pid.
    pub(crate) fn hangup(&self) {
        let written = std::fs::metadata(&self.0).and_then(|m| m.modified());
        let pid = std::fs::read_to_string(&self.0).ok();
        let pid = pid.filter(|_| written.is_ok_and(|t| t >= self.1));
        if let Some(pid) = pid.and_then(|s| s.trim().parse::<i32>().ok()).filter(|p| *p > 1) {
            // SAFETY: kill takes no pointers.
            unsafe { libc::kill(pid, libc::SIGHUP) };
        }
    }
}

impl Drop for TmpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Runs `cmd --console-socket <sock> <tail>` with a private socket in `dir` (0700, socket 0600) and
/// returns the pty master it sends back, with the running child. The socket is gone on return.
pub(crate) async fn spawn_with_console(
    mut cmd: Command,
    tail: &[std::ffi::OsString],
    dir: &Path,
    wait: Duration,
) -> io::Result<(OwnedFd, Child)> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("{}-{seq}", std::process::id());
    let path = dir.join(&name);
    let _file = TmpFile::fresh(path.clone())?; // a killed daemon with the same pid may have left one
    // sun_path holds ~107 bytes: bind through the directory fd (crun does the same for long paths).
    let dirfd = std::fs::File::open(dir)?;
    let short = format!("/proc/self/fd/{}/{name}", dirfd.as_raw_fd());
    let listener = tokio::net::UnixListener::bind(short)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let mut child = cmd
        .arg("--console-socket")
        .arg(&path)
        .args(tail)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let master = async {
        let (s, _) = listener.accept().await?;
        let mut buf = [0u8; 256];
        loop {
            s.readable().await?;
            match s.try_io(Interest::READABLE, || recv(s.as_raw_fd(), &mut buf)) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => {
                    return r?.1.ok_or_else(|| io::Error::other("no console descriptor"));
                }
            }
        }
    };
    tokio::select! {
        r = tokio::time::timeout(wait, master) => {
            let fd = r.map_err(|_| io::Error::other("timed out waiting for the console"))??;
            Ok((fd, child))
        }
        _ = child.wait() => {
            let mut msg = Vec::new();
            if let Some(e) = child.stderr.take() {
                let _ = e.take(4096).read_to_end(&mut msg).await;
            }
            Err(io::Error::other(String::from_utf8_lossy(&msg).trim().to_string()))
        }
    }
}

/// Window size of a pty; 0 rows or cols = 24x80.
pub(crate) fn set_size(fd: &OwnedFd, rows: u16, cols: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: if rows == 0 { 24 } else { rows },
        ws_col: if cols == 0 { 80 } else { cols },
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads one winsize from a valid pointer.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ, &ws) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn one_fd_crosses_a_socketpair_close_on_exec() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mine, mut theirs) = UnixStream::pair().unwrap();
        assert_eq!(send(a.as_raw_fd(), b"ok\n", mine.as_raw_fd()).unwrap(), 3);
        let mut buf = [0u8; 16];
        let (n, fd) = recv(b.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ok\n");
        let fd = fd.expect("an fd");
        // SAFETY: F_GETFD on an owned descriptor.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        drop(mine);
        UnixStream::from(fd).write_all(b"through").unwrap();
        let mut got = [0u8; 7];
        theirs.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"through");
    }

    #[test]
    fn data_without_fd_gives_none() {
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(b"x").unwrap();
        let (n, fd) = recv(b.as_raw_fd(), &mut [0u8; 4]).unwrap();
        assert!(n == 1 && fd.is_none());
    }

    #[test]
    fn two_fds_are_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        let fds = [a.as_raw_fd(), b.as_raw_fd()];
        let mut iov = libc::iovec {
            iov_base: b"y".as_ptr() as *mut libc::c_void,
            iov_len: 1,
        };
        let mut ctl: Control = [0; 8];
        // SAFETY: as in `send`, with room for two descriptors.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ctl.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(8) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(8) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr().cast(), libc::CMSG_DATA(c), 8);
            assert_eq!(libc::sendmsg(a.as_raw_fd(), &msg, 0), 1);
        }
        assert!(recv(b.as_raw_fd(), &mut [0u8; 4]).is_err());
    }

    #[test]
    fn a_stale_pid_file_is_never_signalled() {
        use std::os::unix::process::ExitStatusExt;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("p.pid");
        std::fs::write(&path, "1234").unwrap();
        let file = TmpFile::fresh(path.clone()).unwrap();
        assert!(!path.exists(), "left by a killed daemon");

        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        std::fs::write(&path, child.id().to_string()).unwrap();
        let old = SystemTime::now() - Duration::from_secs(60);
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(old).unwrap();
        file.hangup();
        std::thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none(), "older than the claim: no signal");
        f.set_modified(SystemTime::now()).unwrap();
        file.hangup();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGHUP));
        drop(file);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn console_socket_is_private_short_bound_and_removed() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("x".repeat(120)).join("tty");
        // `true` never connects: the failure path must leave no socket behind
        let r = spawn_with_console(Command::new("true"), &[], &dir, Duration::from_secs(5)).await;
        assert!(r.is_err());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
