//! Client side of `RpcOp::Shell` (`ctnode sb shell`): the daemon hands over the PTY master, this process
//! copies the terminal to it, forwards resizes and returns the shell's exit code. Without a terminal on
//! stdin (pipe mode) nothing is set raw and end of input is sent to the shell as `^D`.
use crate::front::fdpass;
use anyhow::{bail, Context, Result};
use ctcommon::proto::RpcOp;
use serde_json::Value;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Interest};
use tokio::net::UnixStream;
use tokio::signal::unix::{signal, SignalKind};

fn termios(fd: RawFd) -> io::Result<libc::termios> {
    // SAFETY: termios is plain data that tcgetattr fills.
    unsafe {
        let mut t = std::mem::zeroed();
        match libc::tcgetattr(fd, &mut t) {
            0 => Ok(t),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

fn set_termios(fd: RawFd, t: &libc::termios) {
    // SAFETY: reads one termios; a failure leaves the terminal as it is.
    unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, t) };
}

/// A terminal in raw mode; the saved settings come back on drop (also when unwinding).
struct Raw(OwnedFd, libc::termios);

impl Raw {
    /// `None` when `fd` is not a terminal.
    fn enter(fd: &OwnedFd) -> Option<Raw> {
        let saved = termios(fd.as_raw_fd()).ok()?;
        let guard = Raw(fd.try_clone().ok()?, saved);
        let mut raw = saved;
        // SAFETY: cfmakeraw only edits the struct.
        unsafe { libc::cfmakeraw(&mut raw) };
        set_termios(fd.as_raw_fd(), &raw);
        Some(guard)
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        set_termios(self.0.as_raw_fd(), &self.1);
    }
}

/// (rows, cols) of a terminal; (0, 0) when unknown, which the daemon reads as 24x80.
fn winsize(fd: &OwnedFd) -> (u16, u16) {
    // SAFETY: TIOCGWINSZ fills one winsize.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        match libc::ioctl(fd.as_raw_fd(), libc::TIOCGWINSZ, &mut ws) {
            0 => (ws.ws_row, ws.ws_col),
            _ => (0, 0),
        }
    }
}

/// A signal (a burst of SIGWINCH) must not end a pump. (`write_all` already retries.)
fn retry<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}

fn pump_in(mut from: File, mut to: File, pipe: bool) {
    let mut buf = [0u8; 4096];
    let mut last = b'\n';
    while let Ok(n @ 1..) = retry(|| from.read(&mut buf)) {
        if to.write_all(&buf[..n]).is_err() {
            return;
        }
        last = buf[n - 1];
    }
    if pipe {
        let eof: &[u8] = if last == b'\n' { b"\x04" } else { b"\n\x04" };
        let _ = to.write_all(eof);
    }
}

/// PTY -> output until the last holder of the slave is gone; once `exited`, only what is already
/// queued (a background job may keep the slave open and writing).
fn pump_out(mut from: File, mut to: File, exited: &AtomicBool) {
    let mut buf = [0u8; 8192];
    let mut stop_at = None;
    loop {
        if exited.load(Ordering::Acquire) {
            let end = *stop_at.get_or_insert_with(|| std::time::Instant::now() + std::time::Duration::from_millis(500));
            if std::time::Instant::now() > end {
                return;
            }
        }
        let mut p = libc::pollfd {
            fd: from.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        match unsafe { libc::poll(&mut p, 1, 20) } {
            0 if stop_at.is_some() => return,
            0 => continue,
            n if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => continue,
            n if n < 0 => return,
            _ => {}
        }
        match retry(|| from.read(&mut buf)) {
            Ok(n @ 1..) if to.write_all(&buf[..n]).is_ok() => {}
            _ => return,
        }
    }
}

/// The reply line of the daemon and the descriptor that came with it; `rest` = bytes after the line.
async fn reply(s: &UnixStream) -> Result<(Vec<u8>, Vec<u8>, Option<OwnedFd>)> {
    let (mut line, mut fd, mut buf) = (Vec::new(), None, [0u8; 4096]);
    loop {
        s.readable().await?;
        match s.try_io(Interest::READABLE, || fdpass::recv(s.as_raw_fd(), &mut buf)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
            Ok((0, _)) => bail!("daemon closed the connection"),
            Ok((n, f)) => {
                fd = fd.or(f);
                line.extend_from_slice(&buf[..n]);
            }
        }
        if let Some(i) = line.iter().position(|b| *b == b'\n') {
            let rest = line.split_off(i + 1);
            return Ok((line, rest, fd));
        }
    }
}

/// Runs a shell in sandbox `id` over the daemon connection `sock`. `Ok(Err(..))` = the daemon's refusal.
pub(crate) async fn session(
    sock: &mut UnixStream,
    id: String,
    argv: Vec<String>,
    input: OwnedFd,
    output: OwnedFd,
) -> Result<Result<i32, Value>> {
    // registered before the terminal is touched: a signal must reach the restore path
    let mut winch = signal(SignalKind::window_change())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let (rows, cols) = winsize(&input);
    let op = RpcOp::Shell {
        id,
        argv,
        rows,
        cols,
        term: std::env::var("TERM").unwrap_or_default(),
    };
    sock.write_all(format!("{}\n", serde_json::to_string(&op)?).as_bytes())
        .await?;
    let (first, mut exit, master) = reply(sock).await?;
    let mut first: Value = serde_json::from_slice(&first)?;
    if let Some(e) = first.get_mut("err") {
        return Ok(Err(e.take()));
    }
    let master = master.context("daemon sent no terminal")?;
    let raw = Raw::enter(&input);
    let pipe = raw.is_none();
    if pipe {
        // the master shares the settings of the sandbox side: no echo of the input, no \n -> \r\n
        let mut t = termios(master.as_raw_fd())?;
        t.c_lflag &= !libc::ECHO;
        t.c_oflag &= !libc::OPOST;
        set_termios(master.as_raw_fd(), &t);
    }
    let (from, to) = (File::from(input.try_clone()?), File::from(master.try_clone()?));
    std::thread::spawn(move || pump_in(from, to, pipe));
    let exited = Arc::new(AtomicBool::new(false));
    let (done_tx, mut done) = tokio::sync::oneshot::channel::<()>();
    let (from, to, flag) = (File::from(master.try_clone()?), File::from(output), exited.clone());
    std::thread::spawn(move || {
        pump_out(from, to, &flag);
        let _ = done_tx.send(());
    });
    let mut rd = BufReader::new(sock);
    let status = rd.read_until(b'\n', &mut exit);
    tokio::pin!(status);
    let mut code = None;
    loop {
        let sig = tokio::select! {
            _ = winch.recv() => {
                let (rows, cols) = winsize(&input);
                let _ = fdpass::set_size(&master, rows, cols);
                continue;
            }
            r = &mut status, if code.is_none() => {
                r?;
                code = Some(None);
                exited.store(true, Ordering::Release);
                continue;
            }
            _ = &mut done, if code.is_some() => break,
            _ = int.recv() => libc::SIGINT,
            _ = term.recv() => libc::SIGTERM,
            _ = hup.recv() => libc::SIGHUP,
            _ = quit.recv() => libc::SIGQUIT,
        };
        code = Some(Some(128 + sig));
        break;
    }
    drop(raw);
    if let Some(Some(sig)) = code {
        return Ok(Ok(sig));
    }
    let v: Value = serde_json::from_slice(&exit).context("daemon closed the shell without an exit code")?;
    let code = v["exit"].as_i64().context("daemon closed the shell without an exit code")?;
    Ok(Ok(code as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream as StdStream;

    /// A real terminal: (master, slave).
    fn pty() -> (OwnedFd, OwnedFd) {
        let (mut m, mut s) = (0, 0);
        // SAFETY: openpty writes two new descriptors that we then own.
        unsafe {
            let null = std::ptr::null_mut();
            assert_eq!(libc::openpty(&mut m, &mut s, null, std::ptr::null(), std::ptr::null()), 0);
            (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
        }
    }

    fn cooked(fd: &OwnedFd) -> bool {
        termios(fd.as_raw_fd()).unwrap().c_lflag & (libc::ICANON | libc::ECHO) == libc::ICANON | libc::ECHO
    }

    #[test]
    fn raw_mode_is_undone_on_drop_and_on_panic_and_a_pipe_stays_as_it_is() {
        let (_m, s) = pty();
        let raw = Raw::enter(&s).expect("a tty");
        assert!(!cooked(&s));
        drop(raw);
        assert!(cooked(&s));
        let r = std::panic::catch_unwind(|| {
            let _raw = Raw::enter(&s);
            panic!("boom");
        });
        assert!(r.is_err() && cooked(&s));
        let (a, _b) = StdStream::pair().unwrap();
        assert!(Raw::enter(&a.into()).is_none());
    }

    /// Fake daemon: hands `master` over, waits for `go`, then sends the exit line.
    async fn daemon(s: StdStream, master: OwnedFd, go: tokio::sync::oneshot::Receiver<()>) {
        let mut got = [0u8; 512];
        (&s).read(&mut got).unwrap();
        fdpass::send(s.as_raw_fd(), b"{\"ok\":{\"r\":\"unit\"}}\n", master.as_raw_fd()).unwrap();
        drop(master);
        if go.await.is_ok() {
            (&s).write_all(b"{\"exit\":3}\n").unwrap();
        }
        std::future::pending::<()>().await;
    }

    async fn run(signal: bool) -> i32 {
        let (user_side, tty) = pty();
        let (inside, master) = StdStream::pair().unwrap();
        let (cli, srv) = StdStream::pair().unwrap();
        cli.set_nonblocking(true).unwrap();
        let (go, wait) = tokio::sync::oneshot::channel();
        tokio::spawn(daemon(srv, master.into(), wait));
        let (input, output) = (tty.try_clone().unwrap(), tty.try_clone().unwrap());
        let client = tokio::spawn(async move {
            let mut cli = UnixStream::from_std(cli).unwrap();
            session(&mut cli, "id".into(), vec![], input, output).await
        });
        for _ in 0..200 {
            if !cooked(&tty) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!cooked(&tty), "raw while the shell runs");
        // keys reach the shell untouched
        File::from(user_side.try_clone().unwrap()).write_all(b"\x03").unwrap();
        let mut key = [0u8; 1];
        (&inside).read_exact(&mut key).unwrap();
        assert_eq!(key, [3]);
        let go = if signal {
            // SAFETY: tokio's handler for SIGTERM is installed (the terminal is raw already).
            unsafe { libc::raise(libc::SIGTERM) };
            Some(go)
        } else {
            go.send(()).unwrap();
            None
        };
        let code = client.await.unwrap().unwrap().unwrap();
        assert!(cooked(&tty), "restored");
        drop(go);
        code
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn session_returns_the_exit_code_or_the_signal_and_restores_the_terminal() {
        assert_eq!(run(false).await, 3);
        assert_eq!(run(true).await, 128 + libc::SIGTERM);
    }

    #[test]
    fn a_signal_does_not_stop_the_pumps() {
        extern "C" fn nop(_: libc::c_int) {}
        // SAFETY: an empty handler without SA_RESTART, so blocking calls return EINTR.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = nop as *const () as usize;
            assert_eq!(libc::sigaction(libc::SIGUSR2, &sa, std::ptr::null_mut()), 0);
        }
        let file = |s: StdStream| File::from(OwnedFd::from(s));
        for out in [true, false] {
            let (mut src, from) = StdStream::pair().unwrap();
            let (to, mut dst) = StdStream::pair().unwrap();
            let (from, to) = (file(from), file(to));
            let pump = std::thread::spawn(move || match out {
                true => pump_out(from, to, &AtomicBool::new(false)),
                false => pump_in(from, to, false),
            });
            let id = std::os::unix::thread::JoinHandleExt::as_pthread_t(&pump);
            for _ in 0..20 {
                std::thread::sleep(std::time::Duration::from_millis(5));
                // SAFETY: the thread is not joined yet, so its id is valid.
                unsafe { libc::pthread_kill(id, libc::SIGUSR2) };
            }
            let _ = src.write_all(b"x");
            dst.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let mut got = [0u8; 1];
            dst.read_exact(&mut got).expect("still flowing");
            drop(src);
            pump.join().unwrap();
        }
    }
}
