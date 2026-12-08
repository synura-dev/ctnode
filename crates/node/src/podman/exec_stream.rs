//! Streaming exec helpers for file transfer: container stdin from a file / stdout into a file
//! with a byte cap, never holding the whole payload in RAM.

use super::{idp, within, Demux, Podman, DEADLINE};
use anyhow::{anyhow, Result};
use ctcommon::runtime::RtError;
use hyper::Method;
use serde_json::json;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const EXEC_TIMEOUT: Duration = Duration::from_secs(120);

/// Reads a demuxed exec stream: stdout goes to `out` (at most `max` bytes, else `Rejected("too_large")`),
/// the first 1 KiB of stderr is returned.
pub(crate) async fn demux_to_writer<R, W>(
    r: &mut R,
    out: &mut W,
    max: u64,
) -> Result<(u64, Vec<u8>)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut dm, mut err, mut total) = (Demux::default(), vec![], 0u64);
    let mut b = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut b).await?;
        if n == 0 {
            break;
        }
        let mut chunk = Vec::new();
        dm.feed(&b[..n], |k, p| match k {
            1 => chunk.extend_from_slice(p),
            2 if err.len() < 1024 => err.extend_from_slice(p),
            _ => {}
        });
        total += chunk.len() as u64;
        if total > max {
            return Err(RtError::Rejected("too_large".into()).into());
        }
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    Ok((total, err))
}

impl Podman {
    async fn exec_start_io(
        &self,
        id: &str,
        user: &str,
        argv: &[&str],
        stdin: bool,
    ) -> Result<(String, hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>)> {
        let spec = json!({"Cmd": argv, "Tty": false, "AttachStdin": stdin, "AttachStdout": true, "AttachStderr": true, "User": user});
        let v = self
            .json(
                Method::POST,
                &format!("/containers/{}/exec", idp(id)?),
                Some(&spec),
            )
            .await?;
        let eid = v["Id"]
            .as_str()
            .ok_or_else(|| anyhow!("exec create: no Id"))?
            .to_string();
        let body = serde_json::to_vec(&json!({"Detach": false, "Tty": false}))?;
        let io = hyper_util::rt::TokioIo::new(
            self.send_upgrade(&format!("/exec/{}/start", idp(&eid)?), body)
                .await?,
        );
        Ok((eid, io))
    }

    /// Streams `file` into the stdin of `argv`. `argv` must bound its own read (e.g. `head -c N`), as
    /// half-close is not relied upon. Errors with the command's stderr on non-zero exit.
    pub async fn exec_stdin_from_file(
        &self,
        id: &str,
        user: &str,
        argv: &[&str],
        file: &Path,
    ) -> Result<()> {
        within(EXEC_TIMEOUT, async {
            let (eid, mut io) = self.exec_start_io(id, user, argv, true).await?;
            let mut f = tokio::fs::File::open(file).await?;
            let wrote = match tokio::io::copy(&mut f, &mut io).await {
                Ok(_) => io.flush().await,
                Err(e) => Err(e),
            };
            let (mut dm, mut err, mut b) = (Demux::default(), vec![], [0u8; 4096]);
            loop {
                let n = match io.read(&mut b).await {
                    Ok(n) => n,
                    Err(_) if wrote.is_err() => 0,
                    Err(e) => return Err(e.into()),
                };
                if n == 0 {
                    break;
                }
                dm.feed(&b[..n], |k, p| {
                    if k == 2 && err.len() < 1024 {
                        err.extend_from_slice(p);
                    }
                });
            }
            match within(DEADLINE, self.exec_code(&eid)).await? {
                Some(0) => wrote.map_err(|e| anyhow!("stdin write failed: {e}")),
                c => Err(anyhow!(
                    "exec failed (exit {c:?}): {}",
                    String::from_utf8_lossy(&err).trim()
                )),
            }
        })
        .await
    }

    /// Streams the stdout of `argv` into `file`; more than `max` bytes aborts, deletes `file`
    /// and fails with `Rejected("too_large")`. Returns the byte count.
    pub async fn exec_stdout_to_file(
        &self,
        id: &str,
        user: &str,
        argv: &[&str],
        file: &Path,
        max: u64,
    ) -> Result<u64> {
        let r = within(EXEC_TIMEOUT, async {
            let (eid, mut io) = self.exec_start_io(id, user, argv, false).await?;
            let mut f = tokio::fs::File::create(file).await?;
            let (n, err) = demux_to_writer(&mut io, &mut f, max).await?;
            match within(DEADLINE, self.exec_code(&eid)).await? {
                Some(0) => Ok(n),
                c => Err(get_exit_err(c, &err)),
            }
        })
        .await;
        if r.is_err() {
            let _ = tokio::fs::remove_file(file).await;
        }
        r
    }
}

/// Download scripts exit with this when the source is missing / not of the expected kind.
pub const EXIT_NOT_FOUND: i64 = 44;

fn get_exit_err(code: Option<i64>, err: &[u8]) -> anyhow::Error {
    if code == Some(EXIT_NOT_FOUND) {
        return anyhow::Error::new(RtError::NotFound);
    }
    anyhow!(
        "exec failed (exit {code:?}): {}",
        String::from_utf8_lossy(err).trim()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xfer_get_exit_not_found() {
        let e = get_exit_err(Some(EXIT_NOT_FOUND), b"");
        assert_eq!(e.downcast_ref::<RtError>(), Some(&RtError::NotFound));
        let e = get_exit_err(Some(1), b"boom");
        assert!(e.downcast_ref::<RtError>().is_none());
    }

    fn frame(k: u8, p: &[u8]) -> Vec<u8> {
        let mut v = vec![k, 0, 0, 0];
        v.extend_from_slice(&(p.len() as u32).to_be_bytes());
        v.extend_from_slice(p);
        v
    }

    #[tokio::test]
    async fn xfer_demux_within_cap() {
        let mut s = frame(1, b"hello");
        s.extend(frame(2, b"warn"));
        s.extend(frame(1, b" world"));
        let (mut out, mut r) = (Vec::new(), &s[..]);
        let (n, err) = demux_to_writer(&mut r, &mut out, 11).await.unwrap();
        assert_eq!(
            (n, &out[..], &err[..]),
            (11, &b"hello world"[..], &b"warn"[..])
        );
    }

    #[tokio::test]
    async fn xfer_demux_over_cap_rejected() {
        let s = frame(1, &[1u8; 100]);
        let (mut out, mut r) = (Vec::new(), &s[..]);
        let e = demux_to_writer(&mut r, &mut out, 99).await.unwrap_err();
        assert_eq!(
            e.downcast_ref::<RtError>(),
            Some(&RtError::Rejected("too_large".into()))
        );
        assert!(out.is_empty());
    }
}
