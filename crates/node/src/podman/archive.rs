use super::{enc, idp, within, Podman, DEADLINE};
use anyhow::{anyhow, Result};
use http_body_util::BodyExt;
use hyper::Method;
use serde_json::json;
use std::time::Duration;

impl Podman {
    /// Tar of `path` from the container. Errors (never truncates) when larger than `max`.
    pub async fn archive_get(&self, id: &str, path: &str, max: usize) -> Result<Vec<u8>> {
        let r = self
            .send(
                Method::GET,
                &format!("/containers/{}/archive?path={}", idp(id)?, enc(path)),
                None,
                vec![],
                &[],
            )
            .await?;
        let mut body = r.into_body();
        let mut out = Vec::new();
        within(DEADLINE, async {
            while let Some(f) = body.frame().await {
                if let Ok(d) = f?.into_data() {
                    if out.len() + d.len() > max {
                        // dropping the body closes the connection; nothing more is buffered
                        return Err(anyhow!("archive exceeds max size of {max} bytes"));
                    }
                    out.extend_from_slice(&d);
                }
            }
            Ok(())
        })
        .await?;
        Ok(out)
    }

    /// Extracts `tar` into directory `dir` inside the container (as root).
    /// The libpod archive PUT fails under runsc (`mkdir /var: read-only file system`), so the tar goes
    /// over the stdin of an exec: `head -c <len>` bounds the read (no reliance on half-close), `tar -x` extracts.
    /// `dir` and the length are positional args of the script, never interpolated into it.
    pub async fn archive_put(&self, id: &str, dir: &str, tar: Vec<u8>) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let spec = json!({
            "Cmd": ["/bin/sh", "-c", r#"head -c "$1" | tar -x -C "$0""#, dir, tar.len().to_string()],
            "Tty": false, "AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "User": "0",
        });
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
        within(Duration::from_secs(120), async {
            let mut io = hyper_util::rt::TokioIo::new(
                self.send_upgrade(&format!("/exec/{}/start", idp(&eid)?), body)
                    .await?,
            );
            // a failed write (e.g. broken pipe: tar died early) is reported AFTER the real reason (stderr/exit code) is read
            let wrote = match io.write_all(&tar).await {
                Ok(()) => io.flush().await,
                Err(e) => Err(e),
            };
            let mut err = vec![];
            let mut b = [0u8; 4096];
            let mut dm = super::Demux::default();
            loop {
                let n = match io.read(&mut b).await {
                    Ok(n) => n,
                    Err(_) if wrote.is_err() => 0, // the write error below is the better message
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
                Some(0) => wrote.map_err(|e| anyhow!("tar stdin write failed: {e}")),
                c => Err(anyhow!(
                    "tar extract failed (exit {c:?}): {}",
                    String::from_utf8_lossy(&err).trim()
                )),
            }
        })
        .await
    }
}
