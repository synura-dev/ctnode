//! Async client for the Podman libpod REST API over a unix socket.
//! One short-lived HTTP/1 connection per request.

mod archive;
pub(crate) mod exec;
pub(crate) mod exec_stream;
mod pty;

use anyhow::{anyhow, Context, Result};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::UnixStream;

pub use exec::ExecOut;
pub use pty::PtyHandle;

const BASE: &str = "/v5.0.0/libpod";
/// Max bytes of an error body we keep for messages.
const ERR_BODY_CAP: usize = 8 * 1024;
/// Hard cap for logs output (tail is already bounded by the caller).
const TRUNC_PREFIX: &str = "[truncated]\n";
/// Must fit one frame blob (ctcommon MAX_BLOB) including the truncation prefix.
const LOGS_CAP: usize = ctcommon::proto::MAX_BLOB - TRUNC_PREFIX.len();

/// Non-2xx answer from podman.
#[derive(Debug)]
pub struct PodmanError {
    pub status: u16,
    pub message: String,
}
impl std::fmt::Display for PodmanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "podman HTTP {}: {}", self.status, self.message)
    }
}
impl std::error::Error for PodmanError {}

/// True when the error is a podman 404 (unknown container/exec/image).
pub fn is_not_found(err: &anyhow::Error) -> bool {
    err.downcast_ref::<PodmanError>()
        .is_some_and(|e| e.status == 404)
}

#[derive(Debug, Clone)]
pub struct CtSummary {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Podman {
    sock: PathBuf,
    logs_cap: usize,
}

/// Default per-request deadline (connect + headers, and each whole-body read).
pub(crate) const DEADLINE: Duration = Duration::from_secs(30);
const PULL_DEADLINE: Duration = Duration::from_secs(600);

/// Runs `f` under a deadline; expiry is a clear "podman timeout" error.
pub(crate) async fn within<T>(
    d: Duration,
    f: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(d, f).await {
        Ok(r) => r,
        Err(_) => Err(anyhow!("podman timeout after {}s", d.as_secs_f32().ceil())),
    }
}

pub(crate) fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Splits a multiplexed docker/libpod stream (8-byte headers) across chunk boundaries.
#[derive(Default)]
pub(crate) struct Demux {
    hdr: Vec<u8>,
    kind: u8,
    left: usize,
}
impl Demux {
    /// Calls `sink(kind, payload)`; kind 1 = stdout, 2 = stderr.
    pub fn feed(&mut self, mut d: &[u8], mut sink: impl FnMut(u8, &[u8])) {
        while !d.is_empty() {
            if self.left > 0 {
                let n = self.left.min(d.len());
                sink(self.kind, &d[..n]);
                self.left -= n;
                d = &d[n..];
            } else {
                let need = 8 - self.hdr.len();
                let n = need.min(d.len());
                self.hdr.extend_from_slice(&d[..n]);
                d = &d[n..];
                if self.hdr.len() == 8 {
                    self.kind = self.hdr[0];
                    self.left =
                        u32::from_be_bytes([self.hdr[4], self.hdr[5], self.hdr[6], self.hdr[7]])
                            as usize;
                    self.hdr.clear();
                }
            }
        }
    }
}

impl Podman {
    pub fn new(sock: PathBuf) -> Self {
        Self {
            sock,
            logs_cap: LOGS_CAP,
        }
    }

    /// Cap (bytes) for `logs` output; on overflow the tail is kept.
    pub fn with_logs_cap(mut self, n: usize) -> Self {
        self.logs_cap = n;
        self
    }

    /// Sends a request; non-2xx (except `ok_extra`) becomes a `PodmanError`.
    /// Connect, handshake and response headers share one `DEADLINE`.
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        ctype: Option<&str>,
        body: Vec<u8>,
        ok_extra: &[u16],
    ) -> Result<Response<Incoming>> {
        self.send_t(DEADLINE, method, path, ctype, body, ok_extra)
            .await
    }

    async fn send_t(
        &self,
        dl: Duration,
        method: Method,
        path: &str,
        ctype: Option<&str>,
        body: Vec<u8>,
        ok_extra: &[u16],
    ) -> Result<Response<Incoming>> {
        within(dl, self.send_inner(method, path, ctype, body, ok_extra)).await
    }

    async fn send_inner(
        &self,
        method: Method,
        path: &str,
        ctype: Option<&str>,
        body: Vec<u8>,
        ok_extra: &[u16],
    ) -> Result<Response<Incoming>> {
        let stream = UnixStream::connect(&self.sock)
            .await
            .with_context(|| format!("connect podman socket {}", self.sock.display()))?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut rb = Request::builder()
            .method(method)
            .uri(format!("{BASE}{path}"))
            .header("Host", "d");
        if let Some(c) = ctype {
            rb = rb.header("Content-Type", c);
        }
        let req = rb.body(Full::new(Bytes::from(body)))?;
        let resp = tx.send_request(req).await?;
        let st = resp.status().as_u16();
        if resp.status().is_success() || ok_extra.contains(&st) {
            return Ok(resp);
        }
        let (b, _) = collect(resp.into_body(), ERR_BODY_CAP)
            .await
            .unwrap_or_default();
        let raw = String::from_utf8_lossy(&b).to_string();
        let message = serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_string))
            .unwrap_or(raw);
        Err(PodmanError {
            status: st,
            message,
        }
        .into())
    }

    /// POST with `Connection: Upgrade, Upgrade: tcp`; returns the hijacked stream after 101.
    pub(crate) async fn send_upgrade(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> Result<hyper::upgrade::Upgraded> {
        let stream = UnixStream::connect(&self.sock)
            .await
            .with_context(|| format!("connect podman socket {}", self.sock.display()))?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("{BASE}{path}"))
            .header("Host", "d")
            .header("Content-Type", "application/json")
            .header("Connection", "Upgrade")
            .header("Upgrade", "tcp")
            .body(Full::new(Bytes::from(body)))?;
        let resp = tx.send_request(req).await?;
        let st = resp.status().as_u16();
        if st == 101 {
            return Ok(hyper::upgrade::on(resp).await?);
        }
        if resp.status().is_success() {
            // 2xx without upgrade: do not wait for a body that may stream forever
            return Err(PodmanError {
                status: st,
                message: "expected 101 upgrade".into(),
            }
            .into());
        }
        let (b, _) = collect(resp.into_body(), ERR_BODY_CAP)
            .await
            .unwrap_or_default();
        let raw = String::from_utf8_lossy(&b).to_string();
        let message = serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_string))
            .unwrap_or(raw);
        Err(PodmanError {
            status: st,
            message,
        }
        .into())
    }

    async fn json(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let (ct, b) = match body {
            Some(v) => (Some("application/json"), serde_json::to_vec(v)?),
            None => (None, vec![]),
        };
        let r = self.send(method, path, ct, b, &[]).await?;
        let (b, _) = within(DEADLINE, collect(r.into_body(), 64 * 1024 * 1024)).await?;
        if b.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&b)?)
    }

    /// Creates a network from a libpod Network body; returns podman's Network JSON.
    pub async fn network_create(&self, spec: &Value) -> Result<Value> {
        self.json(Method::POST, "/networks/create", Some(spec))
            .await
    }

    pub async fn network_remove(&self, name: &str) -> Result<()> {
        self.send(
            Method::DELETE,
            &format!("/networks/{}", idp(name)?),
            None,
            vec![],
            &[],
        )
        .await?;
        Ok(())
    }

    pub async fn network_inspect(&self, name: &str) -> Result<Value> {
        self.json(Method::GET, &format!("/networks/{}/json", idp(name)?), None)
            .await
    }

    pub async fn network_exists(&self, name: &str) -> Result<bool> {
        self.exists(&format!("/networks/{}/exists", idp(name)?))
            .await
    }

    /// Creates a named volume; an existing one is kept (idempotent). Returns true when newly created.
    pub async fn volume_create(
        &self,
        name: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<bool> {
        if self.volume_exists(name).await? {
            return Ok(false);
        }
        let body = serde_json::to_vec(&json!({"Name": name, "Label": labels}))?;
        // 409 = created by a concurrent caller between the exists check and here: same outcome
        let r = self
            .send(Method::POST, "/volumes/create", Some("application/json"), body, &[409])
            .await?;
        Ok(r.status().as_u16() != 409)
    }

    pub async fn volume_remove(&self, name: &str) -> Result<()> {
        self.send(
            Method::DELETE,
            &format!("/volumes/{}", idp(name)?),
            None,
            vec![],
            &[],
        )
        .await?;
        Ok(())
    }

    pub async fn volume_exists(&self, name: &str) -> Result<bool> {
        self.exists(&format!("/volumes/{}/exists", idp(name)?))
            .await
    }

    pub async fn image_exists(&self, image: &str) -> Result<bool> {
        self.exists(&format!("/images/{}/exists", enc(image))).await
    }

    /// Image id (`sha256:..`) from libpod image inspect.
    pub async fn image_id(&self, image: &str) -> Result<String> {
        let v = self
            .json(Method::GET, &format!("/images/{}/json", enc(image)), None)
            .await?;
        v["Id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("image inspect: no Id"))
    }

    async fn exists(&self, path: &str) -> Result<bool> {
        let r = self.send(Method::GET, path, None, vec![], &[404]).await?;
        Ok(r.status().is_success())
    }

    /// libpod `info` (host cpus/memory, store usage).
    pub async fn info(&self) -> Result<Value> {
        self.json(Method::GET, "/info", None).await
    }

    /// Sum of image `Size` from libpod `images/json` (shared layers counted per image: overcounts, the safe side).
    pub async fn images_bytes(&self) -> Result<u64> {
        let v = self.json(Method::GET, "/images/json", None).await?;
        let a = v
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("images/json: not an array"))?;
        Ok(a.iter().fold(0u64, |t, i| {
            t.saturating_add(i["Size"].as_u64().unwrap_or(0))
        }))
    }

    pub async fn list(&self, labels: &[(&str, &str)], all: bool) -> Result<Vec<CtSummary>> {
        let l: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let f = json!({ "label": l }).to_string();
        let v = self
            .json(
                Method::GET,
                &format!("/containers/json?all={all}&filters={}", enc(&f)),
                None,
            )
            .await?;
        let mut out = vec![];
        for c in v.as_array().cloned().unwrap_or_default() {
            let s = |k: &str| c[k].as_str().unwrap_or_default().to_string();
            let labels = c["Labels"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                        .collect()
                })
                .unwrap_or_default();
            out.push(CtSummary {
                id: s("Id"),
                name: c["Names"][0].as_str().unwrap_or_default().to_string(),
                image: s("Image"),
                state: s("State"),
                labels,
            });
        }
        Ok(out)
    }

    pub async fn inspect(&self, id: &str) -> Result<Value> {
        self.json(Method::GET, &format!("/containers/{}/json", idp(id)?), None)
            .await
    }

    pub async fn create(&self, spec: &Value) -> Result<String> {
        let v = self
            .json(Method::POST, "/containers/create", Some(spec))
            .await?;
        v["Id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("create: no Id in response"))
    }

    /// Initializes a created container (creates its network/bridge/mount state) without starting tenant code.
    pub async fn init(&self, id: &str) -> Result<()> {
        // 304 = already initialized
        self.send(
            Method::POST,
            &format!("/containers/{}/init", idp(id)?),
            None,
            vec![],
            &[304],
        )
        .await?;
        Ok(())
    }

    pub async fn start(&self, id: &str) -> Result<()> {
        // 304 = already started
        self.send(
            Method::POST,
            &format!("/containers/{}/start", idp(id)?),
            None,
            vec![],
            &[304],
        )
        .await?;
        Ok(())
    }

    pub async fn stop(&self, id: &str, timeout_secs: u32) -> Result<()> {
        // 304 = already stopped
        let dl = DEADLINE + Duration::from_secs(timeout_secs as u64);
        self.send_t(
            dl,
            Method::POST,
            &format!("/containers/{}/stop?timeout={timeout_secs}", idp(id)?),
            None,
            vec![],
            &[304],
        )
        .await?;
        Ok(())
    }

    pub async fn pause(&self, id: &str) -> Result<()> {
        self.send(
            Method::POST,
            &format!("/containers/{}/pause", idp(id)?),
            None,
            vec![],
            &[],
        )
        .await?;
        Ok(())
    }

    pub async fn unpause(&self, id: &str) -> Result<()> {
        self.send(
            Method::POST,
            &format!("/containers/{}/unpause", idp(id)?),
            None,
            vec![],
            &[],
        )
        .await?;
        Ok(())
    }

    pub async fn restart(&self, id: &str) -> Result<()> {
        // podman's default stop timeout (10s) is part of a restart
        let dl = DEADLINE + Duration::from_secs(30);
        self.send_t(
            dl,
            Method::POST,
            &format!("/containers/{}/restart", idp(id)?),
            None,
            vec![],
            &[],
        )
        .await?;
        Ok(())
    }

    pub async fn remove(&self, id: &str, force: bool) -> Result<()> {
        self.send(
            Method::DELETE,
            &format!("/containers/{}?force={force}&v=true", idp(id)?),
            None,
            vec![],
            &[],
        )
        .await?;
        Ok(())
    }

    pub async fn update(&self, id: &str, resources: &Value) -> Result<()> {
        let r = self
            .send(
                Method::POST,
                &format!("/containers/{}/update", idp(id)?),
                Some("application/json"),
                serde_json::to_vec(resources)?,
                &[],
            )
            .await?;
        within(DEADLINE, collect(r.into_body(), ERR_BODY_CAP)).await?; // body is not JSON on success
        Ok(())
    }

    pub async fn pull(&self, image: &str) -> Result<()> {
        within(PULL_DEADLINE, async {
            let r = self
                .send_t(
                    PULL_DEADLINE,
                    Method::POST,
                    &format!("/images/pull?reference={}&quiet=true", enc(image)),
                    None,
                    vec![],
                    &[],
                )
                .await?;
            // Errors during the pull arrive inside the 200 stream as {"error": "..."}.
            // Scan line by line, retaining only the current partial line (bounded).
            let mut body = r.into_body();
            let mut line: Vec<u8> = Vec::new();
            while let Some(f) = body.frame().await {
                if let Ok(d) = f?.into_data() {
                    for &b in d.iter() {
                        if b == b'\n' {
                            pull_line_err(&line)
                                .map_or(Ok(()), |e| Err(anyhow!("pull {image}: {e}")))?;
                            line.clear();
                        } else if line.len() < 64 * 1024 {
                            line.push(b);
                        }
                    }
                }
            }
            pull_line_err(&line).map_or(Ok(()), |e| Err(anyhow!("pull {image}: {e}")))
        })
        .await
    }

    /// Last `tail` lines of stdout+stderr, frame headers removed, lossy UTF-8.
    pub async fn logs(&self, id: &str, tail: u32) -> Result<String> {
        let r = self
            .send(
                Method::GET,
                &format!(
                    "/containers/{}/logs?stdout=true&stderr=true&tail={tail}",
                    idp(id)?
                ),
                None,
                vec![],
                &[],
            )
            .await?;
        let mut body = r.into_body();
        let cap = self.logs_cap;
        let (mut dm, mut out, mut trunc) = (Demux::default(), Vec::new(), false);
        within(DEADLINE, async {
            while let Some(f) = body.frame().await {
                if let Ok(d) = f?.into_data() {
                    dm.feed(&d, |_, p| {
                        out.extend_from_slice(p);
                        if out.len() > cap.saturating_mul(2).max(cap + 4096) {
                            out.drain(..out.len() - cap);
                            trunc = true;
                        }
                    });
                }
            }
            Ok(())
        })
        .await?;
        if out.len() > cap {
            out.drain(..out.len() - cap);
            trunc = true;
        }
        let s = String::from_utf8_lossy(&out).into_owned();
        Ok(if trunc {
            format!("{TRUNC_PREFIX}{s}")
        } else {
            s
        })
    }

    pub async fn stats(&self, id: &str) -> Result<Value> {
        self.json(
            Method::GET,
            &format!("/containers/{}/stats?stream=false", idp(id)?),
            None,
        )
        .await
    }

    /// Writable-layer size (SizeRw) of one container (per-container so one failure skips only that one).
    pub async fn size_rw(&self, id: &str) -> Result<u64> {
        let v = self
            .json(
                Method::GET,
                &format!("/containers/{}/json?size=true", idp(id)?),
                None,
            )
            .await?;
        Ok(v["SizeRw"].as_u64().unwrap_or(0))
    }

    /// Writable-layer size (SizeRw) per container id.
    pub async fn sizes(&self) -> Result<HashMap<String, u64>> {
        let v = self
            .json(Method::GET, "/containers/json?all=true&size=true", None)
            .await?;
        Ok(v.as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|c| {
                Some((
                    c["Id"].as_str()?.to_string(),
                    c["SizeRw"].as_u64().unwrap_or(0),
                ))
            })
            .collect())
    }
}

/// Encodes a container/exec id for a URL path segment; rejects empty, `.` and `..`.
pub(crate) fn idp(s: &str) -> Result<String> {
    if s.is_empty() || s == "." || s == ".." {
        return Err(anyhow!("invalid container id {s:?}"));
    }
    Ok(enc(s))
}

fn pull_line_err(line: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(line).ok()?;
    v["error"]
        .as_str()
        .filter(|e| !e.is_empty())
        .map(str::to_string)
}

/// Reads a body, keeping at most `cap` bytes; returns (data, exceeded). Keeps draining
/// without storing beyond the cap so the peer is not blocked.
pub(crate) async fn collect(mut body: Incoming, cap: usize) -> Result<(Vec<u8>, bool)> {
    let (mut out, mut over) = (Vec::new(), false);
    while let Some(f) = body.frame().await {
        if let Ok(d) = f?.into_data() {
            let room = cap.saturating_sub(out.len());
            if d.len() > room {
                over = true;
            }
            out.extend_from_slice(&d[..d.len().min(room)]);
        }
    }
    Ok((out, over))
}
