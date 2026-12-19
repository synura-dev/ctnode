use super::*;
use crate::pkgcache::{rewrite, routes::route, Class, Registry, Route, RouteErr};

pub(super) fn kind(r: &Route) -> &'static str {
    match r.class {
        Class::Meta { .. } => "meta",
        Class::Blob => "blob",
    }
}

pub(super) fn accept_for(r: &Route) -> Option<String> {
    match r.variant {
        "abbrev" => Some(NPM_ABBREV.into()),
        "json" => Some(PYPI_JSON.into()),
        _ => None,
    }
}

pub(super) fn no_store(h: &[(String, String)]) -> bool {
    h.iter().any(|(k, v)| {
        k == "cache-control" && {
            let v = v.to_ascii_lowercase();
            v.contains("no-store") || v.contains("private")
        }
    })
}

pub(super) fn header(h: &[(String, String)], name: &str) -> Option<String> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

pub(super) fn sub(path: &str, accept: Option<&str>) -> Result<Route, Fail> {
    route("GET", path, accept).map_err(|_| Fail::Upstream)
}

/// Tên project PyPI chuẩn hoá suy từ tên file wheel/sdist.
pub(super) fn pypi_project(f: &str) -> Option<String> {
    let raw = if f.ends_with(".whl") {
        f.split('-').next()?
    } else {
        let s = [".tar.gz", ".zip", ".tar.bz2"]
            .iter()
            .find_map(|e| f.strip_suffix(e))?;
        s.rsplit_once('-')?.0
    };
    let (mut o, mut sep) = (String::new(), false);
    for c in raw.chars() {
        if "-_.".contains(c) {
            sep = true;
        } else {
            if sep && !o.is_empty() {
                o.push('-');
            }
            sep = false;
            o.push(c.to_ascii_lowercase());
        }
    }
    (!o.is_empty()).then_some(o)
}

pub(super) fn npm_integrity(body: &[u8], pkg: &str, file: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let base = pkg.rsplit('/').next()?;
    let ver = file
        .strip_prefix(&format!("{base}-"))?
        .strip_suffix(".tgz")?;
    v.get("versions")?
        .get(ver)?
        .get("dist")?
        .get("integrity")?
        .as_str()
        .map(String::from)
}

pub(super) fn needs_rewrite(r: &Route) -> bool {
    matches!(r.class, Class::Meta { .. })
        && match r.reg {
            Registry::Npm | Registry::Pypi => true,
            Registry::Crates => r.upstream.path() == "/config.json",
            _ => false,
        }
}

pub(super) fn rewrite_body(r: &Route, body: &[u8], host: &str, port: u16) -> Option<Vec<u8>> {
    match r.reg {
        Registry::Npm => rewrite::npm_packument(body, host, port),
        Registry::Pypi if r.variant == "json" => rewrite::pypi_json(body, host, port).map(|x| x.0),
        Registry::Pypi => Some(
            rewrite::pypi_html(&String::from_utf8_lossy(body), host, port)
                .0
                .into_bytes(),
        ),
        _ => rewrite::crates_config(body, host, port),
    }
}

pub(super) fn content_type(r: &Route) -> &'static str {
    match (r.reg, r.variant) {
        (Registry::Npm, "abbrev") => NPM_ABBREV,
        (Registry::Npm, "full") => "application/json",
        (Registry::Pypi, "json") => PYPI_JSON,
        (Registry::Pypi, "html") => "text/html; charset=utf-8",
        _ => {
            let p = r.upstream.path();
            if p.ends_with(".json") {
                "application/json"
            } else if p.ends_with(".txt") || p.ends_with(".tab") || p.ends_with("SHA256SUMS") {
                "text/plain"
            } else {
                "application/octet-stream"
            }
        }
    }
}

pub(super) fn bytes_resp(ct: &str, body: Vec<u8>, head: bool) -> Resp {
    let n = body.len();
    let b = if head {
        Bytes::new()
    } else {
        Bytes::from(body)
    };
    Response::builder()
        .header("content-type", ct)
        .header("content-length", n)
        .body(Full::new(b).map_err(|e| match e {}).boxed_unsync())
        .unwrap_or_else(|_| status_only(502))
}

impl Shared {
    pub(super) fn ram_resp(
        &self,
        ct: &'static str,
        body: Vec<u8>,
        head: bool,
        ram: RamPermit,
    ) -> Resp {
        if head {
            return bytes_resp(ct, body, true);
        }
        let n = body.len();
        let (out, rb) = chan();
        let (m, idle) = (self.m.clone(), self.cfg.client_idle);
        let deadline = self.cfg.ram_send_base
            + Duration::from_secs(n as u64 / self.cfg.ram_send_min_bps.max(1));
        tokio::spawn(async move {
            let _ram = ram;
            let body = Bytes::from(body);
            let send = async {
                let mut off = 0;
                while off < n {
                    let end = (off + 64 * 1024).min(n);
                    if !out.send(body.slice(off..end), idle).await {
                        return false;
                    }
                    off = end;
                }
                true
            };
            if matches!(tokio::time::timeout(deadline, send).await, Ok(true)) {
                Metrics::add(&m.bytes_served, n as u64);
                out.finish();
            }
        });
        Response::builder()
            .header("content-type", ct)
            .header("content-length", n)
            .body(rb)
            .unwrap_or_else(|_| status_only(502))
    }

    /// `None` = nguồn hash trả 404/410: blob vẫn phục vụ, verified=false. Lỗi khác (5xx, 429, 403, set-cookie, mạng) => Err.
    pub(super) async fn file_resp(
        self: &Arc<Self>,
        r: &Route,
        file: File,
        meta: Meta,
        head: bool,
        host: Option<String>,
    ) -> Resp {
        let ct = content_type(r);
        if needs_rewrite(r) {
            let (rt, port, host) = (r.clone(), self.port, host.unwrap_or_default());
            return match self
                .heavy_file_p(file, meta.size, 2, move |b| {
                    rewrite_body(&rt, &b, &host, port)
                })
                .await
            {
                Ok((Some(body), ram)) => self.ram_resp(ct, body, head, ram),
                Err(Fail::Busy) => status_only(503),
                _ => status_only(502),
            };
        }
        let mut b = Response::builder()
            .header("content-type", ct)
            .header("content-length", meta.size);
        if let Some(e) = &meta.etag {
            b = b.header("etag", e.as_str());
        }
        if head {
            return b.body(empty_body()).unwrap_or_else(|_| status_only(502));
        }
        let (out, body) = chan();
        let (m, mut f, idle) = (
            self.m.clone(),
            tokio::fs::File::from_std(file),
            self.cfg.client_idle,
        );
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match f.read(&mut buf).await {
                    Ok(0) => {
                        out.finish();
                        break;
                    }
                    Ok(n) => {
                        Metrics::add(&m.bytes_served, n as u64);
                        if !out.send(Bytes::copy_from_slice(&buf[..n]), idle).await {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        b.body(body).unwrap_or_else(|_| status_only(502))
    }

    /// Mọi requester của một blob đang tải (leader lẫn follower) tail file tmp tới offset đã công bố.
    /// Client chậm chỉ làm chậm chính nó: không giữ permit upstream, không giữ luồng blocking khi chờ.
    pub(super) fn tail_resp(self: &Arc<Self>, r: &Route, t: Tail) -> Resp {
        let Tail {
            head,
            file,
            mut prog,
        } = t;
        let (out, body) = chan();
        let (m, idle) = (self.m.clone(), self.cfg.client_idle);
        tokio::spawn(async move {
            let mut off = 0u64;
            loop {
                let (end, released) = {
                    let p = prog.borrow();
                    (p.end, p.released)
                };
                if end == End::Failed {
                    return; // không finish => body Err => reset
                }
                if off < released {
                    let n = (released - off).min(64 * 1024) as usize;
                    let f = file.clone();
                    let got = tokio::task::spawn_blocking(move || {
                        let mut b = vec![0u8; n];
                        f.read_at(&mut b, off).map(|k| {
                            b.truncate(k);
                            b
                        })
                    })
                    .await;
                    let Ok(Ok(b)) = got else { return };
                    if b.is_empty() {
                        return;
                    }
                    let k = b.len() as u64;
                    if !out.send(Bytes::from(b), idle).await {
                        return;
                    }
                    Metrics::add(&m.bytes_served, k);
                    off += k;
                    continue;
                }
                if end == End::Ok {
                    out.finish();
                    return;
                }
                if prog.changed().await.is_err() {
                    return;
                }
            }
        });
        let mut b = Response::builder().header("content-type", content_type(r));
        if let Some(n) = &head.len {
            b = b.header("content-length", n.as_str());
        }
        if let Some(e) = &head.etag {
            b = b.header("etag", e.as_str());
        }
        b.body(body).unwrap_or_else(|_| status_only(502))
    }

    pub(super) fn pass_resp(
        self: &Arc<Self>,
        resp: UpstreamResp,
        permit: UpPermit,
        head: bool,
        expect: Expect,
    ) -> Resp {
        let UpstreamResp {
            status,
            headers,
            mut body,
            ..
        } = resp;
        let mut b = Response::builder().status(status);
        for (k, v) in &headers {
            b = b.header(k.as_str(), v.as_str());
        }
        if head {
            return b.body(empty_body()).unwrap_or_else(|_| status_only(502));
        }
        let (out, rb) = chan();
        let (m, idle) = (self.m.clone(), self.cfg.client_idle);
        tokio::spawn(async move {
            let _p = permit; // nhả khi xong hoặc client im quá `idle` (body upstream cũng bị drop)
            let mut hasher = hasher_for(&expect);
            let mut held: Option<Bytes> = None;
            while let Ok(c) = body.chunk().await {
                let Some(c) = c else {
                    let ok = match hasher.take() {
                        None => true,
                        Some(hs) => verdict(&expect, &hs.finish()).is_some(),
                    };
                    if !ok {
                        Metrics::inc(&m.verify_fail);
                        return; // không finish => reset
                    }
                    if let Some(l) = held.take() {
                        let n = l.len() as u64;
                        if !out.send(l, idle).await {
                            return;
                        }
                        Metrics::add(&m.bytes_served, n);
                    }
                    out.finish();
                    return;
                };
                Metrics::add(&m.bytes_upstream, c.len() as u64);
                if let Some(hs) = hasher.as_mut() {
                    hs.update(&c);
                }
                // Có hash: giữ lại chunk cuối tới khi verify xong.
                let o = if hasher.is_some() {
                    held.replace(c)
                } else {
                    Some(c)
                };
                if let Some(o) = o {
                    let n = o.len() as u64;
                    if !out.send(o, idle).await {
                        return;
                    }
                    Metrics::add(&m.bytes_served, n);
                }
            }
            // upstream lỗi giữa chừng: không finish => reset
        });
        b.body(rb).unwrap_or_else(|_| status_only(502))
    }
}

pub(super) async fn handle(
    sh: Arc<Shared>,
    admit: Arc<Admit>,
    req: Request<hyper::body::Incoming>,
) -> Resp {
    match &*admit {
        Admit::Forbidden => return status_only(403),
        Admit::Busy => return status_only(503),
        Admit::Ok(_) => {}
    }
    let method = req.method().as_str().to_string();
    let target = req.uri().to_string();
    let hdr = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let (accept, auth, host) = (hdr("accept"), hdr("authorization"), hdr("host"));
    let r = match route(&method, &target, accept.as_deref()) {
        Ok(r) if sh.cfg.pkg.routes.iter().any(|x| x == r.reg.as_str()) => r,
        Ok(_) | Err(RouteErr::NotFound) => {
            sh.log("-", "-", "deny:route");
            return status_only(404);
        }
        Err(RouteErr::Method) => {
            sh.log("-", "-", "deny:method");
            return status_only(405);
        }
        Err(RouteErr::Redirect(loc)) => {
            return Response::builder()
                .status(301)
                .header("location", loc)
                .header("content-length", "0")
                .body(
                    Full::new(Bytes::new())
                        .map_err(|e| match e {})
                        .boxed_unsync(),
                )
                .unwrap_or_else(|_| status_only(502));
        }
    };
    let (reg, k, head) = (r.reg.as_str(), kind(&r), method == "HEAD");
    let src = match &*admit {
        Admit::Ok(g) => g.1.clone(),
        _ => String::new(),
    };
    let res = SRC.scope(src, sh.ensure(&r, auth.as_deref(), !head)).await;
    match res {
        Err(f) => {
            sh.log(reg, k, &format!("err:{f:?}").to_ascii_lowercase());
            status_only(fail_status(f))
        }
        Ok(Served::Pass(resp, permit, ex)) => {
            sh.log(reg, k, "pass");
            sh.pass_resp(resp, permit, head, ex)
        }
        Ok(Served::Ram(b, ram)) => {
            sh.log(reg, k, "pass");
            Metrics::inc(&sh.m.passthrough);
            let (rt, port, host) = (r.clone(), sh.port, host.unwrap_or_default());
            match tokio::task::spawn_blocking(move || rewrite_body(&rt, &b, &host, port)).await {
                Ok(Some(body)) => sh.ram_resp(content_type(&r), body, head, ram),
                _ => status_only(502),
            }
        }
        Ok(Served::Tail(t)) => {
            sh.log(reg, k, "miss");
            sh.tail_resp(&r, t)
        }
        Ok(Served::File(file, meta, v)) => {
            sh.log(reg, k, v);
            sh.file_resp(&r, file, meta, head, host).await
        }
    }
}
