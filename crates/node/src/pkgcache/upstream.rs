//! Client HTTPS upstream có rào (T4).
//! Thứ tự: allowlist host (trước resolve) -> resolve một lần -> bỏ nếu BẤT KỲ IP bị chặn ->
//! connect đúng IP đã kiểm (không resolve lại) -> TLS (SNI = host) -> gửi request -> header.
//! Redirect <= 3, chỉ https, chỉ host trong allowlist, mỗi hop kiểm lại IP.
//! Không bao giờ gửi Cookie; Authorization chỉ khi `pass_auth` và chỉ tới host gốc.
//! Không log URL/header.
use crate::egress::ipfilter::is_blocked;
use crate::egress::proxy::{Connector, Resolver};
use http_body_util::{BodyExt, Empty};
use hyper::{
    body::{Bytes, Incoming},
    client::conn::http1,
    Request as HReq,
};
use hyper_util::rt::TokioIo;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinHandle,
};
use url::Url;

pub const MAX_REDIRECTS: usize = 3;
/// Header upstream được chuyển tiếp (còn lại, vd Set-Cookie, bị loại).
const KEEP: &[&str] = &[
    "content-type",
    "content-length",
    "etag",
    "last-modified",
    "cache-control",
    "expires",
    "content-encoding",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamErr {
    NotAllowed,
    BlockedIp,
    BadRedirect,
    TooManyRedirects,
    TooLarge,
    Timeout,
    Resolve,
    Io,
}

pub struct UpstreamCfg {
    pub host_public: Arc<RwLock<Vec<IpAddr>>>,
    pub resolver: Arc<dyn Resolver>,
    pub connector: Arc<dyn Connector>,
    pub per_addr_timeout: Duration,
    /// Tổng resolve + connect + TLS.
    pub connect_timeout: Duration,
    pub header_timeout: Duration,
    /// Chờ giữa hai chunk body.
    pub idle_timeout: Duration,
    /// Trần tổng cho một lần tải (header + body), spec §5.4.
    pub total_timeout: Duration,
    /// shortcut: false chỉ để test (server HTTP thường); production luôn true.
    tls: bool,
}

impl UpstreamCfg {
    pub fn new(resolver: Arc<dyn Resolver>, connector: Arc<dyn Connector>) -> Self {
        Self {
            host_public: Arc::new(RwLock::new(Vec::new())),
            resolver,
            connector,
            per_addr_timeout: Duration::from_secs(3),
            connect_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            total_timeout: Duration::from_secs(15 * 60),
            tls: true,
        }
    }
}

#[cfg(test)]
impl UpstreamCfg {
    /// Test: server HTTP thường (không TLS) cho fake upstream.
    pub(crate) fn plain(mut self) -> Self {
        self.tls = false;
        self
    }
}

#[derive(Debug, Clone)]
pub struct UpstreamReq {
    pub url: Url,
    pub if_none_match: Option<String>,
    pub if_modified_since: Option<String>,
    /// Giá trị header Authorization; None = không gửi.
    pub pass_auth: Option<String>,
    /// Header Accept chuyển tiếp (npm abbreviated, PyPI simple JSON).
    pub accept: Option<String>,
    /// Host (chữ thường) được phép cho route này, cổng 443.
    pub allow_hosts: Vec<String>,
    /// Trần Content-Length và trần khi stream.
    pub max_len: u64,
}

pub struct UpstreamResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Upstream có gửi Set-Cookie (không chuyển tiếp; cache không lưu).
    pub set_cookie: bool,
    pub body: Body,
}

pub struct Body {
    inner: Incoming,
    remaining: u64,
    idle: Duration,
    deadline: tokio::time::Instant,
    conn: JoinHandle<()>,
}

impl Body {
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, UpstreamErr> {
        loop {
            let left = self
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            let fr = tokio::time::timeout(self.idle.min(left), self.inner.frame())
                .await
                .map_err(|_| UpstreamErr::Timeout)?;
            match fr {
                None => return Ok(None),
                Some(Err(_)) => return Err(UpstreamErr::Io),
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        if d.len() as u64 > self.remaining {
                            return Err(UpstreamErr::TooLarge);
                        }
                        self.remaining -= d.len() as u64;
                        return Ok(Some(d));
                    }
                }
            }
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        self.conn.abort();
    }
}

/// (host, port) nếu https, cổng 443 và host nằm trong allowlist của route.
fn host_ok(allow: &[String], u: &Url) -> Option<(String, u16)> {
    if u.scheme() != "https" || u.port_or_known_default() != Some(443) {
        return None;
    }
    let h = u.host_str()?.to_ascii_lowercase();
    allow.contains(&h).then_some((h, 443))
}

async fn connect_checked(
    cfg: &UpstreamCfg,
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, UpstreamErr> {
    let mut ips = cfg
        .resolver
        .resolve(host, port)
        .await
        .map_err(|_| UpstreamErr::Resolve)?;
    if ips.is_empty() {
        return Err(UpstreamErr::Resolve);
    }
    let hp = cfg
        .host_public
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    if ips.iter().any(|ip| is_blocked(*ip, &hp)) {
        return Err(UpstreamErr::BlockedIp);
    }
    ips.sort_by_key(|ip| ip.is_ipv6()); // IPv4 trước
    for ip in ips {
        let addr = SocketAddr::new(ip, port);
        if let Ok(Ok(s)) =
            tokio::time::timeout(cfg.per_addr_timeout, cfg.connector.connect(addr)).await
        {
            return Ok(s);
        }
    }
    Err(UpstreamErr::Io)
}

async fn handshake<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: T,
) -> Result<(http1::SendRequest<Empty<Bytes>>, JoinHandle<()>), UpstreamErr> {
    let (sr, conn) = http1::handshake(TokioIo::new(io))
        .await
        .map_err(|_| UpstreamErr::Io)?;
    Ok((
        sr,
        tokio::spawn(async move {
            let _ = conn.await;
        }),
    ))
}

fn tls_connector() -> &'static tokio_rustls::TlsConnector {
    static C: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    C.get_or_init(build_tls)
}

fn build_tls() -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let c = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(c))
}

async fn open(
    cfg: &UpstreamCfg,
    host: &str,
    port: u16,
) -> Result<(http1::SendRequest<Empty<Bytes>>, JoinHandle<()>), UpstreamErr> {
    let fut = async {
        let tcp = connect_checked(cfg, host, port).await?;
        if cfg.tls {
            let name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|_| UpstreamErr::Io)?;
            let tls = tls_connector()
                .connect(name, tcp)
                .await
                .map_err(|_| UpstreamErr::Io)?;
            handshake(tls).await
        } else {
            handshake(tcp).await
        }
    };
    tokio::time::timeout(cfg.connect_timeout, fut)
        .await
        .map_err(|_| UpstreamErr::Timeout)?
}

pub async fn fetch(cfg: &UpstreamCfg, req: &UpstreamReq) -> Result<UpstreamResp, UpstreamErr> {
    let deadline = tokio::time::Instant::now() + cfg.total_timeout;
    let mut url = req.url.clone();
    let origin = host_ok(&req.allow_hosts, &url).ok_or(UpstreamErr::NotAllowed)?;
    let mut hops = 0;
    loop {
        let (host, port) = host_ok(&req.allow_hosts, &url).ok_or(if hops == 0 {
            UpstreamErr::NotAllowed
        } else {
            UpstreamErr::BadRedirect
        })?;
        let (mut sr, conn) = open(cfg, &host, port).await?;
        let pq = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };
        let mut b = HReq::builder()
            .method("GET")
            .uri(pq)
            .header("host", host.as_str())
            .header("user-agent", "ctnode-pkgcache")
            .header("accept-encoding", "identity")
            .header("connection", "close");
        if let Some(v) = &req.if_none_match {
            b = b.header("if-none-match", v.as_str());
        }
        if let Some(v) = &req.if_modified_since {
            b = b.header("if-modified-since", v.as_str());
        }
        if let Some(v) = &req.accept {
            b = b.header("accept", v.as_str());
        }
        if let (Some(a), true) = (
            &req.pass_auth,
            (host.as_str(), port) == (origin.0.as_str(), origin.1),
        ) {
            b = b.header("authorization", a.as_str());
        }
        let hreq = b.body(Empty::<Bytes>::new()).map_err(|_| UpstreamErr::Io)?;
        let hdr_t = cfg
            .header_timeout
            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        let resp = match tokio::time::timeout(hdr_t, sr.send_request(hreq)).await {
            Err(_) => {
                conn.abort();
                return Err(UpstreamErr::Timeout);
            }
            Ok(Err(_)) => {
                conn.abort();
                return Err(UpstreamErr::Io);
            }
            Ok(Ok(r)) => r,
        };
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            conn.abort();
            hops += 1;
            if hops > MAX_REDIRECTS {
                return Err(UpstreamErr::TooManyRedirects);
            }
            let next = url
                .join(&loc.ok_or(UpstreamErr::BadRedirect)?)
                .map_err(|_| UpstreamErr::BadRedirect)?;
            if host_ok(&req.allow_hosts, &next).is_none() {
                return Err(UpstreamErr::BadRedirect);
            }
            url = next;
            continue;
        }
        if let Some(cl) = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
        {
            if cl > req.max_len {
                conn.abort();
                return Err(UpstreamErr::TooLarge);
            }
        }
        let headers = resp
            .headers()
            .iter()
            .filter(|(k, _)| KEEP.contains(&k.as_str()))
            .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
            .collect();
        // Cloudflare bot-management cookies (registry.npmjs.org sends `__cf_bm` on random responses) are
        // infrastructure noise, not personalisation: ignore them, any other Set-Cookie still blocks caching.
        let set_cookie = resp.headers().get_all("set-cookie").iter().any(|v| {
            let v = v.as_bytes();
            !(v.starts_with(b"__cf_bm=") || v.starts_with(b"_cfuvid="))
        });
        return Ok(UpstreamResp {
            status,
            headers,
            set_cookie,
            body: Body {
                inner: resp.into_body(),
                remaining: req.max_len,
                idle: cfg.idle_timeout,
                deadline,
                conn,
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::{collections::HashMap, io, sync::Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    const PUB: &str = "93.184.216.34";

    struct FakeResolver {
        map: HashMap<String, Vec<IpAddr>>,
        calls: Mutex<usize>,
    }
    #[async_trait]
    impl Resolver for FakeResolver {
        async fn resolve(&self, host: &str, _port: u16) -> io::Result<Vec<IpAddr>> {
            *self.calls.lock().unwrap() += 1;
            Ok(self.map.get(host).cloned().unwrap_or_default())
        }
    }
    struct FakeConn {
        to: SocketAddr,
        seen: Mutex<Vec<SocketAddr>>,
    }
    #[async_trait]
    impl Connector for FakeConn {
        async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
            self.seen.lock().unwrap().push(addr);
            TcpStream::connect(self.to).await
        }
    }

    /// Server thô: mỗi kết nối đọc một request, trả lời theo thứ tự `resp` (None = treo). Ghi lại request.
    async fn serve(resp: Vec<Option<String>>) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let lg = log.clone();
        tokio::spawn(async move {
            let mut i = 0;
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let r = resp.get(i).or(resp.last()).cloned().flatten();
                i += 1;
                let lg = lg.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    lg.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).to_lowercase());
                    match r {
                        Some(t) => {
                            // hậu tố "#hang": gửi phần đầu rồi treo kết nối (slow-drip)
                            let (t, hang) = match t.strip_suffix("#hang") {
                                Some(p) => (p.to_string(), true),
                                None => (t, false),
                            };
                            let _ = s.write_all(t.as_bytes()).await;
                            if hang {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                            }
                            let _ = s.shutdown().await;
                        }
                        None => tokio::time::sleep(Duration::from_secs(5)).await,
                    }
                });
            }
        });
        (addr, log)
    }

    fn cfg_for(
        srv: SocketAddr,
        hosts: &[(&str, &str)],
    ) -> (UpstreamCfg, Arc<FakeResolver>, Arc<FakeConn>) {
        let map = hosts
            .iter()
            .map(|(h, ip)| (h.to_string(), vec![ip.parse().unwrap()]))
            .collect();
        let r = Arc::new(FakeResolver {
            map,
            calls: Mutex::new(0),
        });
        let c = Arc::new(FakeConn {
            to: srv,
            seen: Mutex::new(vec![]),
        });
        let mut cfg = UpstreamCfg::new(r.clone(), c.clone());
        cfg.tls = false;
        (cfg, r, c)
    }

    fn rq(u: &str) -> UpstreamReq {
        UpstreamReq {
            url: Url::parse(u).unwrap(),
            if_none_match: None,
            if_modified_since: None,
            pass_auth: None,
            accept: None,
            allow_hosts: vec!["registry.npmjs.org".into(), "files.pythonhosted.org".into()],
            max_len: 1024,
        }
    }

    #[tokio::test]
    async fn cloudflare_cookies_do_not_count_as_set_cookie() {
        for (hdr, want) in [
            ("set-cookie: __cf_bm=abc; HttpOnly; Secure\r\n", false),
            (
                "set-cookie: _cfuvid=z; Path=/\r\nset-cookie: __cf_bm=abc\r\n",
                false,
            ),
            ("set-cookie: __cf_bm=abc\r\nset-cookie: sid=1\r\n", true),
        ] {
            let (a, _) = serve(vec![Some(format!(
                "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n{hdr}\r\n"
            ))])
            .await;
            let (cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
            let r = fetch(&cfg, &rq("https://registry.npmjs.org/x"))
                .await
                .ok()
                .unwrap();
            assert_eq!(r.set_cookie, want, "{hdr}");
        }
    }

    #[tokio::test]
    async fn accept_forwarded_and_set_cookie_flagged() {
        let (a, log) = serve(vec![ok("x")]).await;
        let (cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        let mut q = rq("https://registry.npmjs.org/x");
        q.accept = Some("application/vnd.npm.install-v1+json".into());
        let r = fetch(&cfg, &q).await.ok().unwrap();
        assert!(r.set_cookie);
        assert!(!r.headers.iter().any(|(k, _)| k == "set-cookie"));
        assert!(log.lock().unwrap()[0].contains("accept: application/vnd.npm.install-v1+json"));
        let (a, log) = serve(vec![Some(
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".into(),
        )])
        .await;
        let (cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        let r = fetch(&cfg, &rq("https://registry.npmjs.org/x"))
            .await
            .ok()
            .unwrap();
        assert!(!r.set_cookie);
        assert!(!log.lock().unwrap()[0].contains("accept:"));
    }

    #[tokio::test]
    async fn redirect_port_and_per_route_allowlist() {
        let hosts = [("registry.npmjs.org", PUB), ("files.pythonhosted.org", PUB)];
        let (a, _) = serve(vec![redir("https://registry.npmjs.org:6379/x")]).await;
        let (cfg, _, c) = cfg_for(a, &hosts);
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::BadRedirect
        );
        assert_eq!(c.seen.lock().unwrap().len(), 1);
        // route chỉ cho npm: redirect sang pythonhosted bị chặn
        let (a, _) = serve(vec![redir("https://files.pythonhosted.org/a")]).await;
        let (cfg, _, _) = cfg_for(a, &hosts);
        let mut q = rq("https://registry.npmjs.org/x");
        q.allow_hosts = vec!["registry.npmjs.org".into()];
        assert_eq!(fetch(&cfg, &q).await.err(), Some(UpstreamErr::BadRedirect));
        // URL gốc cổng lạ
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org:8443/x").await,
            UpstreamErr::NotAllowed
        );
    }

    #[tokio::test]
    async fn total_timeout_caps_slow_drip() {
        let (a, _) = serve(vec![Some(
            "HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nab#hang".into(),
        )])
        .await;
        let (mut cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        cfg.total_timeout = Duration::from_millis(300);
        let mut r = fetch(&cfg, &rq("https://registry.npmjs.org/x"))
            .await
            .ok()
            .unwrap();
        let mut e = None;
        for _ in 0..5 {
            match r.body.chunk().await {
                Err(x) => {
                    e = Some(x);
                    break;
                }
                Ok(None) => break,
                Ok(Some(_)) => {}
            }
        }
        assert_eq!(e, Some(UpstreamErr::Timeout));
    }
    fn ok(body: &str) -> Option<String> {
        Some(format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nset-cookie: a=b\r\netag: \"x\"\r\n\r\n{body}",
            body.len()
        ))
    }
    fn redir(to: &str) -> Option<String> {
        Some(format!(
            "HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\n\r\n"
        ))
    }
    async fn err(cfg: &UpstreamCfg, u: &str) -> UpstreamErr {
        match fetch(cfg, &rq(u)).await {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        }
    }

    #[tokio::test]
    async fn host_not_allowed_before_resolve() {
        let (a, _) = serve(vec![ok("x")]).await;
        let (cfg, r, _) = cfg_for(a, &[("evil.example", PUB)]);
        assert_eq!(
            err(&cfg, "https://evil.example/x").await,
            UpstreamErr::NotAllowed
        );
        assert_eq!(*r.calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn blocked_ip_rejected() {
        let (a, _) = serve(vec![ok("x")]).await;
        for ip in ["10.0.0.5", "127.0.0.1", "169.254.169.254"] {
            let (cfg, _, c) = cfg_for(a, &[("registry.npmjs.org", ip)]);
            assert_eq!(
                err(&cfg, "https://registry.npmjs.org/x").await,
                UpstreamErr::BlockedIp
            );
            assert!(c.seen.lock().unwrap().is_empty());
        }
        // host_public cũng bị chặn
        let (cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        cfg.host_public.write().unwrap().push(PUB.parse().unwrap());
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::BlockedIp
        );
    }

    #[tokio::test]
    async fn ok_connects_to_checked_ip_and_filters_headers() {
        let (a, log) = serve(vec![ok("hello")]).await;
        let (cfg, _, c) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        let mut r = fetch(&cfg, &rq("https://registry.npmjs.org/p?x=1"))
            .await
            .ok()
            .unwrap();
        assert_eq!(r.status, 200);
        assert!(r.headers.iter().any(|(k, v)| k == "etag" && v == "\"x\""));
        assert!(!r.headers.iter().any(|(k, _)| k == "set-cookie"));
        let mut body = Vec::new();
        while let Some(b) = r.body.chunk().await.unwrap() {
            body.extend_from_slice(&b);
        }
        assert_eq!(body, b"hello");
        assert_eq!(
            c.seen.lock().unwrap()[0],
            SocketAddr::new(PUB.parse().unwrap(), 443)
        );
        let req = log.lock().unwrap()[0].clone();
        assert!(req.starts_with("get /p?x=1 "));
        assert!(req.contains("host: registry.npmjs.org"));
    }

    #[tokio::test]
    async fn no_auth_no_cookie_unless_pass_auth() {
        let (a, log) = serve(vec![ok("x")]).await;
        let (cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        let _ = fetch(&cfg, &rq("https://registry.npmjs.org/x"))
            .await
            .ok()
            .unwrap();
        let mut q = rq("https://registry.npmjs.org/x");
        q.pass_auth = Some("Bearer t0k".into());
        q.if_none_match = Some("\"x\"".into());
        let _ = fetch(&cfg, &q).await.ok().unwrap();
        let l = log.lock().unwrap();
        assert!(!l[0].contains("authorization") && !l[0].contains("cookie"));
        assert!(l[1].contains("authorization: bearer t0k") && !l[1].contains("cookie"));
        assert!(l[1].contains("if-none-match"));
    }

    #[tokio::test]
    async fn redirect_rules() {
        let hosts = [
            ("registry.npmjs.org", PUB),
            ("files.pythonhosted.org", PUB),
            ("evil.example", PUB),
        ];
        // tới host ngoài allowlist
        let (a, _) = serve(vec![redir("https://evil.example/x")]).await;
        let (cfg, _, _) = cfg_for(a, &hosts);
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::BadRedirect
        );
        // http
        let (a, _) = serve(vec![redir("http://registry.npmjs.org/x")]).await;
        let (cfg, _, _) = cfg_for(a, &hosts);
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::BadRedirect
        );
        // > 3
        let (a, _) = serve(vec![redir("/y")]).await;
        let (cfg, _, _) = cfg_for(a, &hosts);
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::TooManyRedirects
        );
        // hợp lệ: 3 hop rồi 200; Authorization không sang host khác
        let (a, log) = serve(vec![
            redir("https://files.pythonhosted.org/a"),
            redir("/b"),
            redir("/c"),
            ok("done"),
        ])
        .await;
        let (cfg, _, _) = cfg_for(a, &hosts);
        let mut q = rq("https://registry.npmjs.org/x");
        q.pass_auth = Some("Bearer t".into());
        assert_eq!(fetch(&cfg, &q).await.ok().unwrap().status, 200);
        let l = log.lock().unwrap();
        assert!(l[0].contains("authorization") && !l[1].contains("authorization"));
    }

    #[tokio::test]
    async fn redirect_hop_rechecks_ip() {
        let (a, _) = serve(vec![redir("https://files.pythonhosted.org/a")]).await;
        let (cfg, _, c) = cfg_for(
            a,
            &[
                ("registry.npmjs.org", PUB),
                ("files.pythonhosted.org", "192.168.1.9"),
            ],
        );
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::BlockedIp
        );
        assert_eq!(c.seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn content_length_over_cap_rejected_before_body() {
        let (a, _) = serve(vec![Some(
            "HTTP/1.1 200 OK\r\ncontent-length: 999999\r\n\r\n".into(),
        )])
        .await;
        let (cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::TooLarge
        );
    }

    #[tokio::test]
    async fn stream_over_cap_rejected() {
        let big = "z".repeat(5000);
        let (a, _) = serve(vec![Some(format!(
            "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n{big}"
        ))])
        .await;
        let (cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        let mut r = fetch(&cfg, &rq("https://registry.npmjs.org/x"))
            .await
            .ok()
            .unwrap();
        let mut res = Ok(());
        loop {
            match r.body.chunk().await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        assert_eq!(res, Err(UpstreamErr::TooLarge));
    }

    #[tokio::test]
    async fn header_timeout() {
        let (a, _) = serve(vec![None]).await;
        let (mut cfg, _, _) = cfg_for(a, &[("registry.npmjs.org", PUB)]);
        cfg.header_timeout = Duration::from_millis(200);
        assert_eq!(
            err(&cfg, "https://registry.npmjs.org/x").await,
            UpstreamErr::Timeout
        );
    }
}
