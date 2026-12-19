use super::*;
use crate::egress::{
    allowlist::Allowlist,
    proxy::{Connector, Resolver, SourcePolicy},
};
use async_trait::async_trait;
use base64::Engine;
use std::{
    net::IpAddr,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use tokio::{io::AsyncWriteExt, net::TcpStream};

const PUB: &str = "93.184.216.34";

struct Res;
#[async_trait]
impl Resolver for Res {
    async fn resolve(&self, _h: &str, _p: u16) -> io::Result<Vec<IpAddr>> {
        Ok(vec![PUB.parse().unwrap()])
    }
}
struct Conn(SocketAddr);
#[async_trait]
impl Connector for Conn {
    async fn connect(&self, _a: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(self.0).await
    }
}
struct Pol(bool);
impl PolicyLookup for Pol {
    fn policy_for(&self, _: IpAddr) -> Option<ctcommon::EgressPolicy> {
        Some(ctcommon::EgressPolicy::ProxyAllowlist)
    }
    fn source_policy(&self, ip: IpAddr) -> Option<SourcePolicy> {
        self.0.then(|| SourcePolicy {
            key: ip.to_string(),
            allow: Arc::new(Allowlist::new(&[])),
        })
    }
}

fn http(status: &str, hdrs: &[&str], body: &[u8]) -> Vec<u8> {
    let h: String = hdrs.iter().map(|h| format!("{h}\r\n")).collect();
    let mut v = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\n{h}\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
fn path_of(req: &str) -> &str {
    req.split(' ').nth(1).unwrap_or("")
}
fn sri(b: &[u8]) -> String {
    let mut h = verify::Hasher::sha512();
    h.update(b);
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(h.finish())
    )
}

type Log = Arc<Mutex<Vec<String>>>;

/// Upstream thô: mỗi kết nối một request; ghi lại request (nguyên văn).
async fn fake(
    h: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    delay_ms: u64,
) -> (SocketAddr, Log) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let log: Log = Arc::new(Mutex::new(vec![]));
    let (lg, h) = (log.clone(), Arc::new(h));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let (lg, h) = (lg.clone(), h.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let t = String::from_utf8_lossy(&buf[..n]).to_string();
                lg.lock().unwrap().push(t.clone());
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let resp = h(&t);
                for c in resp.chunks(65536) {
                    if s.write_all(c).await.is_err() {
                        break;
                    }
                    if resp.len() > (1 << 20) {
                        tokio::time::sleep(Duration::from_millis(1)).await; // upstream lớn: ra từng khúc
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, log)
}

struct H {
    addr: SocketAddr,
    store: Arc<Store>,
    m: Arc<Metrics>,
    up: Log,
    sink: Log,
    clock: Arc<AtomicU64>,
    _d: tempfile::TempDir,
    _h: JoinHandle<()>,
}

async fn start(
    h: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    delay_ms: u64,
    known: bool,
    tune: impl FnOnce(&mut ServerCfg),
) -> H {
    start_free(h, delay_ms, known, tune, None).await
}

async fn start_free(
    h: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    delay_ms: u64,
    known: bool,
    tune: impl FnOnce(&mut ServerCfg),
    free: Option<crate::pkgcache::store::FreeFn>,
) -> H {
    let (ua, up) = fake(h, delay_ms).await;
    let d = tempfile::tempdir().unwrap();
    let pkg = PkgCacheCfg {
        min_free_pct: 0,
        ..Default::default()
    };
    let upc = UpstreamCfg::new(Arc::new(Res), Arc::new(Conn(ua))).plain();
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let sink: Log = Arc::new(Mutex::new(vec![]));
    let mut cfg = ServerCfg::new("127.0.0.1:0".parse().unwrap(), pkg);
    let c2 = clock.clone();
    cfg.now = Arc::new(move || c2.load(Ordering::Relaxed));
    let s2 = sink.clone();
    cfg.log_sink = Some(Arc::new(move |l: &str| {
        s2.lock().unwrap().push(l.to_string())
    }));
    tune(&mut cfg);
    let store = Arc::new(match free {
        Some(f) => Store::open_with(d.path(), cfg.pkg.clone(), f).unwrap(),
        None => Store::open(d.path(), cfg.pkg.clone()).unwrap(),
    });
    let m = Arc::new(Metrics::default());
    let (addr, _h) = serve_bound(
        cfg,
        store.clone(),
        Arc::new(Pol(known)),
        Arc::new(upc),
        m.clone(),
    )
    .await
    .unwrap();
    H {
        addr,
        store,
        m,
        up,
        sink,
        clock,
        _d: d,
        _h,
    }
}

/// Phân tích phản hồi thô: (code, head, body đã giải chunked, trọn vẹn). Trọn vẹn = đủ content-length
/// hoặc thấy chunk 0; cụt (reset giữa chừng) thì false.
fn parse(buf: &[u8], head_only: bool) -> (u16, String, Vec<u8>, bool) {
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("no head");
    let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
    let code = head[9..12].parse().unwrap();
    let raw = &buf[i + 4..];
    if head_only {
        return (code, head, vec![], true);
    }
    if head.contains("transfer-encoding: chunked") {
        let (mut out, mut p) = (vec![], 0usize);
        loop {
            let Some(e) = raw[p..].windows(2).position(|w| w == b"\r\n") else {
                return (code, head, out, false);
            };
            let Ok(n) = usize::from_str_radix(
                std::str::from_utf8(&raw[p..p + e]).unwrap_or("x").trim(),
                16,
            ) else {
                return (code, head, out, false);
            };
            p += e + 2;
            if n == 0 {
                return (code, head, out, true);
            }
            if raw.len() < p + n + 2 {
                out.extend_from_slice(&raw[p..]);
                return (code, head, out, false);
            }
            out.extend_from_slice(&raw[p..p + n]);
            p += n + 2;
        }
    }
    let cl = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .and_then(|v| v.trim().parse::<usize>().ok());
    match cl {
        Some(n) => (code, head, raw[..raw.len().min(n)].to_vec(), raw.len() >= n),
        None => (code, head, raw.to_vec(), true),
    }
}

/// Như `req` nhưng trả thêm cờ trọn vẹn (phân biệt reset/cụt với kết thúc sạch; lỗi đọc = cụt).
async fn req4(
    addr: SocketAddr,
    method: &str,
    target: &str,
    hdrs: &[(&str, &str)],
) -> (u16, String, Vec<u8>, bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut r = format!("{method} {target} HTTP/1.1\r\n");
        if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            r += "Host: 10.0.0.1:3129\r\n";
        }
        for (k, v) in hdrs {
            r += &format!("{k}: {v}\r\n");
        }
        r += "Connection: close\r\n\r\n";
        s.write_all(r.as_bytes()).await.unwrap();
        let mut buf = vec![];
        let read_ok = s.read_to_end(&mut buf).await.is_ok();
        let (c, h, b, full) = parse(&buf, method == "HEAD");
        (c, h, b, full && read_ok)
    })
    .await
    .expect("client timeout")
}

/// Phản hồi phải trọn vẹn (cụt/reset làm test fail); test mong cụt dùng `req4`.
async fn req(
    addr: SocketAddr,
    method: &str,
    target: &str,
    hdrs: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let (c, h, b, full) = req4(addr, method, target, hdrs).await;
    assert!(full, "phản hồi bị cụt/reset: {c}");
    (c, h, b)
}

async fn get(addr: SocketAddr, target: &str) -> (u16, String, Vec<u8>) {
    req(addr, "GET", target, &[]).await
}

fn big(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let mut v = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for c in body.chunks(32768) {
        v.extend(format!("{:x}\r\n", c.len()).as_bytes());
        v.extend(c);
        v.extend(b"\r\n");
    }
    v.extend(b"0\r\n\r\n");
    v
}

const DEB: &str = "/debian/pool/main/a/a/a_1_all.deb";
fn ups(h: &H) -> usize {
    h.up.lock().unwrap().len()
}
/// Chờ sự kiện (không đồng hồ cố định): upstream đã nhận >= n request.
async fn wait_ups(h: &H, n: usize) {
    let t0 = tokio::time::Instant::now();
    while ups(h) < n {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "upstream không nhận đủ request"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
/// Đọc tới hết header: response đã được dựng (permit/ngân sách RAM đã nằm trong body), body 20MB+ vẫn chưa đọc.
async fn head_only(s: &mut TcpStream) {
    let mut acc = vec![];
    let mut b = [0u8; 1];
    while !acc.ends_with(b"\r\n\r\n") {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(60), s.read(&mut b))
                .await
                .expect("timeout")
                .unwrap(),
            1
        );
        acc.push(b[0]);
    }
}
/// Poll tới khi `GET path` trả `want` (điều kiện, không sleep cố định).
async fn until_status(a: SocketAddr, path: &str, want: u16) {
    let t0 = tokio::time::Instant::now();
    while get(a, path).await.0 != want {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "không bao giờ thấy {want}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
fn ld(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

#[tokio::test]
async fn unknown_source_403() {
    let h = start(|_| http("200 OK", &[], b"x"), 0, false, |_| {}).await;
    assert_eq!(get(h.addr, DEB).await.0, 403);
    assert_eq!(ups(&h), 0);
    assert_eq!(ld(&h.m.denied), 1);
}

#[tokio::test]
async fn method_and_route_errors() {
    let h = start(|_| http("200 OK", &[], b"x"), 0, true, |_| {}).await;
    assert_eq!(req(h.addr, "POST", "/npm/x", &[]).await.0, 405);
    assert_eq!(
        req(h.addr, "CONNECT", "registry.npmjs.org:443", &[])
            .await
            .0,
        405
    );
    assert_eq!(get(h.addr, "/etc/passwd").await.0, 404);
    assert_eq!(get(h.addr, "/npm/x/../y").await.0, 404);
    let (c, head, _) = get(h.addr, "/pypi/simple/Foo_Bar/").await;
    assert_eq!(c, 301);
    assert!(head.contains("location: /pypi/simple/foo-bar/"));
    assert_eq!(ups(&h), 0);
    // route bị tắt trong cfg -> 404
    let h = start(
        |_| http("200 OK", &[], b"x"),
        0,
        true,
        |c| c.pkg.routes = vec!["npm".into()],
    )
    .await;
    assert_eq!(get(h.addr, DEB).await.0, 404);
    assert_eq!(ups(&h), 0);
}

#[tokio::test]
async fn miss_then_hit_and_head() {
    let h = start(
        |_| {
            http(
                "200 OK",
                &["content-type: application/octet-stream"],
                b"debbytes",
            )
        },
        0,
        true,
        |_| {},
    )
    .await;
    let (c, _, b) = get(h.addr, DEB).await;
    assert_eq!((c, b.as_slice()), (200, &b"debbytes"[..]));
    let (c, _, b) = get(h.addr, DEB).await;
    assert_eq!((c, b.as_slice()), (200, &b"debbytes"[..]));
    assert_eq!(ups(&h), 1);
    assert_eq!((ld(&h.m.hits), ld(&h.m.misses)), (1, 1));
    let (c, head, b) = req(h.addr, "HEAD", DEB, &[]).await;
    assert_eq!(c, 200);
    assert!(head.contains("content-length: 8"));
    assert!(b.is_empty());
    assert_eq!(ups(&h), 1);
    assert!(h.store.stats().entries == 1 && ld(&h.m.bytes_served) >= 16);
}

#[tokio::test]
async fn single_flight_ten_to_one() {
    let h = start(|_| http("200 OK", &[], b"blob"), 300, true, |_| {}).await;
    let a = h.addr;
    let rs = futures_util::future::join_all((0..10).map(|_| get(a, DEB))).await;
    assert!(rs.iter().all(|(c, _, b)| *c == 200 && b == b"blob"));
    assert_eq!(ups(&h), 1);
}

/// Đủ lớn để upstream giao nhiều chunk (chunk cuối bị giữ lại thật sự được thử).
fn pkg() -> &'static [u8] {
    static P: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    P.get_or_init(|| big(1_500_000))
}
fn packument(integ: &str) -> Vec<u8> {
    format!(
        r#"{{"name":"x","versions":{{"1.0.0":{{"dist":{{"tarball":"https://registry.npmjs.org/x/-/x-1.0.0.tgz","integrity":"{integ}"}}}}}}}}"#
    )
    .into_bytes()
}
fn npm_up(integ: String, tgz: &'static [u8]) -> impl Fn(&str) -> Vec<u8> + Send + Sync + 'static {
    move |r: &str| match path_of(r) {
        "/x" => http(
            "200 OK",
            &["content-type: application/json", "etag: \"e1\""],
            &packument(&integ),
        ),
        "/x/-/x-1.0.0.tgz" => http("200 OK", &[], tgz),
        _ => http("404 Not Found", &[], b""),
    }
}
fn tgz_key(h: &H) -> String {
    h.store.key(
        &url::Url::parse("https://registry.npmjs.org/x/-/x-1.0.0.tgz").unwrap(),
        "",
    )
}

#[tokio::test]
async fn npm_integrity_ok_mismatch_and_no_sha512() {
    let h = start(npm_up(sri(pkg()), pkg()), 0, true, |_| {}).await;
    let (c, _, b) = get(h.addr, "/npm/x/-/x-1.0.0.tgz").await;
    assert_eq!((c, b.as_slice()), (200, pkg()));
    assert!(h.store.get(&tgz_key(&h)).unwrap().1.verified);
    // sai integrity -> client không nhận đủ body, không lưu
    let h = start(npm_up(sri(b"other"), pkg()), 0, true, |_| {}).await;
    let (_, _, b, full) = req4(h.addr, "GET", "/npm/x/-/x-1.0.0.tgz", &[]).await;
    assert!(!full && b.len() < pkg().len()); // stream đã bắt đầu, nhưng không bao giờ trọn vẹn
    assert!(h.store.get(&tgz_key(&h)).is_none());
    assert_eq!(ld(&h.m.verify_fail), 1);
    // chỉ sha1 -> lưu verified=false
    let h = start(npm_up("sha1-AAAA".into(), pkg()), 0, true, |_| {}).await;
    assert_eq!(get(h.addr, "/npm/x/-/x-1.0.0.tgz").await.0, 200);
    assert!(!h.store.get(&tgz_key(&h)).unwrap().1.verified);
}

#[tokio::test]
async fn revalidate_304_then_stale_then_too_old() {
    let fail = Arc::new(AtomicBool::new(false));
    let f2 = fail.clone();
    let h = start(
        move |r: &str| {
            if f2.load(Ordering::Relaxed) {
                http("500 Internal Server Error", &[], b"")
            } else if r.to_lowercase().contains("if-none-match: \"e1\"") {
                http("304 Not Modified", &[], b"")
            } else {
                http("200 OK", &["etag: \"e1\""], &packument("sha1-A"))
            }
        },
        0,
        true,
        |_| {},
    )
    .await;
    let first = get(h.addr, "/npm/x").await.2;
    h.clock.fetch_add(301, Ordering::Relaxed);
    let (c, _, b) = get(h.addr, "/npm/x").await;
    assert_eq!(c, 200);
    assert_eq!(b, first);
    assert_eq!(ld(&h.m.revalidated), 1);
    assert_eq!(ups(&h), 2);
    get(h.addr, "/npm/x").await; // 304 làm mới fetched_at -> còn hạn, không hỏi upstream
    assert_eq!(ups(&h), 2);
    // upstream lỗi + hết hạn < 24h -> phục vụ stale
    fail.store(true, Ordering::Relaxed);
    h.clock.fetch_add(301, Ordering::Relaxed);
    let (c, _, b) = get(h.addr, "/npm/x").await;
    assert_eq!((c, b.is_empty()), (200, false));
    assert_eq!(ld(&h.m.stale_served), 1);
    // quá 24h -> 502
    h.clock.fetch_add(25 * 3600, Ordering::Relaxed);
    assert_eq!(get(h.addr, "/npm/x").await.0, 502);
}

#[tokio::test]
async fn authorization_passthrough_never_stored() {
    let h = start(|_| http("200 OK", &[], b"private"), 0, true, |_| {}).await;
    for n in 1..=2 {
        let (c, _, b) = req(h.addr, "GET", DEB, &[("Authorization", "Bearer sekret")]).await;
        assert_eq!((c, b.as_slice()), (200, &b"private"[..]));
        assert_eq!(ld(&h.m.passthrough), n);
        assert_eq!(ups(&h), n as usize);
    }
    assert!(h.up.lock().unwrap()[0]
        .to_lowercase()
        .contains("authorization: bearer sekret"));
    assert_eq!(h.store.stats().entries, 0);
    // không Authorization: vẫn miss (không lấy từ passthrough)
    assert_eq!(get(h.addr, DEB).await.0, 200);
    assert_eq!(ups(&h), 3);
    assert_eq!(h.store.stats().entries, 1);
}

#[tokio::test]
async fn no_store_and_set_cookie_not_cached() {
    for hdr in ["cache-control: no-store", "set-cookie: a=b"] {
        let h = start(move |_| http("200 OK", &[hdr], b"dyn"), 0, true, |_| {}).await;
        let (c, _, b) = get(h.addr, DEB).await;
        assert_eq!((c, b.as_slice()), (200, &b"dyn"[..]));
        assert_eq!(h.store.stats().entries, 0);
    }
}

#[tokio::test]
async fn per_source_cap_503() {
    let h = start(
        |_| http("200 OK", &[], b"x"),
        0,
        true,
        |c| c.max_conns_per_source = 1,
    )
    .await;
    let _hold = TcpStream::connect(h.addr).await.unwrap();
    until_status(h.addr, DEB, 503).await; // accept chậm dưới tải: poll thay vì sleep
    drop(_hold);
    until_status(h.addr, DEB, 200).await;
}

#[tokio::test]
async fn packument_rewritten_per_host() {
    let h = start(npm_up("sha1-A".into(), pkg()), 0, true, |_| {}).await;
    let (_, _, b) = req(h.addr, "GET", "/npm/x", &[("Host", "10.1.2.3:3129")]).await;
    let t = String::from_utf8(b).unwrap();
    assert!(
        t.contains("http://10.1.2.3:3129/npm/x/-/x-1.0.0.tgz"),
        "{t}"
    );
    let (_, _, b) = req(h.addr, "GET", "/npm/x", &[("Host", "Bad Host!")]).await;
    let t = String::from_utf8(b).unwrap();
    assert!(
        t.contains(&format!("http://ctcache:{}/npm/", h.addr.port())),
        "{t}"
    );
    assert_eq!(ups(&h), 1);
}

#[tokio::test]
async fn log_sink_has_no_package_names() {
    let h = start(|_| http("200 OK", &[], b"{}"), 0, true, |_| {}).await;
    get(h.addr, "/npm/secretpkg").await;
    get(h.addr, "/npm/secretpkg").await;
    req(
        h.addr,
        "GET",
        "/npm/secretpkg",
        &[("Authorization", "Bearer tok")],
    )
    .await;
    get(h.addr, "/nope/secretpkg").await;
    let s = h.sink.lock().unwrap().join("\n");
    assert!(!s.is_empty());
    assert!(
        !s.contains("secretpkg") && !s.contains("tok") && !s.contains("10.0.0.1"),
        "{s}"
    );
    assert!(s.lines().all(|l| l.starts_with("pkgcache ")));
}

const PBS: &str = "/pbs/20241016/cpython-3.12.7-x.tar.gz";

#[tokio::test]
async fn hash_source_404_serves_unverified() {
    let h = start(
        |r: &str| {
            if path_of(r).ends_with("SHA256SUMS") {
                http("404 Not Found", &[], b"")
            } else {
                http("200 OK", &[], b"pbsbytes")
            }
        },
        0,
        true,
        |_| {},
    )
    .await;
    let (c, _, b) = get(h.addr, PBS).await;
    assert_eq!((c, b.as_slice()), (200, &b"pbsbytes"[..]));
    let k = h.store.key(
        &url::Url::parse("https://github.com/astral-sh/python-build-standalone/releases/download/20241016/cpython-3.12.7-x.tar.gz").unwrap(),
        "",
    );
    assert!(!h.store.get(&k).unwrap().1.verified);
    assert_eq!(ld(&h.m.passthrough), 0);
}

#[tokio::test]
async fn per_source_upstream_cap_spares_other_sources() {
    const N: usize = 24 << 20;
    let h = start(
        |_| http("200 OK", &[], &vec![7u8; N]),
        0,
        true,
        |c| c.pkg.max_upstream = 8,
    )
    .await; // cap/nguồn = 2
    let rq = format!("GET {DEB} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\n\r\n");
    let mut hold = vec![];
    for _ in 0..2 {
        let mut s = TcpStream::connect(h.addr).await.unwrap();
        s.write_all(rq.as_bytes()).await.unwrap();
        hold.push(s); // không đọc
    }
    wait_ups(&h, 2).await; // cả hai request giữ đã tới upstream (đã giữ permit)
    assert_eq!(
        req(h.addr, "GET", DEB, &[("Authorization", "Bearer a")])
            .await
            .0,
        503
    );
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut b = sock.connect(h.addr).await.unwrap();
    b.write_all(format!("GET {DEB} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = [0u8; 12];
    tokio::io::AsyncReadExt::read_exact(&mut b, &mut head)
        .await
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    drop(hold);
}

#[tokio::test]
async fn idle_client_releases_upstream_permit() {
    const N: usize = 24 << 20;
    let h = start(
        |_| http("200 OK", &[], &vec![7u8; N]),
        0,
        true,
        |c| {
            c.pkg.max_upstream = 1;
            c.client_idle = Duration::from_millis(300);
        },
    )
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(
        format!("GET {DEB} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await; // client không đọc
    let (c, _, b) = req(h.addr, "GET", DEB, &[("Authorization", "Bearer a")]).await;
    assert_eq!((c, b.len()), (200, N));
    drop(s);
}

#[tokio::test]
async fn mismatch_streams_head_but_never_completes() {
    let h = start(npm_up(sri(b"other"), pkg()), 0, true, |_| {}).await;
    let (c, _, b, full) = req4(h.addr, "GET", "/npm/x/-/x-1.0.0.tgz", &[]).await;
    assert_eq!(c, 200); // đã stream, không đợi verify
    assert!(!full && b.len() < pkg().len());
    assert!(h.store.get(&tgz_key(&h)).is_none());
    assert_eq!(ld(&h.m.verify_fail), 1);
}

#[tokio::test]
async fn passthrough_blob_still_verified() {
    let h = start(
        |r: &str| match path_of(r) {
            "/x" => http("200 OK", &[], &packument(&sri(b"other"))),
            _ => http("200 OK", &["set-cookie: a=b"], pkg()),
        },
        0,
        true,
        |_| {},
    )
    .await;
    let (_, _, b, full) = req4(h.addr, "GET", "/npm/x/-/x-1.0.0.tgz", &[]).await;
    assert!(!full && b.len() < pkg().len());
    assert!(h.store.get(&tgz_key(&h)).is_none());
}

#[tokio::test]
async fn pass_counts_only_as_passthrough() {
    let h = start(
        |_| http("200 OK", &["set-cookie: a=b"], b"dyn"),
        0,
        true,
        |_| {},
    )
    .await;
    assert_eq!(get(h.addr, DEB).await.0, 200);
    assert_eq!((ld(&h.m.passthrough), ld(&h.m.misses)), (1, 0));
}

#[tokio::test]
async fn low_disk_meta_is_passthrough_200() {
    let h = start(
        |_| http("200 OK", &[], &packument("sha1-A")),
        0,
        true,
        |c| c.pkg.min_free_pct = 100,
    )
    .await;
    let (c, _, b) = req(h.addr, "GET", "/npm/x", &[("Host", "10.1.2.3:3129")]).await;
    let t = String::from_utf8(b).unwrap();
    assert!(
        c == 200
            && t.contains("http://10.1.2.3:3129/npm/x/-/x-1.0.0.tgz")
            && !t.contains("registry.npmjs.org"),
        "{t}"
    );
    assert_eq!(
        (
            ld(&h.m.store_skipped_low_disk),
            ld(&h.m.passthrough),
            h.store.stats().entries
        ),
        (1, 1, 0)
    );
}

#[tokio::test]
async fn disabled_override_is_passthrough_no_store_and_restores() {
    let en = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let e2 = en.clone();
    let h = start(npm_up(sri(pkg()), pkg()), 0, true, move |c| c.enabled = e2).await;
    let (c, _, b) = req(h.addr, "GET", "/npm/x", &[("Host", "10.1.2.3:3129")]).await;
    let t = String::from_utf8(b).unwrap();
    assert!(
        c == 200
            && t.contains("http://10.1.2.3:3129/npm/x/-/x-1.0.0.tgz")
            && !t.contains("registry.npmjs.org"),
        "{t}"
    );
    for _ in 0..2 {
        let (c, _, b, full) = req4(h.addr, "GET", "/npm/x/-/x-1.0.0.tgz", &[]).await;
        assert!(c == 200 && full && b == pkg());
    }
    assert_eq!((h.store.stats().entries, ld(&h.m.hits)), (0, 0));
    assert_eq!(ld(&h.m.passthrough), 3);
    let n = ups(&h);
    let _ = req4(h.addr, "GET", "/npm/x/-/x-1.0.0.tgz", &[]).await;
    assert!(ups(&h) > n, "upstream hit every time");
    en.store(true, Ordering::Relaxed);
    let _ = get(h.addr, "/npm/x/-/x-1.0.0.tgz").await;
    assert!(h.store.stats().entries >= 1);
}

#[tokio::test]
async fn meta_404_stays_404_cache_on_and_off() {
    for off in [false, true] {
        let en = Arc::new(std::sync::atomic::AtomicBool::new(!off));
        let e2 = en.clone();
        let h = start(
            |_| http("404 Not Found", &[], b"nope"),
            0,
            true,
            move |c| c.enabled = e2,
        )
        .await;
        let (c, _, _) = req(h.addr, "GET", "/npm/missing", &[("Host", "10.1.2.3:3129")]).await;
        assert_eq!(c, 404, "off={off}");
        assert_eq!(h.store.stats().entries, 0);
    }
}

#[tokio::test]
async fn low_disk_blob_serves_correct_bytes_no_store() {
    let h = start(
        |_| http("200 OK", &[], pkg()),
        0,
        true,
        |c| c.pkg.min_free_pct = 100,
    )
    .await;
    let (c, _, b, full) = req4(h.addr, "GET", DEB, &[]).await;
    assert!(c == 200 && full && b == pkg());
    assert_eq!(h.store.stats().entries, 0);
}

#[tokio::test]
async fn low_disk_hashed_blob_ok_and_mismatch_rejected() {
    let h = start(npm_up(sri(pkg()), pkg()), 0, true, |c| {
        c.pkg.min_free_pct = 100
    })
    .await;
    let (c, _, b, full) = req4(h.addr, "GET", "/npm/x/-/x-1.0.0.tgz", &[]).await;
    assert!(c == 200 && full && b == pkg());
    assert_eq!(h.store.stats().entries, 0);
    let h = start(npm_up(sri(b"other"), pkg()), 0, true, |c| {
        c.pkg.min_free_pct = 100
    })
    .await;
    let (_, _, b, full) = req4(h.addr, "GET", "/npm/x/-/x-1.0.0.tgz", &[]).await;
    assert!(!full && b.len() < pkg().len());
    assert_eq!(ld(&h.m.verify_fail), 1);
}

#[tokio::test]
async fn fill_makes_no_spool_file_outside_store() {
    let h = start(|_| http("200 OK", &[], pkg()), 300, true, |_| {}).await;
    let a = h.addr;
    let t = tokio::spawn(async move { req4(a, "GET", DEB, &[]).await });
    // Mọi fd file thường mở trong lúc fill: không được nằm thẳng trong temp_dir (nơi spool cũ ở), và phải thấy
    // file tmp của store (kiểm chứng việc dò hoạt động). Test song song có thư mục tạm riêng nên chỉ xét cấp trực tiếp.
    let (tmp, store_dir) = (std::env::temp_dir(), h._d.path().to_path_buf());
    let (mut in_store, mut stray) = (0, vec![]);
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        for e in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
            let Ok(p) = std::fs::read_link(e.path()) else {
                continue;
            };
            if !p.is_absolute()
                || !std::fs::metadata(&p).is_ok_and(|m| m.is_file())
                    && !p.to_string_lossy().ends_with("(deleted)")
            {
                continue;
            }
            if p.starts_with(&store_dir) {
                in_store += 1;
            } else if p.parent() == Some(tmp.as_path()) {
                stray.push(p);
            }
        }
    }
    let (c, _, b, full) = t.await.unwrap();
    assert!(c == 200 && full && b == pkg());
    assert!(in_store > 0, "không thấy file tmp của store");
    assert!(stray.is_empty(), "file ngoài store: {stray:?}");
}

fn fat(mib: usize) -> Vec<u8> {
    let pad = "a".repeat(mib << 20);
    format!(
        r#"{{"name":"x","pad":"{pad}","versions":{{"1.0.0":{{"dist":{{"tarball":"https://registry.npmjs.org/x/-/x-1.0.0.tgz","integrity":"sha1-A"}}}}}}}}"#
    )
    .into_bytes()
}

#[tokio::test]
async fn ram_budget_rejects_over_budget_and_releases_after_body() {
    let h = start(
        |_| http("200 OK", &[], &fat(20)),
        0,
        true,
        |c| {
            c.pkg.min_free_pct = 100; // luôn hết chỗ: metadata đi đường RAM
            c.ram_budget_mib = 192; // trần nguồn = 48; một request giữ ~42 MiB (21 gốc + 21 rewrite)
        },
    )
    .await;
    // A: gửi request rồi không đọc => body rewrite nằm trong ngân sách của nguồn A.
    let mut a = TcpStream::connect(h.addr).await.unwrap();
    a.write_all(b"GET /npm/x HTTP/1.1\r\nHost: 10.1.2.3:3129\r\n\r\n")
        .await
        .unwrap();
    head_only(&mut a).await; // A da giu ngan sach (nhan header), khong doc body
                             // Cùng nguồn A vượt trần nguồn => 503, không đệm thêm (A đã giữ ngân sách).
    assert_eq!(get(h.addr, "/npm/x").await.0, 503);
    // Nguồn B (127.0.0.2) vẫn được phục vụ.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut b = sock.connect(h.addr).await.unwrap();
    b.write_all(b"GET /npm/x HTTP/1.1\r\nHost: 10.1.2.3:3129\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![];
    b.read_to_end(&mut buf).await.unwrap();
    assert_eq!(parse(&buf, false).0, 200);
    // A đóng (client bỏ) => ngân sách được nhả, request sau thành công.
    drop(a);
    let mut ok = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if get(h.addr, "/npm/x").await.0 == 200 {
            ok = true;
            break;
        }
    }
    assert!(ok, "ngân sách RAM không được nhả");
}

#[tokio::test]
async fn lone_request_may_exceed_source_cap_second_may_not() {
    let h = start(
        |_| http("200 OK", &[], &fat(40)),
        0,
        true,
        |c| {
            c.pkg.min_free_pct = 100;
            c.ram_budget_mib = 192; // trần nguồn 48 < ~82 cần cho packument 40 MiB
        },
    )
    .await;
    assert_eq!(get(h.addr, "/npm/x").await.0, 200); // nguồn không giữ gì khác => được vượt trần
    let mut a = TcpStream::connect(h.addr).await.unwrap(); // A giữ, không đọc
    a.write_all(b"GET /npm/x HTTP/1.1\r\nHost: 10.1.2.3:3129\r\n\r\n")
        .await
        .unwrap();
    head_only(&mut a).await; // A da giu ngan sach (nhan header), khong doc body
    assert_eq!(get(h.addr, "/npm/x").await.0, 503); // request thứ hai cùng nguồn (khi A đã giữ)
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut b = sock.connect(h.addr).await.unwrap();
    b.write_all(b"GET /npm/x HTTP/1.1\r\nHost: 10.1.2.3:3129\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![];
    b.read_to_end(&mut buf).await.unwrap();
    assert_eq!(parse(&buf, false).0, 200);
    drop(a);
}

#[tokio::test]
async fn trickle_reader_cut_at_total_deadline_and_budget_released() {
    let h = start(
        |_| http("200 OK", &[], &fat(20)),
        0,
        true,
        |c| {
            c.pkg.min_free_pct = 100;
            c.ram_budget_mib = 192;
            c.ram_send_base = Duration::from_millis(800);
            c.ram_send_min_bps = 1 << 30;
        },
    )
    .await;
    let mut a = TcpStream::connect(h.addr).await.unwrap(); // không bao giờ đọc, không đóng
    a.write_all(b"GET /npm/x HTTP/1.1\r\nHost: 10.1.2.3:3129\r\n\r\n")
        .await
        .unwrap();
    head_only(&mut a).await; // A da giu ngan sach (nhan header), khong doc body
    assert_eq!(get(h.addr, "/npm/x").await.0, 503); // đang giữ trần nguồn
    let mut ok = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if get(h.addr, "/npm/x").await.0 == 200 {
            ok = true;
            break;
        }
    }
    assert!(ok, "quá hạn tổng mà vẫn giữ ngân sách");
    drop(a);
}

#[tokio::test]
async fn slow_low_disk_ram_fetch_does_not_block_cached_hit() {
    let room = Arc::new(AtomicBool::new(true));
    let r2 = room.clone();
    let free: crate::pkgcache::store::FreeFn =
        Box::new(move |_| Ok((1000, if r2.load(Ordering::Relaxed) { 1000 } else { 0 })));
    let h = start_free(
        |_| http("200 OK", &[], &packument("sha1-A")),
        400,
        true,
        |c| {
            c.pkg.min_free_pct = 10;
            c.max_rewrite = 1;
        },
        Some(free),
    )
    .await;
    assert_eq!(get(h.addr, "/npm/y").await.0, 200); // lưu vào cache
    room.store(false, Ordering::Relaxed);
    let a = h.addr;
    let slow = tokio::spawn(async move { get(a, "/npm/x").await });
    wait_ups(&h, 2).await; // slow đã tới upstream (đang chờ delay 400ms)
    let t = std::time::Instant::now();
    assert_eq!(get(h.addr, "/npm/y").await.0, 200);
    assert!(
        t.elapsed() < Duration::from_millis(250),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(slow.await.unwrap().0, 200);
}

#[tokio::test]
async fn evictions_metric_counts() {
    let h = start(
        |_| http("200 OK", &[], &[7u8; 600]),
        0,
        true,
        |c| c.pkg.max_bytes = 1000,
    )
    .await;
    for p in ["a", "b", "c"] {
        assert_eq!(
            get(h.addr, &format!("/debian/pool/main/a/a/{p}_1_all.deb"))
                .await
                .0,
            200
        );
    }
    assert!(ld(&h.m.evictions) >= 1);
}

#[tokio::test]
async fn leader_panic_fails_followers() {
    let h = start(
        |_| http("200 OK", &[], &packument("sha1-A")),
        200,
        true,
        |c| c.now = Arc::new(|| panic!("boom")),
    )
    .await;
    let a = h.addr;
    let rs = futures_util::future::join_all((0..3).map(|_| get(a, "/npm/x"))).await;
    assert!(rs.iter().all(|r| r.0 == 502));
}

#[tokio::test]
async fn stale_on_4xx_and_refresh_takes_new_etag() {
    let st = Arc::new(Mutex::new("200 OK"));
    let s2 = st.clone();
    let h = start(
        move |r: &str| {
            let s = *s2.lock().unwrap();
            if s == "304 Not Modified" && r.to_lowercase().contains("if-none-match: \"e1\"") {
                http(s, &["etag: \"e2\""], b"")
            } else {
                http(s, &["etag: \"e1\""], &packument("sha1-A"))
            }
        },
        0,
        true,
        |_| {},
    )
    .await;
    get(h.addr, "/npm/x").await;
    h.clock.fetch_add(301, Ordering::Relaxed);
    *st.lock().unwrap() = "304 Not Modified";
    get(h.addr, "/npm/x").await;
    let k = h.store.key(
        &url::Url::parse("https://registry.npmjs.org/x").unwrap(),
        "full",
    );
    assert_eq!(h.store.get(&k).unwrap().1.etag.as_deref(), Some("\"e2\""));
    h.clock.fetch_add(301, Ordering::Relaxed);
    *st.lock().unwrap() = "404 Not Found";
    let (c, _, b) = get(h.addr, "/npm/x").await;
    assert_eq!((c, b.is_empty()), (200, false));
    assert_eq!(ld(&h.m.stale_served), 1);
}

#[tokio::test]
async fn hash_source_5xx_is_502_nothing_stored() {
    let h = start(
        |r: &str| {
            if path_of(r).ends_with("SHA256SUMS") {
                http("503 Service Unavailable", &[], b"")
            } else {
                http("200 OK", &[], b"pbsbytes")
            }
        },
        0,
        true,
        |_| {},
    )
    .await;
    assert_eq!(get(h.addr, PBS).await.0, 502);
    assert_eq!(h.store.stats().entries, 0);
}

#[tokio::test]
async fn idle_client_aborts_chunked_body() {
    const N: usize = 24 << 20;
    let h = start(
        |_| chunked(&big(N)),
        0,
        true,
        |c| {
            c.pkg.max_upstream = 1;
            c.client_idle = Duration::from_millis(300);
        },
    )
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(
        format!(
            "GET {DEB} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    // Dưới tải, upstream (1ms/khúc 64KiB) + đệm socket có thể chưa nghẽn sau 1.5s cố định => client đọc kịp
    // dữ liệu đang tới và nhận đủ body (flaky). Chờ tiến độ upstream đứng yên >= 1s (> 3x client_idle):
    // abort đã xảy ra (upstream bị drop), rồi mới đọc.
    let t0 = tokio::time::Instant::now();
    let (mut last, mut since) = (u64::MAX, tokio::time::Instant::now());
    loop {
        let cur = ld(&h.m.bytes_upstream);
        if cur != last {
            (last, since) = (cur, tokio::time::Instant::now());
        } else if cur > 0 && since.elapsed() >= Duration::from_millis(1000) {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "upstream không dừng"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut buf = vec![];
    let ok = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf))
        .await
        .expect("timeout")
        .is_ok();
    let (_, _, b, full) = parse(&buf, false);
    assert!(
        !(full && ok) && b.len() < N,
        "body cụt phải bị reset, không kết thúc sạch"
    );
}

#[tokio::test]
async fn multi_chunk_ok_and_follower_joins_mid_fill() {
    let h = start(npm_up(sri(pkg()), pkg()), 0, true, |_| {}).await;
    let a = h.addr;
    let t1 = tokio::spawn(async move { get(a, "/npm/x/-/x-1.0.0.tgz").await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    let (c2, _, b2) = get(a, "/npm/x/-/x-1.0.0.tgz").await;
    let (c1, _, b1) = t1.await.unwrap();
    assert_eq!((c1, c2), (200, 200));
    assert!(b1 == pkg() && b2 == pkg());
    assert!(h.store.get(&tgz_key(&h)).unwrap().1.verified);
    assert_eq!(ups(&h), 2); // packument + tarball, tải đúng một lần
}

#[tokio::test]
async fn slow_client_does_not_block_fill_or_others() {
    const N: usize = 24 << 20;
    let h = start(|_| http("200 OK", &[], &big(N)), 0, true, |_| {}).await;
    let mut slow = TcpStream::connect(h.addr).await.unwrap();
    slow.write_all(format!("GET {DEB} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await; // client chậm không đọc gì
    let (c, _, b) = get(h.addr, DEB).await;
    assert_eq!((c, b.len()), (200, N));
    for _ in 0..50 {
        if h.store.stats().entries == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(h.store.stats().entries, 1); // commit không chờ client chậm
    assert_eq!(ups(&h), 1);
    drop(slow);
}

#[tokio::test]
async fn no_room_blob_served_fully_uncached() {
    let h = start(
        |_| http("200 OK", &[], &big(500_000)),
        0,
        true,
        |c| c.pkg.min_free_pct = 100,
    )
    .await;
    let (c, _, b) = get(h.addr, DEB).await; // `get` đòi trọn vẹn: không 200 rồi reset
    assert_eq!((c, b.len()), (200, 500_000));
    assert_eq!(h.store.stats().entries, 0);
    assert_eq!(ld(&h.m.store_skipped_low_disk), 1);
}
