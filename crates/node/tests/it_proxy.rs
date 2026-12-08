//! Egress proxy tests: local listeners + fake resolver/connector only (no internet, no podman).
use async_trait::async_trait;
use ctcommon::EgressPolicy;
use ctnode::egress::{
    allowlist::Allowlist,
    proxy::{serve_bound, Connector, PolicyLookup, ProxyCfg, Resolver, SourcePolicy},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct FakeResolver {
    answers: Mutex<HashMap<String, Vec<Vec<IpAddr>>>>,
    calls: Mutex<Vec<String>>,
}
impl FakeResolver {
    fn new(v: &[(&str, Vec<Vec<&str>>)]) -> Arc<Self> {
        let m = v
            .iter()
            .map(|(h, rounds)| {
                (
                    h.to_string(),
                    rounds
                        .iter()
                        .map(|r| r.iter().map(|i| i.parse().unwrap()).collect())
                        .collect(),
                )
            })
            .collect();
        Arc::new(Self {
            answers: Mutex::new(m),
            calls: Mutex::new(vec![]),
        })
    }
}
#[async_trait]
impl Resolver for FakeResolver {
    async fn resolve(&self, host: &str, _p: u16) -> io::Result<Vec<IpAddr>> {
        self.calls.lock().unwrap().push(host.to_string());
        let mut m = self.answers.lock().unwrap();
        let rounds = m
            .get_mut(host)
            .ok_or_else(|| io::Error::other("nxdomain"))?;
        Ok(if rounds.len() > 1 {
            rounds.remove(0)
        } else {
            rounds[0].clone()
        })
    }
}

/// Records addresses and redirects every connect to a local echo listener.
struct Redirect {
    to: SocketAddr,
    seen: Mutex<Vec<SocketAddr>>,
}
#[async_trait]
impl Connector for Redirect {
    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        self.seen.lock().unwrap().push(addr);
        TcpStream::connect(self.to).await
    }
}

struct Pol(Option<Arc<Allowlist>>);
impl PolicyLookup for Pol {
    fn policy_for(&self, _: IpAddr) -> Option<EgressPolicy> {
        self.0.as_ref().map(|_| EgressPolicy::ProxyAllowlist)
    }
    fn source_policy(&self, _: IpAddr) -> Option<SourcePolicy> {
        self.0.clone().map(|allow| SourcePolicy {
            key: "sb1".into(),
            allow,
        })
    }
}

/// Upstream that answers every request with a fixed marker then echoes.
async fn upstream() -> SocketAddr {
    upstream_counted().await.0
}

/// Echo upstream that also counts every byte it receives.
async fn upstream_counted() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let got = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let g2 = got.clone();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let g = g2.clone();
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while let Ok(n) = s.read(&mut b).await {
                    g.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (a, got)
}

struct Env {
    up_bytes: Arc<std::sync::atomic::AtomicUsize>,
    proxy: SocketAddr,
    res: Arc<FakeResolver>,
    conn: Arc<Redirect>,
    logs: Arc<Mutex<Vec<String>>>,
}

async fn env_with(
    answers: &[(&str, Vec<Vec<&str>>)],
    known: bool,
    tweak: impl FnOnce(&mut ProxyCfg),
) -> Env {
    let allow = known.then(|| vec!["pypi.org".to_string()]);
    env_full(answers, allow, tweak).await
}

async fn env_full(
    answers: &[(&str, Vec<Vec<&str>>)],
    allow: Option<Vec<String>>,
    tweak: impl FnOnce(&mut ProxyCfg),
) -> Env {
    let (up, up_bytes) = upstream_counted().await;
    let res = FakeResolver::new(answers);
    let conn = Arc::new(Redirect {
        to: up,
        seen: Mutex::new(vec![]),
    });
    let logs = Arc::new(Mutex::new(vec![]));
    let mut cfg = ProxyCfg::new("127.0.0.1:0".parse().unwrap());
    cfg.resolver = res.clone();
    cfg.connector = conn.clone();
    let l2 = logs.clone();
    cfg.log_sink = Some(Arc::new(move |s: &str| {
        l2.lock().unwrap().push(s.to_string())
    }));
    cfg.idle_timeout = Duration::from_secs(5);
    tweak(&mut cfg);
    let allow = allow.map(|a| Arc::new(Allowlist::new(&a)));
    let (proxy, _h) = serve_bound(cfg, Arc::new(Pol(allow))).await.unwrap();
    Env {
        up_bytes,
        proxy,
        res,
        conn,
        logs,
    }
}

async fn env(answers: &[(&str, Vec<Vec<&str>>)]) -> Env {
    env_with(answers, true, |_| {}).await
}

async fn status(proxy: SocketAddr, req: &str) -> (String, TcpStream) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap() == 0 {
            break;
        }
        got.push(b[0]);
    }
    let line = String::from_utf8_lossy(&got)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    (line, s)
}

#[tokio::test]
async fn connect_allowed_host_ok() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    let (line, mut s) = status(
        e.proxy,
        "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n",
    )
    .await;
    assert!(line.contains(" 200 "), "{line}");
    let hello = client_hello(Some("pypi.org"));
    s.write_all(&hello).await.unwrap();
    let mut b = vec![0u8; hello.len()];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(b, hello);
}

/// Minimal TLS 1.2-style ClientHello record (optionally with an SNI extension).
fn client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(n) = sni {
        let n = n.as_bytes();
        let mut e = Vec::new();
        e.extend(((n.len() + 3) as u16).to_be_bytes());
        e.push(0);
        e.extend((n.len() as u16).to_be_bytes());
        e.extend(n);
        ext.extend(0u16.to_be_bytes());
        ext.extend((e.len() as u16).to_be_bytes());
        ext.extend(e);
    }
    ext.extend([0, 0x17, 0, 0]); // extended_master_secret (empty)
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.push(0);
    body.extend([0, 2, 0x13, 0x01]);
    body.extend([1, 0]);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend(body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// After CONNECT 200, send `payload`; true if upstream echoed anything back (tunnel passed it).
async fn tunnel_passes(e: &Env, host: &str, payload: &[u8]) -> bool {
    let (line, mut s) = status(e.proxy, &format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n")).await;
    assert!(line.contains(" 200 "), "{line}");
    let _ = s.write_all(payload).await;
    let mut b = [0u8; 1];
    let passed = matches!(
        tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await,
        Ok(Ok(1))
    );
    if !passed {
        // denied: upstream must have received nothing at all
        assert_eq!(
            e.up_bytes.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "upstream got bytes on a denied tunnel"
        );
    }
    passed
}

#[tokio::test]
async fn sni_mismatch_closed() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    assert!(!tunnel_passes(&e, "pypi.org", &client_hello(Some("evil.com"))).await);
}

#[tokio::test]
async fn sni_missing_or_not_tls_closed() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    assert!(!tunnel_passes(&e, "pypi.org", &client_hello(None)).await);
    assert!(!tunnel_passes(&e, "pypi.org", b"GET / HTTP/1.1\r\nHost: pypi.org\r\n\r\n").await);
}

#[tokio::test]
async fn sni_match_case_and_trailing_dot_ok() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    assert!(tunnel_passes(&e, "pypi.org", &client_hello(Some("PyPI.org."))).await);
}

#[tokio::test]
async fn sni_split_across_writes_ok() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    let (_, mut s) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    let h = client_hello(Some("pypi.org"));
    s.write_all(&h[..7]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    s.write_all(&h[7..]).await.unwrap();
    let mut b = vec![0u8; h.len()];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(b, h);
}

#[tokio::test]
async fn connect_ip_literal_denied() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    for t in [
        "8.8.8.8:443",
        "127.0.0.1:443",
        "[::1]:443",
        "169.254.169.254:80",
    ] {
        let (line, _) = status(e.proxy, &format!("CONNECT {t} HTTP/1.1\r\n\r\n")).await;
        assert!(line.contains(" 403 "), "{t}: {line}");
    }
    assert!(e.conn.seen.lock().unwrap().is_empty());
    assert!(e.res.calls.lock().unwrap().is_empty());

    // Exotic literal forms, with an allowlist that would otherwise match them and a resolver that
    // would answer with a PUBLIC ip: only the IP-literal rule may stop these.
    let forms = [
        "127.0.0.1",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "2130706433",
        "0x7f.1",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "1",
    ];
    let ans: Vec<(&str, Vec<Vec<&str>>)> = forms
        .iter()
        .map(|f| {
            (
                f.trim_matches(|c| c == '[' || c == ']'),
                vec![vec!["151.101.0.223"]],
            )
        })
        .collect();
    let allow: Vec<String> = forms
        .iter()
        .map(|f| f.trim_matches(|c| c == '[' || c == ']').to_string())
        .collect();
    let e = env_full(&ans, Some(allow), |_| {}).await;
    for f in forms {
        let (line, _) = status(e.proxy, &format!("CONNECT {f}:443 HTTP/1.1\r\n\r\n")).await;
        assert!(line.contains(" 403 "), "{f}: {line}");
    }
    assert!(e.conn.seen.lock().unwrap().is_empty());
    assert!(e.res.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn connect_host_charset_rejected() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    for t in [
        "pypi.org/x?y=1:443",
        "pypi.org\0:443",
        "pypi.org?a=b:443",
        "py pi.org:443",
        "pypi.org\\x:443",
        "pypi_org:443",
    ] {
        let (line, _) = status(e.proxy, &format!("CONNECT {t} HTTP/1.1\r\n\r\n")).await;
        assert!(line.contains(" 400 "), "{t:?}: {line}");
    }
    assert!(e.conn.seen.lock().unwrap().is_empty());
    let logs = e.logs.lock().unwrap().join("\n");
    assert!(
        !logs.contains("/x") && !logs.contains("y=1") && !logs.contains("a=b"),
        "{logs}"
    );
    // uppercase is normalised, not rejected
    let (line, _) = status(e.proxy, "CONNECT PyPI.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 200 "), "{line}");
}

#[tokio::test]
async fn host_header_rewritten_from_url() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    let mut s = TcpStream::connect(e.proxy).await.unwrap();
    s.write_all(
        b"GET http://pypi.org/x HTTP/1.1\r\nHost: attacker.example\r\nhOsT: other.example\r\n\r\n",
    )
    .await
    .unwrap();
    let mut got = vec![0u8; 4096];
    let n = s.read(&mut got).await.unwrap();
    let echoed = String::from_utf8_lossy(&got[..n]).to_string();
    assert!(echoed.contains("Host: pypi.org\r\n"), "{echoed}");
    assert!(
        !echoed.to_lowercase().contains("attacker")
            && !echoed.to_lowercase().contains("other.example"),
        "{echoed}"
    );
}

#[tokio::test]
async fn slow_head_times_out() {
    let e = env_with(&[("pypi.org", vec![vec!["151.101.0.223"]])], true, |c| {
        c.head_timeout = Duration::from_millis(300)
    })
    .await;
    let mut s = TcpStream::connect(e.proxy).await.unwrap();
    s.write_all(b"CONNECT pypi.org:4").await.unwrap(); // never completes
    let mut b = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b))
        .await
        .expect("proxy must close the slow connection");
    assert!(matches!(r, Ok(0) | Err(_)));
}

#[tokio::test]
async fn cap_applies_before_head_read() {
    let e = env_with(&[("pypi.org", vec![vec!["151.101.0.223"]])], true, |c| {
        c.max_conns_per_source = 1
    })
    .await;
    let _idle = TcpStream::connect(e.proxy).await.unwrap(); // holds the slot, sends nothing
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 503 "), "{line}");
}

#[tokio::test]
async fn dns_rebind_private_denied() {
    for bad in [
        "127.0.0.1",
        "10.0.0.5",
        "169.254.169.254",
        "::ffff:192.168.1.1",
        "fd00::1",
    ] {
        let e = env(&[("pypi.org", vec![vec![bad]])]).await;
        let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
        assert!(line.contains(" 403 "), "{bad}: {line}");
        assert!(
            e.conn.seen.lock().unwrap().is_empty(),
            "{bad} was connected"
        );
    }
    // one private answer among public ones also denies
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223", "127.0.0.1"]])]).await;
    let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 403 "), "{line}");
    assert!(e.conn.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn connects_to_checked_ip_only() {
    // 1st answer public, any later answer would be loopback: proxy must resolve once and use the 1st.
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"], vec!["127.0.0.1"]])]).await;
    let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 200 "), "{line}");
    assert_eq!(e.res.calls.lock().unwrap().len(), 1);
    assert_eq!(
        *e.conn.seen.lock().unwrap(),
        vec!["151.101.0.223:443".parse::<SocketAddr>().unwrap()]
    );
}

#[tokio::test]
async fn port_not_allowed() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    for p in [25, 22, 8080] {
        let (line, _) = status(e.proxy, &format!("CONNECT pypi.org:{p} HTTP/1.1\r\n\r\n")).await;
        assert!(line.contains(" 403 "), "{p}: {line}");
    }
    for r in [
        "CONNECT pypi.org:80 HTTP/1.1\r\n\r\n",
        "GET http://pypi.org:443/ HTTP/1.1\r\n\r\n",
    ] {
        let (line, _) = status(e.proxy, r).await;
        assert!(line.contains(" 403 "), "{r}: {line}");
    }
    assert!(e.conn.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn host_not_in_allowlist_403() {
    let e = env(&[("evil.com", vec![vec!["151.101.0.223"]])]).await;
    let (line, _) = status(e.proxy, "CONNECT evil.com:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 403 "), "{line}");
}

#[tokio::test]
async fn unknown_source_403() {
    let e = env_with(&[("pypi.org", vec![vec!["151.101.0.223"]])], false, |_| {}).await;
    let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 403 "), "{line}");
    assert!(e.conn.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn per_source_conn_cap() {
    let e = env_with(&[("pypi.org", vec![vec!["151.101.0.223"]])], true, |c| {
        c.max_conns_per_source = 2
    })
    .await;
    let mut held = vec![];
    for _ in 0..2 {
        let (line, s) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
        assert!(line.contains(" 200 "), "{line}");
        held.push(s);
    }
    let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 503 "), "{line}");
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 200 "), "after release: {line}");
}

#[tokio::test]
async fn http_absolute_form_forwarded_origin_form() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    let mut s = TcpStream::connect(e.proxy).await.unwrap();
    s.write_all(b"GET http://pypi.org/simple/pip/?x=1 HTTP/1.1\r\nHost: pypi.org\r\nProxy-Connection: keep-alive\r\n\r\n").await.unwrap();
    let mut got = vec![0u8; 4096];
    let n = s.read(&mut got).await.unwrap();
    let echoed = String::from_utf8_lossy(&got[..n]).to_string(); // upstream echoes what it received
    assert!(
        echoed.starts_with("GET /simple/pip/?x=1 HTTP/1.1\r\n"),
        "{echoed}"
    );
    assert!(!echoed.to_lowercase().contains("proxy-"), "{echoed}");
    let (line, _) = status(e.proxy, "GET http://8.8.8.8/ HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 403 "), "{line}");
}

#[tokio::test]
async fn log_has_no_path() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    let mut s = TcpStream::connect(e.proxy).await.unwrap();
    s.write_all(b"GET http://pypi.org/secret/path?token=SEKRET HTTP/1.1\r\nAuthorization: Bearer ZZZ\r\n\r\n").await.unwrap();
    let mut b = [0u8; 512];
    let _ = s.read(&mut b).await;
    let _ = status(e.proxy, "CONNECT evil.com:443 HTTP/1.1\r\n\r\n").await;
    let logs = e.logs.lock().unwrap().join("\n");
    assert!(
        logs.contains("host=pypi.org") && logs.contains("verdict=allow"),
        "{logs}"
    );
    for leak in [
        "secret",
        "path",
        "token",
        "SEKRET",
        "Bearer",
        "ZZZ",
        "Authorization",
    ] {
        assert!(!logs.contains(leak), "log leaks {leak}: {logs}");
    }
}

/// IPv6 addresses hang forever (no route); IPv4 connects to the echo upstream.
struct V6Hangs {
    to: SocketAddr,
    seen: Mutex<Vec<SocketAddr>>,
}
#[async_trait]
impl Connector for V6Hangs {
    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        self.seen.lock().unwrap().push(addr);
        if addr.is_ipv6() {
            std::future::pending::<()>().await;
        }
        TcpStream::connect(self.to).await
    }
}

#[tokio::test]
async fn v6_hang_does_not_delay_v4() {
    let up = upstream().await;
    let conn = Arc::new(V6Hangs {
        to: up,
        seen: Mutex::new(vec![]),
    });
    let mut cfg = ProxyCfg::new("127.0.0.1:0".parse().unwrap());
    cfg.resolver =
        FakeResolver::new(&[("pypi.org", vec![vec!["2a04:4e42::223", "151.101.0.223"]])]);
    cfg.connector = conn.clone();
    cfg.connect_timeout = Duration::from_secs(10);
    cfg.per_addr_timeout = Duration::from_secs(3);
    let allow = Some(Arc::new(Allowlist::new(&["pypi.org".to_string()])));
    let (proxy, _h) = serve_bound(cfg, Arc::new(Pol(allow))).await.unwrap();
    let t0 = std::time::Instant::now();
    let (line, _) = status(proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 200 "), "{line}");
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    assert_eq!(
        conn.seen.lock().unwrap()[0],
        "151.101.0.223:443".parse::<SocketAddr>().unwrap()
    );
}

#[tokio::test]
async fn any_blocked_among_mixed_families_denies_all() {
    let e = env(&[("pypi.org", vec![vec!["2a04:4e42::223", "10.0.0.1"]])]).await;
    let (line, _) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 403 "), "{line}");
    assert!(e.conn.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn https_via_get_gets_clear_400() {
    let e = env(&[("pypi.org", vec![vec!["151.101.0.223"]])]).await;
    let mut s = TcpStream::connect(e.proxy).await.unwrap();
    s.write_all(b"GET https://pypi.org/ HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
    assert!(out.contains("use CONNECT for https"), "{out}");
    assert!(e.conn.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sni_silent_client_times_out_and_is_closed() {
    let e = env_with(&[("pypi.org", vec![vec!["151.101.0.223"]])], true, |c| {
        c.sni_timeout = Duration::from_millis(200)
    })
    .await;
    let (line, mut s) = status(e.proxy, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n").await;
    assert!(line.contains(" 200 "), "{line}");
    let mut b = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
    assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "{r:?}");
    assert!(e
        .logs
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("deny:sni_timeout")));
}
