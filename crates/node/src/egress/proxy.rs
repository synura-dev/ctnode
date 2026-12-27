//! Allowlist CONNECT / absolute-form HTTP proxy. Dual-homed on the sandbox's internal network;
//! private-destination filtering happens HERE after DNS resolution.
//! Order: accept -> global cap -> source policy (unknown: 403) -> per-source cap (503) -> read head
//! (one overall timeout) -> port -> allowlist -> resolve once -> drop if ANY resolved addr is
//! blocked -> connect to a checked addr (never re-resolve) -> splice.
//! Logs: key, host, port, verdict only (never paths/query/headers/bodies).
use super::allowlist::Allowlist;
use super::ipfilter::is_blocked;
use async_trait::async_trait;
use ctcommon::EgressPolicy;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

/// Resolves the egress policy for a peer (sandbox) address.
pub trait PolicyLookup: Send + Sync {
    fn policy_for(&self, peer: IpAddr) -> Option<EgressPolicy>;
    /// Allowlist + limit key of the sandbox owning `src`; None = unknown source (403).
    fn source_policy(&self, src: IpAddr) -> Option<SourcePolicy>;
}

#[derive(Clone, Debug)]
pub struct SourcePolicy {
    pub key: String,
    pub allow: Arc<Allowlist>,
}

#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>>;
}

pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, port))
            .await?
            .map(|a| a.ip())
            .collect())
    }
}

/// Opens the upstream connection to an already-validated address.
#[async_trait]
pub trait Connector: Send + Sync {
    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream>;
}

pub struct TcpConnector;

#[async_trait]
impl Connector for TcpConnector {
    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(addr).await
    }
}

/// Log sink: receives the same sanitized line that is emitted via tracing.
pub type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub struct ProxyCfg {
    pub listen: SocketAddr,
    /// CONNECT target ports (default [443]).
    pub connect_ports: Vec<u16>,
    /// Plain absolute-form HTTP target ports (default [80]).
    pub http_ports: Vec<u16>,
    pub max_conns_per_source: usize,
    pub max_conns_total: usize,
    /// Overall budget for reading the whole request head.
    pub head_timeout: Duration,
    /// Overall budget for the client's TLS ClientHello after CONNECT 200 (SNI check).
    pub sni_timeout: Duration,
    /// Overall budget for connecting (all addresses).
    pub connect_timeout: Duration,
    /// Budget per address attempt (IPv4 tried first) so a dead family cannot eat the whole budget.
    pub per_addr_timeout: Duration,
    pub idle_timeout: Duration,
    pub host_public: Arc<RwLock<Vec<IpAddr>>>,
    pub resolver: Arc<dyn Resolver>,
    pub connector: Arc<dyn Connector>,
    pub log_sink: Option<LogSink>,
}

impl ProxyCfg {
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            listen,
            connect_ports: vec![443],
            http_ports: vec![80],
            max_conns_per_source: 64,
            max_conns_total: 1024,
            head_timeout: Duration::from_secs(10),
            sni_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            per_addr_timeout: Duration::from_secs(3),
            idle_timeout: Duration::from_secs(300),
            host_public: Arc::new(RwLock::new(Vec::new())),
            resolver: Arc::new(SystemResolver),
            connector: Arc::new(TcpConnector),
            log_sink: None,
        }
    }
}

const MAX_HEAD: usize = 16 * 1024;

pub fn log_line(key: &str, host: &str, port: u16, verdict: &str) -> String {
    format!("egress key={key} host={host} port={port} verdict={verdict}")
}

struct Shared {
    cfg: ProxyCfg,
    policy: Arc<dyn PolicyLookup>,
    conns: Mutex<HashMap<String, usize>>,
    global: Arc<Semaphore>,
}

impl Shared {
    fn log(&self, key: &str, host: &str, port: u16, verdict: &str) {
        let metrics = super::stats::global_metrics();
        if verdict == "allow" {
            metrics.record_allow();
        } else if verdict.starts_with("deny:") {
            metrics.record_block(key, host, port, verdict);
        }
        let l = log_line(key, host, port, verdict);
        tracing::info!("{l}");
        if let Some(s) = &self.cfg.log_sink {
            s(&l);
        }
    }
}

struct CapGuard(Arc<Shared>, String);
impl Drop for CapGuard {
    fn drop(&mut self) {
        let mut m = self.0.conns.lock().unwrap();
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Bind first and return the bound address (tests use port 0).
pub async fn serve_bound(
    cfg: ProxyCfg,
    policy: Arc<dyn PolicyLookup>,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let l = TcpListener::bind(cfg.listen).await?;
    let addr = l.local_addr()?;
    let global = Arc::new(Semaphore::new(cfg.max_conns_total));
    let sh = Arc::new(Shared {
        cfg,
        policy,
        conns: Mutex::new(HashMap::new()),
        global,
    });
    let h = tokio::spawn(async move {
        loop {
            let (s, peer) = match l.accept().await {
                Ok(x) => x,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = sh.global.clone().try_acquire_owned() else {
                continue; // global cap: drop the connection
            };
            let sh = sh.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle(sh, s, peer.ip()).await;
            });
        }
    });
    Ok((addr, h))
}

async fn reply(s: &mut TcpStream, code: u16, reason: &str) -> io::Result<()> {
    let _ = s
        .write_all(
            format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
    let _ = s.shutdown().await;
    Ok(())
}

/// Reply before the head was read: briefly drain so the client sees the reply, not an RST.
async fn deny_early(s: &mut TcpStream, code: u16, reason: &str) -> io::Result<()> {
    let _ = reply(s, code, reason).await;
    let mut b = [0u8; 2048];
    let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut b)).await;
    Ok(())
}

struct Target {
    host: String,
    port: u16,
    connect: bool,
    /// For plain HTTP: the rewritten head (origin-form) to send upstream.
    upstream_head: Vec<u8>,
}

/// Only `[a-z0-9.-]` (after lowercasing) or a bracketed IPv6 literal (denied later by the allowlist).
fn valid_host(h: &str, bracketed: bool) -> bool {
    if bracketed {
        return h.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !h.is_empty()
        && h.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

fn split_host_port(hp: &str, default: Option<u16>) -> Option<(String, u16)> {
    let (h, p, bracketed) = if let Some(rest) = hp.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        (
            h.to_string(),
            tail.strip_prefix(':').map(str::to_string),
            true,
        )
    } else if let Some((h, p)) = hp.rsplit_once(':') {
        (h.to_string(), Some(p.to_string()), false)
    } else {
        (hp.to_string(), None, false)
    };
    let h = h.to_ascii_lowercase();
    if !valid_host(&h, bracketed) {
        return None;
    }
    let port = match p {
        Some(p) => p.parse().ok()?,
        None => default?,
    };
    Some((h, port))
}

fn has_ctl(s: &str, allow_htab: bool) -> bool {
    s.bytes()
        .any(|b| (b < 0x20 && !(allow_htab && b == b'\t')) || b == 0x7f)
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_head(head: &[u8]) -> Option<Target> {
    let text = std::str::from_utf8(head).ok()?;
    let (line, rest) = text.split_once("\r\n")?;
    if has_ctl(line, false) {
        return None;
    }
    let mut it = line.split(' ');
    let (method, target, ver) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || !matches!(ver, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let headers_block = if rest == "\r\n" {
        ""
    } else {
        rest.strip_suffix("\r\n\r\n")?
    };
    let mut raw_headers = Vec::new();
    let mut has_te = false;
    let mut content_length: Option<&str> = None;
    if !headers_block.is_empty() {
        for h in headers_block.split("\r\n") {
            if h.is_empty() || has_ctl(h, true) {
                return None;
            }
            let (raw_name, raw_val) = h.split_once(':')?;
            // RFC 9112 §5.1 / RFC 9110 §5.6.2: no whitespace or non-token bytes in field-name.
            if raw_name.is_empty() || !raw_name.bytes().all(is_tchar) {
                return None;
            }
            let name = raw_name.to_ascii_lowercase();
            if name == "transfer-encoding" {
                has_te = true;
            } else if name == "content-length" {
                let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                if let Some(prev) = content_length {
                    if prev != val {
                        return None;
                    }
                } else {
                    content_length = Some(val);
                }
            }
            raw_headers.push((name, h));
        }
    }
    if has_te && content_length.is_some() {
        return None;
    }
    // The ClientHello SNI is checked against the CONNECT host in `handle` (peek_sni).
    // shortcut: HTTP Host / :authority fronting INSIDE the TLS session is not checked: that needs
    // MITM (own CA in every sandbox), which we deliberately do not do. Accepted residual risk:
    // a fronting-capable CDN may route an allowlisted SNI to another tenant behind the same edge.
    if method == "CONNECT" {
        let (host, port) = split_host_port(target, None)?;
        return Some(Target {
            host,
            port,
            connect: true,
            upstream_head: Vec::new(),
        });
    }
    if !matches!(method, "GET" | "HEAD" | "POST") {
        return None;
    }
    let u = url::Url::parse(target).ok()?;
    if u.scheme() != "http" {
        return None;
    }
    let raw_host = u.host_str()?;
    let bracketed = raw_host.starts_with('[');
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if !valid_host(&host, bracketed) {
        return None;
    }
    let port = u.port().unwrap_or(80);
    let mut path = u.path().to_string();
    if let Some(q) = u.query() {
        path.push('?');
        path.push_str(q);
    }
    let mut out = format!("{method} {path} {ver}\r\n");
    for (name, h) in raw_headers {
        if name == "connection" || name == "host" || name.starts_with("proxy-") {
            continue;
        }
        out.push_str(h);
        out.push_str("\r\n");
    }
    // Host always comes from the URL that was allowlist-checked, never from the client header.
    match u.port() {
        Some(p) => out.push_str(&format!("Host: {raw_host}:{p}\r\n")),
        None => out.push_str(&format!("Host: {raw_host}\r\n")),
    }
    out.push_str("Connection: close\r\n\r\n");
    Some(Target {
        host,
        port,
        connect: false,
        upstream_head: out.into_bytes(),
    })
}

fn acquire(sh: &Arc<Shared>, key: &str) -> Option<CapGuard> {
    let mut m = sh.conns.lock().unwrap();
    let n = m.entry(key.to_string()).or_insert(0);
    if *n >= sh.cfg.max_conns_per_source {
        return None;
    }
    *n += 1;
    Some(CapGuard(sh.clone(), key.to_string()))
}

/// Reads until CRLFCRLF. Ok(None) = peer closed; Err(InvalidData) = head too large.
async fn read_head(s: &mut TcpStream) -> io::Result<Option<(Vec<u8>, usize)>> {
    let mut buf = Vec::with_capacity(2048);
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok(Some((buf, p + 4)));
        }
        if buf.len() > MAX_HEAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut tmp = [0u8; 2048];
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Max bytes buffered while looking for the ClientHello (one TLS record).
const MAX_HELLO: usize = 5 + 16 * 1024;

enum Sni {
    Name(String),
    /// Not TLS, malformed, or a ClientHello without a host_name SNI.
    Absent,
    NeedMore,
}

/// Minimal ClientHello walk (no TLS crate): record -> handshake -> extensions -> server_name.
fn parse_sni(b: &[u8]) -> Sni {
    fn rd<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        if b.len() < n {
            return None;
        }
        let (h, t) = b.split_at(n);
        *b = t;
        Some(h)
    }
    fn u(x: &[u8]) -> usize {
        x.iter().fold(0, |a, v| (a << 8) | *v as usize)
    }
    if b.len() < 5 {
        return if b.first().is_some_and(|c| *c != 0x16) {
            Sni::Absent
        } else {
            Sni::NeedMore
        };
    }
    if b[0] != 0x16 {
        return Sni::Absent;
    }
    let rec_len = u(&b[3..5]);
    if rec_len > 16 * 1024 {
        return Sni::Absent;
    }
    if b.len() < 5 + rec_len {
        return Sni::NeedMore;
    }
    let mut r = &b[5..5 + rec_len];
    let mut parse = || -> Option<Option<String>> {
        let hs = rd(&mut r, 4)?;
        let hl = u(&hs[1..4]);
        if hs[0] != 1 || hl > r.len() {
            return None; // not a (whole) ClientHello: fragmented hellos are rejected
        }
        r = &r[..hl]; // ignore anything past the handshake (parser-differential hardening)
        rd(&mut r, 2 + 32)?;
        let n = u(rd(&mut r, 1)?);
        rd(&mut r, n)?;
        let n = u(rd(&mut r, 2)?);
        rd(&mut r, n)?;
        let n = u(rd(&mut r, 1)?);
        rd(&mut r, n)?;
        let n = u(rd(&mut r, 2)?);
        let mut ext = rd(&mut r, n)?;
        let mut found = None;
        while !ext.is_empty() {
            let ty = u(rd(&mut ext, 2)?);
            let n = u(rd(&mut ext, 2)?);
            let mut d = rd(&mut ext, n)?;
            match ty {
                // ECH (0xfe0d) / legacy ESNI (0xffce): the real SNI is encrypted, so the outer
                // one proves nothing (fronting). Deny.
                0xfe0d | 0xffce => return None,
                0 => {
                    if found.is_some() {
                        return None; // duplicate server_name extension
                    }
                    let n = u(rd(&mut d, 2)?);
                    let mut l = rd(&mut d, n)?;
                    let nt = rd(&mut l, 1)?[0];
                    let n = u(rd(&mut l, 2)?);
                    let name = rd(&mut l, n)?;
                    if nt != 0 || !l.is_empty() || !d.is_empty() {
                        return None; // exactly one host_name entry, nothing else
                    }
                    let s = std::str::from_utf8(name).ok()?;
                    found = Some(s.trim_end_matches('.').to_ascii_lowercase());
                }
                _ => {}
            }
        }
        Some(found)
    };
    match parse() {
        Some(Some(n)) => Sni::Name(n),
        _ => Sni::Absent,
    }
}

/// Reads the client's first TLS record into `buf` (bounded) and returns its SNI.
async fn peek_sni(s: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<Option<String>> {
    loop {
        match parse_sni(buf) {
            Sni::Name(n) => return Ok(Some(n)),
            Sni::Absent => return Ok(None),
            Sni::NeedMore => {}
        }
        if buf.len() >= MAX_HELLO {
            return Ok(None);
        }
        let mut tmp = [0u8; 2048];
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn handle(sh: Arc<Shared>, mut s: TcpStream, src: IpAddr) -> io::Result<()> {
    // Source + per-source cap are settled BEFORE any bytes are read.
    let Some(sp) = sh.policy.source_policy(src) else {
        sh.log("-", "-", 0, "deny:unknown_source");
        return deny_early(&mut s, 403, "Forbidden").await;
    };
    let key = sp.key.clone();
    let Some(_cap) = acquire(&sh, &key) else {
        sh.log(&key, "-", 0, "deny:conn_cap");
        return deny_early(&mut s, 503, "Service Unavailable").await;
    };
    let (buf, end) = match tokio::time::timeout(sh.cfg.head_timeout, read_head(&mut s)).await {
        Err(_) => {
            sh.log(&key, "-", 0, "deny:head_timeout");
            return Ok(());
        }
        Ok(Ok(Some(x))) => x,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
            return reply(&mut s, 431, "Request Header Fields Too Large").await;
        }
        Ok(Err(_)) => return Ok(()),
    };
    let Some(t) = parse_head(&buf[..end]) else {
        sh.log(&key, "-", 0, "deny:bad_request");
        if [&b"GET https://"[..], b"HEAD https://", b"POST https://"]
            .iter()
            .any(|p| buf.starts_with(p))
        {
            let body = "use CONNECT for https\n";
            let head = format!("HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.shutdown().await;
            return Ok(());
        }
        return reply(&mut s, 400, "Bad Request").await;
    };
    let ports = if t.connect {
        &sh.cfg.connect_ports
    } else {
        &sh.cfg.http_ports
    };
    if !ports.contains(&t.port) {
        sh.log(&key, &t.host, t.port, "deny:port");
        return reply(&mut s, 403, "Forbidden").await;
    }
    if !sp.allow.allows(&t.host) {
        sh.log(&key, &t.host, t.port, "deny:allowlist");
        return reply(&mut s, 403, "Forbidden").await;
    }
    // single resolution; every answer must be public
    let ips = match sh.cfg.resolver.resolve(&t.host, t.port).await {
        Ok(v) if !v.is_empty() => v,
        _ => {
            sh.log(&key, &t.host, t.port, "deny:resolve");
            return reply(&mut s, 502, "Bad Gateway").await;
        }
    };
    let hp = sh.cfg.host_public.read().unwrap().clone();
    if ips.iter().any(|ip| is_blocked(*ip, &hp)) {
        sh.log(&key, &t.host, t.port, "deny:blocked_ip");
        return reply(&mut s, 403, "Forbidden").await;
    }
    // connect only to the checked addresses
    // IPv4 first (stable sort), short per-address budget, all bounded by connect_timeout.
    let mut ips = ips;
    ips.sort_by_key(|ip| ip.is_ipv6());
    let per = sh.cfg.per_addr_timeout;
    let try_all = async {
        for ip in ips {
            if let Ok(Ok(c)) =
                tokio::time::timeout(per, sh.cfg.connector.connect(SocketAddr::new(ip, t.port)))
                    .await
            {
                return Some(c);
            }
        }
        None
    };
    let up = tokio::time::timeout(sh.cfg.connect_timeout, try_all)
        .await
        .ok()
        .flatten();
    let Some(mut up) = up else {
        sh.log(&key, &t.host, t.port, "deny:connect");
        return reply(&mut s, 502, "Bad Gateway").await;
    };
    let mut leftover = buf[end..].to_vec();
    if t.connect {
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        // Every proxied sandbox is in allowlist mode (Direct sandboxes bypass the proxy; unknown
        // policy = empty allowlist), so the ClientHello SNI must always match the CONNECT host.
        // Nothing is forwarded upstream until it does.
        match tokio::time::timeout(sh.cfg.sni_timeout, peek_sni(&mut s, &mut leftover)).await {
            Ok(Ok(Some(n))) if n == t.host.trim_end_matches('.') => {}
            r => {
                let why = match r {
                    Ok(Ok(Some(_))) => "deny:sni_mismatch",
                    Err(_) => "deny:sni_timeout",
                    _ => "deny:sni_missing",
                };
                sh.log(&key, &t.host, t.port, why);
                return Ok(());
            }
        }
    } else {
        up.write_all(&t.upstream_head).await?;
    }
    sh.log(&key, &t.host, t.port, "allow");
    if !leftover.is_empty() {
        up.write_all(&leftover).await?;
    }
    splice(s, up, sh.cfg.idle_timeout).await;
    Ok(())
}

async fn pump<R: AsyncReadExt + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W, idle: Duration) {
    let mut b = vec![0u8; 16 * 1024];
    loop {
        match tokio::time::timeout(idle, r.read(&mut b)).await {
            Ok(Ok(n)) if n > 0 => {
                if w.write_all(&b[..n]).await.is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    let _ = w.shutdown().await;
}

async fn splice(a: TcpStream, b: TcpStream, idle: Duration) {
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    tokio::join!(pump(ar, bw, idle), pump(br, aw, idle));
}

#[cfg(test)]
mod sni_tests {
    use super::*;

    fn ext(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ty.to_be_bytes().to_vec();
        v.extend((data.len() as u16).to_be_bytes());
        v.extend(data);
        v
    }
    /// server_name extension payload from (name_type, name) entries.
    fn sn(entries: &[(u8, &str)]) -> Vec<u8> {
        let mut l = Vec::new();
        for (t, n) in entries {
            l.push(*t);
            l.extend((n.len() as u16).to_be_bytes());
            l.extend(n.as_bytes());
        }
        let mut v = (l.len() as u16).to_be_bytes().to_vec();
        v.extend(l);
        v
    }
    fn hello(exts: &[Vec<u8>]) -> Vec<u8> {
        let e: Vec<u8> = exts.concat();
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend([0, 2, 0x13, 0x01, 1, 0]);
        body.extend((e.len() as u16).to_be_bytes());
        body.extend(e);
        let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }
    fn name(b: &[u8]) -> Option<String> {
        match parse_sni(b) {
            Sni::Name(n) => Some(n),
            _ => None,
        }
    }
    fn ok_ext() -> Vec<u8> {
        ext(0, &sn(&[(0, "a.example")]))
    }

    #[test]
    fn plain_sni_parsed() {
        assert_eq!(name(&hello(&[ok_ext()])).as_deref(), Some("a.example"));
    }
    #[test]
    fn ech_or_esni_denied() {
        assert_eq!(name(&hello(&[ok_ext(), ext(0xfe0d, &[1, 2, 3])])), None);
        assert_eq!(name(&hello(&[ext(0xfe0d, &[]), ok_ext()])), None);
        assert_eq!(name(&hello(&[ok_ext(), ext(0xffce, &[9])])), None);
    }
    #[test]
    fn duplicate_server_name_ext_denied() {
        assert_eq!(
            name(&hello(&[ok_ext(), ext(0, &sn(&[(0, "b.example")]))])),
            None
        );
    }
    #[test]
    fn multiple_or_non_hostname_entries_denied() {
        assert_eq!(
            name(&hello(&[ext(
                0,
                &sn(&[(0, "a.example"), (0, "b.example")])
            )])),
            None
        );
        assert_eq!(name(&hello(&[ext(0, &sn(&[(1, "a.example")]))])), None);
        assert_eq!(
            name(&hello(&[ext(0, &sn(&[(1, "x"), (0, "a.example")]))])),
            None
        );
    }
    #[test]
    fn lying_lengths_denied() {
        // extension longer than the extensions block
        let mut h = hello(&[ok_ext()]);
        let n = h.len();
        h[n - 7] = 0xff; // corrupt server_name inner length
        assert_eq!(name(&h), None);
        // handshake length larger than the record
        let mut h = hello(&[ok_ext()]);
        h[7] = 0xff;
        assert_eq!(name(&h), None);
        // ext length overruns
        let mut e = ext(0, &sn(&[(0, "a.example")]));
        e[3] = 0xff;
        assert_eq!(name(&hello(&[e])), None);
    }
    #[test]
    fn trailing_bytes_after_handshake_ignored_not_parsed() {
        // handshake length is shorter than the record: bytes past it must not be read as extensions
        let mut h = hello(&[ext(0x0017, &[])]);
        let hs_len = u32::from_be_bytes([0, h[6], h[7], h[8]]) as usize;
        let tail = ext(0, &sn(&[(0, "evil.example")]));
        h.extend(&tail);
        let rec = (h.len() - 5) as u16;
        h[3..5].copy_from_slice(&rec.to_be_bytes());
        assert_eq!(h.len() - 5 - 4, hs_len + tail.len());
        assert_eq!(name(&h), None);
    }
    #[test]
    fn framing_edges() {
        assert!(matches!(parse_sni(&[]), Sni::NeedMore));
        assert!(matches!(parse_sni(&[0x16, 3]), Sni::NeedMore));
        assert!(matches!(parse_sni(b"GET /"), Sni::Absent));
        assert!(matches!(parse_sni(b"G"), Sni::Absent));
        assert!(matches!(parse_sni(&[0x16, 3, 1, 0x40, 0x01]), Sni::Absent)); // record > 16K
        let h = hello(&[ok_ext()]);
        assert!(matches!(parse_sni(&h[..h.len() - 1]), Sni::NeedMore));
    }
}

#[cfg(test)]
mod head_tests {
    use super::*;

    #[test]
    fn accepts_http_10_and_11_only() {
        assert!(parse_head(b"GET http://a.example/ HTTP/1.0\r\n\r\n").is_some());
        assert!(parse_head(b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n").is_some());
        for bad in [
            &b"GET http://a.example/ HTTP/1.2\r\n\r\n"[..],
            b"GET http://a.example/ HTTP/1.99\r\n\r\n",
            b"GET http://a.example/ HTTP/0.9\r\n\r\n",
            b"GET http://a.example/ HTTP/2.0\r\n\r\n",
            b"GET http://a.example/ HTTP/1.1x\r\n\r\n",
            b"CONNECT a.example:443 HTTP/1.9\r\n\r\n",
        ] {
            assert!(parse_head(bad).is_none(), "expected reject: {:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn rejects_whitespace_in_header_name_and_filters_valid_headers() {
        for bad in [
            &b"GET http://a.example/p HTTP/1.1\r\nHost : evil.example\r\n\r\n"[..],
            b"GET http://a.example/p HTTP/1.1\r\n Host: evil.example\r\n\r\n",
            b"GET http://a.example/p HTTP/1.1\r\nHost\t: evil.example\r\n\r\n",
            b"GET http://a.example/p HTTP/1.1\r\n Proxy-Authorization: secret\r\n\r\n",
            b"GET http://a.example/p HTTP/1.1\r\nConnection : keep-alive\r\n\r\n",
            b"GET http://a.example/p HTTP/1.1\r\nX-A\tB: 1\r\n\r\n",
            b"CONNECT a.example:443 HTTP/1.1\r\nHost : evil.example\r\n\r\n",
        ] {
            assert!(
                parse_head(bad).is_none(),
                "expected reject: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let raw = b"GET http://a.example/p HTTP/1.1\r\nHost: evil.example\r\nProxy-Authorization: secret\r\nConnection: keep-alive\r\nX-Ok: 1\r\n\r\n";
        let t = parse_head(raw).expect("valid rewritten request");
        let out = String::from_utf8(t.upstream_head).unwrap();
        assert!(!out.contains("evil"), "{out}");
        assert!(!out.to_ascii_lowercase().contains("proxy-authorization"), "{out}");
        assert!(out.contains("X-Ok: 1\r\n"), "{out}");
        assert!(out.contains("Host: a.example\r\n"), "{out}");
        assert_eq!(out.to_ascii_lowercase().matches("host:").count(), 1, "{out}");
    }

    #[test]
    fn rejects_te_cl_and_conflicting_content_length() {
        for bad in [
            &b"POST http://a.example/p HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"[..],
            b"POST http://a.example/p HTTP/1.1\r\nContent-Length: 0\r\ntransfer-encoding: chunked\r\n\r\n",
            b"POST http://a.example/p HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            b"POST http://a.example/p HTTP/1.1\r\nContent-Length: 5, 5\r\n\r\n",
            b"POST http://a.example/p HTTP/1.1\r\nContent-Length: abc\r\n\r\n",
            b"POST http://a.example/p HTTP/1.1\r\nContent-Length: \r\n\r\n",
            b"CONNECT a.example:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
        ] {
            assert!(
                parse_head(bad).is_none(),
                "expected reject: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(parse_head(b"POST http://a.example/p HTTP/1.1\r\nContent-Length: 5\r\n\r\n").is_some());
        assert!(parse_head(b"POST http://a.example/p HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n").is_some());
    }

    #[test]
    fn rejects_bare_cr_lf_ctl_and_malformed_headers() {
        for bad in [
            &b"GET http://a.example/ HTTP/1.1\r\nX-A: 1\nX-B: 2\r\n\r\n"[..],
            b"GET http://a.example/ HTTP/1.1\r\nX-A: 1\rX-B: 2\r\n\r\n",
            b"GET http://a.example/ HTTP/1.1\r\nX-A: 1\x002\r\n\r\n",
            b"GET http://a.example/ HTTP/1.1\r\nX-A: 1\x0b2\r\n\r\n",
            b"GET http://a.example/ HTTP/1.1\r\nX-A: 1\x7f2\r\n\r\n",
            b"GET http://a.example/\x01 HTTP/1.1\r\n\r\n",
            b"GET http://a.example/ HTTP/1.1\r\nno-colon-header\r\n\r\n",
            b"GET http://a.example/ HTTP/1.1\r\n\r\nHost: a.example\r\n\r\n",
            b"CONNECT a.example:443 HTTP/1.1\r\nX-Bad: a\nb\r\n\r\n",
            b"CONNECT a.example:443 HTTP/1.1\r\nX-Bad: a\rb\r\n\r\n",
            b"GET http://a.example/ HTTP/1.1\r\n: val\r\n\r\n",
        ] {
            assert!(parse_head(bad).is_none(), "expected reject: {bad:?}");
        }
    }
}
