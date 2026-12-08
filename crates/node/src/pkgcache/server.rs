//! Listener HTTP/1 của pkgcache (T5): nguồn -> route -> cache/single-flight -> upstream.
//! Quy tắc scale giai đoạn A: mọi trạng thái RAM (metrics, single-flight, đếm kết nối) nằm trong struct
//! có interface rõ, không static toàn cục. Log chỉ `route/kind/verdict` (không path, tên gói, key, header).
use super::{
    allow_hosts,
    metrics::Metrics,
    rewrite,
    routes::route,
    store::{Meta, PutOutcome, Store},
    upstream::{self, UpstreamCfg, UpstreamReq, UpstreamResp},
    verify::{self, Sri},
    Class, PkgCacheCfg, Registry, Route, RouteErr, VerifyHint,
};
use crate::egress::proxy::{LogSink, PolicyLookup};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{
    body::Bytes, body::Frame, server::conn::http1, service::service_fn, Request, Response,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::HashMap,
    convert::Infallible,
    fs::File,
    future::Future,
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::FileExt,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering as AtomicOrdering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::TcpListener,
    sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};

pub type RespBody = UnsyncBoxBody<Bytes, io::Error>;
type Resp = Response<RespBody>;

pub struct ServerCfg {
    pub listen: SocketAddr,
    pub pkg: PkgCacheCfg,
    pub max_conns_per_source: usize,
    pub max_conns_total: usize,
    /// Số rewrite/parse metadata lớn chạy đồng thời (RAM ~ vài lần `max_meta_bytes` mỗi cái).
    pub max_rewrite: usize,
    /// Tổng RAM (MiB) cho body metadata đang đọc/rewrite/gửi; hết thì 503 thay vì đệm thêm.
    pub ram_budget_mib: usize,
    /// Hạn tổng gửi body RAM = base + size / min_bps (trickle reader bị cắt, nhả ngân sách).
    pub ram_send_base: Duration,
    pub ram_send_min_bps: u64,
    /// stale-if-error tối đa (giây).
    pub stale_secs: u64,
    /// Client không đọc/ghi quá lâu thì bỏ (giải phóng body upstream + permit); spec §120 = 300s.
    pub client_idle: Duration,
    pub log_sink: Option<LogSink>,
    /// Công tắc ghi đè từ server (RPC PkgCacheSet): false => pass-through (spec Q3): vẫn route/rewrite/kiểm hash nhưng không đọc/ghi kho.
    pub enabled: Arc<std::sync::atomic::AtomicBool>,
    /// Đồng hồ (giây unix); tiêm được để test TTL.
    pub now: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ServerCfg {
    pub fn new(listen: SocketAddr, pkg: PkgCacheCfg) -> Self {
        Self {
            listen,
            pkg,
            max_conns_per_source: 64,
            max_conns_total: 512,
            max_rewrite: 2,
            ram_budget_mib: 256,
            ram_send_base: Duration::from_secs(30),
            ram_send_min_bps: 64 * 1024,
            stale_secs: 24 * 3600,
            client_idle: Duration::from_secs(300),
            log_sink: None,
            enabled: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            now: Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fail {
    Upstream,
    Integrity,
    NoRoom,
    Busy,
    /// Không cache được (no-store, Set-Cookie, status lạ): người gọi tự passthrough.
    Pass,
    /// Nguồn trả 404/410 (không có old): người gọi nội bộ coi như không có hash.
    NotFound,
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Stored,
    Revalidated,
    Stale,
}

type FlightRes = Result<Outcome, Fail>;
type EnsureFut<'a> = Pin<Box<dyn Future<Output = Result<(File, Meta), Fail>> + Send + 'a>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Running,
    Ok,
    Failed,
}

/// Tiến độ tải blob, công bố cho mọi requester tail file tmp. `released` = số byte đã được phép gửi
/// (chunk cuối giữ lại tới khi verify+commit xong); `end` = Ok chỉ sau commit.
#[derive(Clone)]
struct Prog {
    end: End,
    written: u64,
    released: u64,
    head: Option<Head>,
    file: Option<Arc<File>>,
}

struct Flight {
    res: watch::Sender<Option<FlightRes>>,
    prog: watch::Sender<Prog>,
}

struct FlightRx {
    res: watch::Receiver<Option<FlightRes>>,
    prog: watch::Receiver<Prog>,
}

/// Single-flight theo key: một leader tải (tách khỏi mọi client), mọi người chờ/tail kết quả chung.
#[derive(Default)]
struct Flights {
    map: Mutex<HashMap<String, Arc<Flight>>>,
}

struct Leader {
    flights: Arc<Flights>,
    key: String,
    fl: Arc<Flight>,
    done: bool,
}

impl Flights {
    fn join(self: &Arc<Self>, key: &str) -> (FlightRx, Option<Leader>) {
        let mut m = self.map.lock().unwrap();
        if let Some(f) = m.get(key) {
            return (
                FlightRx {
                    res: f.res.subscribe(),
                    prog: f.prog.subscribe(),
                },
                None,
            );
        }
        let prog = Prog {
            end: End::Running,
            written: 0,
            released: 0,
            head: None,
            file: None,
        };
        let fl = Arc::new(Flight {
            res: watch::channel::<Option<FlightRes>>(None).0,
            prog: watch::channel(prog).0,
        });
        m.insert(key.to_string(), fl.clone());
        let rx = FlightRx {
            res: fl.res.subscribe(),
            prog: fl.prog.subscribe(),
        };
        (
            rx,
            Some(Leader {
                flights: self.clone(),
                key: key.to_string(),
                fl,
                done: false,
            }),
        )
    }
}

impl Leader {
    fn finish(mut self, r: FlightRes) {
        self.complete(r);
    }
    fn complete(&mut self, r: FlightRes) {
        self.done = true;
        self.flights.map.lock().unwrap().remove(&self.key);
        let end = if r.is_ok() { End::Ok } else { End::Failed };
        self.fl.prog.send_modify(|p| {
            if p.end == End::Running {
                p.end = end;
            }
        });
        self.fl.res.send_replace(Some(r));
    }
}

impl Drop for Leader {
    fn drop(&mut self) {
        if !self.done {
            self.complete(Err(Fail::Upstream));
        }
    }
}

async fn wait(mut rx: watch::Receiver<Option<FlightRes>>) -> FlightRes {
    loop {
        let cur = *rx.borrow();
        if let Some(r) = cur {
            return r;
        }
        if rx.changed().await.is_err() {
            return Err(Fail::Upstream);
        }
    }
}

/// Đếm kết nối theo nguồn + tổng.
struct Conns {
    per_source: usize,
    total: usize,
    st: Mutex<(usize, HashMap<String, usize>)>,
}

struct ConnGuard(Arc<Conns>, String);

impl Conns {
    fn acquire(self: &Arc<Self>, key: &str) -> Option<ConnGuard> {
        let mut g = self.st.lock().unwrap();
        let n = g.1.get(key).copied().unwrap_or(0);
        if g.0 >= self.total || n >= self.per_source {
            return None;
        }
        g.0 += 1;
        g.1.insert(key.to_string(), n + 1);
        Some(ConnGuard(self.clone(), key.to_string()))
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut g = self.0.st.lock().unwrap();
        g.0 -= 1;
        if let Some(n) = g.1.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                g.1.remove(&self.1);
            }
        }
    }
}

enum Admit {
    Forbidden,
    Busy,
    Ok(#[allow(dead_code)] ConnGuard),
}

struct Shared {
    cfg: ServerCfg,
    store: Arc<Store>,
    policy: Arc<dyn PolicyLookup>,
    up: Arc<UpstreamCfg>,
    m: Arc<Metrics>,
    flights: Arc<Flights>,
    conns: Arc<Conns>,
    upsem: Arc<Semaphore>,
    /// Trần permit upstream theo nguồn: một sandbox không chiếm hết `upsem` của tenant khác.
    upsrc: Arc<Conns>,
    rwsem: Arc<Semaphore>,
    /// Ngân sách RAM metadata, đơn vị MiB.
    rambudget: Arc<Semaphore>,
    /// MiB RAM đang giữ theo nguồn (trần budget/4).
    ramsrc: Arc<Mutex<HashMap<String, u32>>>,
    port: u16,
}

impl Shared {
    fn now(&self) -> u64 {
        (self.cfg.now)()
    }
    fn log(&self, reg: &str, kind: &str, verdict: &str) {
        let l = format!("pkgcache route={reg} kind={kind} verdict={verdict}");
        tracing::info!("{l}");
        if let Some(s) = &self.cfg.log_sink {
            s(&l);
        }
    }
}

/// Bind trước rồi trả địa chỉ (test dùng cổng 0).
pub async fn serve_bound(
    cfg: ServerCfg,
    store: Arc<Store>,
    policy: Arc<dyn PolicyLookup>,
    upstream: Arc<UpstreamCfg>,
    metrics: Arc<Metrics>,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let l = TcpListener::bind(cfg.listen).await?;
    let addr = l.local_addr()?;
    let sh = Arc::new(Shared {
        conns: Arc::new(Conns {
            per_source: cfg.max_conns_per_source,
            total: cfg.max_conns_total,
            st: Mutex::new((0, HashMap::new())),
        }),
        upsem: Arc::new(Semaphore::new(cfg.pkg.max_upstream.max(1))),
        // shortcut: cap/nguồn = max_upstream/4 cố định; 4 nguồn vẫn chiếm hết `upsem`, và follower của một leader
        // vượt cap thừa hưởng Busy của leader (không tự thử lại bằng permit của mình).
        upsrc: Arc::new(Conns {
            per_source: (cfg.pkg.max_upstream / 4).max(1),
            total: usize::MAX,
            st: Mutex::new((0, HashMap::new())),
        }),
        rwsem: Arc::new(Semaphore::new(cfg.max_rewrite.max(1))),
        rambudget: Arc::new(Semaphore::new(cfg.ram_budget_mib.max(1))),
        ramsrc: Arc::new(Mutex::new(HashMap::new())),
        cfg,
        store,
        policy,
        up: upstream,
        m: metrics,
        flights: Arc::new(Flights::default()),
        port: addr.port(),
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
            let admit = match sh.policy.source_policy(peer.ip()) {
                None => {
                    Metrics::inc(&sh.m.denied);
                    sh.log("-", "-", "deny:source");
                    Admit::Forbidden
                }
                Some(sp) => match sh.conns.acquire(&sp.key) {
                    Some(g) => Admit::Ok(g),
                    None => {
                        Metrics::inc(&sh.m.denied);
                        sh.log("-", "-", "deny:busy");
                        Admit::Busy
                    }
                },
            };
            let (sh, admit) = (sh.clone(), Arc::new(admit));
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let (sh, admit) = (sh.clone(), admit.clone());
                    async move { Ok::<_, Infallible>(handle(sh, admit, req).await) }
                });
                let _ = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    Ok((addr, h))
}

fn status_only(code: u16) -> Resp {
    Response::builder()
        .status(code)
        .header("content-length", "0")
        .header("connection", "close")
        .body(
            Full::new(Bytes::new())
                .map_err(|e| match e {})
                .boxed_unsync(),
        )
        .unwrap()
}

const NPM_ABBREV: &str = "application/vnd.npm.install-v1+json";
const PYPI_JSON: &str = "application/vnd.pypi.simple.v1+json";

enum Served {
    File(File, Meta, &'static str),
    Pass(UpstreamResp, UpPermit, Expect),
    Tail(Tail),
    /// Metadata đọc vào RAM (hết chỗ đĩa), chưa rewrite.
    Ram(Vec<u8>, RamPermit),
}

/// Permit upstream toàn cục + phần của nguồn gọi (nhả cùng lúc).
/// Permit ngân sách RAM + phần đã tính cho nguồn (nhả cùng nhau khi Drop).
struct RamPermit {
    sem: Option<OwnedSemaphorePermit>,
    src: Option<String>,
    n: u32,
    map: Arc<Mutex<HashMap<String, u32>>>,
}

impl RamPermit {
    fn merge(&mut self, mut o: RamPermit) {
        if let (Some(a), Some(b)) = (self.sem.as_mut(), o.sem.take()) {
            a.merge(b);
        }
        self.n += o.n;
        o.n = 0;
    }
}

impl Drop for RamPermit {
    fn drop(&mut self) {
        if let (Some(s), true) = (&self.src, self.n > 0) {
            let mut g = self.map.lock().unwrap();
            if let Some(v) = g.get_mut(s) {
                *v = v.saturating_sub(self.n);
                if *v == 0 {
                    g.remove(s);
                }
            }
        }
    }
}

struct UpPermit(
    #[allow(dead_code)] OwnedSemaphorePermit,
    #[allow(dead_code)] Option<ConnGuard>,
);

tokio::task_local! {
    /// Nguồn (sandbox) của request đang xử lý (chỉ là khoá phạm vi, không giữ trạng thái); tác vụ nội bộ không có => không áp trần theo nguồn.
    static SRC: String;
}

/// Hash kỳ vọng của blob; `Skip` = không có gì để kiểm (lưu verified=false).
enum Expect {
    Skip,
    Sri(String),
    Sha256(String),
}

/// Đầu phản hồi của blob đang tải (công bố khi `store.writer()` đã thành công).
#[derive(Clone)]
struct Head {
    etag: Option<String>,
    len: Option<String>,
}

/// Nguồn tail: file tmp đang được fill ghi + kênh tiến độ.
struct Tail {
    head: Head,
    file: Arc<File>,
    prog: watch::Receiver<Prog>,
}

enum Flown {
    Done(Outcome),
    Tail(Tail),
}

fn hasher_for(e: &Expect) -> Option<verify::Hasher> {
    match e {
        Expect::Sri(_) => Some(verify::Hasher::sha512()),
        Expect::Sha256(_) => Some(verify::Hasher::sha256()),
        Expect::Skip => None,
    }
}

/// `None` = sai hash; `Some(verified)` = qua (NoSha512/Skip => verified=false).
fn verdict(e: &Expect, digest: &[u8]) -> Option<bool> {
    match e {
        Expect::Skip => Some(false),
        Expect::Sri(s) => match verify::sri_matches_digest(s, digest) {
            Sri::Match => Some(true),
            Sri::NoSha512 => Some(false),
            Sri::Mismatch => None,
        },
        Expect::Sha256(hex) => verify::to_hex(digest)
            .eq_ignore_ascii_case(hex.trim())
            .then_some(true),
    }
}

/// Kênh body tới client. Kết thúc sạch CHỈ khi producer gọi `finish()`; kênh đóng mà chưa `finish`
/// (client idle, sai hash, upstream đứt, panic) => body trả Err để hyper reset kết nối, không bao giờ
/// ghi terminator làm body cụt trông như đủ.
struct Out {
    tx: mpsc::Sender<io::Result<Bytes>>,
    done: Arc<AtomicBool>,
}

impl Out {
    /// Client không nhận quá `idle` => false (producer bỏ, nhả tài nguyên, không `finish`).
    async fn send(&self, b: Bytes, idle: Duration) -> bool {
        matches!(
            tokio::time::timeout(idle, self.tx.send(Ok(b))).await,
            Ok(Ok(()))
        )
    }
    fn finish(&self) {
        self.done.store(true, AtomicOrdering::Release);
    }
}

fn chan() -> (Out, RespBody) {
    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(4);
    let done = Arc::new(AtomicBool::new(false));
    let d2 = done.clone();
    let s = futures_util::stream::unfold((rx, false), move |(mut rx, fin)| {
        let d = d2.clone();
        async move {
            if fin {
                return None;
            }
            match rx.recv().await {
                Some(i) => Some((i.map(Frame::data), (rx, false))),
                None if d.load(AtomicOrdering::Acquire) => None,
                None => Some((Err(io::Error::other("aborted")), (rx, true))),
            }
        }
    });
    (Out { tx, done }, StreamBody::new(s).boxed_unsync())
}

fn mib(bytes: usize) -> u32 {
    bytes.div_ceil(1 << 20).max(1) as u32
}

fn empty_body() -> RespBody {
    Full::new(Bytes::new())
        .map_err(|e| match e {})
        .boxed_unsync()
}

fn kind(r: &Route) -> &'static str {
    match r.class {
        Class::Meta { .. } => "meta",
        Class::Blob => "blob",
    }
}

fn accept_for(r: &Route) -> Option<String> {
    match r.variant {
        "abbrev" => Some(NPM_ABBREV.into()),
        "json" => Some(PYPI_JSON.into()),
        _ => None,
    }
}

fn no_store(h: &[(String, String)]) -> bool {
    h.iter().any(|(k, v)| {
        k == "cache-control" && {
            let v = v.to_ascii_lowercase();
            v.contains("no-store") || v.contains("private")
        }
    })
}

fn header(h: &[(String, String)], name: &str) -> Option<String> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

fn sub(path: &str, accept: Option<&str>) -> Result<Route, Fail> {
    route("GET", path, accept).map_err(|_| Fail::Upstream)
}

/// Tên project PyPI chuẩn hoá suy từ tên file wheel/sdist.
fn pypi_project(f: &str) -> Option<String> {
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

fn npm_integrity(body: &[u8], pkg: &str, file: &str) -> Option<String> {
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

fn needs_rewrite(r: &Route) -> bool {
    matches!(r.class, Class::Meta { .. })
        && match r.reg {
            Registry::Npm | Registry::Pypi => true,
            Registry::Crates => r.upstream.path() == "/config.json",
            _ => false,
        }
}

fn rewrite_body(r: &Route, body: &[u8], host: &str, port: u16) -> Option<Vec<u8>> {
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

fn content_type(r: &Route) -> &'static str {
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

fn bytes_resp(ct: &str, body: Vec<u8>, head: bool) -> Resp {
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

fn fail_status(f: Fail) -> u16 {
    match f {
        Fail::Upstream | Fail::Integrity | Fail::Pass | Fail::NotFound => 502,
        Fail::NoRoom | Fail::Busy => 503,
    }
}

impl Shared {
    async fn lookup(self: &Arc<Self>, key: &str, touch: bool) -> Option<(File, Meta)> {
        let (sh, k) = (self.clone(), key.to_string());
        tokio::task::spawn_blocking(move || {
            let r = sh.store.get(&k);
            if touch && r.is_some() {
                sh.store.touch(&k);
            }
            r
        })
        .await
        .ok()
        .flatten()
    }

    fn fresh(&self, r: &Route, m: &Meta) -> bool {
        match r.class {
            Class::Blob => true,
            Class::Meta { ttl_secs } => self.now().saturating_sub(m.fetched_at) < ttl_secs,
        }
    }

    /// Đường nội bộ (lấy hash/metadata): không đụng metrics hits/misses; `Pass`/`NotFound` trả nguyên cho người gọi.
    async fn ensure_int(self: &Arc<Self>, r: &Route) -> Result<(File, Meta), Fail> {
        if self.off() {
            return Err(Fail::NoRoom); // cached_body then reads upstream into RAM, never the store
        }
        let key = self.store.key(&r.upstream, r.variant);
        if let Some((f, m)) = self.lookup(&key, true).await {
            if self.fresh(r, &m) {
                return Ok((f, m));
            }
        }
        self.flight(&key, r, false).await?;
        self.lookup(&key, false).await.ok_or(Fail::Upstream)
    }

    async fn ensure(
        self: &Arc<Self>,
        r: &Route,
        auth: Option<&str>,
        want_stream: bool,
    ) -> Result<Served, Fail> {
        if auth.is_some() {
            return self.pass(r, auth, Expect::Skip).await;
        }
        if self.off() {
            return self.no_store(r, true).await; // counted once: by pass() or, for RAM bodies, by handle()
        }
        let key = self.store.key(&r.upstream, r.variant);
        if let Some((f, m)) = self.lookup(&key, true).await {
            if self.fresh(r, &m) {
                Metrics::inc(&self.m.hits);
                return Ok(Served::File(f, m, "hit"));
            }
        }
        let want_tail = want_stream && matches!(r.class, Class::Blob);
        match self.flight(&key, r, want_tail).await {
            Ok(Flown::Tail(t)) => {
                Metrics::inc(&self.m.misses);
                Ok(Served::Tail(t))
            }
            Ok(Flown::Done(o)) => match self.lookup(&key, false).await {
                Some((f, m)) => {
                    // metrics theo request (follower cũng tính), không theo flight
                    let v = match o {
                        Outcome::Stored => {
                            Metrics::inc(&self.m.misses);
                            "miss"
                        }
                        Outcome::Revalidated => {
                            Metrics::inc(&self.m.revalidated);
                            "revalidated"
                        }
                        Outcome::Stale => {
                            Metrics::inc(&self.m.stale_served);
                            "stale"
                        }
                    };
                    Ok(Served::File(f, m, v))
                }
                None => Err(Fail::Upstream),
            },
            Err(Fail::NoRoom) => self.no_store(r, true).await,
            Err(Fail::Pass | Fail::NotFound) => self.no_store(r, false).await,
            Err(e) => Err(e),
        }
    }

    fn off(&self) -> bool {
        !self.cfg.enabled.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Không dùng kho (hết chỗ đĩa, hoặc server tắt cache = pass-through): metadata vẫn rewrite URL về cache host,
    /// blob vẫn kiểm hash, nhưng không đọc/ghi kho. `ram`: chỉ NoRoom hoặc tắt mới đọc metadata vào RAM để rewrite;
    /// Pass/NotFound khi cache bật => pass() như trước.
    // shortcut: khi tắt, mỗi blob tải nguồn hash không qua kho (không cache); Busy (ngân sách RAM/permit) vẫn trả 503.
    async fn no_store(self: &Arc<Self>, r: &Route, ram: bool) -> Result<Served, Fail> {
        if ram && matches!(r.class, Class::Meta { .. }) && needs_rewrite(r) {
            // Metadata vẫn phải rewrite URL về cache host (sandbox có thể không ra upstream được).
            let off = self.off();
            return match self.ram_fetch(r, 2).await {
                Ok(Some((b, p))) => Ok(Served::Ram(b, p)),
                Ok(None) if off => self.pass(r, None, Expect::Skip).await, // tắt: chuyển nguyên trạng thái upstream (404 vẫn 404)
                Ok(None) => Err(Fail::NotFound),
                Err(Fail::Pass | Fail::Upstream) if off => self.pass(r, None, Expect::Skip).await,
                Err(Fail::Pass) => self.pass(r, None, Expect::Skip).await, // quá trần RAM: pass-through trần
                Err(e) => Err(e),
            };
        }
        // shortcut: không có single-flight: mỗi request tự pass-through (mỗi cái một permit upstream).
        // Blob vẫn phải kiểm hash (spec §121); lỗi lấy hash => 502 (nhất quán với fill).
        let ex = if matches!(r.class, Class::Blob) {
            self.expected(r).await?
        } else {
            Expect::Skip
        };
        self.pass(r, None, ex).await
    }

    /// Vòng đệ quy ensure -> fill -> expected -> ensure_int phải qua dyn Send để kiểu future không tự tham chiếu.
    fn ensure_boxed<'a>(self: &'a Arc<Self>, r: &'a Route) -> EnsureFut<'a> {
        Box::pin(self.ensure_int(r))
    }

    /// Leader tải trong task riêng, không phụ thuộc client nào. `want_tail`: requester (leader hay follower)
    /// tail file tmp theo tiến độ công bố thay vì chờ commit.
    async fn flight(
        self: &Arc<Self>,
        key: &str,
        r: &Route,
        want_tail: bool,
    ) -> Result<Flown, Fail> {
        let (mut rx, leader) = self.flights.join(key);
        if let Some(l) = leader {
            let (sh, k, r, fl) = (self.clone(), key.to_string(), r.clone(), l.fl.clone());
            let src = SRC.try_with(|s| s.clone()).ok();
            tokio::spawn(async move {
                let res = match src {
                    Some(s) => SRC.scope(s, sh.fill(&k, &r, fl)).await,
                    None => sh.fill(&k, &r, fl).await,
                };
                l.finish(res);
            });
        }
        if want_tail {
            loop {
                let p = rx.prog.borrow().clone();
                if let (Some(head), Some(file)) = (p.head, p.file) {
                    return Ok(Flown::Tail(Tail {
                        head,
                        file,
                        prog: rx.prog,
                    }));
                }
                if p.end != End::Running || rx.prog.changed().await.is_err() {
                    break;
                }
            }
        }
        wait(rx.res).await.map(Flown::Done)
    }

    /// Permit upstream; vượt trần của nguồn thì Busy (các nguồn khác vẫn lấy được permit).
    fn up_permit(&self) -> Result<UpPermit, Fail> {
        let g = match SRC.try_with(|s| s.clone()) {
            Ok(s) => Some(self.upsrc.acquire(&s).ok_or(Fail::Busy)?),
            Err(_) => None,
        };
        let p = self
            .upsem
            .clone()
            .try_acquire_owned()
            .map_err(|_| Fail::Busy)?;
        Ok(UpPermit(p, g))
    }

    fn stale_ok(&self, old: &Option<Meta>) -> bool {
        old.as_ref()
            .is_some_and(|m| self.now().saturating_sub(m.fetched_at) < self.cfg.stale_secs)
    }

    fn stale_or(&self, old: Option<Meta>, count_err: bool) -> FlightRes {
        if count_err {
            Metrics::inc(&self.m.upstream_err);
        }
        if self.stale_ok(&old) {
            Ok(Outcome::Stale)
        } else {
            Err(Fail::Upstream)
        }
    }

    fn up_req(&self, r: &Route, auth: Option<String>) -> UpstreamReq {
        let max_len = match r.class {
            Class::Meta { .. } => self.cfg.pkg.max_meta_bytes,
            Class::Blob => self.cfg.pkg.max_object_bytes,
        };
        UpstreamReq {
            url: r.upstream.clone(),
            if_none_match: None,
            if_modified_since: None,
            pass_auth: auth,
            accept: accept_for(r),
            allow_hosts: allow_hosts(r.reg),
            max_len,
        }
    }

    async fn fill(self: &Arc<Self>, key: &str, r: &Route, fl: Arc<Flight>) -> FlightRes {
        let old = self.lookup(key, false).await.map(|(_, m)| m);
        if old.as_ref().is_some_and(|m| self.fresh(r, m)) {
            return Ok(Outcome::Stored); // người khác vừa commit
        }
        // Hash kỳ vọng lấy TRƯỚC khi giữ permit upstream (nó tự cần permit cho fetch của nó).
        let expect = if matches!(r.class, Class::Blob) {
            self.expected(r).await?
        } else {
            Expect::Skip
        };
        let Ok(_permit) = self.up_permit() else {
            return if self.stale_ok(&old) {
                Ok(Outcome::Stale)
            } else {
                Err(Fail::Busy)
            };
        };
        let mut req = self.up_req(r, None);
        req.if_none_match = old.as_ref().and_then(|m| m.etag.clone());
        req.if_modified_since = old.as_ref().and_then(|m| m.last_modified.clone());
        let resp = match upstream::fetch(&self.up, &req).await {
            Ok(x) => x,
            Err(_) => return self.stale_or(old, true),
        };
        match resp.status {
            304 if old.is_some() => {
                let (e, lm) = (
                    header(&resp.headers, "etag"),
                    header(&resp.headers, "last-modified"),
                );
                let ok = self.refresh(key, old.unwrap(), e, lm).await;
                return Ok(if ok {
                    Outcome::Revalidated
                } else {
                    Outcome::Stale
                });
            }
            200 => {}
            _ if old.is_some() => return self.stale_or(old, true), // 4xx/429/5xx: stale-if-error
            404 | 410 => return Err(Fail::NotFound),
            _ => return Err(Fail::Pass),
        }
        if resp.set_cookie || no_store(&resp.headers) {
            return Err(Fail::Pass);
        }
        let meta = Meta {
            url: r.upstream.to_string(),
            size: 0,
            sha256: String::new(),
            class: kind(r).into(),
            fetched_at: self.now(),
            etag: header(&resp.headers, "etag"),
            last_modified: header(&resp.headers, "last-modified"),
            verified: false,
            object: String::new(),
        };
        let tail = matches!(r.class, Class::Blob);
        let (sh, k) = (self.clone(), key.to_string());
        let res =
            tokio::task::spawn_blocking(move || sh.store_body(&k, resp, expect, meta, fl, tail))
                .await
                .map_err(|_| Fail::Upstream)?;
        match res {
            Err(Fail::Upstream) if old.is_some() => self.stale_or(old, false), // đứt giữa body
            r => r,
        }
    }

    /// Chạy trong luồng blocking, ghi tmp theo tốc độ upstream (không bị client nào cản) và công bố tiến độ.
    fn store_body(
        &self,
        key: &str,
        resp: UpstreamResp,
        expect: Expect,
        meta: Meta,
        fl: Arc<Flight>,
        tail: bool,
    ) -> FlightRes {
        let r = self.store_body_in(key, resp, expect, meta, &fl, tail);
        if r.is_err() {
            fl.prog.send_modify(|p| {
                if p.end == End::Running {
                    p.end = End::Failed; // người đang tail bị reset
                }
            });
        }
        r
    }

    fn store_body_in(
        &self,
        key: &str,
        mut resp: UpstreamResp,
        expect: Expect,
        mut meta: Meta,
        fl: &Flight,
        tail: bool,
    ) -> FlightRes {
        // Head chỉ công bố SAU khi writer mở được; writer lỗi (blob) => không cache, mỗi requester tự passthrough.
        let mut w = self
            .store
            .writer(key)
            .map_err(|_| if tail { Fail::Pass } else { Fail::NoRoom })?;
        if w.skipped() {
            // Hết chỗ đĩa (spec §121): không ghi gì (kể cả spool); requester tự pass-through (blob vẫn kiểm hash).
            Metrics::inc(&self.m.store_skipped_low_disk);
            return Err(Fail::NoRoom);
        }
        // Tail thẳng file tmp của store (được tính vào inflight/max_bytes/min_free_pct), không spool riêng.
        if tail {
            let rd = Arc::new(w.reader().map_err(|_| Fail::Pass)?);
            let head = Head {
                etag: meta.etag.clone(),
                len: header(&resp.headers, "content-length"),
            };
            fl.prog.send_modify(|p| {
                p.head = Some(head);
                p.file = Some(rd);
            });
        }
        let mut hasher = hasher_for(&expect);
        let mut written = 0u64;
        let h = tokio::runtime::Handle::current();
        loop {
            match h.block_on(resp.body.chunk()) {
                Ok(Some(c)) => {
                    Metrics::add(&self.m.bytes_upstream, c.len() as u64);
                    if let Some(hs) = hasher.as_mut() {
                        hs.update(&c);
                    }
                    // shortcut: đứt ghi giữa chừng (đầy đĩa) => reset người đang tail, chưa chuyển sang passthrough.
                    w.write(&c).map_err(|_| Fail::NoRoom)?;
                    // Chunk cuối luôn bị giữ lại: `released` chậm một chunk tới khi verify+commit xong.
                    let before = written;
                    written += c.len() as u64;
                    fl.prog.send_modify(|p| {
                        p.released = before;
                        p.written = written;
                    });
                }
                Ok(None) => break,
                Err(_) => {
                    Metrics::inc(&self.m.upstream_err);
                    return Err(Fail::Upstream);
                }
            }
        }
        drop(resp);
        let digest = hasher.map(|x| x.finish()).unwrap_or_default();
        meta.verified = match verdict(&expect, &digest) {
            Some(v) => v,
            None => {
                Metrics::inc(&self.m.verify_fail);
                return Err(Fail::Integrity);
            }
        };
        let res = match w.commit(meta) {
            Ok(PutOutcome::Committed) => {
                let s = self.store.stats();
                Metrics::set(&self.m.objects, s.entries as u64);
                Metrics::set(&self.m.stored_bytes, s.total_bytes);
                Metrics::set(&self.m.evictions, self.store.evicted());
                Ok(Outcome::Stored)
            }
            Ok(PutOutcome::Skipped) => {
                Metrics::inc(&self.m.store_skipped_low_disk);
                Err(Fail::NoRoom)
            }
            Err(_) => Err(Fail::NoRoom),
        };
        // Verify xong (và commit đã thử): nhả byte cuối; người tail kết thúc sạch.
        fl.prog.send_modify(|p| {
            p.released = p.written;
            p.end = End::Ok;
        });
        res
    }

    /// 304: ghi lại bản cũ với `fetched_at` (và ETag/Last-Modified) mới (store không có API đổi meta tại chỗ).
    /// `false` nếu ghi lại thất bại (không được báo Revalidated).
    async fn refresh(
        self: &Arc<Self>,
        key: &str,
        mut meta: Meta,
        etag: Option<String>,
        lm: Option<String>,
    ) -> bool {
        let (sh, k, now) = (self.clone(), key.to_string(), self.now());
        tokio::task::spawn_blocking(move || {
            let Some((mut f, _)) = sh.store.get(&k) else {
                return false;
            };
            let Ok(mut w) = sh.store.writer(&k) else {
                return false;
            };
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if w.write(&buf[..n]).is_err() {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }
            meta.fetched_at = now;
            if etag.is_some() {
                meta.etag = etag;
            }
            if lm.is_some() {
                meta.last_modified = lm;
            }
            matches!(w.commit(meta), Ok(PutOutcome::Committed))
        })
        .await
        .unwrap_or(false)
    }

    async fn pass(
        self: &Arc<Self>,
        r: &Route,
        auth: Option<&str>,
        expect: Expect,
    ) -> Result<Served, Fail> {
        let permit = self.up_permit()?;
        Metrics::inc(&self.m.passthrough);
        match upstream::fetch(&self.up, &self.up_req(r, auth.map(String::from))).await {
            Ok(resp) => Ok(Served::Pass(resp, permit, expect)),
            Err(_) => {
                Metrics::inc(&self.m.upstream_err);
                Err(Fail::Upstream)
            }
        }
    }

    /// Giữ chỗ trong ngân sách RAM metadata (MiB), có trần theo nguồn; thiếu/vượt => Busy (503), không đệm thêm.
    /// `own` = MiB request này đã giữ. Vượt trần nguồn chỉ được khi nguồn không giữ gì khác (`cur == own`).
    fn ram_take(&self, mib: u32, own: u32) -> Result<RamPermit, Fail> {
        let src = SRC.try_with(|s| s.clone()).ok();
        if let Some(s) = &src {
            let mut g = self.ramsrc.lock().unwrap();
            let cur = g.get(s).copied().unwrap_or(0);
            if cur + mib > self.ram_src_cap() && cur != own {
                return Err(Fail::Busy);
            }
            *g.entry(s.clone()).or_insert(0) += mib;
        }
        let mut p = RamPermit {
            sem: None,
            src: None,
            n: 0,
            map: self.ramsrc.clone(),
        };
        if let Some(s) = src {
            p.src = Some(s);
            p.n = mib;
        }
        p.sem = Some(
            self.rambudget
                .clone()
                .try_acquire_many_owned(mib)
                .map_err(|_| Fail::Busy)?,
        ); // lỗi => Drop trả phần nguồn
        Ok(p)
    }

    /// Trần RAM mỗi nguồn: budget/4. shortcut: cố định; 4 nguồn vẫn có thể chiếm hết; và một nguồn không giữ gì
    /// khác được vượt trần cho đúng một request (tới mức budget cho phép) cho tới hạn gửi `ram_send_*`.
    fn ram_src_cap(&self) -> u32 {
        (self.cfg.ram_budget_mib / 4).max(1) as u32
    }

    /// Đọc file metadata vào RAM trong luồng blocking, dưới ngân sách RAM (`mult` x size: bản gốc + bản
    /// rewrite/parse) và semaphore rewrite. Trả kèm permit để giữ tới khi gửi xong body.
    async fn heavy_file_p<T: Send + 'static>(
        self: &Arc<Self>,
        mut file: File,
        size: u64,
        mult: u32,
        f: impl FnOnce(Vec<u8>) -> T + Send + 'static,
    ) -> Result<(T, RamPermit), Fail> {
        if size > self.cfg.pkg.max_meta_bytes {
            return Err(Fail::Upstream);
        }
        let ram = self.ram_take(
            (mib(size as usize) * mult).min(self.cfg.ram_budget_mib.max(1) as u32),
            0,
        )?;
        let _p = self
            .rwsem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Fail::Busy)?;
        let r = tokio::task::spawn_blocking(move || {
            let mut b = Vec::with_capacity(size as usize);
            file.read_to_end(&mut b).map_err(|_| Fail::Upstream)?;
            Ok(f(b))
        })
        .await
        .map_err(|_| Fail::Upstream)??;
        Ok((r, ram))
    }

    /// Đường parse (serde_json::Value ~ 3x): dùng cho hash/metadata nội bộ.
    async fn heavy_file<T: Send + 'static>(
        self: &Arc<Self>,
        file: File,
        size: u64,
        f: impl FnOnce(Vec<u8>) -> T + Send + 'static,
    ) -> Result<T, Fail> {
        Ok(self.heavy_file_p(file, size, 3, f).await?.0)
    }

    /// Hết chỗ đĩa: tải metadata thẳng vào RAM (trần `max_meta_bytes`), không lưu. Fetch KHÔNG giữ `rwsem`;
    /// RAM tính dần vào ngân sách (cộng headroom tới `mult` x cho rewrite/parse, không quá budget) và trả kèm permit.
    async fn ram_fetch(
        self: &Arc<Self>,
        r: &Route,
        mult: u32,
    ) -> Result<Option<(Vec<u8>, RamPermit)>, Fail> {
        let budget = self.cfg.ram_budget_mib.max(1) as u32;
        let mut permit = self.ram_take(1, 0)?;
        let mut charged = 1u32;
        let _up = self.up_permit()?;
        let mut resp = upstream::fetch(&self.up, &self.up_req(r, None))
            .await
            .map_err(|_| {
                Metrics::inc(&self.m.upstream_err);
                Fail::Upstream
            })?;
        match resp.status {
            200 if !resp.set_cookie && !no_store(&resp.headers) => {}
            404 | 410 => return Ok(None),
            _ => return Err(Fail::Upstream),
        }
        let cap = self.cfg.pkg.max_meta_bytes as usize;
        let hint = header(&resp.headers, "content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        // Tính ngân sách theo content-length TRƯỚC khi cấp phát (quá ngân sách => Busy, không cấp phát).
        let want = mib(hint.min(cap));
        if want > charged {
            permit.merge(self.ram_take(want - charged, permit.n)?);
            charged = want;
        }
        let mut buf = Vec::with_capacity(hint.min(cap));
        loop {
            match resp.body.chunk().await {
                Ok(Some(c)) => {
                    buf.extend_from_slice(&c);
                    if buf.len() > cap {
                        return Err(Fail::Pass); // quá trần RAM: người gọi tự pass-through/lỗi
                    }
                    let m = mib(buf.len());
                    if m > charged {
                        permit.merge(self.ram_take(m - charged, permit.n)?);
                        charged = m;
                    }
                }
                Ok(None) => break,
                Err(_) => return Err(Fail::Upstream),
            }
        }
        let extra = (charged * (mult - 1)).min(budget.saturating_sub(charged));
        if extra > 0 {
            permit.merge(self.ram_take(extra, permit.n)?); // headroom cho bản rewrite/parse
        }
        Ok(Some((buf, permit)))
    }

    async fn ram_body<T: Send + 'static>(
        self: &Arc<Self>,
        r: &Route,
        f: impl FnOnce(Vec<u8>) -> T + Send + 'static,
    ) -> Result<Option<T>, Fail> {
        let Some((b, _ram)) = self.ram_fetch(r, 3).await? else {
            return Ok(None);
        };
        tokio::task::spawn_blocking(move || Some(f(b)))
            .await
            .map_err(|_| Fail::Upstream)
    }

    /// Gửi body RAM theo khúc qua `chan`; permit RAM nhả khi gửi xong, client im quá `client_idle`, hoặc quá
    /// hạn tổng (`ram_send_base` + size / `ram_send_min_bps`) để trickle reader không giữ ngân sách mãi.
    fn ram_resp(&self, ct: &'static str, body: Vec<u8>, head: bool, ram: RamPermit) -> Resp {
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
    async fn cached_body<T: Send + 'static>(
        self: &Arc<Self>,
        r: &Route,
        f: impl FnOnce(Vec<u8>) -> T + Send + 'static,
    ) -> Result<Option<T>, Fail> {
        match self.ensure_boxed(r).await {
            Ok((file, m)) => Ok(Some(self.heavy_file(file, m.size, f).await?)),
            Err(Fail::NoRoom) => self.ram_body(r, f).await.map_err(|e| {
                if matches!(e, Fail::Pass) {
                    Fail::Upstream
                } else {
                    e
                }
            }), // hết chỗ đĩa: đọc vào RAM, không lưu
            Err(Fail::NotFound) => Ok(None),
            Err(Fail::Pass) => Err(Fail::Upstream), // 5xx/429/403/set-cookie: không lưu blob chưa kiểm
            Err(e) => Err(e),
        }
    }

    async fn hash_from(
        self: &Arc<Self>,
        path: String,
        pick: impl FnOnce(&str) -> Option<String> + Send + 'static,
    ) -> Result<Expect, Fail> {
        let r = sub(&path, None)?;
        let got = self
            .cached_body(&r, move |b| pick(&String::from_utf8_lossy(&b)))
            .await?;
        Ok(got.flatten().map_or(Expect::Skip, Expect::Sha256))
    }

    /// Hash kỳ vọng của blob, lấy qua chính cache (metadata/SUMS từ upstream HTTPS). Lấy lỗi => không lưu.
    async fn expected(self: &Arc<Self>, r: &Route) -> Result<Expect, Fail> {
        match &r.verify {
            VerifyHint::None => Ok(Expect::Skip),
            VerifyHint::NpmIntegrity { pkg, file } => {
                let pr = sub(
                    &format!("/npm/{}", pkg.replace('/', "%2f")),
                    Some(NPM_ABBREV),
                )?;
                let (p, f) = (pkg.clone(), file.clone());
                let got = self
                    .cached_body(&pr, move |b| npm_integrity(&b, &p, &f))
                    .await?;
                Ok(got.flatten().map_or(Expect::Skip, Expect::Sri))
            }
            VerifyHint::PypiFile { filename } => {
                let Some(proj) = pypi_project(filename) else {
                    return Ok(Expect::Skip);
                };
                let f = filename.clone();
                self.hash_from(format!("/pypi/simple/{proj}/"), move |t| {
                    rewrite::pypi_html(t, "ctcache", 0).1.remove(&f)
                })
                .await
            }
            VerifyHint::CrateCksum { name, vers } => {
                let n = name.to_ascii_lowercase();
                let p = match n.len() {
                    1 => format!("1/{n}"),
                    2 => format!("2/{n}"),
                    3 => format!("3/{}/{n}", &n[..1]),
                    _ => format!("{}/{}/{n}", &n[..2], &n[2..4]),
                };
                let (nm, v) = (name.clone(), vers.clone());
                self.hash_from(format!("/crates/index/{p}"), move |t| {
                    verify::crate_cksum(t, &nm, &v)
                })
                .await
            }
            VerifyHint::NodeShasums { version, file } => {
                let f = file.clone();
                self.hash_from(format!("/node/dist/{version}/SHASUMS256.txt"), move |t| {
                    verify::parse_sums(t).remove(&f)
                })
                .await
            }
            VerifyHint::PbsSums { tag, asset } => {
                let a = asset.clone();
                self.hash_from(format!("/pbs/{tag}/SHA256SUMS"), move |t| {
                    verify::parse_sums(t).remove(&a)
                })
                .await
            }
        }
    }

    async fn file_resp(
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
    fn tail_resp(self: &Arc<Self>, r: &Route, t: Tail) -> Resp {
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

    fn pass_resp(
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

async fn handle(sh: Arc<Shared>, admit: Arc<Admit>, req: Request<hyper::body::Incoming>) -> Resp {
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

#[cfg(test)]
mod tests {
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
    fn npm_up(
        integ: String,
        tgz: &'static [u8],
    ) -> impl Fn(&str) -> Vec<u8> + Send + Sync + 'static {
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
        s.write_all(format!("GET {DEB} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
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
}
