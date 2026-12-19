//! Listener HTTP/1 của pkgcache (T5): nguồn -> route -> cache/single-flight -> upstream.
//! Quy tắc scale giai đoạn A: mọi trạng thái RAM (metrics, single-flight, đếm kết nối) nằm trong struct
//! có interface rõ, không static toàn cục. Log chỉ `route/kind/verdict` (không path, tên gói, key, header).

mod handlers;
mod upstream;

#[cfg(test)]
mod tests;

use handlers::handle;

use super::{
    metrics::Metrics,
    store::{Meta, Store},
    upstream::{UpstreamCfg, UpstreamResp},
    verify::{self, Sri},
    PkgCacheCfg,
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


fn fail_status(f: Fail) -> u16 {
    match f {
        Fail::Upstream | Fail::Integrity | Fail::Pass | Fail::NotFound => 502,
        Fail::NoRoom | Fail::Busy => 503,
    }
}

