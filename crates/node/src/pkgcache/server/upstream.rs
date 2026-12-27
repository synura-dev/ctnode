use super::handlers::{
    accept_for, header, kind, needs_rewrite, no_store, npm_integrity, pypi_project, sub,
};
use super::*;
use crate::pkgcache::{
    allow_hosts, rewrite,
    store::PutOutcome,
    upstream::{self, UpstreamReq},
    verify, Class, Route, VerifyHint,
};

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

    pub(super) async fn ensure(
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
        let res = self.store_body(key, resp, expect, meta, fl, tail).await;
        match res {
            Err(Fail::Upstream) if old.is_some() => self.stale_or(old, false), // đứt giữa body
            r => r,
        }
    }

    /// Đọc chunk async trên runtime, chỉ tách `spawn_blocking` cho các thao tác đĩa ngắn (không giữ
    /// blocking thread suốt thời gian tải upstream) và công bố tiến độ.
    async fn store_body(
        self: &Arc<Self>,
        key: &str,
        resp: UpstreamResp,
        expect: Expect,
        meta: Meta,
        fl: Arc<Flight>,
        tail: bool,
    ) -> FlightRes {
        let r = self.store_body_in(key, resp, expect, meta, &fl, tail).await;
        if r.is_err() {
            fl.prog.send_modify(|p| {
                if p.end == End::Running {
                    p.end = End::Failed; // người đang tail bị reset
                }
            });
        }
        r
    }

    async fn store_body_in(
        self: &Arc<Self>,
        key: &str,
        mut resp: UpstreamResp,
        expect: Expect,
        mut meta: Meta,
        fl: &Flight,
        tail: bool,
    ) -> FlightRes {
        // Head chỉ công bố SAU khi writer mở được; writer lỗi (blob) => không cache, mỗi requester tự passthrough.
        let (store, k) = (self.store.clone(), key.to_string());
        let etag = meta.etag.clone();
        let content_len = header(&resp.headers, "content-length");
        let opened = tokio::task::spawn_blocking(move || {
            let w = store
                .writer_owned(&k)
                .map_err(|_| if tail { Fail::Pass } else { Fail::NoRoom })?;
            if w.skipped() {
                return Ok(None);
            }
            // Tail thẳng file tmp của store (được tính vào inflight/max_bytes/min_free_pct), không spool riêng.
            let head = if tail {
                let rd = Arc::new(w.reader().map_err(|_| Fail::Pass)?);
                Some((
                    Head {
                        etag,
                        len: content_len,
                    },
                    rd,
                ))
            } else {
                None
            };
            Ok(Some((w, head)))
        })
        .await
        .map_err(|_| Fail::Upstream)??;
        let Some((w, head)) = opened else {
            // Hết chỗ đĩa (spec §121): không ghi gì (kể cả spool); requester tự pass-through (blob vẫn kiểm hash).
            Metrics::inc(&self.m.store_skipped_low_disk);
            return Err(Fail::NoRoom);
        };
        if let Some((head, rd)) = head {
            fl.prog.send_modify(|p| {
                p.head = Some(head);
                p.file = Some(rd);
            });
        }
        let mut state = Some((w, hasher_for(&expect)));
        let mut written = 0u64;
        loop {
            match resp.body.chunk().await {
                Ok(Some(c)) => {
                    let chunk_len = c.len() as u64;
                    Metrics::add(&self.m.bytes_upstream, chunk_len);
                    let (mut w, mut hs) = state.take().expect("writer present while streaming");
                    // shortcut: đứt ghi giữa chừng (đầy đĩa) => reset người đang tail, chưa chuyển sang passthrough.
                    let wrote = tokio::task::spawn_blocking(move || {
                        if let Some(h) = hs.as_mut() {
                            h.update(&c);
                        }
                        w.write(&c).map(|()| (w, hs))
                    })
                    .await
                    .map_err(|_| Fail::Upstream)?;
                    match wrote {
                        Ok(next) => state = Some(next),
                        Err(_) => return Err(Fail::NoRoom),
                    }
                    // Chunk cuối luôn bị giữ lại: `released` chậm một chunk tới khi verify+commit xong.
                    let before = written;
                    written += chunk_len;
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
        let (w, hasher) = state.take().expect("writer present at commit");
        let digest = hasher.map(|x| x.finish()).unwrap_or_default();
        meta.verified = match verdict(&expect, &digest) {
            Some(v) => v,
            None => {
                Metrics::inc(&self.m.verify_fail);
                return Err(Fail::Integrity);
            }
        };
        let store = self.store.clone();
        let committed = tokio::task::spawn_blocking(move || {
            let outcome = w.commit(meta)?;
            Ok::<_, io::Error>((outcome, store.stats(), store.evicted()))
        })
        .await
        .map_err(|_| Fail::Upstream)?;
        let res = match committed {
            Ok((PutOutcome::Committed, s, ev)) => {
                Metrics::set(&self.m.objects, s.entries as u64);
                Metrics::set(&self.m.stored_bytes, s.total_bytes);
                Metrics::set(&self.m.evictions, ev);
                Ok(Outcome::Stored)
            }
            Ok((PutOutcome::Skipped, _, _)) => {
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
    pub(super) async fn heavy_file_p<T: Send + 'static>(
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
}
