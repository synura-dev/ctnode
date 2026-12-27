//! Kho nội dung trên đĩa, LRU (T2).
//! Tên file chỉ là hex sha256 của (url, variant) cộng nonce: không bao giờ chứa ký tự từ URL.
//! Điểm commit duy nhất là rename `<key>.json` (meta); meta ghi tên object `<key>.<nonce>` mà nó trỏ tới,
//! nên reader luôn thấy cặp meta/body khớp nhau, và object mồ côi được dọn khi mở lại.
use super::PkgCacheCfg;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Meta {
    pub url: String,
    pub size: u64,
    pub sha256: String,
    /// "meta" hoặc "blob".
    pub class: String,
    pub fetched_at: u64,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub verified: bool,
    /// Tên file object `<key>.<nonce>`; do `commit` điền.
    #[serde(default)]
    pub object: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    Committed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub entries: usize,
    pub total_bytes: u64,
}

struct Entry {
    size: u64,
    tick: u64,
    object: String,
}

#[derive(Default)]
struct Inner {
    idx: HashMap<String, Entry>,
    total: u64,
    tick: u64,
}

/// Trả `(tổng, còn trống)` byte của phân vùng chứa đường dẫn. Lỗi -> coi như hết chỗ (fail-closed).
pub type FreeFn = Box<dyn Fn(&Path) -> io::Result<(u64, u64)> + Send + Sync>;

pub struct Store {
    dir: PathBuf,
    cfg: PkgCacheCfg,
    free: FreeFn,
    /// Byte các tmp đang ghi dở, tính vào ngân sách dung lượng trống.
    inflight: AtomicU64,
    /// Tổng số object đã bị evict (server đưa vào metric `evictions`).
    evicted: AtomicU64,
    inner: Mutex<Inner>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn is_hex(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid_key(k: &str) -> bool {
    k.len() == 64 && is_hex(k)
}

/// `<key>.<16 hex>`
fn valid_object(key: &str, name: &str) -> bool {
    name.strip_prefix(key)
        .and_then(|r| r.strip_prefix('.'))
        .is_some_and(|n| n.len() == 16 && is_hex(n))
}

fn statvfs_free(p: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let fr = st.f_frsize as u64;
    Ok((st.f_blocks as u64 * fr, st.f_bavail as u64 * fr))
}

impl Store {
    pub fn open(dir: &Path, cfg: PkgCacheCfg) -> io::Result<Store> {
        Self::open_with(dir, cfg, Box::new(statvfs_free))
    }

    pub fn open_with(dir: &Path, cfg: PkgCacheCfg, free: FreeFn) -> io::Result<Store> {
        fs::create_dir_all(dir.join("objects"))?;
        let tmp = dir.join("tmp");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        let s = Store {
            dir: dir.to_path_buf(),
            cfg,
            free,
            inflight: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            inner: Mutex::new(Inner::default()),
        };
        s.rescan()?;
        Ok(s)
    }

    fn shard(&self, key: &str) -> PathBuf {
        self.dir.join("objects").join(&key[..2])
    }

    fn meta_path(&self, key: &str) -> PathBuf {
        self.shard(key).join(format!("{key}.json"))
    }

    fn has_room(&self, inflight: u64) -> bool {
        match (self.free)(&self.dir) {
            Ok((total, avail)) if total > 0 => {
                (avail.saturating_sub(inflight) as u128) * 100
                    >= total as u128 * self.cfg.min_free_pct as u128
            }
            _ => false,
        }
    }

    /// Đọc meta trước, rồi mở đúng object meta chỉ tới.
    fn read_meta(&self, key: &str) -> Option<(File, Meta)> {
        let meta: Meta = serde_json::from_slice(&fs::read(self.meta_path(key)).ok()?).ok()?;
        if !valid_object(key, &meta.object) {
            return None;
        }
        let f = File::open(self.shard(key).join(&meta.object)).ok()?;
        (f.metadata().ok()?.len() == meta.size).then_some((f, meta))
    }

    fn drop_files(&self, key: &str, object: &str) {
        let _ = fs::remove_file(self.meta_path(key));
        let _ = fs::remove_file(self.shard(key).join(object));
    }

    fn rescan(&self) -> io::Result<()> {
        let mut found: Vec<(SystemTime, String, u64, String)> = Vec::new();
        for sub in fs::read_dir(self.dir.join("objects"))?.flatten() {
            let Ok(rd) = fs::read_dir(sub.path()) else {
                continue;
            };
            let shard = sub.file_name().to_string_lossy().into_owned();
            let files: Vec<_> = rd.flatten().collect();
            let mut live: HashSet<String> = HashSet::new();
            for e in &files {
                let name = e.file_name().to_string_lossy().into_owned();
                let Some(key) = name.strip_suffix(".json") else {
                    continue;
                };
                if !valid_key(key) || key[..2] != shard {
                    continue;
                }
                match self.read_meta(key) {
                    Some((f, m)) => {
                        let mt = f
                            .metadata()
                            .and_then(|x| x.modified())
                            .unwrap_or(SystemTime::UNIX_EPOCH);
                        live.insert(m.object.clone());
                        found.push((mt, key.to_string(), m.size, m.object));
                    }
                    None => {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
            // mọi thứ không được meta hợp lệ tham chiếu (object mồ côi, meta hỏng, rác) bị xoá.
            for e in &files {
                let name = e.file_name().to_string_lossy().into_owned();
                if !live.contains(&name) && !found.iter().any(|f| format!("{}.json", f.1) == name) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        found.sort();
        let mut g = self.inner.lock().unwrap();
        for (_, key, size, object) in found {
            g.tick += 1;
            let tick = g.tick;
            g.total += size;
            g.idx.insert(key, Entry { size, tick, object });
        }
        Ok(())
    }

    pub fn key(&self, upstream: &url::Url, variant: &str) -> String {
        let mut h = Sha256::new();
        h.update(upstream.as_str().as_bytes());
        h.update(b"\n");
        h.update(variant.as_bytes());
        hex(&h.finalize())
    }

    /// Lỗi đọc meta/object chỉ là miss (không xoá kiểu check-then-act; rescan/commit sẽ dọn).
    pub fn get(&self, key: &str) -> Option<(File, Meta)> {
        if !valid_key(key) || !self.inner.lock().unwrap().idx.contains_key(key) {
            return None;
        }
        self.read_meta(key)
    }

    /// Hết chỗ hoặc đo lỗi: trả writer "bỏ qua" (không tạo file, `commit` -> `Skipped`).
    pub fn writer(&self, key: &str) -> io::Result<TmpWriter<'_>> {
        self.open_writer(StoreRef::Borrowed(self), key)
    }

    /// Như `writer`, giữ `Arc<Store>` để có thể đưa qua `spawn_blocking` giữa các chunk async.
    pub fn writer_owned(
        self: &std::sync::Arc<Self>,
        key: &str,
    ) -> io::Result<TmpWriter<'static>> {
        self.open_writer(StoreRef::Owned(self.clone()), key)
    }

    fn open_writer<'a>(&self, store: StoreRef<'a>, key: &str) -> io::Result<TmpWriter<'a>> {
        if !valid_key(key) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad key"));
        }
        let nonce: u64 = rand::random();
        let name = format!("{key}.{nonce:016x}");
        let path = self.dir.join("tmp").join(&name);
        let file = if self.has_room(self.inflight.load(Ordering::Relaxed)) {
            Some(File::create(&path)?)
        } else {
            None
        };
        Ok(TmpWriter {
            store,
            key: key.to_string(),
            name,
            path,
            file,
            hasher: Sha256::new(),
            written: 0,
            done: false,
        })
    }

    pub fn touch(&self, key: &str) {
        let mut g = self.inner.lock().unwrap();
        g.tick += 1;
        let tick = g.tick;
        if let Some(e) = g.idx.get_mut(key) {
            e.tick = tick;
            if let Ok(f) = File::options()
                .write(true)
                .open(self.shard(key).join(&e.object))
            {
                let _ = f.set_modified(SystemTime::now());
            }
        }
    }

    /// Trả số object đã xoá.
    pub fn evict_to_fit(&self) -> usize {
        let mut g = self.inner.lock().unwrap();
        if g.total <= self.cfg.max_bytes {
            return 0;
        }
        let mut n = 0;
        let target = self.cfg.max_bytes / 10 * 9;
        let mut order: Vec<(u64, String)> =
            g.idx.iter().map(|(k, e)| (e.tick, k.clone())).collect();
        order.sort();
        for (_, k) in order {
            if g.total <= target {
                break;
            }
            if let Some(e) = g.idx.remove(&k) {
                g.total -= e.size;
                self.drop_files(&k, &e.object);
                n += 1;
            }
        }
        n
    }

    pub fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> Stats {
        let g = self.inner.lock().unwrap();
        Stats {
            entries: g.idx.len(),
            total_bytes: g.total,
        }
    }

    pub fn remove(&self, key: &str) {
        if !valid_key(key) {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.idx.remove(key) {
            g.total -= e.size;
            self.drop_files(key, &e.object);
        }
    }
}

enum StoreRef<'a> {
    Borrowed(&'a Store),
    Owned(std::sync::Arc<Store>),
}

impl std::ops::Deref for StoreRef<'_> {
    type Target = Store;
    fn deref(&self) -> &Store {
        match self {
            StoreRef::Borrowed(s) => s,
            StoreRef::Owned(s) => s,
        }
    }
}

pub struct TmpWriter<'a> {
    store: StoreRef<'a>,
    key: String,
    name: String,
    path: PathBuf,
    /// None = writer bị bỏ qua vì hết chỗ.
    file: Option<File>,
    hasher: Sha256,
    written: u64,
    done: bool,
}

impl TmpWriter<'_> {
    /// Writer bị bỏ qua (hết chỗ): không có file tmp.
    pub fn skipped(&self) -> bool {
        self.file.is_none()
    }

    /// Mở lại file tmp để đọc (fd vẫn hợp lệ sau rename khi commit và khi Drop xoá tên).
    pub fn reader(&self) -> io::Result<File> {
        if self.file.is_none() {
            return Err(io::Error::other("writer skipped"));
        }
        File::open(&self.path)
    }

    pub fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        let Some(f) = self.file.as_mut() else {
            return Ok(());
        };
        f.write_all(buf)?;
        self.hasher.update(buf);
        self.written += buf.len() as u64;
        self.store
            .inflight
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// fsync tmp, rename object (tên theo nonce) rồi rename meta: rename meta là điểm commit duy nhất.
    /// Hai writer cùng key: commit sau thắng, object cũ bị xoá sau khi meta mới đã có hiệu lực.
    pub fn commit(mut self, mut meta: Meta) -> io::Result<PutOutcome> {
        let s = &*self.store;
        let Some(file) = self.file.take() else {
            return Ok(PutOutcome::Skipped);
        };
        if !s.has_room(0) {
            return Ok(PutOutcome::Skipped);
        }
        file.sync_all()?;
        meta.size = self.written;
        meta.sha256 = hex(&self.hasher.clone().finalize());
        meta.object = self.name.clone();
        let mtmp = self.path.with_extension("meta");
        let res = (|| -> io::Result<Option<Entry>> {
            let mut f = File::create(&mtmp)?;
            f.write_all(&serde_json::to_vec(&meta).map_err(io::Error::other)?)?;
            f.sync_all()?;
            let mut g = s.inner.lock().unwrap();
            fs::create_dir_all(s.shard(&self.key))?;
            let obj = s.shard(&self.key).join(&self.name);
            fs::rename(&self.path, &obj)?;
            if let Err(e) = fs::rename(&mtmp, s.meta_path(&self.key)) {
                let _ = fs::remove_file(&obj);
                return Err(e);
            }
            self.done = true;
            g.tick += 1;
            let tick = g.tick;
            let old = g.idx.insert(
                self.key.clone(),
                Entry {
                    size: meta.size,
                    tick,
                    object: self.name.clone(),
                },
            );
            if let Some(o) = &old {
                g.total -= o.size;
            }
            g.total += meta.size;
            Ok(old)
        })();
        let _ = fs::remove_file(&mtmp);
        if let Some(old) = res? {
            let _ = fs::remove_file(s.shard(&self.key).join(old.object));
        }
        let n = s.evict_to_fit();
        s.evicted.fetch_add(n as u64, Ordering::Relaxed);
        Ok(PutOutcome::Committed)
    }
}

impl Drop for TmpWriter<'_> {
    fn drop(&mut self) {
        self.store
            .inflight
            .fetch_sub(self.written, Ordering::Relaxed);
        if !self.done {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn cfg(max: u64) -> PkgCacheCfg {
        PkgCacheCfg {
            max_bytes: max,
            min_free_pct: 10,
            ..Default::default()
        }
    }
    fn open(d: &Path, max: u64) -> Store {
        Store::open_with(d, cfg(max), Box::new(|_| Ok((100, 100)))).unwrap()
    }
    fn meta(url: &str) -> Meta {
        Meta {
            url: url.into(),
            size: 0,
            sha256: String::new(),
            class: "blob".into(),
            fetched_at: 1,
            etag: Some("e".into()),
            last_modified: None,
            verified: true,
            object: String::new(),
        }
    }
    fn put(s: &Store, url: &str, data: &[u8]) -> String {
        let u = url::Url::parse(url).unwrap();
        let k = s.key(&u, "");
        let mut w = s.writer(&k).unwrap();
        w.write(data).unwrap();
        assert_eq!(w.commit(meta(url)).unwrap(), PutOutcome::Committed);
        k
    }
    fn walk(p: &Path) -> usize {
        fs::read_dir(p)
            .unwrap()
            .flatten()
            .map(|e| {
                if e.path().is_dir() {
                    walk(&e.path())
                } else {
                    1
                }
            })
            .sum()
    }

    #[test]
    fn put_get_roundtrip_and_name() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), 1 << 30);
        let url = "https://registry.npmjs.org/@a/b?x=../../etc";
        let k = put(&s, url, b"hello");
        let (mut f, m) = s.get(&k).unwrap();
        let mut b = Vec::new();
        f.read_to_end(&mut b).unwrap();
        assert_eq!(b, b"hello");
        assert_eq!(m.size, 5);
        assert_eq!(m.url, url);
        assert_eq!(m.sha256, hex(&Sha256::digest(b"hello")));
        assert!(valid_object(&k, &m.object));
        let p = d.path().join("objects").join(&k[..2]).join(&m.object);
        assert!(p.exists());
        assert!(k.len() == 64 && k.bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(!p.to_string_lossy().contains("npmjs"));
        assert!(s.get("../../etc/passwd").is_none());
    }

    #[test]
    fn key_uses_newline_separator() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), 1 << 30);
        let u = url::Url::parse("https://x.io/a").unwrap();
        let mut h = Sha256::new();
        h.update(b"https://x.io/a\nabbrev");
        assert_eq!(s.key(&u, "abbrev"), hex(&h.finalize()));
    }

    #[test]
    fn dropped_writer_leaves_nothing() {
        let d = tempfile::tempdir().unwrap();
        {
            let s = open(d.path(), 1 << 30);
            let k = s.key(&url::Url::parse("https://x.io/a").unwrap(), "");
            let mut w = s.writer(&k).unwrap();
            w.write(b"half").unwrap();
        }
        assert_eq!(walk(&d.path().join("objects")), 0);
        assert_eq!(walk(&d.path().join("tmp")), 0);
        fs::write(d.path().join("tmp").join("junk"), b"x").unwrap();
        let _s = open(d.path(), 1 << 30);
        assert_eq!(walk(&d.path().join("tmp")), 0);
    }

    #[test]
    fn evicts_lru_to_90pct_and_touch_orders() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), 100);
        let a = put(&s, "https://x.io/a", &[0; 30]);
        let b = put(&s, "https://x.io/b", &[0; 30]);
        let c = put(&s, "https://x.io/c", &[0; 30]);
        s.touch(&a); // b là ít dùng nhất
                     // commit tự gọi evict_to_fit: 120 > 100 -> xoá b (ít dùng nhất) về 90.
        let e = put(&s, "https://x.io/e", &[0; 30]);
        assert!(s.stats().total_bytes <= 90);
        assert!(s.get(&b).is_none());
        assert!(s.get(&c).is_some());
        assert!(s.get(&a).is_some());
        assert!(s.get(&e).is_some());
        assert_eq!(
            s.stats(),
            Stats {
                entries: 3,
                total_bytes: 90
            }
        );
        assert_eq!(walk(&d.path().join("objects")), 6);
    }

    #[test]
    fn evict_returns_count_and_reader_survives_commit() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), 100);
        put(&s, "https://x.io/a", &[0; 30]);
        put(&s, "https://x.io/b", &[0; 30]);
        put(&s, "https://x.io/c", &[0; 30]);
        assert_eq!(s.evicted(), 0);
        let u = url::Url::parse("https://x.io/e").unwrap();
        let mut w = s.writer(&s.key(&u, "")).unwrap();
        w.write(&[7; 30]).unwrap();
        let mut r = w.reader().unwrap();
        w.commit(meta("https://x.io/e")).unwrap();
        assert_eq!(s.evicted(), 1);
        assert_eq!(s.evict_to_fit(), 0);
        let mut b = vec![];
        r.read_to_end(&mut b).unwrap();
        assert_eq!(b, vec![7; 30]);
    }

    #[test]
    fn reopen_rebuilds_index() {
        let d = tempfile::tempdir().unwrap();
        let (a, b);
        {
            let s = open(d.path(), 1 << 30);
            a = put(&s, "https://x.io/a", &[1; 10]);
            b = put(&s, "https://x.io/b", &[2; 20]);
        }
        let s = open(d.path(), 1 << 30);
        assert_eq!(
            s.stats(),
            Stats {
                entries: 2,
                total_bytes: 30
            }
        );
        assert!(s.get(&a).is_some() && s.get(&b).is_some());
    }

    #[test]
    fn corrupt_or_mismatched_meta_dropped() {
        let d = tempfile::tempdir().unwrap();
        let (a, b, c);
        let (ob, _oc);
        {
            let s = open(d.path(), 1 << 30);
            a = put(&s, "https://x.io/a", &[1; 10]);
            b = put(&s, "https://x.io/b", &[2; 20]);
            c = put(&s, "https://x.io/c", &[3; 5]);
            ob = s.get(&b).unwrap().1.object;
            _oc = s.get(&c).unwrap().1.object;
        }
        let mp = |k: &str| {
            d.path()
                .join("objects")
                .join(&k[..2])
                .join(format!("{k}.json"))
        };
        let op = d.path().join("objects").join(&b[..2]).join(&ob);
        fs::write(mp(&a), b"{not json").unwrap();
        fs::write(&op, [2u8; 21]).unwrap(); // size lệch meta
        let s = open(d.path(), 1 << 30);
        assert!(s.get(&a).is_none() && s.get(&b).is_none());
        assert!(s.get(&c).is_some());
        assert_eq!(
            s.stats(),
            Stats {
                entries: 1,
                total_bytes: 5
            }
        );
        assert!(!op.exists());
        assert_eq!(walk(&d.path().join("objects")), 2);
    }

    #[test]
    fn low_free_space_skips() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open_with(d.path(), cfg(1 << 30), Box::new(|_| Ok((100, 5)))).unwrap();
        let k = s.key(&url::Url::parse("https://x.io/a").unwrap(), "");
        let mut w = s.writer(&k).unwrap();
        w.write(b"data").unwrap();
        assert_eq!(
            w.commit(meta("https://x.io/a")).unwrap(),
            PutOutcome::Skipped
        );
        assert!(s.get(&k).is_none());
        assert_eq!(walk(&d.path().join("objects")), 0);
        assert_eq!(walk(&d.path().join("tmp")), 0);
    }

    #[test]
    fn free_probe_error_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open_with(
            d.path(),
            cfg(1 << 30),
            Box::new(|_| Err(io::Error::other("boom"))),
        )
        .unwrap();
        let k = s.key(&url::Url::parse("https://x.io/a").unwrap(), "");
        let mut w = s.writer(&k).unwrap();
        w.write(b"data").unwrap();
        assert_eq!(
            w.commit(meta("https://x.io/a")).unwrap(),
            PutOutcome::Skipped
        );
        assert!(s.get(&k).is_none());
        assert_eq!(walk(&d.path().join("tmp")), 0);
    }

    #[test]
    fn inflight_tmp_counts_against_budget() {
        let d = tempfile::tempdir().unwrap();
        // total 1000, trống 200, min 10% => dư 100 byte; writer thứ nhất ghi 150 -> writer thứ hai bị bỏ qua.
        let s = Store::open_with(d.path(), cfg(1 << 30), Box::new(|_| Ok((1000, 200)))).unwrap();
        let u = url::Url::parse("https://x.io/a").unwrap();
        let mut w1 = s.writer(&s.key(&u, "1")).unwrap();
        w1.write(&[0; 150]).unwrap();
        let w2 = s.writer(&s.key(&u, "2")).unwrap();
        assert_eq!(
            w2.commit(meta("https://x.io/a")).unwrap(),
            PutOutcome::Skipped
        );
    }

    #[test]
    fn two_writers_same_key_last_wins_consistent() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), 1 << 30);
        let u = url::Url::parse("https://x.io/a").unwrap();
        let k = s.key(&u, "");
        let mut w1 = s.writer(&k).unwrap();
        let mut w2 = s.writer(&k).unwrap();
        w1.write(b"first").unwrap();
        w2.write(b"second!").unwrap();
        w1.commit(meta("https://x.io/a")).unwrap();
        w2.commit(meta("https://x.io/a")).unwrap();
        let (mut f, m) = s.get(&k).unwrap();
        let mut b = Vec::new();
        f.read_to_end(&mut b).unwrap();
        assert_eq!(b, b"second!");
        assert_eq!(m.size, 7);
        assert_eq!(
            s.stats(),
            Stats {
                entries: 1,
                total_bytes: 7
            }
        );
        assert_eq!(walk(&d.path().join("tmp")), 0);
        assert_eq!(walk(&d.path().join("objects")), 2); // object cũ đã bị xoá
    }

    #[test]
    fn replacing_object_keeps_reader_pair_consistent() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), 1 << 30);
        let k = put(&s, "https://x.io/a", b"old body");
        let (mut f_old, m_old) = s.get(&k).unwrap();
        put(&s, "https://x.io/a", b"brand new body!");
        // reader đã mở trước khi thay vẫn thấy cặp cũ khớp sha
        let mut b = Vec::new();
        f_old.read_to_end(&mut b).unwrap();
        assert_eq!(b, b"old body");
        assert_eq!(m_old.sha256, hex(&Sha256::digest(&b)));
        // reader sau khi thay thấy cặp mới khớp sha
        let (mut f_new, m_new) = s.get(&k).unwrap();
        let mut b2 = Vec::new();
        f_new.read_to_end(&mut b2).unwrap();
        assert_eq!(b2, b"brand new body!");
        assert_eq!(m_new.sha256, hex(&Sha256::digest(&b2)));
        assert_ne!(m_old.object, m_new.object);
    }

    #[test]
    fn orphan_object_cleaned_on_reopen() {
        let d = tempfile::tempdir().unwrap();
        let k = {
            let s = open(d.path(), 1 << 30);
            put(&s, "https://x.io/a", b"live")
        };
        // mô phỏng crash giữa rename object và rename meta: object mới không có meta trỏ tới
        let orphan = d
            .path()
            .join("objects")
            .join(&k[..2])
            .join(format!("{k}.{:016x}", 0xdead_beefu64));
        fs::write(&orphan, b"orphan").unwrap();
        let s = open(d.path(), 1 << 30);
        assert!(!orphan.exists());
        assert!(s.get(&k).is_some());
        assert_eq!(
            s.stats(),
            Stats {
                entries: 1,
                total_bytes: 4
            }
        );
        assert_eq!(walk(&d.path().join("objects")), 2);
    }

    #[test]
    fn remove_deletes() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), 1 << 30);
        let k = put(&s, "https://x.io/a", b"zz");
        s.remove(&k);
        assert!(s.get(&k).is_none());
        assert_eq!(s.stats().total_bytes, 0);
        assert_eq!(walk(&d.path().join("objects")), 0);
    }
}
