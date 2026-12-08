//! Client of the root helper that applies XFS project quotas (level-1 hard disk cap).
//! Protocol: unix stream socket, one JSON line per request, one JSON line reply; 5 s per call.
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// One `set` walks the whole tree (and may queue behind another walk): above the helper's walk limit (70 s) so the helper's
/// own error wins.
pub const SET_TIMEOUT: Duration = Duration::from_secs(75);
/// All `set` calls of one create together (shared deadline). local.rs asserts SHIFT_TIMEOUT + this < the server's create
/// timeout (crates/server nodehub/remote.rs CREATE_TIMEOUT = 600 s).
pub const CREATE_TOTAL_TIMEOUT: Duration = Duration::from_secs(150);

/// Recipe `[disk_quota]`. `socket` unset = feature off (soft WorkMeter only).
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DiskQuotaCfg {
    pub socket: Option<PathBuf>,
    /// Node-side path that is the helper's root on the host (the node's /var/lib/containers).
    pub root_in_node: PathBuf,
}

impl Default for DiskQuotaCfg {
    fn default() -> Self {
        Self {
            socket: None,
            root_in_node: PathBuf::from("/var/lib/containers"),
        }
    }
}

/// Preferred project id of a sandbox key (FNV-1a 64 folded into 1..=4_000_000_000). `QuotaState::alloc` starts here and
/// probes linearly when another live key already holds the id, so two sandboxes never share one cap.
pub fn project_id(key: &str) -> u32 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    (h % 4_000_000_000) as u32 + 1
}

#[derive(Default)]
struct StateInner {
    /// key -> project whose limit was set successfully (persisted)
    confirmed: HashMap<String, u32>,
    /// key -> project reserved by a create in flight (memory only)
    pending: HashMap<String, u32>,
}

/// key -> project ids of the hard cap, persisted in the node state dir. A key is `confirmed` only after the helper set
/// the limit; until then (or if the set failed) the soft monitor keeps covering it.
pub struct QuotaState {
    path: Option<PathBuf>,
    inner: Mutex<StateInner>,
    ready: AtomicBool,
}

impl Default for QuotaState {
    fn default() -> Self {
        Self::memory()
    }
}

impl QuotaState {
    pub fn memory() -> Self {
        Self {
            path: None,
            inner: Mutex::new(StateInner::default()),
            ready: AtomicBool::new(false),
        }
    }

    pub fn open(path: PathBuf) -> Self {
        let confirmed = match std::fs::read_to_string(&path) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                tracing::warn!(
                    "disk quota state {} unreadable ({e}); sandboxes are re-applied at start",
                    path.display()
                );
                Default::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => {
                tracing::warn!(
                    "disk quota state {}: {e}; sandboxes are re-applied at start",
                    path.display()
                );
                Default::default()
            }
        };
        Self {
            path: Some(path),
            inner: Mutex::new(StateInner {
                confirmed,
                pending: Default::default(),
            }),
            ready: AtomicBool::new(false),
        }
    }

    fn st(&self) -> std::sync::MutexGuard<'_, StateInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// tmp (fsynced) + rename + dir fsync, like the /work markers.
    fn flush(&self, m: &HashMap<String, u32>) {
        let Some(path) = &self.path else { return };
        let r = (|| -> std::io::Result<()> {
            use std::io::Write;
            let tmp = path.with_extension("tmp");
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(serde_json::to_string(m)?.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)?;
            if let Some(d) = path.parent() {
                std::fs::File::open(d)?.sync_all()?;
            }
            Ok(())
        })();
        if let Err(e) = r {
            tracing::warn!("disk quota state {}: write failed: {e}", path.display());
        }
    }

    /// The helper confirmed a limit for this key: the soft monitor skips it.
    pub fn is_confirmed(&self, key: &str) -> bool {
        self.st().confirmed.contains_key(key)
    }

    /// `disk-hard` is advertised only after a ping reported prjquota.
    pub fn set_ready(&self, v: bool) {
        self.ready.store(v, Ordering::SeqCst);
    }
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// Project for `key`: its confirmed id, else the first id from `project_id(key)` (linear probe) that no OTHER key holds.
    pub fn alloc(&self, key: &str) -> u32 {
        let mut s = self.st();
        if let Some(p) = s.confirmed.get(key).or_else(|| s.pending.get(key)) {
            return *p;
        }
        let mut id = project_id(key);
        for _ in 0..100_000 {
            let held = s
                .confirmed
                .iter()
                .chain(s.pending.iter())
                .any(|(k, p)| *p == id && k != key);
            if !held {
                break;
            }
            id = id % crate::quota_helper::MAX_PROJECT + 1;
        }
        s.pending.insert(key.to_string(), id);
        id
    }

    /// Keys whose hard cap is in force: empty unless the feature is ready (a stale record must not exempt a sandbox from
    /// the soft monitor when the feature is off or prjquota was lost).
    pub fn capped<'a>(
        &self,
        keys: impl Iterator<Item = &'a String>,
    ) -> std::collections::HashSet<String> {
        if !self.is_ready() {
            return Default::default();
        }
        keys.filter(|k| self.is_confirmed(k)).cloned().collect()
    }

    /// The limit of `key` was set: persist it.
    pub fn confirm(&self, key: &str) {
        let mut s = self.st();
        if let Some(p) = s.pending.remove(key) {
            s.confirmed.insert(key.to_string(), p);
            self.flush(&s.confirmed);
        }
    }

    /// A create/re-apply failed: drop the reservation (a confirmed id stays).
    pub fn abort(&self, key: &str) {
        self.st().pending.remove(key);
    }

    /// Project to clear for a removed key: None when another key holds the same id.
    pub fn clear_target(&self, key: &str) -> Option<u32> {
        let s = self.st();
        let id = s
            .confirmed
            .get(key)
            .or_else(|| s.pending.get(key))
            .copied()
            .unwrap_or_else(|| project_id(key));
        let held = s
            .confirmed
            .iter()
            .chain(s.pending.iter())
            .any(|(k, p)| *p == id && k != key);
        (!held).then_some(id)
    }

    /// Drops the record of a removed key.
    pub fn forget(&self, key: &str) {
        let mut s = self.st();
        s.pending.remove(key);
        if s.confirmed.remove(key).is_some() {
            self.flush(&s.confirmed);
        }
    }
}

/// `path` relative to `root` (the helper root); outside it, empty or containing `..` -> error.
pub fn rel_path(root: &Path, path: &Path) -> Result<String, String> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| format!("{} is outside {}", path.display(), root.display()))?;
    if rel.as_os_str().is_empty() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!("bad path {}", path.display()));
    }
    rel.to_str()
        .map(str::to_string)
        .ok_or_else(|| "non-utf8 path".to_string())
}

/// Share of the quota filesystem kept back from placement (XFS metadata, shared image layers, the helper's own files).
pub const DISK_RESERVE_PCT: u64 = 5;

/// Disk capacity for `NodeCapacity.disk_bytes`. The server places with `allocated_on(sum of sandbox limits) + new <= cap`
/// (crates/server ct/ops.rs `allocated_on`), so it subtracts allocations itself: with hard quotas active advertise the fs
/// TOTAL minus a reserve minus the image store (layers share the fs but sit outside every project quota), never free
/// space (that would subtract the same sandboxes twice). prjquota limits are caps, they do NOT reserve space.
/// Not ready, or `images_bytes` unknown (None): today's free space, which fails safe.
pub fn advertised_disk(quota_ready: bool, total: u64, used: u64, images_bytes: Option<u64>) -> u64 {
    match (quota_ready, images_bytes) {
        (true, Some(img)) => (total - total / 100 * DISK_RESERVE_PCT).saturating_sub(img),
        _ => total.saturating_sub(used),
    }
}

pub struct DiskQuota {
    socket: PathBuf,
    root: PathBuf,
}

impl DiskQuota {
    /// None when the feature is off.
    pub fn from_cfg(c: &DiskQuotaCfg) -> Option<Self> {
        c.socket.as_ref().map(|s| Self {
            socket: s.clone(),
            root: c.root_in_node.clone(),
        })
    }

    async fn call(&self, req: serde_json::Value) -> Result<serde_json::Value, String> {
        self.call_within(req, CALL_TIMEOUT).await
    }

    async fn call_within(
        &self,
        req: serde_json::Value,
        limit: Duration,
    ) -> Result<serde_json::Value, String> {
        let io = async {
            let s = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|e| format!("connect: {e}"))?;
            let (r, mut w) = s.into_split();
            w.write_all(format!("{req}\n").as_bytes())
                .await
                .map_err(|e| format!("write: {e}"))?;
            let mut line = String::new();
            let n = BufReader::new(r.take(65536))
                .read_line(&mut line)
                .await
                .map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                return Err("helper closed without reply".to_string());
            }
            serde_json::from_str::<serde_json::Value>(&line).map_err(|e| format!("bad reply: {e}"))
        };
        let v = tokio::time::timeout(limit, io)
            .await
            .map_err(|_| "helper timeout".to_string())??;
        if v["ok"].as_bool() == Some(true) {
            Ok(v)
        } else {
            Err(v["err"].as_str().unwrap_or("helper refused").to_string())
        }
    }

    pub async fn ping(&self) -> Result<(), String> {
        let v = self.call(serde_json::json!({"op": "ping"})).await?;
        if v["prjquota"].as_bool() == Some(true) {
            Ok(())
        } else {
            Err("helper: prjquota not enabled".into())
        }
    }

    /// Caps the tree at `path` (node-side path) under `project` to `bytes`.
    pub async fn set(&self, path: &Path, project: u32, bytes: u64) -> Result<(), String> {
        let rel = rel_path(&self.root, path)?;
        self.call_within(
            serde_json::json!({"op": "set", "rel": rel, "project": project, "bytes": bytes}),
            SET_TIMEOUT,
        )
        .await
        .map(|_| ())
    }

    pub async fn clear(&self, project: u32) -> Result<(), String> {
        self.call(serde_json::json!({"op": "clear", "project": project}))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Fake helper: answers every request line with `reply(line)`; None = never answers. Returns requests seen.
    pub fn fake_helper(
        reply: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> (tempfile::TempDir, PathBuf, Arc<Mutex<Vec<String>>>) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("h.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        let seen: Arc<Mutex<Vec<String>>> = Default::default();
        let (sn, reply) = (seen.clone(), Arc::new(reply));
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let (sn, reply) = (sn.clone(), reply.clone());
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let mut line = String::new();
                    if BufReader::new(r).read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    sn.lock().unwrap().push(line.trim().to_string());
                    match reply(&line) {
                        Some(a) => {
                            let _ = w.write_all(format!("{a}\n").as_bytes()).await;
                        }
                        None => tokio::time::sleep(Duration::from_secs(30)).await,
                    }
                });
            }
        });
        (dir, sock, seen)
    }

    fn dq(sock: PathBuf) -> DiskQuota {
        DiskQuota {
            socket: sock,
            root: PathBuf::from("/var/lib/containers"),
        }
    }

    #[tokio::test]
    async fn set_clear_ping_ok_and_request_shape() {
        let (_d, sock, seen) = fake_helper(|l| {
            Some(if l.contains("ping") {
                r#"{"ok":true,"fs":"xfs","prjquota":true}"#.into()
            } else {
                r#"{"ok":true}"#.into()
            })
        });
        let c = dq(sock);
        c.ping().await.unwrap();
        c.set(
            Path::new("/var/lib/containers/storage/volumes/v/_data"),
            7,
            1000,
        )
        .await
        .unwrap();
        c.clear(7).await.unwrap();
        let s = seen.lock().unwrap().clone();
        let v: serde_json::Value = serde_json::from_str(&s[1]).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"op": "set", "rel": "storage/volumes/v/_data", "project": 7, "bytes": 1000})
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&s[2]).unwrap(),
            serde_json::json!({"op": "clear", "project": 7})
        );
    }

    #[tokio::test]
    async fn helper_error_and_no_prjquota_and_bad_reply() {
        let (_d, sock, _s) = fake_helper(|_| Some(r#"{"ok":false,"err":"no quota"}"#.into()));
        assert_eq!(dq(sock).clear(1).await.unwrap_err(), "no quota");
        let (_d, sock, _s) =
            fake_helper(|_| Some(r#"{"ok":true,"fs":"ext4","prjquota":false}"#.into()));
        assert!(dq(sock).ping().await.is_err());
        let (_d, sock, _s) = fake_helper(|_| Some("garbage".into()));
        assert!(dq(sock).clear(1).await.unwrap_err().contains("bad reply"));
        assert!(dq(PathBuf::from("/nonexistent/h.sock"))
            .clear(1)
            .await
            .unwrap_err()
            .contains("connect"));
    }

    /// Real 5 s wait (tokio test-util is not enabled).
    #[tokio::test]
    async fn silent_helper_times_out() {
        let (_d, sock, _s) = fake_helper(|_| None);
        assert_eq!(dq(sock).clear(1).await.unwrap_err(), "helper timeout");
    }

    #[test]
    fn path_mapping_and_rejects() {
        let root = Path::new("/var/lib/containers");
        assert_eq!(
            rel_path(
                root,
                Path::new("/var/lib/containers/storage/overlay/x/diff")
            )
            .unwrap(),
            "storage/overlay/x/diff"
        );
        assert!(rel_path(root, Path::new("/etc/passwd")).is_err());
        assert!(rel_path(root, Path::new("/var/lib/containers")).is_err());
        assert!(rel_path(root, Path::new("/var/lib/containers/../etc")).is_err());
        assert!(rel_path(root, Path::new("/var/lib/containersX/a")).is_err());
    }

    #[test]
    fn project_id_stable_and_in_range() {
        assert_eq!(project_id("sb-1"), project_id("sb-1"));
        assert_ne!(project_id("sb-1"), project_id("sb-2"));
        for k in ["", "a", "sb-1", "zzzzzzzzzzzzzzzz"] {
            assert!((1..=4_000_000_000).contains(&project_id(k)));
        }
    }

    #[test]
    fn alloc_probes_past_an_id_held_by_another_key_and_persists() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("dq.json");
        let s = QuotaState::open(p.clone());
        let a = s.alloc("a");
        assert_eq!(a, project_id("a"));
        assert_eq!(s.alloc("a"), a, "same key, same id");
        s.confirm("a");
        // force a collision: "b" would hash to a's id -> probes to the next free one
        {
            let mut i = s.st();
            i.confirmed.insert("b-held".into(), project_id("b"));
        }
        let b = s.alloc("b");
        assert_eq!(b, project_id("b") % crate::quota_helper::MAX_PROJECT + 1);
        assert!(
            s.is_confirmed("a") && !s.is_confirmed("b"),
            "pending is not confirmed"
        );
        s.confirm("b");
        let r = QuotaState::open(p);
        assert!(r.is_confirmed("a") && r.is_confirmed("b"));
        assert_eq!(r.alloc("b"), b);
    }

    #[test]
    fn clear_target_only_when_no_other_key_holds_the_id() {
        let s = QuotaState::memory();
        s.st().confirmed.insert("x".into(), 5);
        s.st().confirmed.insert("y".into(), 5);
        assert_eq!(s.clear_target("x"), None);
        s.forget("y");
        assert_eq!(s.clear_target("x"), Some(5));
        s.forget("x");
        assert!(!s.is_confirmed("x"));
        s.alloc("z");
        s.abort("z");
        assert_eq!(
            s.clear_target("z"),
            Some(project_id("z")),
            "no record: hashed id"
        );
    }

    #[test]
    fn set_has_its_own_longer_timeout() {
        assert!(SET_TIMEOUT > CALL_TIMEOUT && SET_TIMEOUT < CREATE_TOTAL_TIMEOUT);
    }

    #[test]
    fn capped_is_empty_unless_ready() {
        let q = QuotaState::memory();
        q.alloc("a");
        q.confirm("a");
        let keys = ["a".to_string(), "b".to_string()];
        assert!(
            q.capped(keys.iter()).is_empty(),
            "stale record + not ready = soft monitor stays"
        );
        q.set_ready(true);
        assert_eq!(
            q.capped(keys.iter()),
            ["a".to_string()].into_iter().collect()
        );
    }

    #[test]
    fn advertised_disk_ready_is_total_minus_reserve() {
        assert_eq!(advertised_disk(true, 1000, 900, Some(0)), 950);
        assert_eq!(advertised_disk(true, 0, 0, Some(0)), 0);
        assert_eq!(
            advertised_disk(true, u64::MAX, 0, Some(0)),
            u64::MAX - u64::MAX / 100 * 5
        );
    }

    #[test]
    fn advertised_disk_not_ready_is_free_space_saturating() {
        assert_eq!(advertised_disk(false, 1000, 900, Some(5)), 100);
        assert_eq!(advertised_disk(false, 1000, 2000, None), 0);
    }

    #[test]
    fn advertised_disk_subtracts_images_and_fails_safe() {
        assert_eq!(advertised_disk(true, 1000, 900, Some(100)), 850);
        assert_eq!(advertised_disk(true, 1000, 900, Some(u64::MAX)), 0);
        assert_eq!(
            advertised_disk(true, 1000, 900, None),
            100,
            "unknown image size: free-space number"
        );
    }

    #[test]
    fn cfg_defaults_off_and_parses() {
        let r: crate::recipe::NodeRecipe = toml::from_str("proxy_port = 3128").unwrap();
        assert!(DiskQuota::from_cfg(&r.disk_quota).is_none());
        assert_eq!(
            r.disk_quota.root_in_node,
            PathBuf::from("/var/lib/containers")
        );
        let r: crate::recipe::NodeRecipe =
            toml::from_str("[disk_quota]\nsocket = \"/run/dq.sock\"").unwrap();
        assert!(DiskQuota::from_cfg(&r.disk_quota).is_some());
        assert!(toml::from_str::<crate::recipe::NodeRecipe>("[disk_quota]\nbogus = 1").is_err());
    }
}
