//! Static MCP tokens: `<state>/mcp-tokens.json` (0600) holds `{id, sha256, created}` only, never the raw token.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const FILE: &str = "mcp-tokens.json";
const TOKEN_BYTES: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    id: String,
    sha256: String,
    created: u64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

/// Compare without branching on byte values (length is public: both are 64 hex chars).
fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn load(path: &Path) -> Result<Vec<Entry>> {
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).with_context(|| format!("parse {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn save(path: &Path, v: &[Entry]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{:016x}", rand::random::<u64>()));
    let r = (|| -> Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(serde_json::to_string_pretty(v)?.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
        if let Some(d) = path.parent() {
            std::fs::File::open(d)?.sync_all()?;
        }
        Ok(())
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Exclusive flock on `<state>/mcp-tokens.lock` around the whole load..save (released on drop).
fn locked<T>(state: &Path, f: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    std::fs::create_dir_all(state)?;
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(state.join("mcp-tokens.lock"))
        .context("open mcp-tokens.lock")?;
    use std::os::fd::AsRawFd;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("flock mcp-tokens.lock");
    }
    f(&state.join(FILE))
}

/// Create a token; returns `(id, raw token)`. The raw token is returned only here.
pub fn new(state: &Path) -> Result<(String, String)> {
    locked(state, |p| {
        let mut v = load(p)?;
        let raw: [u8; TOKEN_BYTES] = std::array::from_fn(|_| rand::random::<u8>());
        let token = hex(&raw);
        let id = loop {
            let id: String = hex(&std::array::from_fn::<u8, 4, _>(|_| rand::random::<u8>()));
            if !v.iter().any(|e| e.id == id) {
                break id;
            }
        };
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        v.push(Entry {
            id: id.clone(),
            sha256: digest(&token),
            created,
        });
        save(p, &v)?;
        crate::events::emit_global(
            crate::events::UsageEvent::new(crate::events::EventKind::Audit)
                .actor("mcp_token")
                .ok(true)
                .data(serde_json::json!({ "action": "mcp_token_new", "id": &id })),
        );
        Ok((id, token))
    })
}

/// `(id, created unix secs)`.
pub fn list(state: &Path) -> Result<Vec<(String, u64)>> {
    Ok(load(&state.join(FILE))?
        .into_iter()
        .map(|e| (e.id, e.created))
        .collect())
}

/// Returns whether an entry was removed.
pub fn revoke(state: &Path, id: &str) -> Result<bool> {
    locked(state, |p| {
        let mut v = load(p)?;
        let n = v.len();
        v.retain(|e| e.id != id);
        if v.len() == n {
            return Ok(false);
        }
        save(p, &v)?;
        crate::events::emit_global(
            crate::events::UsageEvent::new(crate::events::EventKind::Audit)
                .actor("mcp_token")
                .ok(true)
                .data(serde_json::json!({ "action": "mcp_token_revoke", "id": id, "removed": true })),
        );
        Ok(true)
    })
}

type FileId = (i64, i64, u64, u64);

/// Reading cache: reloads when the file's identity (mtime/size/inode) changes, so a revoke by
/// another process applies on the next `verify`.
pub struct TokenStore {
    path: PathBuf,
    cache: Mutex<(Option<FileId>, Vec<Entry>)>,
}

impl TokenStore {
    pub fn new(state: &Path) -> Self {
        Self {
            path: state.join(FILE),
            cache: Mutex::new((None, vec![])),
        }
    }

    /// Number of loaded tokens after a reload check; a broken/missing file counts as 0 (fail closed).
    pub fn count(&self) -> usize {
        let _ = self.verify("");
        self.cache.lock().map(|c| c.1.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.count() == 0
    }

    /// Token id when valid. Any read/parse failure fails closed (None).
    pub fn verify(&self, token: &str) -> Option<String> {
        let sig = std::fs::metadata(&self.path)
            .ok()
            .map(|m| (m.mtime(), m.mtime_nsec(), m.len(), m.ino()));
        let mut c = self.cache.lock().ok()?;
        if c.0 != sig {
            match (sig, load(&self.path)) {
                (Some(_), Ok(v)) => *c = (sig, v),
                _ => *c = (sig, vec![]),
            }
        }
        let h = digest(token);
        let mut found = None;
        for e in &c.1 {
            if ct_eq(&e.sha256, &h) {
                found = Some(e.id.clone());
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn file_is_0600_and_has_no_raw_token() {
        let d = tempfile::tempdir().unwrap();
        let (_, t) = new(d.path()).unwrap();
        let p = d.path().join(FILE);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!std::fs::read_to_string(&p).unwrap().contains(&t));
        assert!(t.len() >= 64, "32 bytes hex");
    }

    #[test]
    fn tokens_are_unique_and_verify() {
        let d = tempfile::tempdir().unwrap();
        let (i1, t1) = new(d.path()).unwrap();
        let (_, t2) = new(d.path()).unwrap();
        assert_ne!(t1, t2);
        let s = TokenStore::new(d.path());
        assert_eq!(s.verify(&t1), Some(i1));
        assert_eq!(s.verify("nope"), None);
        assert_eq!(s.verify(""), None);
        assert_eq!(list(d.path()).unwrap().len(), 2);
    }

    #[test]
    fn revoke_applies_to_other_store_instance() {
        let d = tempfile::tempdir().unwrap();
        let (id, t) = new(d.path()).unwrap();
        let s = TokenStore::new(d.path());
        assert!(s.verify(&t).is_some());
        assert!(revoke(d.path(), &id).unwrap()); // as a separate CLI process would
        assert_eq!(s.verify(&t), None);
        assert!(!revoke(d.path(), &id).unwrap());
    }

    #[test]
    fn concurrent_new_and_revoke_keep_state_consistent() {
        let d = tempfile::tempdir().unwrap();
        let (victim, vt) = new(d.path()).unwrap();
        let p = d.path().to_path_buf();
        let creators: Vec<_> = (0..4)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || (0..10).map(|_| new(&p).unwrap().0).collect::<Vec<_>>())
            })
            .collect();
        let p2 = p.clone();
        let v2 = victim.clone();
        let rev = std::thread::spawn(move || {
            for _ in 0..20 {
                revoke(&p2, &v2).unwrap();
            }
        });
        let ids: Vec<String> = creators
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        rev.join().unwrap();
        let listed: Vec<String> = list(d.path()).unwrap().into_iter().map(|x| x.0).collect();
        assert!(!listed.contains(&victim), "revoked entry came back");
        assert_eq!(listed.len(), 40);
        assert!(
            ids.iter().all(|i| listed.contains(i)),
            "a new entry was lost"
        );
        assert_eq!(TokenStore::new(d.path()).verify(&vt), None);
        let m = std::fs::metadata(d.path().join("mcp-tokens.lock")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn corrupt_file_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let (_, t) = new(d.path()).unwrap();
        std::fs::write(d.path().join(FILE), "{not json").unwrap();
        let s = TokenStore::new(d.path());
        assert_eq!(s.verify(&t), None);
        assert!(s.is_empty());
        assert!(new(d.path()).is_err());
        assert!(revoke(d.path(), "x").is_err());
        assert!(list(d.path()).is_err());
    }

    #[test]
    fn count_tracks_file() {
        let d = tempfile::tempdir().unwrap();
        let s = TokenStore::new(d.path());
        assert!(s.is_empty());
        new(d.path()).unwrap();
        assert_eq!(s.count(), 1);
    }

    #[test]
    fn missing_file_denies() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(TokenStore::new(d.path()).verify("x"), None);
    }

    #[test]
    fn new_and_revoke_emit_audit_without_raw_token() {
        let _guard = crate::events::test_global_lock();
        let sink = std::sync::Arc::new(crate::events::VecSink::default());
        crate::events::set_global(sink.clone());
        let d = tempfile::tempdir().unwrap();
        let (id, raw) = new(d.path()).unwrap();
        assert!(revoke(d.path(), &id).unwrap());
        let got = sink.0.lock().unwrap();
        let dump = format!("{got:?}");
        assert!(got.iter().any(|e| {
            e.kind == crate::events::EventKind::Audit
                && e.data["action"] == "mcp_token_new"
                && e.data["id"] == id
        }));
        assert!(got.iter().any(|e| {
            e.kind == crate::events::EventKind::Audit
                && e.data["action"] == "mcp_token_revoke"
                && e.data["id"] == id
        }));
        assert!(!dump.contains(&raw));
    }
}
