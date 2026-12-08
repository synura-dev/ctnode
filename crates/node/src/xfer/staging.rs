//! Node-side staging files for file transfer: bounded slots, contiguous appends, TTL sweep.
//! One `FsStaging` lives inside the agent instance (no statics).

use ctcommon::proto::{xfer_id_ok, XFER_CHUNK};
use ctcommon::runtime::RtError;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

pub const MAX_SLOTS: usize = 8;
pub const STAGING_TTL: Duration = Duration::from_secs(15 * 60);

pub trait Staging: Send + Sync {
    /// Creates an empty staging file capped at `max` total bytes; `Rejected("xfer_busy")` when all slots are taken.
    fn open(&self, id: &str, max: u64) -> Result<PathBuf, RtError>;
    /// Appends chunk `seq` (must be the next one); over the open-time max removes the file and errors.
    fn append(&self, id: &str, seq: u32, data: &[u8]) -> Result<(), RtError>;
    /// Up to `len` (capped at `XFER_CHUNK`) bytes at `offset`; empty past the end.
    fn read_at(&self, id: &str, offset: u64, len: usize) -> Result<Vec<u8>, RtError>;
    fn path(&self, id: &str) -> Result<PathBuf, RtError>;
    /// Idempotent.
    fn remove(&self, id: &str);
    /// Removes files older than `STAGING_TTL`.
    fn sweep(&self);
}

struct Slot {
    next_seq: u32,
    total: u64,
    max: u64,
}

pub struct FsStaging {
    dir: PathBuf,
    slots: Mutex<HashMap<String, Slot>>,
}

fn bad(id: &str) -> Result<(), RtError> {
    if xfer_id_ok(id) {
        Ok(())
    } else {
        Err(RtError::Rejected("bad_xfer_id".into()))
    }
}
fn io(e: std::io::Error) -> RtError {
    RtError::Other(format!("staging io: {e}"))
}

impl FsStaging {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            slots: Mutex::new(HashMap::new()),
        })
    }
    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }
    /// Removes files whose mtime is older than `ttl`, and forgets their slots.
    pub fn sweep_older(&self, ttl: Duration) {
        let now = SystemTime::now();
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut slots = self.slots.lock().unwrap();
        for e in rd.flatten() {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|a| a > ttl);
            if old {
                let _ = std::fs::remove_file(e.path());
                if let Some(n) = e.file_name().to_str() {
                    slots.remove(n);
                }
            }
        }
    }
}

impl Staging for FsStaging {
    fn open(&self, id: &str, max: u64) -> Result<PathBuf, RtError> {
        bad(id)?;
        self.sweep();
        let mut slots = self.slots.lock().unwrap();
        if slots.contains_key(id) || slots.len() >= MAX_SLOTS {
            return Err(RtError::Rejected("xfer_busy".into()));
        }
        let p = self.file(id);
        std::fs::File::create(&p).map_err(io)?;
        slots.insert(
            id.to_string(),
            Slot {
                next_seq: 0,
                total: 0,
                max,
            },
        );
        Ok(p)
    }

    fn append(&self, id: &str, seq: u32, data: &[u8]) -> Result<(), RtError> {
        bad(id)?;
        let mut slots = self.slots.lock().unwrap();
        let s = slots.get_mut(id).ok_or(RtError::NotFound)?;
        if seq != s.next_seq {
            return Err(RtError::Rejected("xfer_seq".into()));
        }
        if s.total + data.len() as u64 > s.max {
            slots.remove(id);
            let _ = std::fs::remove_file(self.file(id));
            return Err(RtError::Rejected("too_large".into()));
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(self.file(id))
            .map_err(io)?;
        f.write_all(data).map_err(io)?;
        s.next_seq += 1;
        s.total += data.len() as u64;
        Ok(())
    }

    fn read_at(&self, id: &str, offset: u64, len: usize) -> Result<Vec<u8>, RtError> {
        bad(id)?;
        let mut f = std::fs::File::open(self.file(id)).map_err(|_| RtError::NotFound)?;
        f.seek(SeekFrom::Start(offset)).map_err(io)?;
        let mut buf = Vec::new();
        f.take(len.min(XFER_CHUNK) as u64)
            .read_to_end(&mut buf)
            .map_err(io)?;
        Ok(buf)
    }

    fn path(&self, id: &str) -> Result<PathBuf, RtError> {
        bad(id)?;
        let p = self.file(id);
        if p.exists() {
            Ok(p)
        } else {
            Err(RtError::NotFound)
        }
    }

    fn remove(&self, id: &str) {
        if bad(id).is_err() {
            return;
        }
        self.slots.lock().unwrap().remove(id);
        let _ = std::fs::remove_file(self.file(id));
    }

    fn sweep(&self) {
        self.sweep_older(STAGING_TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u32) -> String {
        format!("{n:032x}")
    }
    fn st() -> (tempfile::TempDir, FsStaging) {
        let d = tempfile::tempdir().unwrap();
        let s = FsStaging::new(d.path().join("stg")).unwrap();
        (d, s)
    }

    #[test]
    fn open_rejects_bad_id() {
        let (_d, s) = st();
        for b in ["", "../etc/passwd", "ZZ", "0123"] {
            assert_eq!(
                s.open(b, u64::MAX).unwrap_err(),
                RtError::Rejected("bad_xfer_id".into()),
                "{b}"
            );
        }
    }

    #[test]
    fn open_limit_8() {
        let (_d, s) = st();
        for n in 0..8 {
            s.open(&id(n), u64::MAX).unwrap();
        }
        assert_eq!(
            s.open(&id(9), u64::MAX).unwrap_err(),
            RtError::Rejected("xfer_busy".into())
        );
        s.remove(&id(0));
        s.open(&id(9), u64::MAX).unwrap();
    }

    #[test]
    fn append_seq_contiguous() {
        let (_d, s) = st();
        let i = id(1);
        let p = s.open(&i, 10).unwrap();
        s.append(&i, 0, b"ab").unwrap();
        s.append(&i, 1, b"cd").unwrap();
        assert!(s.append(&i, 3, b"x").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"abcd");
        // over max: error and file removed
        assert_eq!(
            s.append(&i, 2, &[0; 7]).unwrap_err(),
            RtError::Rejected("too_large".into())
        );
        assert!(!p.exists());
        assert_eq!(s.append(&i, 2, b"x").unwrap_err(), RtError::NotFound);
    }

    #[test]
    fn append_enforces_max_from_open() {
        let (_d, s) = st();
        let i = id(6);
        let p = s.open(&i, 4).unwrap();
        s.append(&i, 0, b"abcd").unwrap();
        assert_eq!(
            s.append(&i, 1, b"e").unwrap_err(),
            RtError::Rejected("too_large".into())
        );
        assert!(!p.exists());
    }

    #[test]
    fn read_at_bounds() {
        let (_d, s) = st();
        let i = id(2);
        s.open(&i, u64::MAX).unwrap();
        let big = vec![7u8; XFER_CHUNK + 10];
        s.append(&i, 0, &big).unwrap();
        assert_eq!(s.read_at(&i, 0, usize::MAX).unwrap().len(), XFER_CHUNK);
        assert_eq!(s.read_at(&i, XFER_CHUNK as u64, 100).unwrap().len(), 10);
        assert!(s.read_at(&i, big.len() as u64 + 5, 100).unwrap().is_empty());
        assert_eq!(s.read_at(&id(3), 0, 1).unwrap_err(), RtError::NotFound);
    }

    #[test]
    fn remove_idempotent() {
        let (_d, s) = st();
        let i = id(4);
        s.open(&i, u64::MAX).unwrap();
        s.remove(&i);
        s.remove(&i);
        s.remove("../x");
        assert_eq!(s.path(&i).unwrap_err(), RtError::NotFound);
    }

    #[test]
    fn sweep_removes_old() {
        let (_d, s) = st();
        let i = id(5);
        let p = s.open(&i, u64::MAX).unwrap();
        s.sweep();
        assert!(p.exists(), "fresh file kept by the 15 min TTL");
        std::thread::sleep(Duration::from_millis(30));
        s.sweep_older(Duration::from_millis(10));
        assert!(!p.exists());
        for n in 10..18 {
            s.open(&id(n), u64::MAX).unwrap(); // slots freed by the sweep
        }
    }
}
