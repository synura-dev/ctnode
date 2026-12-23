//! High-throughput sandbox state store backed by an in-memory `HashMap` and an
//! append-only NDJSON WAL file with automatic compaction (zero extra dependencies).

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_COMPACT_THRESHOLD: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxKind {
    Container,
    App,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxStatus {
    Created,
    Running,
    Frozen,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRecord {
    pub id: String,
    pub kind: SandboxKind,
    pub runtime: String,
    pub status: SandboxStatus,
    pub pid: Option<u32>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum WalEntry {
    Upsert { record: SandboxRecord },
    Delete { id: String },
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct Inner {
    path: PathBuf,
    records: HashMap<String, SandboxRecord>,
    wal: BufWriter<File>,
    wal_entries: usize,
    compact_threshold: usize,
}

impl Inner {
    fn append_entry(&mut self, entry: &WalEntry) -> Result<()> {
        serde_json::to_writer(&mut self.wal, entry)?;
        self.wal.write_all(b"\n")?;
        self.wal_entries += 1;
        if self.wal_entries >= self.compact_threshold {
            self.compact_locked()?;
        }
        Ok(())
    }

    fn compact_locked(&mut self) -> Result<()> {
        self.wal.flush()?;
        let tmp_path = self.path.with_extension("db.tmp");
        {
            let tmp_file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            let mut writer = BufWriter::new(tmp_file);
            for record in self.records.values() {
                let entry = WalEntry::Upsert {
                    record: record.clone(),
                };
                serde_json::to_writer(&mut writer, &entry)?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
            writer.get_ref().sync_all()?;
        }
        std::fs::rename(&tmp_path, &self.path)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.wal = BufWriter::new(file);
        self.wal_entries = self.records.len();
        Ok(())
    }
}

pub struct StateStore {
    inner: RwLock<Inner>,
}

impl StateStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_threshold(path, DEFAULT_COMPACT_THRESHOLD)
    }

    pub fn open_with_threshold(path: impl AsRef<Path>, compact_threshold: usize) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let mut records = HashMap::new();
        let mut wal_entries = 0usize;
        if path.exists() {
            let file = File::open(&path)?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<WalEntry>(&line) {
                    wal_entries += 1;
                    match entry {
                        WalEntry::Upsert { record } => {
                            records.insert(record.id.clone(), record);
                        }
                        WalEntry::Delete { id } => {
                            records.remove(&id);
                        }
                    }
                }
            }
        }

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            inner: RwLock::new(Inner {
                path,
                records,
                wal: BufWriter::new(file),
                wal_entries,
                compact_threshold: compact_threshold.max(128),
            }),
        })
    }

    pub fn upsert(&self, record: SandboxRecord) -> Result<()> {
        let mut inner = self.inner.write().expect("state_store lock poisoned");
        let entry = WalEntry::Upsert {
            record: record.clone(),
        };
        inner.records.insert(record.id.clone(), record);
        inner.append_entry(&entry)
    }

    pub fn set_status(&self, id: &str, status: SandboxStatus, pid: Option<u32>) -> Result<bool> {
        let mut inner = self.inner.write().expect("state_store lock poisoned");
        let updated = match inner.records.get_mut(id) {
            Some(rec) => {
                rec.status = status;
                rec.pid = pid;
                rec.updated_at_ms = now_ms();
                rec.clone()
            }
            None => return Ok(false),
        };
        inner.append_entry(&WalEntry::Upsert { record: updated })?;
        Ok(true)
    }

    pub fn get(&self, id: &str) -> Option<SandboxRecord> {
        let inner = self.inner.read().expect("state_store lock poisoned");
        inner.records.get(id).cloned()
    }

    pub fn remove(&self, id: &str) -> Result<Option<SandboxRecord>> {
        let mut inner = self.inner.write().expect("state_store lock poisoned");
        let removed = inner.records.remove(id);
        if removed.is_some() {
            inner.append_entry(&WalEntry::Delete { id: id.to_string() })?;
        }
        Ok(removed)
    }

    pub fn list(&self) -> Vec<SandboxRecord> {
        let inner = self.inner.read().expect("state_store lock poisoned");
        inner.records.values().cloned().collect()
    }

    pub fn len(&self) -> usize {
        let inner = self.inner.read().expect("state_store lock poisoned");
        inner.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn flush(&self) -> Result<()> {
        let mut inner = self.inner.write().expect("state_store lock poisoned");
        inner.wal.flush()?;
        Ok(())
    }

    pub fn compact(&self) -> Result<()> {
        let mut inner = self.inner.write().expect("state_store lock poisoned");
        inner.compact_locked()
    }
}

impl Drop for StateStore {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.write() {
            let _ = inner.wal.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn bench_1500_sandboxes_5000_transitions() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("state.db");
        let store = StateStore::open(&db_path).unwrap();

        let start = Instant::now();

        for i in 0..1_500usize {
            store
                .upsert(SandboxRecord {
                    id: format!("sb-{i:04}"),
                    kind: if i % 2 == 0 {
                        SandboxKind::Container
                    } else {
                        SandboxKind::App
                    },
                    runtime: "crun".to_string(),
                    status: SandboxStatus::Created,
                    pid: None,
                    updated_at_ms: now_ms(),
                })
                .unwrap();
        }

        let threads = 4usize;
        let per_thread = 5_000 / threads;
        let statuses = [
            SandboxStatus::Running,
            SandboxStatus::Frozen,
            SandboxStatus::Running,
            SandboxStatus::Stopped,
        ];

        std::thread::scope(|s| {
            for t in 0..threads {
                let store_ref = &store;
                s.spawn(move || {
                    for step in 0..per_thread {
                        let idx = (t * per_thread + step) % 1_500;
                        let id = format!("sb-{idx:04}");
                        let st = statuses[step % statuses.len()];
                        let pid = if st == SandboxStatus::Stopped {
                            None
                        } else {
                            Some(10_000 + idx as u32)
                        };
                        assert!(store_ref.set_status(&id, st, pid).unwrap());
                    }
                });
            }
        });

        store.flush().unwrap();
        let elapsed = start.elapsed();
        eprintln!(
            "state_store bench: 1500 creates + 5000 transitions in {:?}",
            elapsed
        );
        // wall-clock budget only on a quiet host (1.39 s seen at load 9.3); same opt-in as the telemetry G2
        if std::env::var("CTNODE_STATS_PERF").as_deref() == Ok("1") {
            assert!(
                elapsed.as_millis() < 500,
                "expected < 500ms, got {:?}",
                elapsed
            );
        }

        let expected = store.len();
        assert_eq!(expected, 1_500);
        drop(store);

        let reopened = StateStore::open(&db_path).unwrap();
        assert_eq!(reopened.len(), 1_500);
        for i in 0..1_500usize {
            let id = format!("sb-{i:04}");
            assert!(reopened.get(&id).is_some(), "missing {id} after reopen");
        }
    }

    #[test]
    fn compact_and_remove_persist() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("state.db");
        let store = StateStore::open_with_threshold(&db_path, 128).unwrap();

        for i in 0..200usize {
            store
                .upsert(SandboxRecord {
                    id: format!("sb-{i}"),
                    kind: SandboxKind::Container,
                    runtime: "crun".to_string(),
                    status: SandboxStatus::Running,
                    pid: Some(i as u32),
                    updated_at_ms: now_ms(),
                })
                .unwrap();
        }
        store.remove("sb-0").unwrap();
        store.compact().unwrap();
        drop(store);

        let reopened = StateStore::open(&db_path).unwrap();
        assert_eq!(reopened.len(), 199);
        assert!(reopened.get("sb-0").is_none());
        assert!(reopened.get("sb-199").is_some());
    }
}
