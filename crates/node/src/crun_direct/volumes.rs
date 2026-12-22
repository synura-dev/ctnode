//! Persistent `/data` volume management for `CrunDirectDriver`.
//! Layout under `HomeLayout::volumes_dir()` (`~/.local/share/ctnode/volumes/<vol_id>/`):
//! - `data/`: bind-mounted directly to `/data` inside the container (native host I/O, no overlayfs)
//! - `meta.json`: atomic metadata (`vol_id`, `node_id`, `created_at`, `quota_bytes`) for multi-node affinity
//! - `.locks/<vol_id>.lock`: advisory `flock` file (outside `<vol_id>/`) preventing `purge_volume` while in use

use crate::crun_direct::uidmap::remove_dir_all_rootless;
use anyhow::{bail, Context, Result};
use ctcommon::storage::vol_id_ok;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persistent metadata stored at `<volumes_dir>/<vol_id>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMeta {
    pub vol_id: String,
    pub node_id: String,
    pub created_at: u64,
    pub quota_bytes: u64,
}

/// Prepared persistent volume handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeHandle {
    pub vol_id: String,
    pub root_dir: PathBuf,
    pub data_dir: PathBuf,
    pub meta_path: PathBuf,
    pub meta: VolumeMeta,
}

impl VolumeHandle {
    /// OCI bind-mount entry for `/data` (native host I/O, bypassing overlayfs).
    pub fn oci_data_mount_json(&self) -> Value {
        json!({
            "destination": "/data",
            "type": "bind",
            "source": self.data_dir.to_string_lossy(),
            "options": ["rbind", "rw", "nosuid", "nodev"]
        })
    }
}

/// Advisory shared lock (`LOCK_SH`) held on `<volumes_dir>/.locks/<vol_id>.lock` while a volume is in use.
#[derive(Debug)]
pub struct VolumeLockGuard {
    _file: File,
}

/// Validate `vol_id` using `ctcommon::storage::vol_id_ok` (32 lowercase hex chars).
pub fn validate_vol_id(vol_id: &str) -> Result<()> {
    if !vol_id_ok(vol_id) {
        bail!("invalid vol_id {vol_id:?}: expected 32 lowercase hex characters");
    }
    Ok(())
}

pub fn volume_root_dir(volumes_dir: &Path, vol_id: &str) -> Result<PathBuf> {
    validate_vol_id(vol_id)?;
    Ok(volumes_dir.join(vol_id))
}

pub fn volume_data_dir(volumes_dir: &Path, vol_id: &str) -> Result<PathBuf> {
    Ok(volume_root_dir(volumes_dir, vol_id)?.join("data"))
}

pub fn volume_meta_path(volumes_dir: &Path, vol_id: &str) -> Result<PathBuf> {
    Ok(volume_root_dir(volumes_dir, vol_id)?.join("meta.json"))
}

fn volume_lock_path(volumes_dir: &Path, vol_id: &str) -> Result<PathBuf> {
    validate_vol_id(vol_id)?;
    Ok(volumes_dir.join(".locks").join(format!("{vol_id}.lock")))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_meta_atomic(meta_path: &Path, meta: &VolumeMeta) -> Result<()> {
    let parent = meta_path
        .parent()
        .context("volume meta_path has no parent directory")?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".meta.json.tmp.{}.{seq}", std::process::id()));
    let payload = serde_json::to_vec_pretty(meta).context("serialize VolumeMeta")?;
    std::fs::write(&tmp_path, payload).with_context(|| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("write temp volume meta {}", tmp_path.display())
    })?;
    std::fs::rename(&tmp_path, meta_path).with_context(|| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "rename temp volume meta {} -> {}",
            tmp_path.display(),
            meta_path.display()
        )
    })?;
    Ok(())
}

/// Ensure `<volumes_dir>/<vol_id>/data` exists and atomically write/update `meta.json`.
/// If `meta.json` already exists, its original `created_at` timestamp is preserved.
pub fn ensure_volume(
    volumes_dir: &Path,
    vol_id: &str,
    node_id: &str,
    quota_bytes: u64,
) -> Result<VolumeHandle> {
    let root_dir = volume_root_dir(volumes_dir, vol_id)?;
    let data_dir = root_dir.join("data");
    let meta_path = root_dir.join("meta.json");

    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("create volume data dir {}", data_dir.display()))?;

    let created_at = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str::<VolumeMeta>(&s).ok())
        .map(|m| m.created_at)
        .unwrap_or_else(now_unix_secs);

    let meta = VolumeMeta {
        vol_id: vol_id.to_string(),
        node_id: node_id.to_string(),
        created_at,
        quota_bytes,
    };
    write_meta_atomic(&meta_path, &meta)?;

    Ok(VolumeHandle {
        vol_id: vol_id.to_string(),
        root_dir,
        data_dir,
        meta_path,
        meta,
    })
}

/// Read `meta.json` for an existing volume.
pub fn read_volume_meta(volumes_dir: &Path, vol_id: &str) -> Result<VolumeMeta> {
    let meta_path = volume_meta_path(volumes_dir, vol_id)?;
    let raw = std::fs::read_to_string(&meta_path)
        .with_context(|| format!("read volume meta {}", meta_path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("parse volume meta {}", meta_path.display()))
}

/// Acquire a shared advisory lock (`LOCK_SH`) on the volume to prevent `purge_volume` while in use.
pub fn acquire_volume_lock(volumes_dir: &Path, vol_id: &str) -> Result<VolumeLockGuard> {
    let lock_path = volume_lock_path(volumes_dir, vol_id)?;
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("open volume lock {}", lock_path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
    if rc != 0 {
        bail!(
            "failed to acquire shared lock on {}: {}",
            lock_path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(VolumeLockGuard { _file: file })
}

/// Purge `<volumes_dir>/<vol_id>` completely (using `remove_dir_all_rootless`).
/// Uses `<volumes_dir>/.locks/<vol_id>.lock` (outside `<vol_id>/`) so the locked inode is never
/// unlinked while holding `LOCK_EX`. Refuses to delete if another holder owns a lock.
pub fn purge_volume(volumes_dir: &Path, vol_id: &str) -> Result<()> {
    let root_dir = volume_root_dir(volumes_dir, vol_id)?;
    if std::fs::symlink_metadata(&root_dir).is_err() {
        return Ok(());
    }

    let lock_path = volume_lock_path(volumes_dir, vol_id)?;
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("open volume lock for purge {}", lock_path.display()))?;

    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            bail!("volume {vol_id} is currently in use (locked)");
        }
        bail!("failed to lock volume {vol_id} for purge: {err}");
    }

    if std::fs::symlink_metadata(&root_dir).is_ok() {
        remove_dir_all_rootless(&root_dir)
            .with_context(|| format!("purge volume dir {}", root_dir.display()))?;
    }
    drop(lock_file);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_VOL: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn rejects_invalid_vol_ids() {
        let tmp = tempfile::tempdir().unwrap();
        for bad in [
            "",
            "short",
            "../escape",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert!(validate_vol_id(bad).is_err(), "should reject {bad:?}");
            assert!(ensure_volume(tmp.path(), bad, "node-1", 1024).is_err());
            assert!(purge_volume(tmp.path(), bad).is_err());
        }
    }

    #[test]
    fn ensure_read_and_purge_volume_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let handle = ensure_volume(tmp.path(), VALID_VOL, "node-a", 10 * 1024 * 1024).unwrap();

        assert!(handle.data_dir.is_dir());
        assert!(handle.meta_path.is_file());
        assert_eq!(handle.meta.vol_id, VALID_VOL);
        assert_eq!(handle.meta.node_id, "node-a");
        assert_eq!(handle.meta.quota_bytes, 10 * 1024 * 1024);

        let mount = handle.oci_data_mount_json();
        assert_eq!(mount["destination"], "/data");
        assert_eq!(mount["type"], "bind");
        assert_eq!(mount["source"], handle.data_dir.to_string_lossy().as_ref());

        // Second ensure preserves created_at and updates quota_bytes
        let created_first = handle.meta.created_at;
        let handle2 = ensure_volume(tmp.path(), VALID_VOL, "node-b", 20 * 1024 * 1024).unwrap();
        assert_eq!(handle2.meta.created_at, created_first);
        assert_eq!(handle2.meta.node_id, "node-b");
        assert_eq!(handle2.meta.quota_bytes, 20 * 1024 * 1024);

        let read_back = read_volume_meta(tmp.path(), VALID_VOL).unwrap();
        assert_eq!(read_back, handle2.meta);

        // Purge removes everything cleanly
        purge_volume(tmp.path(), VALID_VOL).unwrap();
        assert!(!handle.root_dir.exists());

        // Idempotent purge on non-existent volume
        purge_volume(tmp.path(), VALID_VOL).unwrap();
    }

    #[test]
    fn purge_refuses_when_volume_is_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let handle = ensure_volume(tmp.path(), VALID_VOL, "node-a", 4096).unwrap();

        let guard = acquire_volume_lock(tmp.path(), VALID_VOL).unwrap();
        let lock_file = tmp.path().join(".locks").join(format!("{VALID_VOL}.lock"));
        assert!(lock_file.is_file(), "lock file must live under .locks/");

        let err = purge_volume(tmp.path(), VALID_VOL).unwrap_err();
        assert!(
            err.to_string().contains("in use"),
            "unexpected error: {err}"
        );
        assert!(handle.root_dir.exists());

        drop(guard);
        purge_volume(tmp.path(), VALID_VOL).unwrap();
        assert!(!handle.root_dir.exists());
        // Lock inode outside <vol_id>/ remains intact (not unlinked during purge)
        assert!(lock_file.is_file());
    }
}
