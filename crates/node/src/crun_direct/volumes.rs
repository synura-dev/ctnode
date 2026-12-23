//! Persistent `/data` volume management for `CrunDirectDriver`.
//! Layout under `HomeLayout::volumes_dir()` (`~/.local/share/ctnode/volumes/<vol_id>/`):
//! - `data/`: bind-mounted directly to `/data` inside the container (native host I/O, no overlayfs)
//! - `meta.json`: atomic metadata (`vol_id`, `node_id`, `created_at`, `quota_bytes`) for multi-node affinity
//! - `.locks/<vol_id>.lock`: advisory `flock` file (outside `<vol_id>/`) preventing `purge_volume` while in use

use crate::crun_direct::uidmap::remove_dir_all_rootless;
use crate::monitor::{AccessFn, MeterPaths, MonitorCfg, WorkMeter};
use anyhow::{bail, Context, Result};
use ctcommon::proto::NodeEvent;
use ctcommon::runtime::Runtime;
use ctcommon::storage::vol_id_ok;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Meter over `<volumes_dir>/<vol_id>/data`, keyed by `vol_id`. `access` says how to read the volume:
/// behind the `nsenter` prefix of a running sandbox that mounts it.
pub(crate) fn volume_meter(
    volumes_dir: Option<PathBuf>,
    access: AccessFn,
    interval: Duration,
) -> Arc<WorkMeter> {
    let dirs = MeterPaths::Dirs(Arc::new(move |vol_id: &str| {
        volumes_dir
            .iter()
            .filter_map(|d| volume_data_dir(d, vol_id).ok())
            .collect()
    }));
    Arc::new(WorkMeter::with_paths(dirs, interval).with_access(access))
}

/// A sandbox with a `/data` volume: `(key, id, vol_id, quota_bytes)`, quota 0 = the default ceiling.
pub(crate) type VolumeUse = (String, String, String, u64);

/// One pass over the `/data` volumes: each volume mounted by a running sandbox is measured once; over
/// its quota (2 ticks, or above 125 % at once) or unmeasurable for too long, every running sandbox on
/// it is stopped. A volume nobody runs on cannot grow: not measured, the last value stays.
/// `fails` carries the over-quota counters (by vol_id) between passes.
#[allow(dead_code)] // the monitor pass in core.rs is the consumer
pub(crate) async fn volume_pass(
    rt: &dyn Runtime,
    vols: &[VolumeUse],
    meter: &WorkMeter,
    fails: &mut HashMap<String, u32>,
    cfg: &MonitorCfg,
) -> Vec<NodeEvent> {
    use futures_util::stream::{self, StreamExt};
    let Ok(list) = rt.list().await else {
        return vec![];
    };
    // vol_id -> (lowest ceiling among its running sandboxes, their (key, id))
    let mut used_by: HashMap<&str, (u64, Vec<(&str, &str)>)> = HashMap::new();
    for (key, id, vol_id, quota) in vols {
        if !list.iter().any(|s| &s.id == id && s.state == "running") {
            continue;
        }
        let quota = match *quota {
            0 => ctcommon::sbspec::DEFAULT_DISK_BYTES as u64,
            q => q,
        };
        let v = used_by.entry(vol_id).or_insert((quota, vec![]));
        v.0 = v.0.min(quota);
        v.1.push((key, id));
    }
    meter.retain(&vols.iter().map(|v| v.2.clone()).collect());
    fails.retain(|k, _| used_by.contains_key(k.as_str()));
    let ids: Vec<String> = used_by.keys().map(|v| v.to_string()).collect();
    let sizes: HashMap<String, Result<u64, String>> = stream::iter(ids)
        .map(|v| async move {
            let size = meter.measure(&v).await;
            (v, size)
        })
        .buffer_unordered(2)
        .collect()
        .await;
    let newly_failing = meter.newly_failing();
    let mut ev = vec![];
    for (&vol_id, (quota, holders)) in &used_by {
        if newly_failing.iter().any(|v| v == vol_id) {
            ev.extend(holders.iter().map(|(key, _)| NodeEvent::MeasureFailed {
                key: key.to_string(),
            }));
        }
        let unmeasurable = meter.fail_count(vol_id) >= cfg.measure_fails_stop.max(1);
        if !unmeasurable {
            let Some(Ok(used)) = sizes.get(vol_id) else {
                continue;
            };
            if used <= quota {
                fails.remove(vol_id);
                continue;
            }
            let n = fails.entry(vol_id.to_string()).or_insert(0);
            *n += 1;
            if *n < cfg.disk_fails_stop.max(1) && used.saturating_mul(4) <= quota.saturating_mul(5)
            {
                continue;
            }
        }
        fails.remove(vol_id);
        for &(key, id) in holders {
            let key = key.to_string();
            ev.push(if unmeasurable {
                NodeEvent::DiskUnmeasurable { key: key.clone() }
            } else {
                NodeEvent::DiskOver { key: key.clone() }
            });
            match rt.stop(id, 5).await {
                Ok(()) => ev.push(NodeEvent::Stopped { key }),
                Err(e) => tracing::warn!("monitor: stop {key} (volume over quota): {e}"),
            }
        }
        if unmeasurable {
            meter.forget(vol_id); // a restarted sandbox starts clean
        }
    }
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crun_direct::{CrunDirectCfg, CrunDirectDriver};
    use crate::monitor::DuAccess;
    use ctcommon::runtime::{ExecOut, ExecReq, NodeCapacity, SandboxInfo, SandboxState};
    use ctcommon::RtResult;
    use std::sync::Mutex;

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

    /// Fake runtime: `(id, state)` sandboxes, records stops.
    struct FakeRt {
        sbs: Vec<(&'static str, &'static str)>,
        stopped: Mutex<Vec<String>>,
    }

    fn rt(sbs: &[(&'static str, &'static str)]) -> FakeRt {
        FakeRt {
            sbs: sbs.to_vec(),
            stopped: Default::default(),
        }
    }

    #[async_trait::async_trait]
    impl Runtime for FakeRt {
        async fn create(&self, _: &ctcommon::SandboxSpec) -> RtResult<String> {
            unimplemented!()
        }
        async fn start(&self, _: &str) -> RtResult<()> {
            unimplemented!()
        }
        async fn stop(&self, id: &str, _: u64) -> RtResult<()> {
            self.stopped.lock().unwrap().push(id.into());
            Ok(())
        }
        async fn restart(&self, _: &str) -> RtResult<()> {
            unimplemented!()
        }
        async fn remove(&self, _: &str, _: bool) -> RtResult<()> {
            unimplemented!()
        }
        async fn find(&self, _: &str) -> RtResult<Option<String>> {
            unimplemented!()
        }
        async fn list(&self) -> RtResult<Vec<SandboxState>> {
            Ok(self
                .sbs
                .iter()
                .map(|(id, state)| SandboxState {
                    key: id.to_string(),
                    id: id.to_string(),
                    state: state.to_string(),
                })
                .collect())
        }
        async fn inspect(&self, _: &str) -> RtResult<SandboxInfo> {
            unimplemented!()
        }
        async fn logs(&self, _: &str, _: u32) -> RtResult<Vec<u8>> {
            unimplemented!()
        }
        async fn stats(&self, _: &str) -> RtResult<Value> {
            unimplemented!()
        }
        async fn disk_used(&self, _: &str) -> RtResult<Option<u64>> {
            unimplemented!()
        }
        async fn exec(&self, _: &str, _: ExecReq) -> RtResult<ExecOut> {
            unimplemented!()
        }
        async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> RtResult<()> {
            unimplemented!()
        }
        async fn capacity(&self) -> RtResult<NodeCapacity> {
            unimplemented!()
        }
    }

    const OTHER_VOL: &str = "fedcba9876543210fedcba9876543210";

    fn uses(list: &[(&str, &str, u64)]) -> Vec<VolumeUse> {
        list.iter()
            .map(|&(id, vol, q)| (id.into(), id.into(), vol.into(), q))
            .collect()
    }

    /// Meter over a temp volumes dir where `VALID_VOL` holds 100 kB; `ok = false` = unreadable state.
    fn filled(ok: bool) -> (tempfile::TempDir, Arc<WorkMeter>) {
        let tmp = tempfile::tempdir().unwrap();
        let h = ensure_volume(tmp.path(), VALID_VOL, "n", 0).unwrap();
        std::fs::write(h.data_dir.join("f"), vec![7u8; 100_000]).unwrap();
        let access: AccessFn = Arc::new(move |_| {
            Box::pin(async move {
                if ok {
                    Ok(DuAccess::Run(vec![]))
                } else {
                    Err("no state".into())
                }
            })
        });
        let m = volume_meter(Some(tmp.path().into()), access, Duration::from_secs(10));
        (tmp, m)
    }

    fn stopped(rt: &FakeRt) -> Vec<String> {
        let mut s = rt.stopped.lock().unwrap().clone();
        s.sort();
        s
    }

    #[tokio::test]
    async fn volume_under_quota_or_zero_quota_default_is_left_alone() {
        let (_tmp, m) = filled(true);
        let rt = rt(&[("a", "running")]);
        let cfg = MonitorCfg::default();
        let mut fails = HashMap::new();
        for quota in [10 << 20, 0] {
            let vols = uses(&[("a", VALID_VOL, quota)]);
            assert!(volume_pass(&rt, &vols, &m, &mut fails, &cfg).await.is_empty());
        }
        assert!(stopped(&rt).is_empty());
        assert!(m.work(VALID_VOL).await.unwrap() >= 100_000);
    }

    #[tokio::test]
    async fn volume_far_over_quota_stops_every_running_sandbox_on_it_at_once() {
        let (_tmp, m) = filled(true);
        let rt = rt(&[("a", "running"), ("b", "running"), ("c", "exited"), ("d", "running")]);
        // one sandbox names a huge quota: the lowest one on the volume counts
        let vols = uses(&[
            ("a", VALID_VOL, 1000),
            ("b", VALID_VOL, 10 << 20),
            ("c", VALID_VOL, 1000),
            ("d", OTHER_VOL, 1000),
        ]);
        let cfg = MonitorCfg::default();
        let ev = volume_pass(&rt, &vols, &m, &mut HashMap::new(), &cfg).await;
        assert_eq!(stopped(&rt), ["a", "b"]);
        let over = ev.iter().filter(|e| matches!(e, NodeEvent::DiskOver { .. }));
        assert_eq!(over.count(), 2, "{ev:?}");
        let halted = ev.iter().filter(|e| matches!(e, NodeEvent::Stopped { .. }));
        assert_eq!(halted.count(), 2, "{ev:?}");
    }

    #[tokio::test]
    async fn volume_slightly_over_quota_stops_on_the_second_pass() {
        let (_tmp, m) = filled(true);
        let quota = m.measure(VALID_VOL).await.unwrap() * 10 / 11;
        let rt = rt(&[("a", "running")]);
        let vols = uses(&[("a", VALID_VOL, quota)]);
        let cfg = MonitorCfg::default();
        let mut fails = HashMap::new();
        assert!(volume_pass(&rt, &vols, &m, &mut fails, &cfg).await.is_empty());
        assert!(!volume_pass(&rt, &vols, &m, &mut fails, &cfg).await.is_empty());
        assert_eq!(stopped(&rt), ["a"]);
    }

    #[tokio::test]
    async fn volume_without_a_running_sandbox_is_not_measured() {
        let (_tmp, m) = filled(false);
        let rt = rt(&[("a", "exited")]);
        let vols = uses(&[("a", VALID_VOL, 1000)]);
        let cfg = MonitorCfg::default();
        assert!(volume_pass(&rt, &vols, &m, &mut HashMap::new(), &cfg)
            .await
            .is_empty());
        assert_eq!(m.fail_count(VALID_VOL), 0, "no measurement attempted");
    }

    #[tokio::test]
    async fn unmeasurable_volume_stops_its_sandboxes() {
        let (_tmp, m) = filled(false);
        let rt = rt(&[("a", "running")]);
        let vols = uses(&[("a", VALID_VOL, 10 << 20)]);
        let cfg = MonitorCfg::default();
        let mut fails = HashMap::new();
        let mut ev = vec![];
        for _ in 0..cfg.measure_fails_stop {
            assert!(stopped(&rt).is_empty());
            ev.extend(volume_pass(&rt, &vols, &m, &mut fails, &cfg).await);
        }
        assert_eq!(stopped(&rt), ["a"]);
        assert!(ev.iter().any(|e| matches!(e, NodeEvent::MeasureFailed { .. })));
        assert!(ev
            .iter()
            .any(|e| matches!(e, NodeEvent::DiskUnmeasurable { .. })));
    }

    /// The driver's own meter: enters the userns of a running sandbox that mounts the volume.
    #[tokio::test]
    async fn driver_volume_meter_goes_through_a_running_holder() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let script = |p: &Path, body: &str| {
            std::fs::write(p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("crun");
        for (id, vol) in [("u1-other", OTHER_VOL), ("u1-off", VALID_VOL), ("u1-on", VALID_VOL)] {
            let b = root.join("bundles").join(id);
            std::fs::create_dir_all(&b).unwrap();
            let meta = format!(r#"{{"owner":"server","vol_id":"{vol}"}}"#);
            std::fs::write(b.join("meta.json"), meta).unwrap();
        }
        let home = tmp.path().join("home");
        let layout = crate::layout::HomeLayout::new(home.clone(), home.join("cache"), home.join("run"));
        let data = ensure_volume(&layout.volumes_dir(), VALID_VOL, "n", 0)
            .unwrap()
            .data_dir;
        let locked = data.join("locked");
        std::fs::create_dir(&locked).unwrap();
        let mut cfg = CrunDirectCfg::new(root, tmp.path().join("rootfs"));
        cfg.layout = Some(layout);
        cfg.crun_bin = tmp.path().join("crun-fake");
        cfg.nsenter_bin = tmp.path().join("nsenter-fake");
        // only u1-on runs (`crun --root <dir> state <id>`: the id is the last argument)
        script(
            &cfg.crun_bin,
            r#"for id; do :; done
[ "$id" = u1-on ] && echo '{"status":"running","pid":77}' || echo '{"status":"stopped"}'"#,
        );
        script(
            &cfg.nsenter_bin,
            r#"echo "$@" > "$0.args"; printf '8192\ttotal\n'"#,
        );
        let driver = CrunDirectDriver::new(cfg);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0)).unwrap();
        let used = driver.volume_meter.measure(VALID_VOL).await;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(used, Ok(8192));
        let args = std::fs::read_to_string(tmp.path().join("nsenter-fake.args")).unwrap();
        assert!(args.contains("-t 77 -- "), "{args}");
        assert!(args.contains(data.to_str().unwrap()), "{args}");
    }
}
