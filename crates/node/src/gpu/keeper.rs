//! Rootless keeper (spec 2026-12-20-gpu-ext-design.md): when persistence mode is off, hold the
//! NVIDIA device nodes open so the driver does not deinitialise between sandboxes. No CUDA context,
//! no child process, no root: just open fds owned by this node (closed when the node stops).
//! A `flock` lease on `<state>/gpu-keeper.lock` keeps a second node/keeper from doubling up.
use super::{GpuInventory, GpuOpt, GpuRecipe, VramReading};
use std::fs::File;
use std::path::{Path, PathBuf};

/// Pure decision: keeper opt on, GPU configured, persistence off.
pub fn should_keep(opts: &std::collections::BTreeSet<GpuOpt>, has_devices: bool, reading: &VramReading) -> bool {
    opts.contains(&GpuOpt::Keeper) && has_devices && !reading.persistence_enabled
}

/// Device index from a policy device string (`nvidia.com/gpu=0`, `0`); `all` -> 0.
pub fn device_index(dev: &str) -> Option<u32> {
    let tail = dev.rsplit('=').next().unwrap_or(dev);
    if tail == "all" {
        return Some(0);
    }
    tail.parse().ok()
}

/// Held fds + lease. Dropping it releases everything.
pub struct Keeper {
    _lock: File,
    _fds: Vec<File>,
}

impl Keeper {
    /// `None` = another keeper holds the lease, or the lock file cannot be made. Device open
    /// failures are warned once and skipped (never fatal).
    pub fn acquire(state_dir: &Path, dev_root: &Path, indices: &[u32]) -> Option<Keeper> {
        use std::os::unix::io::AsRawFd;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .custom_flags_cloexec()
            .open(state_dir.join("gpu-keeper.lock"))
            .ok()?;
        // SAFETY: valid fd owned by `lock`; non-blocking exclusive lock, released when the fd closes.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return None;
        }
        let mut names = vec!["nvidiactl".to_string()];
        names.extend(indices.iter().map(|i| format!("nvidia{i}")));
        names.push("nvidia-uvm".into());
        let mut fds = Vec::new();
        let mut warned = false;
        for n in names {
            let p = dev_root.join(&n);
            if !p.exists() && n == "nvidia-uvm" {
                continue; // optional
            }
            match std::fs::OpenOptions::new().read(true).write(true).custom_flags_cloexec().open(&p) {
                Ok(f) => fds.push(f),
                Err(e) if !warned => {
                    warned = true;
                    tracing::warn!("gpu keeper: cannot open {}: {e}", p.display());
                }
                Err(_) => {}
            }
        }
        Some(Keeper { _lock: lock, _fds: fds })
    }
    pub fn open_count(&self) -> usize {
        self._fds.len()
    }
}

/// Node task: decide, acquire, then park forever holding the keeper (dropped with the runtime).
/// Note: the held fds block `rmmod nvidia` / `nvidia-smi -r` (driver upgrade): stop the node first.
pub async fn run(state_dir: PathBuf, dev_root: PathBuf, gpu: GpuRecipe, inv: Box<dyn GpuInventory>) {
    let indices: Vec<u32> = gpu.devices.iter().filter_map(|d| device_index(d)).collect();
    let Some(first) = indices.first() else {
        tracing::info!("gpu keeper: no device index in policy devices; not started");
        return;
    };
    let reading = match inv.read(*first).await {
        Ok(r) => r,
        Err(e1) => {
            tracing::warn!("gpu keeper: inventory failed ({e1}); retry in 5s");
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            match inv.read(*first).await {
                Ok(r) => r,
                Err(e2) => {
                    tracing::warn!("gpu keeper: inventory failed again ({e2}); not started");
                    return;
                }
            }
        }
    };
    if !should_keep(&gpu.opts, true, &reading) {
        tracing::info!("gpu keeper: not needed (opt off or persistence mode enabled)");
        return;
    }
    let acquired = tokio::task::spawn_blocking(move || Keeper::acquire(&state_dir, &dev_root, &indices)).await;
    let Ok(Some(_keeper)) = acquired else {
        tracing::warn!("gpu keeper: lease held by another keeper or lock file unavailable; not started");
        return;
    };
    tracing::info!("gpu keeper: started");
    std::future::pending::<()>().await; // fds live until the task is dropped with the runtime
}

/// `O_CLOEXEC` is std's default; this keeps the intent explicit and greppable.
trait CloexecExt {
    fn custom_flags_cloexec(&mut self) -> &mut Self;
}
impl CloexecExt for std::fs::OpenOptions {
    fn custom_flags_cloexec(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.custom_flags(libc::O_CLOEXEC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn rd(p: bool) -> VramReading {
        VramReading { total_mb: 1, free_mb: 1, persistence_enabled: p, compute_cap: (8, 9) }
    }
    fn opts(k: bool) -> BTreeSet<GpuOpt> {
        if k { [GpuOpt::Keeper].into() } else { [GpuOpt::Lazy].into() }
    }

    #[test]
    fn should_keep_table() {
        assert!(should_keep(&opts(true), true, &rd(false)));
        assert!(!should_keep(&opts(true), true, &rd(true))); // persistence on
        assert!(!should_keep(&opts(false), true, &rd(false))); // opt off
        assert!(!should_keep(&opts(true), false, &rd(false))); // no GPU
    }

    #[test]
    fn device_index_forms() {
        assert_eq!(device_index("nvidia.com/gpu=1"), Some(1));
        assert_eq!(device_index("0"), Some(0));
        assert_eq!(device_index("all"), Some(0));
        assert_eq!(device_index("nvidia.com/gpu=GPU-abc"), None);
    }

    fn fake_dev(root: &Path) {
        for n in ["nvidiactl", "nvidia0", "nvidia-uvm"] {
            std::fs::write(root.join(n), b"").unwrap();
        }
    }

    #[test]
    fn acquire_opens_devices_and_lease_is_exclusive() {
        let st = tempfile::tempdir().unwrap();
        let dv = tempfile::tempdir().unwrap();
        fake_dev(dv.path());
        let a = Keeper::acquire(st.path(), dv.path(), &[0]).expect("first");
        assert_eq!(a.open_count(), 3);
        assert!(Keeper::acquire(st.path(), dv.path(), &[0]).is_none(), "second lease");
        drop(a);
        assert!(Keeper::acquire(st.path(), dv.path(), &[0]).is_some(), "released on drop");
    }

    #[test]
    fn missing_devices_do_not_fail() {
        let st = tempfile::tempdir().unwrap();
        let dv = tempfile::tempdir().unwrap(); // empty
        let k = Keeper::acquire(st.path(), dv.path(), &[0]).expect("lease ok");
        assert_eq!(k.open_count(), 0);
    }

    struct Fake(bool);
    #[async_trait::async_trait]
    impl GpuInventory for Fake {
        async fn read(&self, _: u32) -> Result<VramReading, String> {
            Ok(rd(self.0))
        }
    }

    /// Probe the lease without keeping it (flock EX|NB then release).
    fn lease_held(st: &Path) -> bool {
        use std::os::unix::io::AsRawFd;
        let Ok(f) = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(st.join("gpu-keeper.lock")) else {
            return false;
        };
        // SAFETY: valid fd owned by `f`.
        let got = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
        !got
    }

    async fn runs(persist: bool, keeper_opt: bool) -> bool {
        let st = tempfile::tempdir().unwrap();
        let dv = tempfile::tempdir().unwrap();
        fake_dev(dv.path());
        let gpu = GpuRecipe { devices: vec!["0".into()], opts: opts(keeper_opt), ..Default::default() };
        let mut h = tokio::spawn(run(st.path().into(), dv.path().into(), gpu, Box::new(Fake(persist))));
        // Not keeping: `run` returns on its own. Keeping: it parks and the lease shows as held (poll, capped).
        let held = if persist || !keeper_opt {
            tokio::time::timeout(std::time::Duration::from_secs(3), &mut h).await.expect("run returns").unwrap();
            false
        } else {
            let t = std::time::Instant::now();
            while !lease_held(st.path()) && t.elapsed() < std::time::Duration::from_secs(3) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            lease_held(st.path())
        };
        if !h.is_finished() {
            h.abort();
            let _ = h.await;
        }
        // stop is clean: lease free again after the task is gone
        assert!(Keeper::acquire(st.path(), dv.path(), &[0]).is_some());
        held
    }

    #[tokio::test]
    async fn run_follows_persistence_and_opt_and_stops_clean() {
        assert!(runs(false, true).await);
        assert!(!runs(true, true).await);
        assert!(!runs(false, false).await);
    }
}
