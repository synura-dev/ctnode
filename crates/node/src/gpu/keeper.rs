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
pub async fn run(state_dir: PathBuf, dev_root: PathBuf, gpu: GpuRecipe, inv: Box<dyn GpuInventory>) {
    let indices: Vec<u32> = gpu.devices.iter().filter_map(|d| device_index(d)).collect();
    let Some(first) = indices.first() else { return };
    let Ok(reading) = inv.read(*first).await else { return };
    if !should_keep(&gpu.opts, true, &reading) {
        return;
    }
    let Some(_keeper) = Keeper::acquire(&state_dir, &dev_root, &indices) else { return };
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

    async fn runs(persist: bool, keeper_opt: bool) -> bool {
        let st = tempfile::tempdir().unwrap();
        let dv = tempfile::tempdir().unwrap();
        fake_dev(dv.path());
        let gpu = GpuRecipe { devices: vec!["0".into()], opts: opts(keeper_opt), ..Default::default() };
        let h = tokio::spawn(run(st.path().into(), dv.path().into(), gpu, Box::new(Fake(persist))));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let held = Keeper::acquire(st.path(), dv.path(), &[0]).is_none();
        h.abort();
        let _ = h.await;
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
