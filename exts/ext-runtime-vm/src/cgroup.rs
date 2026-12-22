use std::path::{Path, PathBuf};

/// Overhead buffer added to guest RAM for QEMU process + virtio buffers (128 MiB).
pub const QEMU_MEM_OVERHEAD_BYTES: u64 = 128 * 1024 * 1024;
pub const CPU_PERIOD_US: u64 = 100_000;

#[derive(Clone, Debug, PartialEq)]
pub struct CgroupLimits {
    pub cpus: f64,
    pub memory_bytes: u64,
    pub pids_max: u32,
    pub io_weight: Option<u16>,
}

impl CgroupLimits {
    /// Format `cpu.max` value: `<quota_us> 100000`.
    pub fn format_cpu_max(&self) -> String {
        let quota = ((self.cpus.max(0.1)) * (CPU_PERIOD_US as f64)).round() as u64;
        format!("{quota} {CPU_PERIOD_US}")
    }

    /// Format `memory.max` value including QEMU overhead buffer.
    pub fn format_memory_max(&self) -> String {
        self.memory_bytes
            .saturating_add(QEMU_MEM_OVERHEAD_BYTES)
            .to_string()
    }

    pub fn format_pids_max(&self) -> String {
        self.pids_max.max(16).to_string()
    }
}

/// Best-effort cgroup v2 manager for rootless sandboxes.
/// If the host does not delegate a writable cgroup v2 subtree to the current user,
/// operations return `Ok(None)` instead of failing hard during unprivileged tests.
#[derive(Clone, Debug)]
pub struct CgroupHandle {
    pub path: PathBuf,
}

impl CgroupHandle {
    pub fn create_and_apply(
        base: &Path,
        sandbox_id: &str,
        limits: &CgroupLimits,
    ) -> Result<Option<Self>, String> {
        if !base.exists() {
            return Ok(None);
        }
        let dir = base.join(format!("ctnode-vm-{sandbox_id}"));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            // Unprivileged environments without cgroup v2 delegation return PermissionDenied/ReadOnly
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) {
                return Ok(None);
            }
            return Err(format!("create cgroup {}: {e}", dir.display()));
        }
        let handle = Self { path: dir };
        handle.apply(limits)?;
        Ok(Some(handle))
    }

    pub fn apply(&self, limits: &CgroupLimits) -> Result<(), String> {
        std::fs::write(self.path.join("cpu.max"), limits.format_cpu_max())
            .map_err(|e| format!("write cpu.max: {e}"))?;
        std::fs::write(self.path.join("memory.max"), limits.format_memory_max())
            .map_err(|e| format!("write memory.max: {e}"))?;
        std::fs::write(self.path.join("pids.max"), limits.format_pids_max())
            .map_err(|e| format!("write pids.max: {e}"))?;
        if let Some(w) = limits.io_weight {
            std::fs::write(self.path.join("io.weight"), format!("default {w}"))
                .map_err(|e| format!("write io.weight: {e}"))?;
        }
        Ok(())
    }

    pub fn attach_pid(&self, pid: u32) -> Result<(), String> {
        std::fs::write(self.path.join("cgroup.procs"), pid.to_string())
            .map_err(|e| format!("attach pid {pid} to cgroup: {e}"))
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_cgroup_values() {
        let lim = CgroupLimits {
            cpus: 1.5,
            memory_bytes: 512 * 1024 * 1024,
            pids_max: 256,
            io_weight: Some(500),
        };
        assert_eq!(lim.format_cpu_max(), "150000 100000");
        assert_eq!(
            lim.format_memory_max(),
            ((512 + 128) * 1024 * 1024u64).to_string()
        );
        assert_eq!(lim.format_pids_max(), "256");
    }
}
