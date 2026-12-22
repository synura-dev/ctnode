//! KVM hardware detection and safe KVM runtime binary discovery.
//! Informational only for `ctnode doctor`; explicit KVM runtime selection is fail-closed.
use ctcommon::runtime::RtError;
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

pub const DEFAULT_KVM_DEVICE: &str = "/dev/kvm";

/// Safe KVM runtime binaries probed on `PATH`.
pub const KVM_RUNTIME_BINS: &[&str] = &[
    "crun-krun",
    "kata-runtime",
    "firecracker",
    "cloud-hypervisor",
    "qemu-system-x86_64",
];

/// Result of probing KVM device accessibility and installed KVM runtime binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmProbe {
    pub device: PathBuf,
    pub device_exists: bool,
    pub device_rw: bool,
    pub reason: Option<String>,
    pub runtimes: Vec<String>,
}

impl KvmProbe {
    pub fn is_available(&self) -> bool {
        self.device_exists && self.device_rw
    }

    /// Concise single-line summary for `ctnode doctor`.
    pub fn doctor_line(&self) -> String {
        if self.is_available() {
            let rts = if self.runtimes.is_empty() {
                "none".to_string()
            } else {
                self.runtimes.join(", ")
            };
            format!(
                "kvm: available ({} rw, runtimes: {rts})",
                self.device.display()
            )
        } else {
            let why = self.reason.as_deref().unwrap_or("device unavailable");
            if self.runtimes.is_empty() {
                format!("kvm: unavailable ({why})")
            } else {
                format!(
                    "kvm: unavailable ({why}, runtimes: {})",
                    self.runtimes.join(", ")
                )
            }
        }
    }
}

/// Returns `true` for runtime names that require `/dev/kvm`.
pub fn is_kvm_runtime_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "kvm"
            | "ct-kvm"
            | "crun-krun"
            | "kata"
            | "kata-runtime"
            | "firecracker"
            | "cloud-hypervisor"
            | "qemu"
            | "qemu-system-x86_64"
    )
}

/// Returns `true` for VMM runtime names that boot custom VM images/kernels/OSes.
pub fn is_vm_runtime_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "firecracker" | "cloud-hypervisor" | "qemu" | "qemu-system-x86_64"
    )
}

/// Probe a KVM device path for existence and read/write access.
/// Returns `(exists, rw, reason)`.
pub fn probe_device(path: &Path) -> (bool, bool, Option<String>) {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => (true, true, None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (false, false, Some(format!("{} not found", path.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => (
            true,
            false,
            Some(format!(
                "{} not readable/writable (permission denied)",
                path.display()
            )),
        ),
        Err(e) => {
            let exists = path.exists();
            (exists, false, Some(format!("{}: {e}", path.display())))
        }
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Discover safe KVM runtime binaries present and executable on `path_env`.
pub fn find_kvm_runtimes(path_env: Option<&OsStr>) -> Vec<String> {
    let Some(path_env) = path_env else {
        return Vec::new();
    };
    let dirs: Vec<PathBuf> = std::env::split_paths(path_env).collect();
    let mut found = Vec::new();
    for bin in KVM_RUNTIME_BINS {
        if dirs.iter().any(|d| is_executable_file(&d.join(bin))) {
            found.push((*bin).to_string());
        }
    }
    found
}

/// Probe a specific KVM device path and `PATH` value (deterministic in tests).
pub fn probe(device: &Path, path_env: Option<&OsStr>) -> KvmProbe {
    let (device_exists, device_rw, reason) = probe_device(device);
    let runtimes = find_kvm_runtimes(path_env);
    KvmProbe {
        device: device.to_path_buf(),
        device_exists,
        device_rw,
        reason,
        runtimes,
    }
}

/// Probe the host's `/dev/kvm` and `PATH`.
pub fn probe_system() -> KvmProbe {
    probe(
        Path::new(DEFAULT_KVM_DEVICE),
        std::env::var_os("PATH").as_deref(),
    )
}

/// Fail-closed guard: returns `Err(RtError::Rejected)` if `device` is not accessible rw.
pub fn ensure_kvm_ready(device: &Path, runtime_name: &str) -> Result<(), RtError> {
    let (exists, rw, reason) = probe_device(device);
    if exists && rw {
        return Ok(());
    }
    let why = reason.unwrap_or_else(|| format!("{} unavailable", device.display()));
    Err(RtError::Rejected(format!(
        "kvm runtime unavailable: {runtime_name} ({why})"
    )))
}

/// Optional host dependencies for VM profiles (`linux-gui`, `vm-iso`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmDepsProbe {
    pub qemu_ok: bool,
    pub dri_render_nodes: Vec<PathBuf>,
    pub ovmf_code: Option<PathBuf>,
    pub swtpm_ok: bool,
}

const OVMF_CANDIDATES: &[&str] = &[
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/edk2/ovmf/OVMF_CODE.fd",
];

fn find_bin_on_path(bin: &str, path_env: Option<&OsStr>) -> bool {
    let Some(path_env) = path_env else {
        return false;
    };
    std::env::split_paths(path_env).any(|d| is_executable_file(&d.join(bin)))
}

fn find_dri_render_nodes(dri_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dri_dir) else {
        return Vec::new();
    };
    let mut nodes: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("renderD"))
        })
        .collect();
    nodes.sort();
    nodes
}

pub fn probe_vm_deps(
    path_env: Option<&OsStr>,
    dri_dir: &Path,
    ovmf_candidates: &[&str],
) -> VmDepsProbe {
    let qemu_ok = find_bin_on_path("qemu-system-x86_64", path_env);
    let swtpm_ok = find_bin_on_path("swtpm", path_env);
    let dri_render_nodes = find_dri_render_nodes(dri_dir);
    let ovmf_code = ovmf_candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file());
    VmDepsProbe {
        qemu_ok,
        dri_render_nodes,
        ovmf_code,
        swtpm_ok,
    }
}

pub fn probe_vm_deps_system() -> VmDepsProbe {
    probe_vm_deps(
        std::env::var_os("PATH").as_deref(),
        Path::new("/dev/dri"),
        OVMF_CANDIDATES,
    )
}

impl VmDepsProbe {
    /// Concise lines for `ctnode doctor` reporting optional VM profile dependencies.
    pub fn doctor_lines(&self) -> Vec<String> {
        let qemu = if self.qemu_ok { "ok" } else { "missing" };
        let dri = if self.dri_render_nodes.is_empty() {
            "none (linux-gui will use software fallback)".to_string()
        } else {
            self.dri_render_nodes
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let ovmf = match &self.ovmf_code {
            Some(p) => p.display().to_string(),
            None => "missing (optional, needed for vm-iso)".to_string(),
        };
        let swtpm = if self.swtpm_ok {
            "ok"
        } else {
            "missing (optional, needed for vm-iso)"
        };
        vec![format!(
            "vm-deps: qemu-system-x86_64={qemu}, dri=[{dri}], ovmf={ovmf}, swtpm={swtpm}"
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn probe_missing_device_reports_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let dev = dir.path().join("kvm");
        let p = probe(&dev, None);
        assert!(!p.device_exists);
        assert!(!p.device_rw);
        assert!(!p.is_available());
        assert!(p.doctor_line().starts_with("kvm: unavailable ("));
        assert!(p.doctor_line().contains("not found"));
    }

    #[test]
    fn probe_writable_device_and_runtimes_on_path() {
        let dir = tempfile::tempdir().unwrap();
        let dev = dir.path().join("kvm");
        std::fs::write(&dev, b"").unwrap();

        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        for (name, mode) in [
            ("crun-krun", 0o755),
            ("firecracker", 0o755),
            ("qemu-system-x86_64", 0o644), // not executable -> ignored
            ("runc", 0o755),               // not in safe KVM list -> ignored
        ] {
            let f = bin_dir.join(name);
            std::fs::write(&f, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        let p = probe(&dev, Some(bin_dir.as_os_str()));
        assert!(p.is_available());
        assert_eq!(p.runtimes, vec!["crun-krun", "firecracker"]);
        assert_eq!(
            p.doctor_line(),
            format!(
                "kvm: available ({} rw, runtimes: crun-krun, firecracker)",
                dev.display()
            )
        );
    }

    #[test]
    fn probe_directory_as_device_is_unavailable_even_as_root() {
        let dir = tempfile::tempdir().unwrap();
        let (exists, rw, reason) = probe_device(dir.path());
        assert!(exists);
        assert!(!rw);
        assert!(reason.is_some());
        let err = ensure_kvm_ready(dir.path(), "firecracker").unwrap_err();
        assert!(
            matches!(err, RtError::Rejected(ref m) if m.contains("kvm runtime unavailable: firecracker"))
        );
    }

    #[test]
    fn ensure_kvm_ready_fails_closed_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("kvm");
        let err = ensure_kvm_ready(&missing, "crun-krun").unwrap_err();
        assert!(
            matches!(err, RtError::Rejected(ref m) if m.contains("kvm runtime unavailable: crun-krun")),
            "{err}"
        );
    }

    #[test]
    fn runtime_name_classification() {
        for name in ["kvm", "ct-kvm", "crun-krun", "kata", "kata-runtime"] {
            assert!(is_kvm_runtime_name(name), "{name}");
            assert!(!is_vm_runtime_name(name), "{name}");
        }
        for name in [
            "firecracker",
            "cloud-hypervisor",
            "qemu",
            "qemu-system-x86_64",
        ] {
            assert!(is_kvm_runtime_name(name), "{name}");
            assert!(is_vm_runtime_name(name), "{name}");
        }
        for name in [
            "gvisor",
            "ct-runsc",
            "podman",
            "runsc-direct",
            "runc",
            "crun",
        ] {
            assert!(!is_kvm_runtime_name(name), "{name}");
            assert!(!is_vm_runtime_name(name), "{name}");
        }
    }
}
