//! `ctnode doctor` GPU section: pure line builder (fail-open: unreadable -> "unknown", never panics).
use super::VramReading;

/// CDI spec present: `/etc/cdi/nvidia.yaml` or any file in `/var/run/cdi`.
pub fn cdi_present() -> bool {
    std::path::Path::new("/etc/cdi/nvidia.yaml").is_file()
        || std::fs::read_dir("/var/run/cdi").is_ok_and(|mut d| d.next().is_some())
}

/// `policy_gpu`: policy enables GPU devices. `ext_decl`: ext-gpu manifest loaded.
pub fn doctor_lines(
    policy_gpu: bool,
    ext_decl: bool,
    reading: Result<VramReading, String>,
    cdi_present: bool,
    disk_quota: bool,
) -> Vec<String> {
    if !policy_gpu {
        return vec!["gpu: disabled (policy)".into()];
    }
    let mut v = Vec::new();
    if !ext_decl {
        v.push("gpu: policy enables GPU but ext-gpu is not loaded".into());
    }
    match reading {
        Err(e) => v.push(format!("gpu: unknown (inventory unavailable: {e})")),
        Ok(r) => {
            v.push(format!("gpu: vram {} MB total, {} MB free", r.total_mb, r.free_mb));
            if r.persistence_enabled {
                v.push("gpu: persistence mode Enabled".into());
            } else {
                v.push("gpu: persistence mode Disabled (run `nvidia-smi -pm 1` or enable the keeper; doctor never runs sudo; a running keeper holds the device open and blocks `rmmod nvidia` / `nvidia-smi -r` on driver upgrade: stop the node first)".into());
            }
            match r.compute_cap {
                (0, 0) => v.push("gpu: compute capability unknown".into()),
                (ma, mi) if (ma, mi) < (7, 5) => v.push(format!(
                    "gpu: compute capability {ma}.{mi} (< 7.5): image must use CUDA 12.x; gVisor nvproxy unsupported, GPU runs only via crun"
                )),
                (ma, mi) => v.push(format!("gpu: compute capability {ma}.{mi}")),
            }
        }
    }
    if cdi_present {
        v.push("gpu: CDI spec present".into());
    } else {
        v.push("gpu: CDI spec missing (/etc/cdi/nvidia.yaml or /var/run/cdi/*); run `nvidia-ctk cdi generate`".into());
    }
    if !disk_quota {
        v.push("warning: gpu: no disk-quota helper, so the shared JIT-cache volumes have no size cap (configure [disk_quota].socket)".into());
    }
    v.push("warning: GPU sandboxes run on crun (reduced isolation)".into());
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    fn r(p: bool, cap: (u32, u32)) -> VramReading {
        VramReading { total_mb: 3072, free_mb: 3000, persistence_enabled: p, compute_cap: cap }
    }
    fn has(v: &[String], s: &str) -> bool {
        v.iter().any(|l| l.contains(s))
    }

    #[test]
    fn disabled() {
        let v = doctor_lines(false, false, Err("x".into()), false, false);
        assert_eq!(v, ["gpu: disabled (policy)"]);
    }
    #[test]
    fn warns_when_jit_volumes_are_uncapped() {
        let v = doctor_lines(true, true, Ok(r(true, (8, 9))), true, false);
        assert!(has(&v, "no disk-quota helper") && has(&v, "JIT-cache"));
        let v = doctor_lines(true, true, Ok(r(true, (8, 9))), true, true);
        assert!(!has(&v, "no disk-quota helper"));
    }
    #[test]
    fn missing_ext_and_cdi() {
        let v = doctor_lines(true, false, Ok(r(true, (8, 9))), false, true);
        assert!(has(&v, "ext-gpu is not loaded"));
        assert!(has(&v, "CDI spec missing"));
        assert!(has(&v, "warning: GPU sandboxes run on crun (reduced isolation)"));
        assert!(!has(&v, "CUDA 12.x"));
    }
    #[test]
    fn pascal_persistence_disabled() {
        let v = doctor_lines(true, true, Ok(r(false, (6, 1))), true, true);
        assert!(has(&v, "CUDA 12.x") && has(&v, "nvproxy"));
        assert!(has(&v, "-pm 1") && has(&v, "keeper"));
        assert!(has(&v, "CDI spec present"));
        assert!(!has(&v, "ext-gpu is not loaded"));
    }
    #[test]
    fn modern_enabled_and_unknown() {
        let v = doctor_lines(true, true, Ok(r(true, (8, 9))), true, true);
        assert!(has(&v, "persistence mode Enabled") && has(&v, "capability 8.9") && !has(&v, "CUDA 12.x"));
        let v = doctor_lines(true, true, Ok(r(true, (0, 0))), true, true);
        assert!(has(&v, "capability unknown"));
        let v = doctor_lines(true, true, Err("timeout".into()), true, true);
        assert!(has(&v, "unknown (inventory unavailable: timeout)"));
        assert!(has(&v, "reduced isolation"));
    }
}
