//! VRAM admission (pure). Spec D1-D3: `free - reserve - reserved >= req`, else reject now.
use super::{Admit, VramReading, E_GPU_VRAM_INSUFFICIENT};
use std::collections::BTreeMap;

pub const LABEL_GPU: &str = "ct.gpu";
pub const LABEL_GPU_MEM: &str = "ct.gpu.mem";

pub fn admit(req_mb: u32, r: &VramReading, reserved_mb: u32, reserve_mb: u32) -> Admit {
    let avail = r.free_mb.saturating_sub(reserve_mb).saturating_sub(reserved_mb);
    if avail >= req_mb {
        Admit::Ok
    } else {
        Admit::Reject(E_GPU_VRAM_INSUFFICIENT)
    }
}

/// Sum `ct.gpu.mem` over labels of running containers on `device`.
/// Caller passes only running containers; bad labels are skipped with a warn.
pub fn reserved_mb<'a>(
    labels: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
    device: &str,
) -> u32 {
    let mut sum: u32 = 0;
    for l in labels {
        if l.get(LABEL_GPU).map(String::as_str) != Some(device) {
            continue;
        }
        match l.get(LABEL_GPU_MEM).and_then(|v| v.parse::<u32>().ok()) {
            Some(mb) => sum = sum.saturating_add(mb),
            None => tracing::warn!(device, "gpu_label_mem_invalid"),
        }
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(free: u32) -> VramReading {
        VramReading { total_mb: 3072, free_mb: free, persistence_enabled: false, compute_cap: (6, 1) }
    }
    fn lab(dev: &str, mem: &str) -> BTreeMap<String, String> {
        BTreeMap::from([(LABEL_GPU.into(), dev.into()), (LABEL_GPU_MEM.into(), mem.into())])
    }

    #[test]
    fn enough_ok() {
        assert_eq!(admit(512, &rd(3000), 0, 256), Admit::Ok);
    }
    #[test]
    fn exact_boundary_ok_one_short_rejects() {
        // 1000 - 256 - 100 = 644
        assert_eq!(admit(644, &rd(1000), 100, 256), Admit::Ok);
        assert_eq!(admit(645, &rd(1000), 100, 256), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
    }
    #[test]
    fn reserve_counts() {
        assert_eq!(admit(800, &rd(1000), 0, 256), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
        assert_eq!(admit(744, &rd(1000), 0, 256), Admit::Ok);
    }
    #[test]
    fn overflow_does_not_panic() {
        assert_eq!(admit(1, &rd(10), u32::MAX, u32::MAX), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
        assert_eq!(admit(u32::MAX, &rd(u32::MAX), 0, 0), Admit::Ok);
    }
    #[test]
    fn reserved_sums_same_device_only() {
        let ls = [lab("nvidia.com/gpu=0", "512"), lab("nvidia.com/gpu=0", "256"), lab("nvidia.com/gpu=1", "999")];
        assert_eq!(reserved_mb(ls.iter(), "nvidia.com/gpu=0"), 768);
        assert_eq!(reserved_mb(ls.iter(), "nvidia.com/gpu=2"), 0);
    }
    #[test]
    fn reserved_skips_bad_labels() {
        let mut nomem = lab("nvidia.com/gpu=0", "1");
        nomem.remove(LABEL_GPU_MEM);
        let ls = [lab("nvidia.com/gpu=0", "abc"), lab("nvidia.com/gpu=0", "-5"), nomem, lab("nvidia.com/gpu=0", "100")];
        assert_eq!(reserved_mb(ls.iter(), "nvidia.com/gpu=0"), 100);
    }
    #[test]
    fn reserved_saturates() {
        let ls = [lab("d", "4294967295"), lab("d", "5")];
        assert_eq!(reserved_mb(ls.iter(), "d"), u32::MAX);
    }
    #[test]
    fn many_sandboxes_reduce_room() {
        let ls = [lab("d", "1000"), lab("d", "1000")];
        let r = reserved_mb(ls.iter(), "d");
        assert_eq!(admit(752, &rd(3007), r, 256), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
        assert_eq!(admit(751, &rd(3007), r, 256), Admit::Ok);
    }
}
