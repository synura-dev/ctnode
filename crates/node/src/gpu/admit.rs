//! VRAM admission (pure). Spec D1-D3: `free - reserve - reserved >= req`, else reject now.
use super::{Admit, VramReading, E_GPU_VRAM_INSUFFICIENT};
use std::collections::BTreeMap;

pub const LABEL_GPU: &str = "ct.gpu";
pub const LABEL_GPU_MEM: &str = "ct.gpu.mem";

/// `overhead_mb`: per-sandbox CUDA context cost on top of its `ct.gpu.mem` (added to the request here, to each running one in `reserved_mb`).
pub fn admit(req_mb: u32, r: &VramReading, reserved_mb: u32, reserve_mb: u32, overhead_mb: u32) -> Admit {
    // free already shows running sandboxes' use; total - reserved bounds a stale/high free
    let by_free = r.free_mb.saturating_sub(reserve_mb);
    let by_total = r.total_mb.saturating_sub(reserve_mb).saturating_sub(reserved_mb);
    let avail = by_free.min(by_total);
    if avail >= req_mb.saturating_add(overhead_mb) {
        Admit::Ok
    } else {
        Admit::Reject(E_GPU_VRAM_INSUFFICIENT)
    }
}

/// Sum `ct.gpu.mem + overhead_mb` over labels of running containers on `device`.
/// Caller passes only running containers; a bad/missing mem label counts as the whole device (fail closed).
pub fn reserved_mb<'a>(
    labels: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
    device: &str,
    overhead_mb: u32,
) -> u32 {
    let mut sum: u32 = 0;
    for l in labels {
        if l.get(LABEL_GPU).map(String::as_str) != Some(device) {
            continue;
        }
        match l.get(LABEL_GPU_MEM).and_then(|v| v.parse::<u32>().ok()) {
            Some(mb) => sum = sum.saturating_add(mb).saturating_add(overhead_mb),
            None => {
                tracing::warn!(device, "gpu_label_mem_invalid");
                sum = u32::MAX;
            }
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
        assert_eq!(admit(512, &rd(3000), 0, 256, 0), Admit::Ok);
    }
    #[test]
    fn exact_boundary_ok_one_short_rejects() {
        // min(1000 - 256, 3072 - 256 - 100) = 744: free is the binding term
        assert_eq!(admit(744, &rd(1000), 100, 256, 0), Admit::Ok);
        assert_eq!(admit(745, &rd(1000), 100, 256, 0), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
    }
    #[test]
    fn free_already_reduced_by_running_sandboxes_is_not_counted_twice() {
        // total 3072, free 2007 (driver already shows the 1000 in use), reserved 1000, reserve 256
        // free term 1751, total term 1816
        assert_eq!(admit(1000, &rd(2007), 1000, 256, 0), Admit::Ok);
        assert_eq!(admit(1751, &rd(2007), 1000, 256, 0), Admit::Ok);
        assert_eq!(admit(1800, &rd(2007), 1000, 256, 0), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
    }
    #[test]
    fn total_term_binds_when_free_is_stale_high() {
        // free 3007 (stale), reserved 2000: total term 3072-256-2000 = 816
        assert_eq!(admit(816, &rd(3007), 2000, 256, 0), Admit::Ok);
        assert_eq!(admit(817, &rd(3007), 2000, 256, 0), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
    }
    #[test]
    fn reserve_counts() {
        assert_eq!(admit(800, &rd(1000), 0, 256, 0), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
        assert_eq!(admit(744, &rd(1000), 0, 256, 0), Admit::Ok);
    }
    #[test]
    fn overflow_does_not_panic() {
        assert_eq!(admit(1, &rd(10), u32::MAX, u32::MAX, 0), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
        let big = VramReading { total_mb: u32::MAX, ..rd(u32::MAX) };
        assert_eq!(admit(u32::MAX, &big, 0, 0, 0), Admit::Ok);
    }
    #[test]
    fn reserved_sums_same_device_only() {
        let ls = [lab("nvidia.com/gpu=0", "512"), lab("nvidia.com/gpu=0", "256"), lab("nvidia.com/gpu=1", "999")];
        assert_eq!(reserved_mb(ls.iter(), "nvidia.com/gpu=0", 0), 768);
        assert_eq!(reserved_mb(ls.iter(), "nvidia.com/gpu=2", 0), 0);
    }
    #[test]
    fn bad_mem_label_fails_closed() {
        let mut nomem = lab("nvidia.com/gpu=0", "1");
        nomem.remove(LABEL_GPU_MEM);
        for bad in [lab("nvidia.com/gpu=0", "abc"), lab("nvidia.com/gpu=0", "-5"), nomem] {
            let ls = [bad, lab("nvidia.com/gpu=0", "100")];
            assert_eq!(reserved_mb(ls.iter(), "nvidia.com/gpu=0", 0), u32::MAX);
            assert_eq!(admit(1, &rd(3000), u32::MAX, 0, 0), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
        }
        // other device's bad label is irrelevant
        let ls = [lab("nvidia.com/gpu=1", "abc"), lab("nvidia.com/gpu=0", "100")];
        assert_eq!(reserved_mb(ls.iter(), "nvidia.com/gpu=0", 0), 100);
    }
    #[test]
    fn reserved_saturates() {
        let ls = [lab("d", "4294967295"), lab("d", "5")];
        assert_eq!(reserved_mb(ls.iter(), "d", 0), u32::MAX);
    }
    #[test]
    fn ctx_overhead_rejects_third_900mb_sandbox_on_3gb_card() {
        // measured: each 900 MB sandbox really holds 900 + 192 (CUDA context). 3 x 900 passed the old rule but OOMed.
        let ov = 192;
        let mut ls: Vec<BTreeMap<String, String>> = vec![];
        let mut used = 0u32; // driver-visible use at admission time: sandboxes launched back to back have not grown their context yet
        let mut ok = 0;
        for _ in 0..3 {
            let r = reserved_mb(ls.iter(), "d", ov);
            if admit(900, &rd(3072 - used), r, 256, ov) == Admit::Ok {
                ok += 1;
                used += 900;
                ls.push(lab("d", "900"));
            }
        }
        assert_eq!(ok, 2);
        // without overhead the third would have been accepted (the old bug)
        let r0 = reserved_mb(ls.iter(), "d", 0);
        assert_eq!(admit(900, &rd(3072 - used), r0, 256, 0), Admit::Ok);
    }
    #[test]
    fn overhead_counts_per_running_sandbox_and_for_the_request() {
        let ls = [lab("d", "500"), lab("d", "500"), lab("e", "500")];
        assert_eq!(reserved_mb(ls.iter(), "d", 100), 1200);
        // total 3072 - reserve 256 - 0 = 2816; req 2716 + overhead 100 fits, 2717 does not
        assert_eq!(admit(2716, &rd(3072), 0, 256, 100), Admit::Ok);
        assert_eq!(admit(2717, &rd(3072), 0, 256, 100), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
    }
    #[test]
    fn many_sandboxes_reduce_room() {
        let ls = [lab("d", "1000"), lab("d", "1000")];
        let r = reserved_mb(ls.iter(), "d", 0);
        // free 1007 after 2000 in use: min(1007 - 256, 3072 - 256 - 2000) = 751
        assert_eq!(admit(752, &rd(1007), r, 256, 0), Admit::Reject(E_GPU_VRAM_INSUFFICIENT));
        assert_eq!(admit(751, &rd(1007), r, 256, 0), Admit::Ok);
    }
}
