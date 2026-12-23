use super::{select_runtime, tenant_runtime};
use crate::recipe::{NodeRecipe, GVISOR_RUNTIME};
use ctcommon::limits::validate_labels;
use ctcommon::{EgressPolicy, SandboxSpec};
use serde_json::{json, Value};

/// cpu.weight mapped to cgroup-v1 style shares (1024 <-> weight 100), clamped to podman's 2..=262144.
pub fn shares(weight: u32) -> u64 {
    (weight as u64 * 1024 / 100).clamp(2, 262_144)
}

/// Floor for the pids limit. runsc's native cgroup also counts sentry threads (G0c): a limit <= 32 never
/// starts the sandbox, so we use a 128 floor. Reaching the cap kills the sandbox (fail-safe: no guest-visible fork errors).
pub const MIN_PIDS: u32 = 128;

// shortcut: the podman path (libpod spec, admission accounting) still raises a low request to the floor
// silently; runsc-direct rejects it instead. Make podman reject too once no caller relies on the raise.
pub fn effective_pids(requested: u32) -> u32 {
    requested.max(MIN_PIDS)
}

/// Swap a sandbox may use. Local (self-host, key `l-*`) sandboxes never get swap, even if a path skipped
/// `check_caps` (defence in depth, ctmgr-0011); hosted sandboxes keep their plan's swap.
fn swap_allowed(s: &SandboxSpec) -> u64 {
    if s.key.starts_with("l-") {
        0
    } else {
        s.swap_bytes
    }
}

/// libpod LinuxResources. libpod swap is memory+swap total.
/// No memory.high (`unified`) for any runtime: measured on gVisor, memory.high + an anon hog throttles the sentry forever
/// (oom_kill 0, exec hangs >3 min); without it the sandbox is OOM-killed in ~15 s and page cache (dd 800M) is fine.
/// See docs/superpowers/specs/2026-12-08-gvisor-memory-high-results.md.
pub fn resources(s: &SandboxSpec) -> Value {
    let mut cpu = json!({
        "quota": (s.cpus * 100_000.0).round() as i64,
        "period": 100_000,
        "shares": shares(s.cpu_weight),
    });
    if let Some(ref cpus) = s.cpuset_cpus {
        cpu["cpus"] = json!(cpus);
    }
    let mut out = json!({
        "cpu": cpu,
        "memory": {"limit": s.memory_bytes, "swap": s.memory_bytes + swap_allowed(s)},
        "pids": {"limit": effective_pids(s.pids)},
    });
    if let Some(w) = s.io_weight {
        out["blockIO"] = json!({"weight": w});
    }
    out
}

/// Everything `create` verifies before touching podman (fail-closed).
pub fn check_create(s: &SandboxSpec, r: &NodeRecipe) -> Result<(), String> {
    validate_labels(&s.labels)?;
    if !(s.cpus.is_finite() && s.cpus > 0.0) || s.memory_bytes == 0 || s.pids == 0 {
        return Err("cpus, memory and pids must be > 0".into());
    }
    if let Some(ref cs) = s.cpuset_cpus {
        ctcommon::validate_cpuset_cpus(cs)?;
    }
    if let Some(w) = s.io_weight {
        ctcommon::validate_io_weight(w)?;
    }
    if let Some(n) = s.nice {
        ctcommon::validate_nice(n)?;
    }
    if s.egress == EgressPolicy::Direct && !r.direct_egress_ready {
        return Err("direct egress not enabled on this node".into());
    }
    let sel = select_runtime(r)?;
    if s.gui.is_some() {
        s.validate()?;
        if !s.key.starts_with("l-") {
            return Err("gui capability is only allowed for local sandboxes (l-*)".into());
        }
        if sel.name != "crun" {
            return Err(format!(
                "gui capability requires crun runtime (got {}); gVisor and other runtimes are not supported",
                sel.name
            ));
        }
    }
    if let Some(ref g) = s.gpu {
        check_gpu(s, g, r)?;
    }
    if r.userns.is_empty() && !r.allow_shared_userns_for_tests {
        return Err("node userns not configured".into());
    }
    if let Some(ref dm) = s.data {
        if !ctcommon::storage::vol_id_ok(&dm.vol_id) {
            return Err("invalid data vol_id".into());
        }
    }
    check_cgroups(s, r)
}

const MAX_GPU_MEM_MB: u32 = 65_536;

/// Runtime a sandbox must use instead of the node runtime: GPU sandboxes get crun (per sandbox;
/// the node and non-GPU sandboxes keep their runtime, e.g. gVisor).
pub fn sandbox_runtime_override(s: &SandboxSpec) -> Option<&'static str> {
    s.gpu.as_ref().map(|_| crate::gpu::GPU_RUNTIME)
}

/// Device a GPU sandbox gets: the requested one, else the first policy device the ext also lists.
/// Only `nvidia.com/gpu=<index>` qualifies (never `all`). The string is the `ct.gpu` label value.
pub fn resolve_gpu_device(g: &ctcommon::GpuSpec, r: &NodeRecipe) -> Option<String> {
    use crate::gpu::gpu_device_ok;
    let ext = r.gpu.ext.as_ref()?;
    let mut both = r
        .gpu
        .devices
        .iter()
        .filter(|d| gpu_device_ok(d) && ext.cdi_devices.contains(d));
    match &g.device {
        Some(d) => both.find(|x| *x == d).cloned(),
        None => both.next().cloned(),
    }
}

/// GPU request gate (fail closed): local key, policy `allow_unsafe` crun (the sandbox then runs
/// crun, see `sandbox_runtime_override`), policy and extension both enabled, device in their
/// intersection, sane VRAM.
fn check_gpu(s: &SandboxSpec, g: &ctcommon::GpuSpec, r: &NodeRecipe) -> Result<(), String> {
    use crate::gpu::*;
    if !s.key.starts_with("l-") {
        return Err(E_GPU_REQUIRES_LOCAL.into());
    }
    if !(r.allow_unsafe_crun || r.allow_crun_for_tests) {
        return Err(E_GPU_REQUIRES_CRUN.into());
    }
    if r.gpu.ext.is_none() || r.gpu.devices.is_empty() {
        return Err(E_GPU_NOT_ENABLED.into());
    }
    if resolve_gpu_device(g, r).is_none() {
        return Err(E_GPU_DEVICE_NOT_ALLOWED.into());
    }
    if g.gpu_mem_mb == 0 || g.gpu_mem_mb > MAX_GPU_MEM_MB {
        return Err(E_GPU_MEM_INVALID.into());
    }
    Ok(())
}

/// cgroup files a spec needs that this node cannot enforce -> refuse instead of running unlimited.
pub fn check_cgroups(s: &SandboxSpec, r: &NodeRecipe) -> Result<(), String> {
    // memory.swap.max always needed: resources() always sets swap (swap == memory is the hard RAM cap)
    let _ = s;
    if tenant_runtime(r).as_deref() == Some(GVISOR_RUNTIME)
        && r.probe_unsupported.iter().any(|u| u == "cpuset")
    {
        return Err("node cannot enforce cpuset (required by gvisor)".into());
    }
    // probe findings always reject; the operator list cannot suppress them
    if let Some(n) = r.probe_unsupported.iter().find(|n| *n != "cpuset") {
        return Err(format!("node cannot enforce {n}"));
    }
    for n in [
        "cpu.max",
        "cpu.weight",
        "memory.max",
        "pids.max",
        "memory.swap.max",
    ] {
        if r.cgroup_unsupported.iter().any(|u| u == n) {
            return Err(format!("node cannot enforce {n}"));
        }
    }
    Ok(())
}
