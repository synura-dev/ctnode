use super::validate::check_create;
use crate::gpu::*;
use crate::recipe::NodeRecipe;
use ctcommon::{GpuSpec, SandboxSpec};
use serde_json::json;

fn spec(key: &str, gpu: Option<GpuSpec>) -> SandboxSpec {
    let mut s: SandboxSpec = serde_json::from_value(
        json!({"key": key, "image": "alpine", "cpus": 0.5, "cpu_weight": 50,
        "memory_bytes": 536870912u64, "swap_bytes": 0u64, "pids": 512, "nofile": 4096,
        "disk_bytes": 2147483648u64, "egress": "proxy_allowlist", "labels": {}}),
    )
    .unwrap();
    s.gpu = gpu;
    s
}

fn g(mb: u32, dev: Option<&str>) -> Option<GpuSpec> {
    Some(GpuSpec {
        gpu_mem_mb: mb,
        device: dev.map(String::from),
    })
}

const D0: &str = "nvidia.com/gpu=0";
const D1: &str = "nvidia.com/gpu=1";

fn rec() -> NodeRecipe {
    NodeRecipe {
        direct_egress_ready: true,
        allow_crun_for_tests: true,
        gpu: GpuRecipe {
            devices: vec![D0.into()],
            ext: Some(GpuExtDecl {
                cdi_devices: vec![D0.into()],
                ..Default::default()
            }),
            ..Default::default()
        },
        ..NodeRecipe::default()
    }
}

fn err(s: &SandboxSpec, r: &NodeRecipe) -> String {
    check_create(s, r).unwrap_err()
}

#[test]
fn gpu_none_unchanged_even_when_off() {
    let r = NodeRecipe {
        allow_crun_for_tests: true,
        direct_egress_ready: true,
        ..NodeRecipe::default()
    };
    assert!(check_create(&spec("l-a", None), &r).is_ok());
    assert!(check_create(&spec("u1-a", None), &r).is_ok());
}

#[test]
fn gpu_ok_when_all_conditions_hold() {
    assert!(check_create(&spec("l-a", g(512, None)), &rec()).is_ok());
    assert!(check_create(&spec("l-a", g(512, Some(D0))), &rec()).is_ok());
    assert!(check_create(&spec("l-a", g(65536, None)), &rec()).is_ok());
}

#[test]
fn gpu_rejects_non_local_key() {
    for k in ["u1-x", "t-x", "x"] {
        assert_eq!(
            err(&spec(k, g(512, None)), &rec()),
            E_GPU_REQUIRES_LOCAL,
            "{k}"
        );
    }
}

#[test]
fn gpu_needs_allow_unsafe_crun_but_node_runtime_stays_gvisor() {
    let mut r = NodeRecipe {
        allow_crun_for_tests: false,
        gvisor_ready: true,
        direct_egress_ready: true,
        gpu: rec().gpu,
        ..NodeRecipe::default()
    };
    // gvisor node without allow_unsafe crun: gpu refused
    assert_eq!(err(&spec("l-a", g(512, None)), &r), E_GPU_REQUIRES_CRUN);
    // non-gpu sandbox keeps the node runtime
    assert!(check_create(&spec("l-a", None), &r).is_ok());
    // allow_unsafe crun: gpu sandbox ok while the node stays on gvisor
    r.allow_unsafe_crun = true;
    assert!(check_create(&spec("l-a", g(512, None)), &r).is_ok());
}

#[test]
fn gpu_all_is_not_a_device() {
    let all = "nvidia.com/gpu=all";
    let mut r = rec();
    r.gpu.devices = vec![all.into()];
    r.gpu.ext = Some(GpuExtDecl {
        cdi_devices: vec![all.into()],
        ..Default::default()
    });
    assert_eq!(err(&spec("l-a", g(512, Some(all))), &r), E_GPU_DEVICE_NOT_ALLOWED);
    assert_eq!(err(&spec("l-a", g(512, None)), &r), E_GPU_DEVICE_NOT_ALLOWED);
}

#[test]
fn gpu_default_device_is_first_of_intersection() {
    use super::validate::resolve_gpu_device as res;
    let mut r = rec();
    r.gpu.devices = vec![D1.into(), D0.into()];
    r.gpu.ext = Some(GpuExtDecl {
        cdi_devices: vec![D0.into(), D1.into()],
        ..Default::default()
    });
    let gs = |d: Option<&str>| GpuSpec { gpu_mem_mb: 1, device: d.map(String::from) };
    assert_eq!(res(&gs(None), &r).as_deref(), Some(D1));
    assert_eq!(res(&gs(Some(D0)), &r).as_deref(), Some(D0));
    assert_eq!(res(&gs(Some("nvidia.com/gpu=9")), &r), None);
}

#[test]
fn gpu_sandbox_runtime_override_is_crun_only_with_gpu() {
    use super::validate::sandbox_runtime_override as ov;
    assert_eq!(ov(&spec("l-a", g(512, None))), Some("crun"));
    assert_eq!(ov(&spec("l-a", None)), None);
}

#[test]
fn gpu_rejects_when_not_enabled() {
    let mut r = rec();
    r.gpu.devices.clear();
    assert_eq!(err(&spec("l-a", g(512, None)), &r), E_GPU_NOT_ENABLED);
    let mut r = rec();
    r.gpu.ext = None;
    assert_eq!(err(&spec("l-a", g(512, None)), &r), E_GPU_NOT_ENABLED);
}

#[test]
fn gpu_device_must_be_in_policy_and_ext_intersection() {
    let mut r = rec();
    r.gpu.devices = vec![D0.into(), D1.into()];
    // in policy, not in ext
    assert_eq!(
        err(&spec("l-a", g(512, Some(D1))), &r),
        E_GPU_DEVICE_NOT_ALLOWED
    );
    // unknown to both
    assert_eq!(
        err(&spec("l-a", g(512, Some("nvidia.com/gpu=7"))), &r),
        E_GPU_DEVICE_NOT_ALLOWED
    );
    // empty intersection and no device named
    let mut r = rec();
    r.gpu.devices = vec![D1.into()];
    assert_eq!(
        err(&spec("l-a", g(512, None)), &r),
        E_GPU_DEVICE_NOT_ALLOWED
    );
}

#[test]
fn gpu_mem_range() {
    for mb in [0, 65537, u32::MAX] {
        assert_eq!(
            err(&spec("l-a", g(mb, None)), &rec()),
            E_GPU_MEM_INVALID,
            "{mb}"
        );
    }
}

/// Preservation (standalone cut T5): the `l-` gates for GPU, GUI and swap.
#[test]
fn keep_gpu_gui_swap_local_key_gate() {
    let gui = ctcommon::GuiSpec {
        wayland_socket: Some("/run/user/1000/wayland-0".into()),
        pipewire_socket: None,
        dri_render: false,
        fonts_ro: true,
        shm_size_bytes: Some(64 << 20),
    };
    let with_gui = |key: &str| {
        let mut s = spec(key, None);
        s.gui = Some(gui.clone());
        s
    };
    // host recipe whose runtime is crun (gui needs it)
    let r = NodeRecipe {
        oci_runtime: Some("crun".into()),
        ..rec()
    };
    assert!(check_create(&spec("l-a", g(512, None)), &r).is_ok());
    assert_eq!(check_create(&with_gui("l-a"), &r), Ok(()));
    for k in ["u1-x", "x"] {
        assert!(check_create(&spec(k, g(512, None)), &r).is_err(), "gpu {k}");
        assert!(check_create(&with_gui(k), &r).is_err(), "gui {k}");
    }
    // without the crun opt-in a local key gets neither
    let closed = NodeRecipe {
        allow_crun_for_tests: false,
        gvisor_ready: true,
        ..r.clone()
    };
    assert!(check_create(&spec("l-a", g(512, None)), &closed).is_err());
    assert!(check_create(&with_gui("l-a"), &closed).is_err());
    let mut s = spec("l-a", None);
    s.swap_bytes = 1 << 30;
    let res = super::validate::resources(&s);
    assert_eq!(res["memory"]["swap"], res["memory"]["limit"]);
}
