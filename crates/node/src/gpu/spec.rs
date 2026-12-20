//! GPU part of the create spec (pure): CDI device, labels, env, JIT cache volume.
//! D6: libpod accepts the CDI name as a device `path`; the yaml translation is a fallback not needed yet.
use super::admit::{LABEL_GPU, LABEL_GPU_MEM};
use super::{GpuOpt, ENV_ALLOWLIST};
use crate::recipe::NodeRecipe;
use ctcommon::SandboxSpec;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const JIT_DEST: &str = "/var/cache/ctgpu-jit";

/// `ctgpu-jit-<owner>-<12 hex of sha256(digest)>`: one JIT cache per owner and image.
pub fn jit_volume_name(owner: &str, image_digest: &str) -> String {
    let h = Sha256::digest(image_digest.as_bytes());
    let hex: String = h.iter().take(6).map(|b| format!("{b:02x}")).collect();
    let owner: String = owner
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' { c } else { '_' })
        .collect();
    format!("ctgpu-jit-{owner}-{hex}")
}

fn ensure(cs: &mut Value, k: &str, empty: Value) {
    if cs[k].is_array() != empty.is_array() || cs[k].is_null() {
        cs[k] = empty;
    }
}

/// No-op when `s.gpu` is None or no device is allowed.
pub fn apply_gpu(cs: &mut Value, s: &SandboxSpec, r: &NodeRecipe, jit_vol: Option<&str>) {
    let Some(g) = &s.gpu else { return };
    let ext = r.gpu.ext.as_ref();
    let dev = match &g.device {
        Some(d) => d.clone(),
        None => match r.gpu.devices.iter().find(|d| ext.is_some_and(|e| e.cdi_devices.contains(d))) {
            Some(d) => d.clone(),
            None => return,
        },
    };
    ensure(cs, "devices", json!([]));
    cs["devices"].as_array_mut().unwrap().push(json!({"path": dev}));
    ensure(cs, "labels", json!({}));
    cs["labels"][LABEL_GPU] = json!(dev);
    cs["labels"][LABEL_GPU_MEM] = json!(g.gpu_mem_mb.to_string());
    cs["labels"]["ct.isolation.reduced"] = json!("gpu");
    ensure(cs, "env", Value::Object(Map::new()));
    let env = cs["env"].as_object_mut().unwrap();
    if let Some(e) = ext {
        for (k, v) in e.env.iter().filter(|(k, _)| ENV_ALLOWLIST.contains(&k.as_str())) {
            env.entry(k.clone()).or_insert_with(|| json!(v));
        }
    }
    if r.gpu.opts.contains(&GpuOpt::Lazy) {
        env.entry("CUDA_MODULE_LOADING").or_insert_with(|| json!("LAZY"));
    }
    if let (true, Some(v)) = (r.gpu.opts.contains(&GpuOpt::JitCache), jit_vol) {
        env.insert("CUDA_CACHE_PATH".into(), json!(JIT_DEST));
        ensure(cs, "volumes", json!([]));
        cs["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"Name": v, "Dest": JIT_DEST, "Options": ["rw"]}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::{GpuExtDecl, GpuRecipe};
    use ctcommon::GpuSpec;

    fn recipe(opts: &[GpuOpt]) -> NodeRecipe {
        NodeRecipe {
            gpu: GpuRecipe {
                devices: vec!["nvidia.com/gpu=0".into()],
                vram_reserve_mb: 0,
                opts: opts.iter().copied().collect(),
                ext: Some(GpuExtDecl {
                    cdi_devices: vec!["nvidia.com/gpu=0".into()],
                    env: [("CUDA_CACHE_MAXSIZE".to_string(), "1".to_string())].into(),
                }),
            },
            ..NodeRecipe::default()
        }
    }
    fn sp(gpu: Option<GpuSpec>) -> SandboxSpec {
        let mut s: SandboxSpec = serde_json::from_value(
            json!({"key": "l-a", "image": "alpine", "cpus": 0.5, "cpu_weight": 50,
            "memory_bytes": 536870912u64, "swap_bytes": 0u64, "pids": 512, "nofile": 4096,
            "disk_bytes": 2147483648u64, "egress": "proxy_allowlist", "labels": {}}),
        )
        .unwrap();
        s.gpu = gpu;
        s
    }
    fn g() -> Option<GpuSpec> {
        Some(GpuSpec {
            gpu_mem_mb: 512,
            device: None,
        })
    }
    fn base() -> Value {
        json!({"devices": [{"path": "/dev/dri/renderD128"}], "labels": {"a": "b"},
               "env": {"CUDA_CACHE_MAXSIZE": "keep"}, "volumes": []})
    }

    #[test]
    fn adds_device_labels_keeps_gui() {
        let mut cs = base();
        apply_gpu(&mut cs, &sp(g()), &recipe(&[]), None);
        assert_eq!(cs["devices"][0]["path"], "/dev/dri/renderD128");
        assert_eq!(cs["devices"][1]["path"], "nvidia.com/gpu=0");
        assert_eq!(cs["labels"]["ct.gpu"], "nvidia.com/gpu=0");
        assert_eq!(cs["labels"]["ct.gpu.mem"], "512");
        assert_eq!(cs["labels"]["ct.isolation.reduced"], "gpu");
        assert_eq!(cs["labels"]["a"], "b");
        assert_eq!(cs["env"]["CUDA_CACHE_MAXSIZE"], "keep"); // not overwritten
        assert!(cs["env"].get("CUDA_MODULE_LOADING").is_none());
        assert!(cs["env"].get("CUDA_CACHE_PATH").is_none());
        assert!(cs["volumes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn ext_env_added_when_absent() {
        let mut cs = json!({});
        apply_gpu(&mut cs, &sp(g()), &recipe(&[]), None);
        assert_eq!(cs["env"]["CUDA_CACHE_MAXSIZE"], "1");
        assert_eq!(cs["devices"][0]["path"], "nvidia.com/gpu=0");
    }

    #[test]
    fn lazy_opt_toggles_env() {
        let mut on = base();
        apply_gpu(&mut on, &sp(g()), &recipe(&[GpuOpt::Lazy]), None);
        assert_eq!(on["env"]["CUDA_MODULE_LOADING"], "LAZY");
    }

    #[test]
    fn jit_cache_needs_opt_and_volume() {
        let mut on = base();
        apply_gpu(&mut on, &sp(g()), &recipe(&[GpuOpt::JitCache]), Some("v1"));
        assert_eq!(
            on["volumes"][0],
            json!({"Name": "v1", "Dest": "/var/cache/ctgpu-jit", "Options": ["rw"]})
        );
        assert_eq!(on["env"]["CUDA_CACHE_PATH"], "/var/cache/ctgpu-jit");
        let mut off = base();
        apply_gpu(&mut off, &sp(g()), &recipe(&[]), Some("v1"));
        assert!(off["volumes"].as_array().unwrap().is_empty());
        assert!(off["env"].get("CUDA_CACHE_PATH").is_none());
        let mut nov = base();
        apply_gpu(&mut nov, &sp(g()), &recipe(&[GpuOpt::JitCache]), None);
        assert!(nov["volumes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn no_gpu_leaves_spec_unchanged() {
        let mut cs = base();
        apply_gpu(&mut cs, &sp(None), &recipe(&[GpuOpt::Lazy, GpuOpt::JitCache]), Some("v"));
        assert_eq!(cs, base());
    }

    #[test]
    fn jit_name_valid_and_stable() {
        let ok = |n: &str| n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
        let n = jit_volume_name("u12", "sha256:abc");
        assert_eq!(n, jit_volume_name("u12", "sha256:abc"));
        assert_ne!(n, jit_volume_name("u12", "sha256:abd"));
        assert!(n.starts_with("ctgpu-jit-u12-") && n.len() == "ctgpu-jit-u12-".len() + 12);
        assert!(ok(&n));
        assert!(ok(&jit_volume_name("a/b c", "d")));
    }
}
