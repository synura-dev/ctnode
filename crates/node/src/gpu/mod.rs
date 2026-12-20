//! NVIDIA GPU for local crun sandboxes (spec 2026-12-20-gpu-ext-design.md).
//! Contract types only here; behaviour lives in the submodules (one task each).
//! Default recipe = GPU off (fail closed).
use std::collections::{BTreeMap, BTreeSet};

pub mod admit;
pub mod doctor;
pub mod inventory;
pub mod keeper;
pub mod spec;

pub const E_GPU_NOT_ENABLED: &str = "gpu_not_enabled";
pub const E_GPU_REQUIRES_LOCAL: &str = "gpu_requires_local";
pub const E_GPU_REQUIRES_CRUN: &str = "gpu_requires_crun";
pub const E_GPU_DEVICE_NOT_ALLOWED: &str = "gpu_device_not_allowed";
pub const E_GPU_MEM_INVALID: &str = "gpu_mem_invalid";
pub const E_GPU_VRAM_INSUFFICIENT: &str = "gpu_vram_insufficient";
pub const E_GPU_INVENTORY_UNAVAILABLE: &str = "gpu_inventory_unavailable";

/// Env keys a signed extension `[gpu]` section may set (anything else = `manifest_invalid`).
pub const ENV_ALLOWLIST: [&str; 4] = [
    "CUDA_MODULE_LOADING",
    "CUDA_CACHE_MAXSIZE",
    "CUDA_CACHE_DISABLE",
    "CUDA_DEVICE_MAX_CONNECTIONS",
];

/// Runtime a GPU sandbox gets (per sandbox; the node runtime stays as is).
pub const GPU_RUNTIME: &str = "crun";

/// v1 CDI device form shared by policy, ext manifest and create: `nvidia.com/gpu=<index>`.
/// `all`, paths, separators, `..`, leading `-` are all rejected. The same string is the `ct.gpu` label.
pub fn gpu_device_ok(d: &str) -> bool {
    d.strip_prefix("nvidia.com/gpu=")
        .is_some_and(|i| !i.is_empty() && i.len() <= 4 && i.bytes().all(|b| b.is_ascii_digit()))
}

/// Ext `[gpu.env]` value check: printable ASCII, <= 256 bytes, plus per-key format.
pub fn gpu_env_value_ok(k: &str, v: &str) -> bool {
    if v.is_empty() || v.len() > 256 || !v.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return false;
    }
    match k {
        "CUDA_CACHE_MAXSIZE" => v.bytes().all(|b| b.is_ascii_digit()),
        "CUDA_MODULE_LOADING" => matches!(v, "LAZY" | "EAGER"),
        _ => true,
    }
}

/// Optimizations the owner can switch on in `[gpu] optimizations`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GpuOpt {
    JitCache,
    Lazy,
    Keeper,
    Admission,
}

/// `[gpu]` section of a signed extension manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuExtDecl {
    #[serde(default)]
    pub cdi_devices: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Runtime-only GPU state on `NodeRecipe`. `Default` = off (no devices, no ext).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GpuRecipe {
    pub devices: Vec<String>,
    pub vram_reserve_mb: u32,
    pub ctx_overhead_mb: u32,
    pub opts: BTreeSet<GpuOpt>,
    pub ext: Option<GpuExtDecl>,
}

/// Result of the VRAM admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Ok,
    Reject(&'static str),
}

/// One GPU as read from the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VramReading {
    pub total_mb: u32,
    pub free_mb: u32,
    pub persistence_enabled: bool,
    pub compute_cap: (u32, u32),
}

#[async_trait::async_trait]
pub trait GpuInventory: Send + Sync {
    async fn read(&self, device_idx: u32) -> Result<VramReading, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_recipe_is_off() {
        let r = GpuRecipe::default();
        assert!(r.devices.is_empty() && r.opts.is_empty() && r.ext.is_none());
        assert!(crate::recipe::NodeRecipe::default().gpu.devices.is_empty());
    }

    #[test]
    fn ext_decl_rejects_unknown_field() {
        assert!(serde_json::from_str::<GpuExtDecl>(r#"{"cdi_devices":[],"x":1}"#).is_err());
        assert!(serde_json::from_str::<GpuExtDecl>("{}").is_ok());
    }
}
