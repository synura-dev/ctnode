//! Sandbox spec v1 contract (4 layers: spec, profile, policy, node).
use crate::isolation::{IsolationLevel, RuntimeCaps, RuntimeKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod docker;
pub mod profiles;

/// Spec version tag; any other value is an error with `layer=spec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Version {
    #[serde(rename = "v1")]
    V1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProfileName {
    Web,
    Db,
    Dev,
    Job,
    Vm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Publish {
    None,
    Local,
    Tunnel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Egress {
    None,
    Allowlist,
    Direct,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Port {
    pub container: u16,
    pub publish: Publish,
}

/// Only tightens below the ceiling; sizes are strings like `512MiB`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub cpus: Option<f64>,
    pub memory: Option<String>,
    /// Disk cap. With the crun-direct RAM upper (`CTNODE_CRUN_UPPER_MODE=ram`) rootfs writes go to a
    /// tmpfs of at most this and half of `memory`, lost when the sandbox stops.
    pub disk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset_cpus: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_weight: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nice: Option<i8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolumeRef {
    pub name: String,
    pub mount: String,
}

/// Spec v1 (SH design 5.1), <= 10 fields. Minimal: `{version: v1, image: nginx}`
/// or `{version: v1, dir: ., cmd: [...]}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpecV1 {
    pub version: Version,
    /// `[a-z0-9-]{1,40}`; local keys get the `l-` prefix.
    pub name: Option<String>,
    /// Omitted = `dev`.
    pub profile: Option<ProfileName>,
    /// Either `image` or `dir`+`cmd`.
    pub image: Option<String>,
    /// Bind read-only to /work; image defaults to the profile's.
    pub dir: Option<String>,
    pub cmd: Option<Vec<String>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Names only; values live in the secret store.
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub ports: Vec<Port>,
    pub resources: Option<Resources>,
    #[serde(default)]
    pub volumes: Vec<VolumeRef>,
    /// `direct` needs policy.
    pub egress: Option<Egress>,
}

/// Platform-defined defaults and soft ceilings (built-ins in T4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: ProfileName,
    pub default_resources: Resources,
    pub max_resources: Resources,
    pub allow_ports: bool,
    /// Allows publishing on a non-loopback address. No built-in profile sets it.
    #[serde(default)]
    pub allow_public_bind: bool,
    pub egress: Egress,
    /// Runtime preference, in order. The resolver (T2) picks the first runtime that
    /// satisfies `min_isolation` and the machine caps (`NodeCaps`, `RuntimeCaps`).
    pub runtime_prefs: Vec<String>,
    /// Lowest isolation level this profile accepts (T4).
    pub min_isolation: IsolationLevel,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    #[default]
    Project,
    Owner,
    Both,
}

/// Hard ceilings and allowances (self-host: `policy.toml`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    pub max_resources: Resources,
    pub image_allowlist: Vec<String>,
    pub egress_allow: Vec<String>,
    /// Only the machine owner can relax: e.g. `crun`, `hostinet`.
    pub allow_unsafe: Vec<String>,
    pub extension_keys: Vec<String>,
    pub trust: Trust,
    /// Floor for tenant code.
    // shortcut: default `gvisor` is provisional (open question Q-C).
    pub min_isolation: IsolationLevel,
    /// GPU allowlist (empty `devices` = GPU off, fail closed).
    pub gpu: GpuPolicy,
}

/// Machine-owner GPU policy (`[gpu]` in `policy.toml`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GpuPolicy {
    /// CDI device names allowed, e.g. `nvidia.com/gpu=0`.
    pub devices: Vec<String>,
    pub vram_reserve_mb: u32,
    /// VRAM each running GPU sandbox holds beyond its `gpu_mem_mb` (CUDA/torch context); admission adds it per sandbox.
    /// Default 192 = measured 130 MiB (1030 MiB used for --mem 900, torch, GTX 1050 3 GB, 2026-12-20) rounded up to a multiple of 64.
    /// Clamped to 0..=4096 when applied.
    pub ctx_overhead_mb: u32,
    /// Subset of `jit_cache, lazy, keeper, admission`.
    pub optimizations: Vec<String>,
}

impl Default for GpuPolicy {
    fn default() -> Self {
        Self {
            devices: vec![],
            vram_reserve_mb: 256,
            ctx_overhead_mb: 192,
            optimizations: ["jit_cache", "lazy", "keeper", "admission"]
                .map(String::from)
                .to_vec(),
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_resources: Resources::default(),
            image_allowlist: vec![],
            egress_allow: vec![],
            allow_unsafe: vec![],
            extension_keys: vec![],
            trust: Trust::default(),
            min_isolation: IsolationLevel::Gvisor,
            gpu: GpuPolicy::default(),
        }
    }
}

/// What this machine has (`node.toml`, written by `init`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeCaps {
    pub kvm: bool,
    /// Runtimes that passed the probe, with verified level and capabilities.
    pub runtimes: Vec<NodeRuntime>,
    /// Enabled extensions (names).
    pub extensions: Vec<String>,
    pub free_resources: Resources,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRuntime {
    pub name: String,
    pub isolation: IsolationLevel,
    pub caps: RuntimeCaps,
}

/// The resolved result: `clamp(spec + profile_defaults, policy ∩ node)`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Effective {
    pub name: String,
    pub profile: ProfileName,
    pub image: Option<String>,
    pub cmd: Option<Vec<String>>,
    pub dir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub secrets: Vec<String>,
    pub ports: Vec<Port>,
    pub volumes: Vec<VolumeRef>,
    pub resources: Resources,
    pub egress: Egress,
    pub runtime: String,
    /// Verified level of `runtime`; `None` until the probe has run.
    pub isolation: Option<IsolationLevel>,
    pub unsafe_labels: Vec<String>,
    pub memory_bytes: Option<u64>,
    pub disk_bytes: Option<u64>,
}

impl Effective {
    /// Wire form of the locally published ports: same number on the host, loopback only.
    /// `tunnel` is not a host port; the daemon still checks the result (`validate_ports`).
    pub fn port_maps(&self) -> Vec<crate::PortMap> {
        self.ports
            .iter()
            .filter(|p| p.publish == Publish::Local)
            .map(|p| crate::PortMap {
                host: p.container,
                container: p.container,
                bind: std::net::Ipv4Addr::LOCALHOST.into(),
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    Spec,
    Profile,
    Policy,
    Node,
}

/// Structured error (contract, package 0): `{"error":"rejected","layer":...}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerError {
    pub error: String,
    pub layer: Layer,
    pub field: String,
    pub asked: String,
    pub limit: String,
    pub reason: String,
    pub hint: String,
}

/// One row of the per-runtime compatibility table (G9 fills in results).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatEntry {
    pub runtime: String,
    pub feature: String,
    pub status: CompatStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompatStatus {
    Pass,
    Fail,
    Unknown,
}

/// Parse YAML or JSON (JSON is a YAML subset). Unknown `version` -> `layer=spec` error.
// reason: LayerError is the public spec-v1 error type; boxing would change the public API.
#[allow(clippy::result_large_err)]
pub fn parse_spec(src: &str) -> Result<SpecV1, LayerError> {
    let spec_err = |field: &str, asked: String, reason: &str, hint: &str| LayerError {
        error: "rejected".into(),
        layer: Layer::Spec,
        field: field.into(),
        asked,
        limit: "v1".into(),
        reason: reason.into(),
        hint: hint.into(),
    };
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(src)
        .map_err(|e| spec_err("", String::new(), "spec.parse", &e.to_string()))?;
    let parse_err = |e: serde_yaml_ng::Error| {
        let m = e.to_string();
        spec_err(&field_of(&m), String::new(), "spec.parse", &m)
    };
    match v.get("version").and_then(|x| x.as_str()) {
        Some("v1") => {}
        other => {
            return Err(spec_err(
                "version",
                other.unwrap_or("").to_string(),
                "spec.version",
                "set version: v1",
            ))
        }
    }
    serde_yaml_ng::from_value(v).map_err(parse_err)
}

/// Field name from a serde message ("unknown field `x`", "missing field `x`"); empty if none.
pub fn field_of(msg: &str) -> String {
    ["unknown field `", "missing field `", "duplicate field `"]
        .iter()
        .find_map(|p| msg.split_once(p))
        .and_then(|(_, r)| r.split_once('`'))
        .map(|(f, _)| f.to_string())
        .unwrap_or_default()
}

fn rej(
    layer: Layer,
    field: &str,
    asked: String,
    limit: String,
    reason: &str,
    hint: &str,
) -> LayerError {
    LayerError {
        error: "rejected".into(),
        layer,
        field: field.into(),
        asked,
        limit,
        reason: reason.into(),
        hint: hint.into(),
    }
}

/// `512MiB`, `2GiB`, `100MB`, `64B` -> bytes.
pub fn parse_size(s: &str) -> Option<f64> {
    let s = s.trim();
    let i = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let n: f64 = s[..i].parse().ok()?;
    let m = match &s[i..] {
        "B" | "" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        _ => return None,
    };
    let v = n * m;
    (n.is_finite() && n >= 0.0 && v.is_finite() && v <= u64::MAX as f64).then_some(v)
}

/// `[cpus, memory bytes, disk bytes]`; malformed sizes become `None`.
fn nums(r: &Resources) -> [Option<f64>; 3] {
    let sz = |s: &Option<String>| s.as_deref().and_then(parse_size);
    [r.cpus, sz(&r.memory), sz(&r.disk)]
}

/// Raw text of malformed limits (cpus not finite/positive, unparsable sizes, memory < 1MiB,
/// disk 0). A zero limit means "unlimited" to the runtime, so it must never pass.
fn lim_bad(r: &Resources) -> [Option<String>; 3] {
    let sz =
        |s: &Option<String>, min: f64| s.clone().filter(|s| parse_size(s).is_none_or(|b| b < min));
    [
        r.cpus
            .filter(|c| !c.is_finite() || *c <= 0.0)
            .map(|c| c.to_string()),
        sz(&r.memory, 1048576.0),
        sz(&r.disk, 1.0),
    ]
}

/// Bytes as `8GiB` / `512MiB` / `64KiB` / `N B` (largest exact binary unit).
fn fmt_bytes(v: f64) -> String {
    let n = v as u64;
    for (u, s) in [(1u64 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")] {
        if n >= u && n.is_multiple_of(u) {
            return format!("{}{s}", n / u);
        }
    }
    format!("{n}B")
}

fn fmt_val(i: usize, v: f64) -> String {
    if i == 0 {
        v.to_string()
    } else {
        fmt_bytes(v)
    }
}

/// Serde (kebab-case) name of an isolation level.
fn kebab(l: IsolationLevel) -> String {
    serde_json::to_value(l)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

/// Disk used when neither spec nor profile sets one (same as the free-tier plan); still clamped to every limit.
pub const DEFAULT_DISK_BYTES: f64 = 2.0 * 1073741824.0;

const RES_FIELDS: [&str; 3] = ["resources.cpus", "resources.memory", "resources.disk"];

/// Volume names: `[a-z0-9][a-z0-9_.-]*`, no `..`.
fn volume_name_ok(n: &str) -> bool {
    let mut c = n.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_lowercase() || f.is_ascii_digit())
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_.-".contains(c))
        && !n.contains("..")
}

fn lower(x: impl std::fmt::Debug) -> String {
    format!("{x:?}").to_lowercase()
}

/// Four-layer resolver: `clamp(spec + profile defaults, policy ∩ node)`. Returns every
/// error in fixed order (spec, profile, policy, node; fields in spec order).
pub fn resolve(
    spec: &SpecV1,
    profile: &Profile,
    policy: &Policy,
    node: &NodeCaps,
) -> Result<Effective, Vec<LayerError>> {
    let mut errs = vec![];
    if spec.image.is_none() && spec.dir.is_none() {
        errs.push(rej(
            Layer::Spec,
            "image",
            String::new(),
            "image or dir".into(),
            "spec.missing_image",
            "set image, or dir with cmd",
        ));
    }
    let asked = spec.resources.clone().unwrap_or_default();
    if let Some(c) = asked.cpus.filter(|c| !c.is_finite() || *c <= 0.0) {
        errs.push(rej(
            Layer::Spec,
            "resources.cpus",
            c.to_string(),
            "> 0".into(),
            "spec.bad_cpus",
            "cpus must be a positive number",
        ));
    }
    for (f, s, min) in [
        ("resources.memory", &asked.memory, 1048576.0),
        ("resources.disk", &asked.disk, 1.0),
    ] {
        if let Some(s) = s
            .as_deref()
            .filter(|s| parse_size(s).is_none_or(|b| b < min))
        {
            errs.push(rej(
                Layer::Spec,
                f,
                s.into(),
                "e.g. 512MiB".into(),
                "spec.bad_size",
                "use B, KiB, MiB, GiB, KB, MB or GB; memory >= 1MiB, disk >= 1B",
            ));
        }
    }
    if let Some(ref cs) = asked.cpuset_cpus {
        if crate::limits::validate_cpuset_cpus(cs).is_err() {
            errs.push(rej(
                Layer::Spec,
                "resources.cpuset_cpus",
                cs.clone(),
                "[0-9,-]+".into(),
                "spec.bad_cpuset",
                "cpuset_cpus must be non-empty and contain only digits, commas, and hyphens",
            ));
        }
    }
    if let Some(w) = asked.io_weight {
        if crate::limits::validate_io_weight(w).is_err() {
            errs.push(rej(
                Layer::Spec,
                "resources.io_weight",
                w.to_string(),
                "1..=10000".into(),
                "spec.bad_io_weight",
                "io_weight must be between 1 and 10000",
            ));
        }
    }
    if let Some(n) = asked.nice {
        if crate::limits::validate_nice(n).is_err() {
            errs.push(rej(
                Layer::Spec,
                "resources.nice",
                n.to_string(),
                "-20..=19".into(),
                "spec.bad_nice",
                "nice must be between -20 and 19",
            ));
        }
    }
    if spec.volumes.iter().any(|v| !volume_name_ok(&v.name)) {
        let bad: Vec<&str> = spec
            .volumes
            .iter()
            .filter(|v| !volume_name_ok(&v.name))
            .map(|v| v.name.as_str())
            .collect();
        errs.push(rej(
            Layer::Spec,
            "volumes",
            bad.join(","),
            "[a-z0-9][a-z0-9_.-]*".into(),
            "invalid_volume_name",
            "use a plain lowercase name; no /, .., $ or ~",
        ));
    }
    let want = nums(&asked);
    let limits = [
        (
            Layer::Profile,
            "exceeds_profile_max",
            nums(&profile.max_resources),
        ),
        (
            Layer::Policy,
            "exceeds_policy_max",
            nums(&policy.max_resources),
        ),
        (Layer::Node, "exceeds_node_free", nums(&node.free_resources)),
    ];
    for (layer, reason, lim) in &limits {
        match layer {
            Layer::Profile => {
                if !profile.allow_ports && !spec.ports.is_empty() {
                    errs.push(rej(
                        Layer::Profile,
                        "ports",
                        spec.ports.len().to_string(),
                        "0".into(),
                        "ports_not_allowed",
                        "this profile takes no ports",
                    ));
                }
                if let Some(e) = spec.egress.filter(|e| (*e as u8) > (profile.egress as u8)) {
                    errs.push(rej(
                        Layer::Profile,
                        "egress",
                        lower(e),
                        lower(profile.egress),
                        "egress_exceeds_profile",
                        "pick a lower egress or another profile",
                    ));
                }
            }
            // `allow_unsafe` is read from policy only; spec/profile cannot enable it.
            Layer::Policy => policy_checks(spec, profile, policy, &mut errs),
            _ => {}
        }
        // Malformed ceilings fail closed; never treated as "no limit".
        let src = match layer {
            Layer::Profile => &profile.max_resources,
            Layer::Policy => &policy.max_resources,
            _ => &node.free_resources,
        };
        let bads = lim_bad(src);
        for (i, bad) in bads.iter().cloned().enumerate() {
            if let Some(raw) = bad {
                errs.push(rej(
                    *layer,
                    RES_FIELDS[i],
                    raw,
                    "e.g. 4GiB".into(),
                    "invalid_limit",
                    "fix the size format: B, KiB, MiB, GiB, KB, MB or GB",
                ));
            }
        }
        for i in 0..3 {
            if let (Some(w), Some(l)) = (want[i], lim[i]) {
                if bads[i].is_none() && w > l {
                    errs.push(rej(
                        *layer,
                        RES_FIELDS[i],
                        fmt_val(i, w),
                        fmt_val(i, l),
                        reason,
                        "lower the value",
                    ));
                }
            }
        }
    }
    // Node layer: first preferred runtime that meets the floor and the machine caps.
    // The floor (policy min_isolation vs profile min_isolation, higher wins) is never lowered.
    // Owner's `crun` in allow_unsafe only adds an exception: runtime `none` is picked when no
    // preferred runtime meets the floor at all. If one does but lacks KVM, `kvm_required`
    // is still reported; `none` never replaces it.
    let unsafe_ok = policy.allow_unsafe.iter().any(|u| u == "crun");
    let floor = policy.min_isolation.max(profile.min_isolation);
    let named: Vec<&NodeRuntime> = profile
        .runtime_prefs
        .iter()
        .filter_map(|p| node.runtimes.iter().find(|r| &r.name == p))
        .collect();
    let meets: Vec<&NodeRuntime> = named
        .iter()
        .copied()
        .filter(|r| r.isolation >= floor && r.isolation != IsolationLevel::None)
        .collect();
    let pick = meets
        .iter()
        .copied()
        .find(|r| !r.caps.needs_kvm || node.kvm)
        .or_else(|| {
            if unsafe_ok && meets.is_empty() {
                named.iter().copied().find(|r| {
                    r.isolation == IsolationLevel::None && (!r.caps.needs_kvm || node.kvm)
                })
            } else {
                None
            }
        });
    let Some(rt) = pick else {
        let (reason, asked, limit, hint) = if named.is_empty() {
            (
                "no_runtime_matches_prefs",
                profile.runtime_prefs.join(","),
                node.runtimes
                    .iter()
                    .map(|r| r.name.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                "install a runtime listed in the profile's runtime_prefs",
            )
        } else if meets.is_empty() {
            let best = named.iter().map(|r| r.isolation).max();
            (
                "isolation_below_floor",
                kebab(floor),
                best.map_or("none-available".into(), kebab),
                "install a runtime that meets the floor, or lower policy min_isolation",
            )
        } else {
            (
                "kvm_required",
                "kvm".into(),
                "false".into(),
                "enable KVM on this machine or pick a profile without a microvm runtime",
            )
        };
        errs.push(rej(Layer::Node, "runtime", asked, limit, reason, hint));
        return Err(errs);
    };
    if !errs.is_empty() {
        return Err(errs);
    }
    // Defaults fill gaps and are clamped silently to every limit.
    let defaults = nums(&profile.default_resources);
    let eff: [Option<f64>; 3] = std::array::from_fn(|i| {
        let cap = limits
            .iter()
            .filter_map(|(_, _, l)| l[i])
            .fold(f64::INFINITY, f64::min);
        // disk never stays unset: no quota means unlimited disk to the node
        let v = want[i].or(defaults[i]).or(if i == 2 {
            Some(DEFAULT_DISK_BYTES)
        } else {
            None
        });
        v.map(|v| v.min(cap))
    });
    // Limit 0 means "unlimited" to the runtime: effective memory must be >= 1MiB.
    match eff[1] {
        None => {
            return Err(vec![rej(
                Layer::Profile,
                "resources.memory",
                String::new(),
                "e.g. 512MiB".into(),
                "memory_unset",
                "set resources.memory in the spec or the profile default",
            )])
        }
        Some(v) if v < 1048576.0 => {
            return Err(vec![rej(
                Layer::Profile,
                "resources.memory",
                fmt_bytes(v),
                "1MiB".into(),
                "below_min",
                "memory must be at least 1MiB",
            )])
        }
        _ => {}
    }
    // Disk 0 also means "no quota" on the node: effective disk must be >= 1B (profile default of 0, or a cap clamping to 0).
    if eff[2].is_none_or(|v| v < 1.0) {
        return Err(vec![rej(
            Layer::Profile,
            "resources.disk",
            eff[2].map_or(String::new(), fmt_bytes),
            "1B".into(),
            "below_min",
            "disk must be at least 1B",
        )]);
    }
    let bytes = |v: Option<f64>| v.map(|v| format!("{}B", v as u64));
    let egress = spec.egress.unwrap_or(profile.egress);
    Ok(Effective {
        name: spec.name.clone().unwrap_or_default(),
        profile: profile.name,
        image: spec.image.clone(),
        cmd: spec.cmd.clone(),
        dir: spec.dir.clone(),
        env: spec.env.clone(),
        secrets: spec.secrets.clone(),
        ports: spec.ports.clone(),
        volumes: spec.volumes.clone(),
        resources: Resources {
            cpus: eff[0],
            memory: bytes(eff[1]),
            disk: bytes(eff[2]),
            cpuset_cpus: asked.cpuset_cpus,
            io_weight: asked.io_weight,
            nice: asked.nice,
        },
        egress,
        runtime: rt.name.clone(),
        isolation: Some(rt.isolation),
        unsafe_labels: {
            let mut l = vec![];
            if rt.isolation == IsolationLevel::None {
                l.push("crun".to_string());
            }
            if egress == Egress::Direct {
                l.push("hostinet".to_string());
            }
            l
        },
        memory_bytes: eff[1].map(|v| v as u64),
        disk_bytes: eff[2].map(|v| v as u64),
    })
}

/// Policy-only checks: image allowlist and direct egress.
fn policy_checks(spec: &SpecV1, profile: &Profile, policy: &Policy, errs: &mut Vec<LayerError>) {
    if let Some(img) = spec
        .image
        .as_deref()
        .filter(|_| !policy.image_allowlist.is_empty())
    {
        // `*` counts only as a trailing `/*`; any other pattern matches the exact string.
        let ok = policy
            .image_allowlist
            .iter()
            .any(|a| match a.strip_suffix('*') {
                Some(p) if p.ends_with('/') => img.starts_with(p),
                _ => a == img,
            });
        if !ok {
            errs.push(rej(
                Layer::Policy,
                "image",
                img.into(),
                policy.image_allowlist.join(","),
                "image_not_allowed",
                "ask the owner to allow this image",
            ));
        }
    }
    if spec.egress.unwrap_or(profile.egress) == Egress::Direct
        && !policy.allow_unsafe.iter().any(|u| u == "hostinet")
    {
        errs.push(rej(
            Layer::Policy,
            "egress",
            "direct".into(),
            "allowlist".into(),
            "egress_direct_needs_allow_unsafe",
            "owner must add hostinet to allow_unsafe",
        ));
    }
}

/// Runtime kind the node cannot run yet, if any (v0.2: driver).
pub fn unsupported_kind(k: RuntimeKind) -> bool {
    matches!(k, RuntimeKind::Driver)
}

#[cfg(test)]
mod tests {
    #[test]
    fn gpu_policy_defaults_off_with_reserve_256() {
        let p: super::Policy = serde_json::from_str("{}").unwrap();
        assert!(p.gpu.devices.is_empty());
        assert_eq!(p.gpu.vram_reserve_mb, 256);
        assert_eq!(p.gpu.ctx_overhead_mb, 192);
        assert_eq!(
            p.gpu.optimizations,
            ["jit_cache", "lazy", "keeper", "admission"]
        );
    }

    #[test]
    fn gpu_policy_parses_and_rejects_unknown() {
        let p: super::Policy =
            serde_json::from_str(r#"{"gpu":{"devices":["nvidia.com/gpu=0"]}}"#).unwrap();
        assert_eq!(p.gpu.devices, ["nvidia.com/gpu=0"]);
        assert_eq!(p.gpu.vram_reserve_mb, 256);
        assert_eq!(p.gpu.ctx_overhead_mb, 192);
        assert!(serde_json::from_str::<super::Policy>(r#"{"gpu":{"x":1}}"#).is_err());
    }

    use super::*;

    #[test]
    fn minimal_image_parses() {
        let s = parse_spec("{version: v1, image: nginx}").unwrap();
        assert_eq!(s.image.as_deref(), Some("nginx"));
    }

    #[test]
    fn unknown_version_is_spec_layer_error() {
        let e = parse_spec("version: v2\nimage: x").unwrap_err();
        assert_eq!(e.layer, Layer::Spec);
        assert_eq!(e.field, "version");
        assert_eq!(e.asked, "v2");
        let e = parse_spec("image: x").unwrap_err();
        assert_eq!(e.layer, Layer::Spec);
    }

    #[test]
    fn round_trip_yaml_and_json() {
        let y = "version: v1\nname: blog\nprofile: web\nimage: ghcr.io/x/blog:1.2\ncmd: [node, server.js]\nenv: {NODE_ENV: production}\nsecrets: [DB_PASSWORD]\nports: [{container: 8080, publish: tunnel}]\nresources: {cpus: 1, memory: 512MiB, disk: 2GiB}\nvolumes: [{name: data, mount: /data}]\negress: allowlist\n";
        let s = parse_spec(y).unwrap();
        let again: SpecV1 =
            serde_yaml_ng::from_str(&serde_yaml_ng::to_string(&s).unwrap()).unwrap();
        assert_eq!(s, again);
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(s, parse_spec(&j).unwrap());
        assert_eq!(s.profile, Some(ProfileName::Web));
    }

    fn res(cpus: f64, mem: &str) -> Resources {
        Resources {
            cpus: Some(cpus),
            memory: Some(mem.into()),
            disk: None,
            ..Default::default()
        }
    }
    fn prof() -> Profile {
        Profile {
            name: ProfileName::Dev,
            default_resources: res(1.0, "256MiB"),
            max_resources: res(4.0, "4GiB"),
            allow_ports: true,
            allow_public_bind: false,
            egress: Egress::Allowlist,
            runtime_prefs: vec!["ct-kata".into(), "ct-runsc".into()],
            min_isolation: IsolationLevel::Gvisor,
        }
    }
    fn rt(name: &str, iso: IsolationLevel, kvm: bool) -> NodeRuntime {
        NodeRuntime {
            name: name.into(),
            isolation: iso,
            caps: RuntimeCaps {
                needs_kvm: kvm,
                ..Default::default()
            },
        }
    }
    fn node() -> NodeCaps {
        NodeCaps {
            runtimes: vec![rt("ct-runsc", IsolationLevel::Gvisor, false)],
            ..Default::default()
        }
    }
    fn sp(y: &str) -> SpecV1 {
        parse_spec(&format!("version: v1\nimage: nginx\n{y}")).unwrap()
    }
    fn errs(s: &SpecV1, p: &Profile, po: &Policy, n: &NodeCaps) -> Vec<(Layer, String, String)> {
        resolve(s, p, po, n)
            .unwrap_err()
            .into_iter()
            .map(|e| (e.layer, e.field, e.reason))
            .collect()
    }

    #[test]
    fn minimal_resolves_with_defaults() {
        let e = resolve(&sp(""), &prof(), &Policy::default(), &node()).unwrap();
        assert_eq!(e.runtime, "ct-runsc");
        assert_eq!(e.isolation, Some(IsolationLevel::Gvisor));
        assert_eq!(e.resources.cpus, Some(1.0));
        assert_eq!(e.egress, Egress::Allowlist);
        assert!(e.unsafe_labels.is_empty());
    }

    #[test]
    fn tighter_ask_kept_and_defaults_clamped() {
        let e = resolve(
            &sp("resources: {cpus: 0.5, memory: 128MiB}"),
            &prof(),
            &Policy::default(),
            &node(),
        )
        .unwrap();
        assert_eq!(e.resources.cpus, Some(0.5));
        assert_eq!(e.resources.memory.as_deref(), Some("134217728B"));
        let po = Policy {
            max_resources: res(0.25, "64MiB"),
            ..Default::default()
        };
        let e = resolve(&sp(""), &prof(), &po, &node()).unwrap();
        assert_eq!(e.resources.cpus, Some(0.25));
        assert_eq!(e.resources.memory.as_deref(), Some("67108864B"));
    }

    #[test]
    fn each_layer_rejects_its_own() {
        let big = sp("resources: {cpus: 8}");
        assert_eq!(
            errs(&big, &prof(), &Policy::default(), &node()),
            vec![(
                Layer::Profile,
                "resources.cpus".into(),
                "exceeds_profile_max".into()
            )]
        );
        let po = Policy {
            max_resources: res(2.0, "1GiB"),
            ..Default::default()
        };
        let mid = sp("resources: {cpus: 3}");
        assert_eq!(
            errs(&mid, &prof(), &po, &node()),
            vec![(
                Layer::Policy,
                "resources.cpus".into(),
                "exceeds_policy_max".into()
            )]
        );
        let n = NodeCaps {
            free_resources: res(2.0, "1GiB"),
            ..node()
        };
        assert_eq!(
            errs(&mid, &prof(), &Policy::default(), &n),
            vec![(
                Layer::Node,
                "resources.cpus".into(),
                "exceeds_node_free".into()
            )]
        );
        let po = Policy {
            image_allowlist: vec!["ghcr.io/*".into()],
            ..Default::default()
        };
        assert_eq!(errs(&sp(""), &prof(), &po, &node())[0].0, Layer::Policy);
        let po = Policy {
            image_allowlist: vec!["nginx".into()],
            ..Default::default()
        };
        assert!(resolve(&sp(""), &prof(), &po, &node()).is_ok());
        let mut p = prof();
        p.allow_ports = false;
        assert_eq!(
            errs(
                &sp("ports: [{container: 80, publish: local}]"),
                &p,
                &Policy::default(),
                &node()
            )[0]
            .0,
            Layer::Profile
        );
    }

    #[test]
    fn ports_effective_local_only_become_loopback_maps() {
        let port = |container, publish| Port { container, publish };
        let e = Effective {
            name: String::new(),
            profile: ProfileName::Web,
            image: None,
            cmd: None,
            dir: None,
            env: Default::default(),
            secrets: vec![],
            ports: vec![
                port(8080, Publish::Local),
                port(9000, Publish::Tunnel),
                port(9001, Publish::None),
            ],
            volumes: vec![],
            resources: Default::default(),
            egress: Egress::None,
            runtime: "x".into(),
            isolation: None,
            unsafe_labels: vec![],
            memory_bytes: None,
            disk_bytes: None,
        };
        assert_eq!(e.port_maps(), vec!["8080:8080".parse().unwrap()]);
        assert!(super::profiles::builtin().iter().all(|p| !p.allow_public_bind));
    }

    #[test]
    fn policy_wins_over_profile_and_reports_both() {
        let po = Policy {
            max_resources: res(2.0, "1GiB"),
            ..Default::default()
        };
        let e = errs(&sp("resources: {cpus: 8}"), &prof(), &po, &node());
        assert_eq!(
            e.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![Layer::Profile, Layer::Policy]
        );
    }

    #[test]
    fn direct_egress_needs_policy_allow_unsafe() {
        let mut p = prof();
        p.egress = Egress::Direct;
        assert_eq!(
            errs(&sp("egress: direct"), &p, &Policy::default(), &node()),
            vec![(
                Layer::Policy,
                "egress".into(),
                "egress_direct_needs_allow_unsafe".into()
            )]
        );
        let po = Policy {
            allow_unsafe: vec!["hostinet".into()],
            ..Default::default()
        };
        assert_eq!(
            resolve(&sp("egress: direct"), &p, &po, &node())
                .unwrap()
                .egress,
            Egress::Direct
        );
        // spec cannot raise egress above the profile
        assert_eq!(
            errs(&sp("egress: direct"), &prof(), &po, &node())[0].0,
            Layer::Profile
        );
    }

    #[test]
    fn isolation_floor() {
        let low = NodeCaps {
            runtimes: vec![rt("ct-runsc", IsolationLevel::UsernsContainer, false)],
            ..Default::default()
        };
        let e = resolve(&sp(""), &prof(), &Policy::default(), &low).unwrap_err();
        assert_eq!(
            (e[0].layer, e[0].reason.as_str()),
            (Layer::Node, "isolation_below_floor")
        );
        // profile floor higher than policy floor wins (max)
        let mut p = prof();
        p.min_isolation = IsolationLevel::Microvm;
        assert_eq!(
            errs(&sp(""), &p, &Policy::default(), &node())[0].2,
            "isolation_below_floor"
        );
        // none only through policy allow_unsafe crun
        let crun = NodeCaps {
            runtimes: vec![rt("ct-runsc", IsolationLevel::None, false)],
            ..Default::default()
        };
        let mut p = prof();
        p.min_isolation = IsolationLevel::None;
        let none = Policy {
            min_isolation: IsolationLevel::None,
            ..Default::default()
        };
        assert_eq!(
            errs(&sp(""), &p, &none, &crun)[0].2,
            "isolation_below_floor"
        );
        let ok = Policy {
            allow_unsafe: vec!["crun".into()],
            ..none
        };
        let e = resolve(&sp(""), &p, &ok, &crun).unwrap();
        assert_eq!(
            (e.isolation, e.unsafe_labels),
            (Some(IsolationLevel::None), vec!["crun".to_string()])
        );
    }

    #[test]
    fn runtime_follows_profile_preference_and_kvm() {
        let two = |kvm| NodeCaps {
            kvm,
            runtimes: vec![
                rt("ct-runsc", IsolationLevel::Gvisor, false),
                rt("ct-kata", IsolationLevel::Microvm, true),
            ],
            ..Default::default()
        };
        assert_eq!(
            resolve(&sp(""), &prof(), &Policy::default(), &two(true))
                .unwrap()
                .runtime,
            "ct-kata"
        );
        assert_eq!(
            resolve(&sp(""), &prof(), &Policy::default(), &two(false))
                .unwrap()
                .runtime,
            "ct-runsc"
        );
    }

    #[test]
    fn spec_errors_and_full_ordered_report() {
        for c in ["0", ".nan", "-1"] {
            let e = errs(
                &sp(&format!("resources: {{cpus: {c}}}")),
                &prof(),
                &Policy::default(),
                &node(),
            );
            assert_eq!(
                e[0],
                (Layer::Spec, "resources.cpus".into(), "spec.bad_cpus".into()),
                "{c}"
            );
        }
        let s = parse_spec("version: v1\nresources: {memory: lots}").unwrap();
        let none = NodeCaps::default();
        let e = errs(&s, &prof(), &Policy::default(), &none);
        let layers: Vec<_> = e.iter().map(|x| x.0).collect();
        assert_eq!(layers, vec![Layer::Spec, Layer::Spec, Layer::Node]);
        // spec + profile + policy + node all reported, in fixed order
        let po = Policy {
            max_resources: res(2.0, "1GiB"),
            image_allowlist: vec!["x".into()],
            ..Default::default()
        };
        let e = errs(&sp("resources: {cpus: 8}"), &prof(), &po, &none);
        let layers: Vec<_> = e.iter().map(|x| x.0).collect();
        assert_eq!(
            layers,
            vec![Layer::Profile, Layer::Policy, Layer::Policy, Layer::Node]
        );
    }

    #[test]
    fn policy_typo_rejected_and_default_gvisor() {
        let e = serde_yaml_ng::from_str::<Policy>("max_resorces: {}")
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown field"), "{e}");
        let p: Policy = serde_yaml_ng::from_str("{}").unwrap();
        assert_eq!(p.min_isolation, IsolationLevel::Gvisor);
        assert_eq!(p, Policy::default());
    }

    #[test]
    fn unknown_spec_field_goes_to_layer_error_field() {
        let e = parse_spec("version: v1\nimage: x\nimg: y").unwrap_err();
        assert_eq!(e.field, "img");
    }

    #[test]
    fn compat_entry_serde() {
        let c = CompatEntry {
            runtime: "ct-runsc".into(),
            feature: "checkpoint".into(),
            status: CompatStatus::Unknown,
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"runtime":"ct-runsc","feature":"checkpoint","status":"unknown"}"#
        );
        assert!(unsupported_kind(RuntimeKind::Driver) && !unsupported_kind(RuntimeKind::Oci));
    }

    #[test]
    fn disk_zero_is_rejected_at_every_source() {
        // spec
        let e = errs(
            &sp("resources: {disk: \"0\"}"),
            &prof(),
            &Policy::default(),
            &node(),
        );
        assert_eq!(
            (e[0].0, e[0].1.as_str(), e[0].2.as_str()),
            (Layer::Spec, "resources.disk", "spec.bad_size")
        );
        // profile default
        let mut p = prof();
        p.default_resources.disk = Some("0B".into());
        let e = errs(&sp(""), &p, &Policy::default(), &node());
        assert_eq!(
            (e[0].0, e[0].1.as_str(), e[0].2.as_str()),
            (Layer::Profile, "resources.disk", "below_min")
        );
        // policy / profile / node ceilings of 0
        let mut p = prof();
        p.max_resources.disk = Some("0".into());
        assert_eq!(
            errs(&sp(""), &p, &Policy::default(), &node())[0].2,
            "invalid_limit"
        );
        let po = Policy {
            max_resources: Resources {
                cpus: None,
                memory: None,
                disk: Some("0B".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let e = errs(&sp(""), &prof(), &po, &node());
        assert_eq!(
            (e[0].0, e[0].1.as_str(), e[0].2.as_str()),
            (Layer::Policy, "resources.disk", "invalid_limit")
        );
        let n = NodeCaps {
            free_resources: Resources {
                cpus: None,
                memory: None,
                disk: Some("0B".into()),
                ..Default::default()
            },
            ..node()
        };
        assert_eq!(
            errs(&sp(""), &prof(), &Policy::default(), &n)[0].0,
            Layer::Node
        );
    }

    #[test]
    fn disk_unset_gets_a_bounded_default() {
        let e = resolve(&sp(""), &prof(), &Policy::default(), &node()).unwrap();
        assert_eq!(e.disk_bytes, Some(DEFAULT_DISK_BYTES as u64));
        // the default is clamped to the limits like any other value
        let po = Policy {
            max_resources: Resources {
                cpus: None,
                memory: None,
                disk: Some("1GiB".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            resolve(&sp(""), &prof(), &po, &node()).unwrap().disk_bytes,
            Some(1 << 30)
        );
    }

    #[test]
    fn malformed_limits_fail_closed_per_layer() {
        let bad = |m: &str| Resources {
            cpus: None,
            memory: Some(m.into()),
            disk: None,
            ..Default::default()
        };
        for m in ["4G", "4g", "8 GiB"] {
            let mut p = prof();
            p.max_resources = bad(m);
            let e = resolve(&sp(""), &p, &Policy::default(), &node()).unwrap_err();
            assert_eq!(
                (e[0].layer, e[0].field.as_str(), e[0].reason.as_str()),
                (Layer::Profile, "resources.memory", "invalid_limit"),
                "{m}"
            );
            let po = Policy {
                max_resources: bad(m),
                ..Default::default()
            };
            let e = resolve(&sp(""), &prof(), &po, &node()).unwrap_err();
            assert_eq!(
                (e[0].layer, e[0].reason.as_str()),
                (Layer::Policy, "invalid_limit"),
                "{m}"
            );
            let n = NodeCaps {
                free_resources: bad(m),
                ..node()
            };
            let e = resolve(&sp(""), &prof(), &Policy::default(), &n).unwrap_err();
            assert_eq!(
                (e[0].layer, e[0].reason.as_str()),
                (Layer::Node, "invalid_limit"),
                "{m}"
            );
        }
    }

    #[test]
    fn hostinet_label_and_crun_floor() {
        let mut p = prof();
        p.egress = Egress::Direct;
        let po = Policy {
            allow_unsafe: vec!["hostinet".into()],
            ..Default::default()
        };
        let e = resolve(&sp("egress: direct"), &p, &po, &node()).unwrap();
        assert_eq!(e.unsafe_labels, vec!["hostinet".to_string()]);
        // profile default direct without spec egress still needs hostinet
        assert_eq!(
            errs(&sp(""), &p, &Policy::default(), &node())[0].2,
            "egress_direct_needs_allow_unsafe"
        );
        // crun in allow_unsafe lets runtime none through default floors
        let crun = NodeCaps {
            runtimes: vec![rt("crun-none", IsolationLevel::None, false)],
            ..Default::default()
        };
        let mut pn = prof();
        pn.runtime_prefs = vec!["crun-none".into()];
        let po = Policy {
            allow_unsafe: vec!["crun".into()],
            ..Default::default()
        };
        let e = resolve(&sp(""), &pn, &po, &crun).unwrap();
        assert_eq!(e.unsafe_labels, vec!["crun".to_string()]);
        assert_eq!(
            errs(&sp(""), &pn, &Policy::default(), &crun)[0].2,
            "isolation_below_floor"
        );
    }

    #[test]
    fn crun_keeps_floor_and_kvm_error() {
        let po = Policy {
            allow_unsafe: vec!["crun".into()],
            ..Default::default()
        };
        let mut p = prof();
        p.min_isolation = IsolationLevel::Microvm;
        let n = NodeCaps {
            runtimes: vec![
                rt("ct-kata", IsolationLevel::Microvm, true),
                rt("ct-runsc", IsolationLevel::Gvisor, false),
            ],
            ..Default::default()
        };
        assert_eq!(
            errs(&sp(""), &p, &po, &n)[0],
            (Layer::Node, "runtime".into(), "kvm_required".into())
        );
        // none is chosen only when nothing meets the floor; gvisor wins over none
        let mut p = prof();
        p.runtime_prefs = vec!["none-rt".into(), "gvisor-rt".into()];
        let n = NodeCaps {
            runtimes: vec![
                rt("none-rt", IsolationLevel::None, false),
                rt("gvisor-rt", IsolationLevel::Gvisor, false),
            ],
            ..Default::default()
        };
        assert_eq!(resolve(&sp(""), &p, &po, &n).unwrap().runtime, "gvisor-rt");
    }

    #[test]
    fn memory_never_zero_or_unset() {
        let n = node();
        let po = Policy::default();
        for m in ["0", "512KiB"] {
            let mut p = prof();
            p.max_resources.memory = Some(m.into());
            assert_eq!(
                errs(&sp(""), &p, &po, &n)[0],
                (
                    Layer::Profile,
                    "resources.memory".into(),
                    "invalid_limit".into()
                ),
                "{m}"
            );
            let pol = Policy {
                max_resources: res(2.0, m),
                ..Default::default()
            };
            assert_eq!(
                errs(&sp(""), &prof(), &pol, &n)[0].2,
                "invalid_limit",
                "{m}"
            );
            let mut nn = node();
            nn.free_resources.memory = Some(m.into());
            assert_eq!(
                errs(&sp(""), &prof(), &po, &nn)[0],
                (
                    Layer::Node,
                    "resources.memory".into(),
                    "invalid_limit".into()
                ),
                "{m}"
            );
        }
        let mut p = prof();
        p.default_resources.memory = None;
        assert_eq!(
            errs(&sp(""), &p, &po, &n)[0],
            (
                Layer::Profile,
                "resources.memory".into(),
                "memory_unset".into()
            )
        );
        let mut p = prof();
        p.default_resources.memory = Some("100KiB".into());
        assert_eq!(
            errs(&sp(""), &p, &po, &n)[0],
            (
                Layer::Profile,
                "resources.memory".into(),
                "below_min".into()
            )
        );
    }

    #[test]
    fn cpus_zero_cap_only_invalid_limit_and_huge_size_bad() {
        let pol = Policy {
            max_resources: res(0.0, "1GiB"),
            ..Default::default()
        };
        let e = errs(&sp("resources: {cpus: 1}"), &prof(), &pol, &node());
        assert_eq!(
            e.iter()
                .filter(|x| x.1 == "resources.cpus")
                .map(|x| x.2.as_str())
                .collect::<Vec<_>>(),
            vec!["invalid_limit"]
        );
        assert_eq!(parse_size("1e300GiB"), None);
        assert_eq!(parse_size("99999999999999GiB"), None);
    }

    #[test]
    fn other_layers_still_checked_with_spec_errors() {
        let po = Policy {
            max_resources: res(2.0, "1GiB"),
            ..Default::default()
        };
        let s = parse_spec("version: v1\nresources: {cpus: 3, memory: lots}").unwrap();
        let e = errs(&s, &prof(), &po, &node());
        assert!(e.contains(&(
            Layer::Spec,
            "resources.memory".into(),
            "spec.bad_size".into()
        )));
        assert!(e.contains(&(Layer::Spec, "image".into(), "spec.missing_image".into())));
        assert!(e.contains(&(
            Layer::Policy,
            "resources.cpus".into(),
            "exceeds_policy_max".into()
        )));
    }

    #[test]
    fn tiny_memory_rejected_and_bytes_exposed() {
        for m in ["0", "0MiB", "1KiB", "1000KB"] {
            let e = errs(
                &sp(&format!("resources: {{memory: \"{m}\"}}")),
                &prof(),
                &Policy::default(),
                &node(),
            );
            assert_eq!(
                e[0],
                (
                    Layer::Spec,
                    "resources.memory".into(),
                    "spec.bad_size".into()
                ),
                "{m}"
            );
        }
        let e = resolve(
            &sp("resources: {memory: 128MiB, disk: 1GiB}"),
            &prof(),
            &Policy::default(),
            &node(),
        )
        .unwrap();
        assert_eq!(
            (e.memory_bytes, e.disk_bytes),
            (Some(128 << 20), Some(1 << 30))
        );
        assert_eq!(parse_size("2GiB"), Some((2u64 << 30) as f64));
    }

    #[test]
    fn allowlist_star_only_after_slash() {
        let ok = |a: &str, img: &str| {
            let po = Policy {
                image_allowlist: vec![a.into()],
                ..Default::default()
            };
            let s = parse_spec(&format!("version: v1\nimage: {img}")).unwrap();
            resolve(&s, &prof(), &po, &node()).is_ok()
        };
        assert!(ok("ghcr.io/org/*", "ghcr.io/org/app:1"));
        assert!(!ok("ghcr.io/org*", "ghcr.io/org-evil/app"));
        assert!(ok("ghcr.io/org*", "ghcr.io/org*"));
        assert!(!ok("ghcr.io/org/*", "nginx"));
        assert!(!ok("*", "nginx"));
        assert!(ok("nginx", "nginx"));
    }

    #[test]
    fn runtime_error_reasons_and_serde_names() {
        let one = |n: NodeCaps| {
            resolve(&sp(""), &prof(), &Policy::default(), &n)
                .unwrap_err()
                .remove(0)
        };
        let e = one(NodeCaps {
            runtimes: vec![rt("other", IsolationLevel::Gvisor, false)],
            ..Default::default()
        });
        assert_eq!(e.reason, "no_runtime_matches_prefs");
        let e = one(NodeCaps {
            runtimes: vec![rt("ct-kata", IsolationLevel::Microvm, true)],
            kvm: false,
            ..Default::default()
        });
        assert_eq!(e.reason, "kvm_required");
        let e = one(NodeCaps {
            runtimes: vec![rt("ct-runsc", IsolationLevel::UsernsContainer, false)],
            ..Default::default()
        });
        assert_eq!(
            (e.reason.as_str(), e.asked.as_str(), e.limit.as_str()),
            ("isolation_below_floor", "gvisor", "userns-container")
        );
        let n = NodeCaps {
            free_resources: res(2.0, "1GiB"),
            ..node()
        };
        let e = resolve(
            &sp("resources: {memory: 2GiB}"),
            &prof(),
            &Policy::default(),
            &n,
        )
        .unwrap_err()
        .remove(0);
        assert_eq!((e.asked.as_str(), e.limit.as_str()), ("2GiB", "1GiB"));
    }

    #[test]
    fn volume_names_validated() {
        for v in ["data", "a1_b.c-d"] {
            assert!(
                resolve(
                    &sp(&format!("volumes: [{{name: {v}, mount: /d}}]")),
                    &prof(),
                    &Policy::default(),
                    &node()
                )
                .is_ok(),
                "{v}"
            );
        }
        for v in ["../x", "a/b", "a..b/", "$HOME", "~x", "-x", "Data", "''"] {
            let e = errs(
                &sp(&format!(
                    "volumes: [{{name: \"{}\", mount: /d}}]",
                    v.trim_matches('\'')
                )),
                &prof(),
                &Policy::default(),
                &node(),
            );
            assert_eq!(
                e[0],
                (Layer::Spec, "volumes".into(), "invalid_volume_name".into()),
                "{v}"
            );
        }
    }

    #[test]
    fn json_schema_matches_committed_file() {
        let schema = schemars::schema_for!(SpecV1);
        let got = serde_json::to_string_pretty(&schema).unwrap() + "\n";
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schema/spec-v1.schema.json"
        );
        let want = std::fs::read_to_string(path).unwrap_or_default();
        if got != want {
            // regenerate: mv schema/spec-v1.schema.json.new schema/spec-v1.schema.json
            std::fs::write(format!("{path}.new"), &got).unwrap();
        }
        assert_eq!(
            got, want,
            "schema drift: see schema/spec-v1.schema.json.new"
        );
    }
}
