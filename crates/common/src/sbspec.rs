//! Sandbox spec v1 contract (4 layers: spec, profile, policy, node). Types only; `resolve` is Task T2.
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
    pub disk: Option<String>,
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
    pub egress: Egress,
    /// Runtime preference, in order. The resolver (T2) picks the first runtime that
    /// satisfies `min_isolation` and the machine caps (`NodeCaps`, `RuntimeCaps`).
    // shortcut: selection logic is T2; only the field exists here.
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

/// Four-layer resolver.
// shortcut: body is Task T2; returns `Err(vec![])` until then.
pub fn resolve(
    _spec: &SpecV1,
    _profile: &Profile,
    _policy: &Policy,
    _node: &NodeCaps,
) -> Result<Effective, Vec<LayerError>> {
    Err(vec![])
}

/// Runtime kind the node cannot run yet, if any (v0.2: driver).
pub fn unsupported_kind(k: RuntimeKind) -> bool {
    matches!(k, RuntimeKind::Driver)
}

#[cfg(test)]
mod tests {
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
        let again: SpecV1 = serde_yaml_ng::from_str(&serde_yaml_ng::to_string(&s).unwrap()).unwrap();
        assert_eq!(s, again);
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(s, parse_spec(&j).unwrap());
        assert_eq!(s.profile, Some(ProfileName::Web));
    }

    #[test]
    fn resolve_is_stub() {
        let s = parse_spec("{version: v1, image: nginx}").unwrap();
        let p = Profile {
            name: ProfileName::Dev,
            default_resources: Resources::default(),
            max_resources: Resources::default(),
            allow_ports: true,
            egress: Egress::Allowlist,
            runtime_prefs: vec!["ct-runsc".into()],
            min_isolation: IsolationLevel::Gvisor,
        };
        assert_eq!(resolve(&s, &p, &Policy::default(), &NodeCaps::default()), Err(vec![]));
    }

    #[test]
    fn policy_typo_rejected_and_default_gvisor() {
        let e = serde_yaml_ng::from_str::<Policy>("max_resorces: {}").unwrap_err().to_string();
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
        let c = CompatEntry { runtime: "ct-runsc".into(), feature: "checkpoint".into(), status: CompatStatus::Unknown };
        assert_eq!(serde_json::to_string(&c).unwrap(), r#"{"runtime":"ct-runsc","feature":"checkpoint","status":"unknown"}"#);
        assert!(unsupported_kind(RuntimeKind::Driver) && !unsupported_kind(RuntimeKind::Oci));
    }

    #[test]
    fn json_schema_matches_committed_file() {
        let schema = schemars::schema_for!(SpecV1);
        let got = serde_json::to_string_pretty(&schema).unwrap() + "\n";
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schema/spec-v1.schema.json");
        let want = std::fs::read_to_string(path).unwrap_or_default();
        if got != want {
            // regenerate: mv schema/spec-v1.schema.json.new schema/spec-v1.schema.json
            std::fs::write(format!("{path}.new"), &got).unwrap();
        }
        assert_eq!(got, want, "schema drift: see schema/spec-v1.schema.json.new");
    }
}
