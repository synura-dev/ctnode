//! Isolation levels and runtime declarations (contract only; probe logic is Task R1).
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Ordered isolation level. `None` (crun) < `UsernsContainer` < `Gvisor` < `Microvm`.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationLevel {
    None,
    UsernsContainer,
    Gvisor,
    Microvm,
}

/// Runtime kind. `oci` wraps Kata, crun-krun and runsc through an OCI runtime under podman.
/// `driver` is reserved for a dedicated driver (v0.2): it deserializes, but the node
/// rejects it with [`RUNTIME_KIND_UNSUPPORTED`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeKind {
    #[default]
    Oci,
    /// Dedicated driver (Runtime over a socket), reserved for v0.2.
    Driver,
}

/// Error code the node returns for a declared-but-unsupported runtime kind.
pub const RUNTIME_KIND_UNSUPPORTED: &str = "runtime_kind_unsupported";

/// Capabilities a runtime declares so node/profile can choose a runtime.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCaps {
    #[serde(default)]
    pub needs_kvm: bool,
    #[serde(default)]
    pub supports_checkpoint: bool,
    #[serde(default)]
    pub supports_gpu: bool,
    #[serde(default)]
    pub nested_ok: bool,
}

/// `[runtime]` section of an extension manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeDecl {
    #[serde(default)]
    pub kind: RuntimeKind,
    pub name: String,
    pub binary: String,
    pub sig: String,
    pub sha256: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Declared level; the core probes and may drop the runtime, never downgrade.
    pub isolation: IsolationLevel,
    /// Declared capabilities (matched against `NodeCaps` by the resolver, T2).
    #[serde(default)]
    pub caps: RuntimeCaps,
}

impl RuntimeDecl {
    /// Load-time check: a runtime may not declare isolation `none`.
    pub fn validate(&self) -> Result<(), String> {
        if self.isolation == IsolationLevel::None {
            return Err(format!(
                "runtime {}: isolation `none` is not allowed",
                self.name
            ));
        }
        Ok(())
    }
}

/// Result of probing one runtime; `verified: None` means the runtime is rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeVerdict {
    pub runtime: String,
    pub declared: IsolationLevel,
    pub verified: Option<IsolationLevel>,
    pub codes: Vec<String>,
}

/// Core-owned probe; implemented in Task R1.
#[async_trait::async_trait]
pub trait IsolationProbe: Send + Sync {
    /// `bin` is the verified copy under the state dir and `args` the whitelist-filtered args; never probe the extension dir.
    async fn probe(
        &self,
        decl: &RuntimeDecl,
        bin: &std::path::Path,
        args: &[String],
    ) -> ProbeVerdict;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_order_and_serde() {
        assert!(IsolationLevel::None < IsolationLevel::UsernsContainer);
        assert!(IsolationLevel::UsernsContainer < IsolationLevel::Gvisor);
        assert!(IsolationLevel::Gvisor < IsolationLevel::Microvm);
        assert_eq!(
            serde_json::to_string(&IsolationLevel::UsernsContainer).unwrap(),
            "\"userns-container\""
        );
        let l: IsolationLevel = serde_json::from_str("\"gvisor\"").unwrap();
        assert_eq!(l, IsolationLevel::Gvisor);
    }

    #[test]
    fn runtime_decl_defaults_and_driver() {
        let d: RuntimeDecl = serde_json::from_str(
            r#"{"name":"ct-runsc","binary":"runsc","sig":"runsc.minisig","sha256":"ab","isolation":"gvisor"}"#,
        )
        .unwrap();
        assert_eq!(d.kind, RuntimeKind::Oci);
        assert!(d.args.is_empty());
        assert_eq!(d.caps, RuntimeCaps::default());
        let f: RuntimeDecl = serde_json::from_str(
            r#"{"kind":"driver","name":"fc","binary":"fc","sig":"s","sha256":"ab","isolation":"microvm","caps":{"needs_kvm":true}}"#,
        )
        .unwrap();
        assert_eq!(f.kind, RuntimeKind::Driver);
        assert!(f.caps.needs_kvm);
        assert!(f.validate().is_ok());
        let mut n = f.clone();
        n.isolation = IsolationLevel::None;
        assert!(n.validate().is_err());
        assert_eq!(RUNTIME_KIND_UNSUPPORTED, "runtime_kind_unsupported");
    }
}
