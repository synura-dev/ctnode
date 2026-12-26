use std::collections::BTreeMap;
use std::path::PathBuf;

/// Podman runtime name registered for gVisor (drop-in `[engine.runtimes]`); never a bare `runsc` from PATH.
pub use crate::gvisor::RUNTIME_NAME as GVISOR_RUNTIME;

/// Node container topology: `nested` (inner Podman inside privileged node container) vs
/// `sibling` (unprivileged node container talking to host Podman socket).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Topology {
    #[default]
    Nested,
    Sibling,
}

impl Topology {
    pub fn as_str(self) -> &'static str {
        match self {
            Topology::Nested => "nested",
            Topology::Sibling => "sibling",
        }
    }

}

impl std::fmt::Display for Topology {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Topology {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nested" => Ok(Topology::Nested),
            "sibling" => Ok(Topology::Sibling),
            other => Err(format!(
                "invalid topology {other:?}: expected nested or sibling"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GvisorPlatform {
    #[default]
    Auto,
    Systrap,
    Kvm,
}

/// Typed gVisor settings; the only source of runsc flags (no free-form flag list).
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GvisorCfg {
    pub platform: GvisorPlatform,
    pub overlay2: Option<String>,
    pub canary_image: Option<String>,
    /// Dev: pre-extracted runsc dir instead of the embedded tarball.
    pub runsc_dir: Option<PathBuf>,
}

impl Default for GvisorCfg {
    fn default() -> Self {
        // G0: `none` (rootfs writes go through the gofer to the podman upper, so SizeRw/du see them)
        Self {
            platform: GvisorPlatform::default(),
            overlay2: Some("none".into()),
            canary_image: None,
            runsc_dir: None,
        }
    }
}

/// Per-node runtime recipe (P0). Tenant sandboxes always run under `GVISOR_RUNTIME` (see spec::tenant_runtime).
/// Loaded from /etc/ctnode/recipe.toml (deny_unknown_fields; missing keys = Default).
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NodeRecipe {
    /// Only honoured with `allow_crun_for_tests`; set by the node gate otherwise.
    pub oci_runtime: Option<String>,
    /// Must stay empty (validate): runsc flags come from `gvisor` only.
    pub runtime_flags: Vec<String>,
    pub gvisor: GvisorCfg,
    /// Runtime state set by the probe gate; not settable from the recipe file.
    #[serde(skip)]
    pub gvisor_ready: bool,
    #[serde(skip)]
    pub probe_unsupported: Vec<String>,
    /// Why the last gVisor probe refused (empty = ready/unknown); shown in create errors. Runtime state, not from the recipe file.
    #[serde(skip)]
    pub gvisor_reason: String,
    /// Host tests only: allow non-gVisor runtime. Not settable from the recipe file; main.rs sets it from env CTNODE_ALLOW_CRUN=1.
    #[serde(skip)]
    pub allow_crun_for_tests: bool,
    /// Runtime-only: extension runtimes that passed verification (registry copies, 0500). Used by `spec::select_runtime` only.
    #[serde(skip)]
    pub ext_runtimes: Vec<crate::runtime_ext::RegisteredRuntime>,
    /// Runtime-only: runtime preference, in order (profile `runtime_prefs`). Default `["ct-runsc"]`.
    // shortcut: SandboxSpec carries no profile yet, so one node-wide list is used; per-profile prefs come with the profile plumbing.
    #[serde(skip)]
    pub runtime_prefs: Vec<String>,
    /// Runtime-only: policy floor for tenant code (default gvisor).
    #[serde(skip)]
    pub min_isolation: ctcommon::isolation::IsolationLevel,
    /// Runtime-only: owner policy `allow_unsafe=["crun"]`; create allowed without a verified runtime.
    #[serde(skip)]
    pub allow_unsafe_crun: bool,
    /// cgroup files the node cannot enforce, e.g. "memory.swap.max"; create refuses specs needing one.
    pub cgroup_unsupported: Vec<String>,
    pub proxy_port: u16,
    /// Gateway/IP of the egress proxy as seen from the sandbox network; set per sandbox by LocalPodman.
    pub proxy_host: Option<String>,
    /// Mounted ro at /opt/toolchains when set.
    pub toolchain_dir: Option<PathBuf>,
    pub managed_label: String,
    pub extra_labels: BTreeMap<String, String>,
    /// libpod userns, e.g. "auto:size=1024" (prod, P0 R3); empty = podman default (host rootless IT).
    pub userns: String,
    /// Fail-closed: `Direct` egress sandboxes are refused until the node's host-side filter (T8) is in place.
    pub direct_egress_ready: bool,
    /// Tests only: allow an empty `userns` (sandbox shares the node's user namespace).
    pub allow_shared_userns_for_tests: bool,
    /// argv run with the nft ruleset on stdin (e.g. ["nft","-f","-"]); unset = Direct egress refused (fail closed).
    pub egress_apply_cmd: Option<Vec<String>>,
    /// tcp ports dropped for Direct sandboxes.
    pub blocked_ports: Vec<u16>,
    /// Where named volumes live (node-userns root can `du` them).
    pub volumes_dir: PathBuf,
    /// Pull-through package cache (spec 2026-12-02-pkg-cache-design.md §6).
    pub pkg_cache: crate::pkgcache::PkgCacheCfg,
    /// XFS prjquota hard cap via the root helper (docs/disk-quota.md); socket unset = off.
    pub disk_quota: crate::disk_quota::DiskQuotaCfg,
    /// Opt-in: allow publishing sandbox ports on non-loopback interfaces (default: false).
    pub allow_public_bind: bool,
    /// Optional inclusive `[lo, hi]` host port range for public binds when `allow_public_bind = true`.
    pub public_port_range: Option<[u16; 2]>,
    /// Runtime-only (self-host: cli/mcp modes): every sandbox network needs the INPUT guard applied, else create is refused (`gateway-guard`).
    #[serde(skip)]
    pub gateway_guard: bool,
    /// Runtime-only: node topology (`nested` default, or `sibling` against host Podman).
    #[serde(skip)]
    pub topology: Topology,
    /// Runtime-only: container-local state dir (used for `sibling` bind-mount path translation).
    #[serde(skip)]
    pub state_dir: Option<PathBuf>,
    /// Runtime-only: host path corresponding to `state_dir` when `topology == Topology::Sibling`.
    #[serde(skip)]
    pub host_state_dir: Option<PathBuf>,
    /// Runtime-only: extra read-only bind mounts `(dest, src)` registered by extensions.
    #[serde(skip)]
    pub ext_ro_mounts: Vec<(String, PathBuf)>,
    /// Runtime-only: extra env vars `(key, value)` registered by extensions.
    #[serde(skip)]
    pub ext_env: Vec<(String, String)>,
    /// Runtime-only: override secret store directory (defaults to `<paths.data>/secrets`).
    #[serde(skip)]
    pub secrets_dir: Option<PathBuf>,
    /// Runtime-only: GPU policy + signed extension declaration (default = GPU off).
    #[serde(skip)]
    pub gpu: crate::gpu::GpuRecipe,
}

impl Default for NodeRecipe {
    fn default() -> Self {
        Self {
            oci_runtime: None,
            runtime_flags: vec![],
            gvisor: GvisorCfg::default(),
            gvisor_ready: false,
            probe_unsupported: vec![],
            gvisor_reason: String::new(),
            allow_crun_for_tests: false,
            ext_runtimes: vec![],
            runtime_prefs: vec![GVISOR_RUNTIME.to_string()],
            min_isolation: ctcommon::isolation::IsolationLevel::Gvisor,
            allow_unsafe_crun: false,
            cgroup_unsupported: vec![],
            proxy_port: 3128,
            proxy_host: None,
            toolchain_dir: None,
            managed_label: "ct.managed".into(),
            extra_labels: BTreeMap::new(),
            userns: "auto:size=1024".into(),
            direct_egress_ready: false,
            allow_shared_userns_for_tests: false,
            egress_apply_cmd: None,
            blocked_ports: vec![25, 465, 587],
            volumes_dir: PathBuf::from("/var/lib/containers/storage/volumes"),
            pkg_cache: Default::default(),
            disk_quota: Default::default(),
            allow_public_bind: false,
            public_port_range: None,
            gateway_guard: false,
            topology: Topology::Nested,
            state_dir: None,
            host_state_dir: None,
            ext_ro_mounts: vec![],
            ext_env: vec![],
            secrets_dir: None,
            gpu: Default::default(),
        }
    }
}

impl NodeRecipe {
    pub fn port_policy(&self) -> ctcommon::PortPolicy {
        ctcommon::PortPolicy {
            allow_public_bind: self.allow_public_bind,
            public_port_range: self.public_port_range.map(|[lo, hi]| (lo, hi)),
        }
    }

    /// Checks serde cannot express; called when the recipe file is loaded.
    pub fn validate(&self) -> Result<(), String> {
        if !self.runtime_flags.is_empty() {
            return Err("runtime_flags must be empty (use the typed [gvisor] section)".into());
        }
        const ROUTES: [&str; 7] = ["npm", "pypi", "crates", "node", "pbs", "apt", "go"];
        if let Some(r) = self
            .pkg_cache
            .routes
            .iter()
            .find(|r| !ROUTES.contains(&r.as_str()))
        {
            return Err(format!("pkg_cache.routes: unknown route {r:?}"));
        }
        if self.pkg_cache.port == self.proxy_port {
            return Err("pkg_cache.port must differ from proxy_port".into());
        }
        if let Some([lo, hi]) = self.public_port_range {
            if lo < 1024 || lo > hi {
                return Err(format!(
                    "public_port_range [{lo}, {hi}] must satisfy 1024 <= lo <= hi"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gvisor_overlay2_defaults_to_none() {
        assert_eq!(GvisorCfg::default().overlay2.as_deref(), Some("none"));
        let r: NodeRecipe = toml::from_str("proxy_port = 3128").unwrap();
        assert_eq!(r.gvisor.overlay2.as_deref(), Some("none"));
        let r: NodeRecipe = toml::from_str("[gvisor]\noverlay2 = \"root:self\"").unwrap();
        assert_eq!(r.gvisor.overlay2.as_deref(), Some("root:self"));
    }

    #[test]
    fn pkg_cache_default_when_absent() {
        let r: NodeRecipe = toml::from_str("proxy_port = 3128").unwrap();
        assert_eq!(r.pkg_cache, crate::pkgcache::PkgCacheCfg::default());
    }

    #[test]
    fn pkg_cache_port_override() {
        let r: NodeRecipe = toml::from_str("[pkg_cache]\nport = 4000").unwrap();
        assert_eq!(r.pkg_cache.port, 4000);
        assert!(r.pkg_cache.enabled);
    }

    #[test]
    fn validate_rejects_unknown_route_and_port_clash() {
        let ok: NodeRecipe = toml::from_str("[pkg_cache]\nenabled = true").unwrap();
        assert!(ok.validate().is_ok());
        let bad: NodeRecipe = toml::from_str("[pkg_cache]\nroutes = [\"npm\", \"gem\"]").unwrap();
        assert!(bad.validate().unwrap_err().contains("gem"));
        let bad: NodeRecipe =
            toml::from_str("proxy_port = 4000\n[pkg_cache]\nport = 4000").unwrap();
        assert!(bad.validate().unwrap_err().contains("port"));
    }

    #[test]
    fn pkg_cache_unknown_key_rejected() {
        assert!(toml::from_str::<NodeRecipe>("[pkg_cache]\nbogus = 1").is_err());
    }

    #[test]
    fn gvisor_platform_parse_and_default() {
        let r: NodeRecipe = toml::from_str("[gvisor]\nplatform = \"kvm\"").unwrap();
        assert_eq!(r.gvisor.platform, GvisorPlatform::Kvm);
        let old: NodeRecipe = toml::from_str("proxy_port = 3128").unwrap();
        assert_eq!(old.gvisor.platform, GvisorPlatform::Auto);
        assert!(!old.allow_crun_for_tests && !old.gvisor_ready && old.probe_unsupported.is_empty());
        assert!(toml::from_str::<NodeRecipe>("[gvisor]\nplatform = \"foo\"").is_err());
        assert!(toml::from_str::<NodeRecipe>("[gvisor]\nbogus = 1").is_err());
    }

    #[test]
    fn runtime_only_fields_not_settable_from_file() {
        assert!(toml::from_str::<NodeRecipe>("gvisor_ready = true").is_err());
        assert!(toml::from_str::<NodeRecipe>("probe_unsupported = [\"io\"]").is_err());
    }

    #[test]
    fn allow_crun_not_settable_from_file() {
        // serde(skip) + deny_unknown_fields: the key is an unknown field -> parse error (not silently ignored)
        assert!(toml::from_str::<NodeRecipe>("allow_crun_for_tests = true").is_err());
    }

    #[test]
    fn validate_rejects_any_runtime_flags() {
        let ok: NodeRecipe = toml::from_str("runtime_flags = []").unwrap();
        assert!(ok.validate().is_ok());
        let bad: NodeRecipe = toml::from_str("runtime_flags = [\"--net-raw\"]").unwrap();
        assert!(bad.validate().unwrap_err().contains("runtime_flags"));
    }

    #[test]
    fn topology_parse_and_display() {
        assert_eq!(Topology::default(), Topology::Nested);
        assert_eq!("nested".parse::<Topology>().unwrap(), Topology::Nested);
        assert_eq!("SIBLING".parse::<Topology>().unwrap(), Topology::Sibling);
        assert!("bogus".parse::<Topology>().is_err());
        assert_eq!(Topology::Sibling.to_string(), "sibling");
    }

    #[test]
    fn public_bind_defaults_off_and_validates_range() {
        let old: NodeRecipe = toml::from_str("proxy_port = 3128").unwrap();
        assert!(!old.allow_public_bind);
        assert_eq!(old.public_port_range, None);
        assert_eq!(old.port_policy(), ctcommon::PortPolicy::default());

        let r: NodeRecipe = toml::from_str(
            "allow_public_bind = true\npublic_port_range = [20000, 20100]",
        )
        .unwrap();
        assert!(r.validate().is_ok());
        assert_eq!(
            r.port_policy(),
            ctcommon::PortPolicy {
                allow_public_bind: true,
                public_port_range: Some((20000, 20100)),
            }
        );

        let low: NodeRecipe = toml::from_str("public_port_range = [80, 2000]").unwrap();
        assert!(low.validate().is_err());
        let inverted: NodeRecipe = toml::from_str("public_port_range = [3000, 2000]").unwrap();
        assert!(inverted.validate().is_err());
    }
}
