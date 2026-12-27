//! SandboxDriver abstraction: decouples node lifecycle from Podman so a fast-lane driver
//! (e.g. `runsc-direct`) can be plugged in alongside `PodmanDriver` without changing callers.
#[cfg(feature = "runtime-podman")]
use crate::local::LocalPodman;
#[cfg(any(test, feature = "runtime-podman"))]
use ctcommon::limits::SandboxSpec;
#[cfg(any(test, feature = "runtime-podman"))]
use ctcommon::runtime::{ExecOut, ExecReq, NodeCapacity, SandboxInfo, SandboxState};
use ctcommon::runtime::{RtError, RtResult, Runtime};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

/// Reserved runtime names that extension runtimes may never override.
pub const RESERVED_RUNTIME_NAMES: &[&str] = &[
    "podman",
    "gvisor",
    "ct-runsc",
    "runsc-direct",
    "crun",
    "runc",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverKind {
    Podman,
    RunscDirect,
    #[default]
    CrunDirect,
    External,
}

impl fmt::Display for DriverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DriverKind::Podman => f.write_str("podman"),
            DriverKind::RunscDirect => f.write_str("runsc-direct"),
            DriverKind::CrunDirect => f.write_str("crun"),
            DriverKind::External => f.write_str("external"),
        }
    }
}

impl FromStr for DriverKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "podman" => Ok(DriverKind::Podman),
            "runsc-direct" => Ok(DriverKind::RunscDirect),
            "crun" | "crun-direct" => Ok(DriverKind::CrunDirect),
            "external" => Ok(DriverKind::External),
            other => Err(format!("unknown driver kind: {other}")),
        }
    }
}

/// Distinguishes OCI container runtimes (`gvisor`, `crun-krun`, `kata`) from VM runtimes
/// running custom images, kernels, or OSes (`qemu`, `firecracker`, `cloud-hypervisor` via ext v1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuntimeKind {
    #[default]
    Oci,
    Vm,
}

impl fmt::Display for RuntimeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeKind::Oci => f.write_str("oci"),
            RuntimeKind::Vm => f.write_str("vm"),
        }
    }
}

impl FromStr for RuntimeKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "oci" => Ok(RuntimeKind::Oci),
            "vm" => Ok(RuntimeKind::Vm),
            other => Err(format!("unknown runtime kind: {other}")),
        }
    }
}

/// How `Boot::net` sets up networking for a driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetBootMode {
    /// No proxy, pkgcache, or egress firewall needed (e.g. `runsc-direct`).
    None,
    /// Loopback-only proxy & pkgcache for allowlist forwarders (e.g. `crun-direct`).
    LoopbackProxy,
    /// Full Podman bridge + nftables egress + proxy + pkgcache.
    PodmanEgress,
}

/// Bidirectional async byte stream returned by [`SandboxDriver::connect_port`].
pub trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Type-erased bidirectional stream to a sandbox port.
pub type PortStream = Box<dyn AsyncStream>;

/// Lifecycle capabilities of a [`SandboxDriver`], used by `RealBoot` to dispatch
/// boot, monitor, and shutdown behavior without hardcoding `DriverKind` branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverCapabilities {
    pub net_boot: NetBootMode,
    /// Opens proxy/pkgcache ports in nftables that must be closed on exit.
    pub uses_nft_ports: bool,
    /// Needs Podman's gVisor (`ct-runsc`) drop-in & probe loop.
    pub uses_podman_gvisor_probe: bool,
    /// Primary driver owns the crun disk monitor (skips Podman monitor and avoids
    /// double-listing `crun_mon` in `has_running`).
    pub owns_crun_monitor: bool,
    /// `has_running` queries `active_rt.list()` instead of `LocalPodman::list()`.
    pub lists_via_active_rt: bool,
    /// Driver supports opening a direct stream to a container/VM port via `connect_port`.
    pub supports_connect_port: bool,
}

impl DriverKind {
    pub const fn capabilities(self) -> DriverCapabilities {
        match self {
            DriverKind::Podman => DriverCapabilities {
                net_boot: NetBootMode::PodmanEgress,
                uses_nft_ports: true,
                uses_podman_gvisor_probe: true,
                owns_crun_monitor: false,
                lists_via_active_rt: false,
                supports_connect_port: false,
            },
            DriverKind::RunscDirect => DriverCapabilities {
                net_boot: NetBootMode::None,
                uses_nft_ports: false,
                uses_podman_gvisor_probe: false,
                owns_crun_monitor: false,
                lists_via_active_rt: true,
                supports_connect_port: false,
            },
            DriverKind::CrunDirect => DriverCapabilities {
                net_boot: NetBootMode::LoopbackProxy,
                uses_nft_ports: false,
                uses_podman_gvisor_probe: false,
                owns_crun_monitor: true,
                lists_via_active_rt: true,
                supports_connect_port: false,
            },
            DriverKind::External => DriverCapabilities {
                net_boot: NetBootMode::PodmanEgress,
                uses_nft_ports: false,
                uses_podman_gvisor_probe: true,
                owns_crun_monitor: false,
                lists_via_active_rt: false,
                supports_connect_port: false,
            },
        }
    }
}

#[async_trait::async_trait]
pub trait SandboxDriver: Runtime + Send + Sync {
    fn kind(&self) -> DriverKind;
    fn runtime_kind(&self) -> RuntimeKind {
        RuntimeKind::Oci
    }
    fn name(&self) -> &'static str;
    fn supports_fast_lane(&self) -> bool {
        false
    }
    fn capabilities(&self) -> DriverCapabilities {
        self.kind().capabilities()
    }
    /// crun-direct only: a handle that shares this driver's disk meters (for the monitor).
    fn crun_handle(&self) -> Option<Arc<crate::crun_direct::CrunDirectDriver>> {
        None
    }
    /// Open a direct bidirectional stream to `port` inside sandbox `id`.
    async fn connect_port(&self, _id: &str, _port: u16) -> Result<PortStream, RtError> {
        Err(RtError::Rejected("connect_port not supported".into()))
    }
}

#[cfg(feature = "runtime-podman")]
pub struct PodmanDriver {
    inner: Arc<LocalPodman>,
}

#[cfg(feature = "runtime-podman")]
impl PodmanDriver {
    pub fn new(inner: Arc<LocalPodman>) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &Arc<LocalPodman> {
        &self.inner
    }
}

#[cfg(feature = "runtime-podman")]
#[async_trait::async_trait]
impl Runtime for PodmanDriver {
    fn isolated_ready(&self) -> bool {
        self.inner.isolated_ready()
    }
    fn supports(&self, feature: &str) -> bool {
        self.inner.supports(feature)
    }
    async fn create(&self, spec: &SandboxSpec) -> RtResult<String> {
        self.inner.create(spec).await
    }
    async fn start(&self, id: &str) -> RtResult<()> {
        self.inner.start(id).await
    }
    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        self.inner.stop(id, timeout_secs).await
    }
    async fn pause(&self, id: &str) -> RtResult<()> {
        self.inner.pause(id).await
    }
    async fn unpause(&self, id: &str) -> RtResult<()> {
        self.inner.unpause(id).await
    }
    async fn update(&self, id: &str, patch: ctcommon::ResourceUpdate) -> RtResult<()> {
        self.inner.update(id, patch).await
    }
    async fn restart(&self, id: &str) -> RtResult<()> {
        self.inner.restart(id).await
    }
    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()> {
        self.inner.remove(id, purge_work).await
    }
    async fn find(&self, key: &str) -> RtResult<Option<String>> {
        self.inner.find(key).await
    }
    async fn list(&self) -> RtResult<Vec<SandboxState>> {
        self.inner.list().await
    }
    async fn inspect(&self, id: &str) -> RtResult<SandboxInfo> {
        self.inner.inspect(id).await
    }
    async fn logs(&self, id: &str, tail: u32) -> RtResult<Vec<u8>> {
        self.inner.logs(id, tail).await
    }
    async fn stats(&self, id: &str) -> RtResult<serde_json::Value> {
        self.inner.stats(id).await
    }
    async fn cgroup_dir(&self, id: &str) -> Option<std::path::PathBuf> {
        self.inner.cgroup_dir(id).await
    }
    async fn disk_used(&self, id: &str) -> RtResult<Option<u64>> {
        self.inner.disk_used(id).await
    }
    async fn exec(&self, id: &str, req: ExecReq) -> RtResult<ExecOut> {
        self.inner.exec(id, req).await
    }
    async fn archive_put(&self, id: &str, dir: &str, tar: Vec<u8>) -> RtResult<()> {
        self.inner.archive_put(id, dir, tar).await
    }
    async fn capacity(&self) -> RtResult<NodeCapacity> {
        self.inner.capacity().await
    }
    async fn xfer_put_open(&self, xfer: &str, max: u64) -> RtResult<()> {
        self.inner.xfer_put_open(xfer, max).await
    }
    async fn xfer_put_chunk(&self, xfer: &str, seq: u32, data: Vec<u8>) -> RtResult<()> {
        self.inner.xfer_put_chunk(xfer, seq, data).await
    }
    async fn xfer_put_commit(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        unpacked_max: u64,
    ) -> RtResult<(u64, u64)> {
        self.inner
            .xfer_put_commit(id, xfer, path, archive, unpacked_max)
            .await
    }
    async fn xfer_get_open(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        max: u64,
    ) -> RtResult<u64> {
        self.inner.xfer_get_open(id, xfer, path, archive, max).await
    }
    async fn xfer_get_read(&self, xfer: &str, offset: u64, len: u32) -> RtResult<Vec<u8>> {
        self.inner.xfer_get_read(xfer, offset, len).await
    }
    async fn xfer_close(&self, xfer: &str) -> RtResult<()> {
        self.inner.xfer_close(xfer).await
    }
}

#[cfg(feature = "runtime-podman")]
#[async_trait::async_trait]
impl SandboxDriver for PodmanDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Podman
    }

    fn name(&self) -> &'static str {
        "podman"
    }

    fn supports_fast_lane(&self) -> bool {
        false
    }
}

pub struct DriverRegistry {
    default: Option<Arc<dyn SandboxDriver>>,
    fast_lane: Option<Arc<dyn SandboxDriver>>,
    crun_direct: Option<Arc<dyn SandboxDriver>>,
    extensions: BTreeMap<String, (Arc<dyn SandboxDriver>, RuntimeKind)>,
}

impl DriverRegistry {
    /// A registry with no driver at all: `podman`/`gvisor` names fail closed until a default is set.
    pub fn empty() -> Self {
        Self {
            default: None,
            fast_lane: None,
            crun_direct: None,
            extensions: BTreeMap::new(),
        }
    }

    /// `empty()` plus the Podman driver as default.
    pub fn new(default: Arc<dyn SandboxDriver>) -> Self {
        Self::empty().with_default(default)
    }

    pub fn with_default(mut self, driver: Arc<dyn SandboxDriver>) -> Self {
        self.default = Some(driver);
        self
    }

    pub fn with_fast_lane(mut self, driver: Arc<dyn SandboxDriver>) -> Self {
        self.fast_lane = Some(driver);
        self
    }

    pub fn with_crun_direct(mut self, driver: Arc<dyn SandboxDriver>) -> Self {
        self.crun_direct = Some(driver);
        self
    }

    /// Register an extension runtime driver in parallel without ever overriding default or fast-lane drivers.
    pub fn register_extension(
        &mut self,
        name: impl Into<String>,
        driver: Arc<dyn SandboxDriver>,
    ) -> RtResult<()> {
        let kind = driver.runtime_kind();
        self.register_extension_with_kind(name, kind, driver)
    }

    /// Register an extension runtime driver with an explicit [`RuntimeKind`] (`Oci` or `Vm`).
    pub fn register_extension_with_kind(
        &mut self,
        name: impl Into<String>,
        kind: RuntimeKind,
        driver: Arc<dyn SandboxDriver>,
    ) -> RtResult<()> {
        let name = name.into();
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(RtError::Rejected("extension runtime name is empty".into()));
        }
        if RESERVED_RUNTIME_NAMES.contains(&trimmed) {
            return Err(RtError::Rejected(format!(
                "extension runtime cannot override reserved name: {trimmed}"
            )));
        }
        self.extensions.insert(trimmed.to_string(), (driver, kind));
        Ok(())
    }

    /// The Podman driver, when one was built (only with `--driver podman`).
    pub fn default_driver(&self) -> Option<Arc<dyn SandboxDriver>> {
        self.default.clone()
    }

    /// Returns `[default_driver, ...extension_drivers]` deduplicated by `Arc::ptr_eq`.
    pub fn all_drivers(&self) -> Vec<Arc<dyn SandboxDriver>> {
        let mut out: Vec<Arc<dyn SandboxDriver>> = Vec::new();
        let mut push_unique = |d: &Arc<dyn SandboxDriver>| {
            if !out.iter().any(|existing| Arc::ptr_eq(existing, d)) {
                out.push(d.clone());
            }
        };
        if let Some(d) = &self.default {
            push_unique(d);
        }
        for (d, _) in self.extensions.values() {
            push_unique(d);
        }
        out
    }

    pub fn extension_names(&self) -> Vec<&str> {
        self.extensions.keys().map(String::as_str).collect()
    }

    /// Extension runtime names matching the requested [`RuntimeKind`].
    pub fn extensions_of_kind(&self, kind: RuntimeKind) -> Vec<&str> {
        self.extensions
            .iter()
            .filter_map(|(name, (_, k))| (*k == kind).then_some(name.as_str()))
            .collect()
    }

    /// Returns the [`RuntimeKind`] (`Oci` or `Vm`) of a known runtime name.
    pub fn runtime_kind_of(&self, name: &str) -> Option<RuntimeKind> {
        let name = name.trim();
        match name {
            "podman" | "gvisor" | "ct-runsc" => self.default.as_ref().map(|d| d.runtime_kind()),
            "runsc-direct" => self.fast_lane.as_ref().map(|d| d.runtime_kind()),
            "crun" | "crun-direct" => self.crun_direct.as_ref().map(|d| d.runtime_kind()),
            other => self.extensions.get(other).map(|(_, kind)| *kind),
        }
    }

    /// Fail-closed: requesting `RunscDirect` or `CrunDirect` when unregistered returns `Err`,
    /// never silently falling back to `Podman`.
    pub fn for_kind(&self, kind: DriverKind) -> RtResult<Arc<dyn SandboxDriver>> {
        match kind {
            DriverKind::Podman => self
                .default
                .clone()
                .ok_or_else(|| RtError::Rejected("unsupported driver: podman".into())),
            DriverKind::RunscDirect => self
                .fast_lane
                .clone()
                .ok_or_else(|| RtError::Rejected("unsupported driver: runsc-direct".into())),
            DriverKind::CrunDirect => self
                .crun_direct
                .clone()
                .ok_or_else(|| RtError::Rejected("unsupported driver: crun".into())),
            DriverKind::External => Err(RtError::Rejected(
                "external drivers must be resolved by name".into(),
            )),
        }
    }

    /// Resolve a runtime by explicit name. Fail-closed: unknown/unavailable names return `Err`,
    /// never falling back to `runc`, `crun`, or the default runtime.
    pub fn for_name(&self, name: &str) -> RtResult<Arc<dyn SandboxDriver>> {
        let name = name.trim();
        if name.is_empty() {
            return Err(RtError::Rejected("runtime name is empty".into()));
        }
        match name {
            "podman" => self.for_kind(DriverKind::Podman),
            "gvisor" | "ct-runsc" => self
                .default
                .clone()
                .filter(|d| d.isolated_ready())
                .ok_or_else(|| RtError::Rejected("runtime unavailable: gvisor".into())),
            "runsc-direct" => self.for_kind(DriverKind::RunscDirect),
            "crun" | "crun-direct" => self.for_kind(DriverKind::CrunDirect),
            other => self
                .extensions
                .get(other)
                .map(|(d, _)| d.clone())
                .ok_or_else(|| RtError::Rejected(format!("unsupported runtime: {other}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubDriver {
        kind: DriverKind,
        name: &'static str,
        fast: bool,
    }

    #[async_trait::async_trait]
    impl Runtime for StubDriver {
        async fn create(&self, _spec: &SandboxSpec) -> RtResult<String> {
            Err(RtError::Other("stub".into()))
        }
        async fn start(&self, _id: &str) -> RtResult<()> {
            Err(RtError::Other("stub".into()))
        }
        async fn stop(&self, _id: &str, _timeout_secs: u64) -> RtResult<()> {
            Err(RtError::Other("stub".into()))
        }
        async fn restart(&self, _id: &str) -> RtResult<()> {
            Err(RtError::Other("stub".into()))
        }
        async fn remove(&self, _id: &str, _purge_work: bool) -> RtResult<()> {
            Err(RtError::Other("stub".into()))
        }
        async fn find(&self, _key: &str) -> RtResult<Option<String>> {
            Err(RtError::Other("stub".into()))
        }
        async fn list(&self) -> RtResult<Vec<SandboxState>> {
            Err(RtError::Other("stub".into()))
        }
        async fn inspect(&self, _id: &str) -> RtResult<SandboxInfo> {
            Err(RtError::Other("stub".into()))
        }
        async fn logs(&self, _id: &str, _tail: u32) -> RtResult<Vec<u8>> {
            Err(RtError::Other("stub".into()))
        }
        async fn stats(&self, _id: &str) -> RtResult<serde_json::Value> {
            Err(RtError::Other("stub".into()))
        }
        async fn disk_used(&self, _id: &str) -> RtResult<Option<u64>> {
            Err(RtError::Other("stub".into()))
        }
        async fn exec(&self, _id: &str, _req: ExecReq) -> RtResult<ExecOut> {
            Err(RtError::Other("stub".into()))
        }
        async fn archive_put(&self, _id: &str, _dir: &str, _tar: Vec<u8>) -> RtResult<()> {
            Err(RtError::Other("stub".into()))
        }
        async fn capacity(&self) -> RtResult<NodeCapacity> {
            Err(RtError::Other("stub".into()))
        }
    }

    #[async_trait::async_trait]
    impl SandboxDriver for StubDriver {
        fn kind(&self) -> DriverKind {
            self.kind
        }
        fn name(&self) -> &'static str {
            self.name
        }
        fn supports_fast_lane(&self) -> bool {
            self.fast
        }
    }

    #[test]
    fn driver_kind_parse_and_display() {
        assert_eq!(DriverKind::default(), DriverKind::CrunDirect);
        assert_eq!(DriverKind::Podman.to_string(), "podman");
        assert_eq!(DriverKind::RunscDirect.to_string(), "runsc-direct");
        assert_eq!(DriverKind::CrunDirect.to_string(), "crun");
        assert_eq!(DriverKind::External.to_string(), "external");
        assert_eq!("podman".parse::<DriverKind>(), Ok(DriverKind::Podman));
        assert_eq!(
            "runsc-direct".parse::<DriverKind>(),
            Ok(DriverKind::RunscDirect)
        );
        assert_eq!("crun".parse::<DriverKind>(), Ok(DriverKind::CrunDirect));
        assert_eq!(
            "crun-direct".parse::<DriverKind>(),
            Ok(DriverKind::CrunDirect)
        );
        assert_eq!("external".parse::<DriverKind>(), Ok(DriverKind::External));
        assert!("docker".parse::<DriverKind>().is_err());
        assert!("".parse::<DriverKind>().is_err());
    }

    #[test]
    fn registry_crun_direct_fail_closed_and_registered() {
        let podman: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "podman",
            fast: false,
        });
        let reg = DriverRegistry::new(podman.clone());
        assert!(matches!(
            reg.for_kind(DriverKind::CrunDirect).err().unwrap(),
            RtError::Rejected(ref m) if m.contains("crun")
        ));
        assert!(reg.for_name("crun").is_err());
        assert!(reg.for_name("crun-direct").is_err());
        assert_eq!(reg.runtime_kind_of("crun"), None);

        let crun: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::CrunDirect,
            name: "crun",
            fast: true,
        });
        let reg = DriverRegistry::new(podman).with_crun_direct(crun);
        assert_eq!(
            reg.for_kind(DriverKind::CrunDirect).unwrap().name(),
            "crun"
        );
        assert_eq!(reg.for_name("crun").unwrap().name(), "crun");
        assert_eq!(reg.for_name("crun-direct").unwrap().name(), "crun");
        assert_eq!(reg.runtime_kind_of("crun"), Some(RuntimeKind::Oci));
        assert_eq!(reg.runtime_kind_of("crun-direct"), Some(RuntimeKind::Oci));
    }

    #[test]
    fn registry_fail_closed_without_fast_lane() {
        let podman: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "podman",
            fast: false,
        });
        let reg = DriverRegistry::new(podman);

        let d = reg
            .for_kind(DriverKind::Podman)
            .expect("default podman driver");
        assert_eq!(d.kind(), DriverKind::Podman);
        assert_eq!(d.name(), "podman");
        assert!(!d.supports_fast_lane());
        assert_eq!(reg.default_driver().unwrap().kind(), DriverKind::Podman);

        let err = reg
            .for_kind(DriverKind::RunscDirect)
            .err()
            .expect("runsc-direct must fail closed");
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("unsupported")));
    }

    #[test]
    fn registry_without_podman_fails_closed_for_podman_names() {
        let stub = || -> Arc<dyn SandboxDriver> {
            Arc::new(StubDriver {
                kind: DriverKind::CrunDirect,
                name: "crun",
                fast: false,
            })
        };
        let reg = DriverRegistry::empty().with_crun_direct(stub());
        assert!(reg.for_kind(DriverKind::CrunDirect).is_ok());
        let err = reg.for_kind(DriverKind::Podman).err().expect("no podman");
        assert!(err.to_string().contains("unsupported driver: podman"), "{err}");
        for name in ["podman", "gvisor", "ct-runsc"] {
            assert!(reg.for_name(name).is_err(), "{name}");
            assert_eq!(reg.runtime_kind_of(name), None, "{name}");
        }
        assert!(reg.default_driver().is_none());
        assert!(DriverRegistry::new(stub()).for_kind(DriverKind::Podman).is_ok());
    }

    #[test]
    fn registry_returns_fast_lane_when_registered() {
        let podman: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "podman",
            fast: false,
        });
        let fast: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::RunscDirect,
            name: "runsc-direct",
            fast: true,
        });
        let reg = DriverRegistry::new(podman).with_fast_lane(fast);

        let d = reg
            .for_kind(DriverKind::RunscDirect)
            .expect("registered fast-lane driver");
        assert_eq!(d.kind(), DriverKind::RunscDirect);
        assert_eq!(d.name(), "runsc-direct");
        assert!(d.supports_fast_lane());
    }

    #[test]
    fn registry_extension_does_not_override_default_and_unknown_fails_closed() {
        let podman: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "podman",
            fast: false,
        });
        let kvm: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "kvm",
            fast: false,
        });
        let mut reg = DriverRegistry::new(podman);
        reg.register_extension("kvm", kvm.clone())
            .expect("register kvm extension");

        assert_eq!(reg.extension_names(), vec!["kvm"]);
        assert_eq!(reg.default_driver().unwrap().name(), "podman");
        assert_eq!(reg.for_name("gvisor").unwrap().name(), "podman");
        assert_eq!(reg.for_name(" gvisor ").unwrap().name(), "podman");
        assert_eq!(reg.for_name("ct-runsc").unwrap().name(), "podman");
        assert_eq!(reg.for_name("kvm").unwrap().name(), "kvm");
        assert_eq!(reg.for_name(" kvm ").unwrap().name(), "kvm");

        // Extension must not overwrite reserved default/fast-lane/unsafe names
        for reserved in RESERVED_RUNTIME_NAMES {
            let err = reg
                .register_extension(*reserved, kvm.clone())
                .expect_err("reserved name must be rejected");
            assert!(matches!(err, RtError::Rejected(ref m) if m.contains("reserved")));
        }

        // Empty/whitespace name must fail closed
        assert!(matches!(
            reg.for_name("   ").err().unwrap(),
            RtError::Rejected(ref m) if m.contains("empty")
        ));

        // Unknown runtime must fail closed (never fall back to runc/podman/gvisor)
        let err = reg
            .for_name("missing-runtime")
            .err()
            .expect("unknown runtime must fail closed");
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("unsupported runtime")));
    }

    #[test]
    fn registry_gvisor_fails_closed_when_not_isolated_ready() {
        struct UnisolatedDriver;
        #[async_trait::async_trait]
        impl Runtime for UnisolatedDriver {
            fn isolated_ready(&self) -> bool {
                false
            }
            async fn create(&self, _spec: &SandboxSpec) -> RtResult<String> {
                Err(RtError::Other("stub".into()))
            }
            async fn start(&self, _id: &str) -> RtResult<()> {
                Err(RtError::Other("stub".into()))
            }
            async fn stop(&self, _id: &str, _timeout_secs: u64) -> RtResult<()> {
                Err(RtError::Other("stub".into()))
            }
            async fn restart(&self, _id: &str) -> RtResult<()> {
                Err(RtError::Other("stub".into()))
            }
            async fn remove(&self, _id: &str, _purge_work: bool) -> RtResult<()> {
                Err(RtError::Other("stub".into()))
            }
            async fn find(&self, _key: &str) -> RtResult<Option<String>> {
                Err(RtError::Other("stub".into()))
            }
            async fn list(&self) -> RtResult<Vec<SandboxState>> {
                Err(RtError::Other("stub".into()))
            }
            async fn inspect(&self, _id: &str) -> RtResult<SandboxInfo> {
                Err(RtError::Other("stub".into()))
            }
            async fn logs(&self, _id: &str, _tail: u32) -> RtResult<Vec<u8>> {
                Err(RtError::Other("stub".into()))
            }
            async fn stats(&self, _id: &str) -> RtResult<serde_json::Value> {
                Err(RtError::Other("stub".into()))
            }
            async fn disk_used(&self, _id: &str) -> RtResult<Option<u64>> {
                Err(RtError::Other("stub".into()))
            }
            async fn exec(&self, _id: &str, _req: ExecReq) -> RtResult<ExecOut> {
                Err(RtError::Other("stub".into()))
            }
            async fn archive_put(&self, _id: &str, _dir: &str, _tar: Vec<u8>) -> RtResult<()> {
                Err(RtError::Other("stub".into()))
            }
            async fn capacity(&self) -> RtResult<NodeCapacity> {
                Err(RtError::Other("stub".into()))
            }
        }
        #[async_trait::async_trait]
        impl SandboxDriver for UnisolatedDriver {
            fn kind(&self) -> DriverKind {
                DriverKind::Podman
            }
            fn name(&self) -> &'static str {
                "podman"
            }
        }
        let reg = DriverRegistry::new(Arc::new(UnisolatedDriver));
        let err = reg
            .for_name("gvisor")
            .err()
            .expect("gvisor must fail closed when isolated_ready is false");
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("gvisor")));
        let err = reg
            .for_name("ct-runsc")
            .err()
            .expect("ct-runsc must fail closed when isolated_ready is false");
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("gvisor")));
    }

    #[test]
    fn runtime_kind_parse_display_and_registry_tracking() {
        assert_eq!(RuntimeKind::default(), RuntimeKind::Oci);
        assert_eq!(RuntimeKind::Oci.to_string(), "oci");
        assert_eq!(RuntimeKind::Vm.to_string(), "vm");
        assert_eq!("oci".parse::<RuntimeKind>(), Ok(RuntimeKind::Oci));
        assert_eq!("vm".parse::<RuntimeKind>(), Ok(RuntimeKind::Vm));
        assert!("wasm".parse::<RuntimeKind>().is_err());

        let podman: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "podman",
            fast: false,
        });
        let kata: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "kata",
            fast: false,
        });
        let fc: Arc<dyn SandboxDriver> = Arc::new(StubDriver {
            kind: DriverKind::Podman,
            name: "firecracker",
            fast: false,
        });
        let mut reg = DriverRegistry::new(podman);
        reg.register_extension_with_kind("kata", RuntimeKind::Oci, kata)
            .unwrap();
        reg.register_extension_with_kind("firecracker", RuntimeKind::Vm, fc)
            .unwrap();

        assert_eq!(reg.runtime_kind_of("gvisor"), Some(RuntimeKind::Oci));
        assert_eq!(reg.runtime_kind_of("kata"), Some(RuntimeKind::Oci));
        assert_eq!(reg.runtime_kind_of("firecracker"), Some(RuntimeKind::Vm));
        assert_eq!(reg.runtime_kind_of("missing"), None);
        assert_eq!(reg.extensions_of_kind(RuntimeKind::Oci), vec!["kata"]);
        assert_eq!(reg.extensions_of_kind(RuntimeKind::Vm), vec!["firecracker"]);
    }

    #[test]
    fn driver_capabilities_match_each_kind_and_trait_default() {
        let podman = DriverKind::Podman.capabilities();
        assert_eq!(podman.net_boot, NetBootMode::PodmanEgress);
        assert!(podman.uses_nft_ports);
        assert!(podman.uses_podman_gvisor_probe);
        assert!(!podman.owns_crun_monitor);
        assert!(!podman.lists_via_active_rt);
        assert!(!podman.supports_connect_port);

        let runsc = DriverKind::RunscDirect.capabilities();
        assert_eq!(runsc.net_boot, NetBootMode::None);
        assert!(!runsc.uses_nft_ports);
        assert!(!runsc.uses_podman_gvisor_probe);
        assert!(!runsc.owns_crun_monitor);
        assert!(runsc.lists_via_active_rt);
        assert!(!runsc.supports_connect_port);

        let crun = DriverKind::CrunDirect.capabilities();
        assert_eq!(crun.net_boot, NetBootMode::LoopbackProxy);
        assert!(!crun.uses_nft_ports);
        assert!(!crun.uses_podman_gvisor_probe);
        assert!(crun.owns_crun_monitor);
        assert!(crun.lists_via_active_rt);
        assert!(!crun.supports_connect_port);

        let ext = DriverKind::External.capabilities();
        assert_eq!(ext.net_boot, NetBootMode::PodmanEgress);
        assert!(!ext.uses_nft_ports);
        assert!(ext.uses_podman_gvisor_probe);
        assert!(!ext.owns_crun_monitor);
        assert!(!ext.lists_via_active_rt);
        assert!(!ext.supports_connect_port);

        let stub = StubDriver {
            kind: DriverKind::CrunDirect,
            name: "crun",
            fast: true,
        };
        assert_eq!(stub.capabilities(), crun);
    }

    #[tokio::test]
    async fn connect_port_default_returns_rejected() {
        let stub = StubDriver {
            kind: DriverKind::CrunDirect,
            name: "crun",
            fast: true,
        };
        let err = stub.connect_port("sb-1", 8080).await.err().unwrap();
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("connect_port")));
    }
}
