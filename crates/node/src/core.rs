//! NodeCore: one shared runtime + node resources; frontends (cli, mcp, admin) only borrow it.
//! Heavy resources start lazily, once, concurrency-safe (`tokio::sync::OnceCell`): `net()` (egress + proxy + resync + pkgcache),
//! `gvisor()` (probe + retry), `monitor()` (disk task), `xfer()` (staging sweeper). `ensure_for(op)` is the trigger point for
//! dispatch.
//! shortcut: the xfer staging dir is still created at construction; only the sweeper is lazy.
use crate::agent::*;
use crate::events::from_node_event;
use crate::events::{clean_text, EventKind, EventSink, NoopSink, UsageEvent};
use crate::egress::proxy::{self, ProxyCfg};
use crate::guards::NodeGuards;
#[cfg(feature = "runtime-podman")]
use crate::local::LocalPodman;
use crate::monitor::{self, LimitStore, WorkMeter};
use crate::pkgcache::metrics::Metrics;
use crate::wire::{self, Applier, CmdApplier, Egress};
use anyhow::Result;
use ctcommon::proto::{NodeEvent, RpcOp};
use ctcommon::Runtime;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::OnceCell;

/// Result of `net()`.
pub(crate) struct NetState {
    pub(crate) pk: Option<Arc<PkgCacheHandle>>,
}
#[async_trait::async_trait]
pub(crate) trait Boot: Send + Sync {
    async fn net(&self) -> Result<NetState>;
    async fn gvisor(&self);
    fn monitor(&self);
    fn xfer(&self);
    /// Any managed sandbox running now (they need the proxy/nft up at once).
    async fn has_running(&self) -> Result<bool>;
    /// Controlled stop: take back the accept of the ports this daemon is about to release.
    async fn close_ports(&self) {}
}

pub(crate) type EventCell = Arc<std::sync::OnceLock<Arc<dyn EventSink>>>;

fn sink_of(cell: &EventCell) -> Arc<dyn EventSink> {
    cell.get().cloned().unwrap_or_else(|| Arc::new(NoopSink))
}

/// One `ext_rejected` per extension the registry refused (name + static code only).
pub(crate) fn report_rejected(sink: &dyn EventSink, rejected: &[(String, &'static str)]) {
    for (ext, code) in rejected {
        sink.emit(
            UsageEvent::new(EventKind::ExtRejected)
                .data(serde_json::json!({"ext": clean_text(ext, 64), "code": code})),
        );
    }
}

#[cfg(not(feature = "runtime-podman"))]
const PODMAN_NOT_BUILT: &str = "driver podman not built (enable feature runtime-podman)";

pub(crate) struct NodeCore {
    pub(crate) cfg: AgentCfg,
    #[cfg(all(test, feature = "runtime-podman"))]
    pub(crate) lp: Arc<LocalPodman>,
    /// Safety state: one source, cloned into every driver handle.
    #[cfg(test)]
    pub(crate) guards: NodeGuards,
    pub(crate) active_driver: Arc<dyn crate::driver::SandboxDriver>,
    pub(crate) drivers: Arc<crate::driver::DriverRegistry>,
    pub(crate) limits: Arc<LimitStore>,
    /// Usage event sink: empty (discard) until the daemon opens it (`front::open_events`).
    pub(crate) events: EventCell,
    pub(crate) ext_features: Vec<String>,
    pub(crate) ext_mgr: Arc<crate::ext_mgr::ExtensionManager>,
    pub(crate) telemetry: Arc<crate::telemetry::TelemetryHub>,
    pub(crate) publish: Arc<crate::publish::PublishRegistry>,
    publish_reaper: Option<tokio::task::AbortHandle>,
    #[cfg(test)]
    pub(crate) runtimes: crate::runtime_ext::RuntimeRegistry,
    boot: Arc<dyn Boot>,
    net: OnceCell<NetState>,
    gv: OnceCell<()>,
    mon: OnceCell<()>,
    xfer: OnceCell<()>,
    sa: std::sync::Mutex<Option<Arc<crate::standalone::Standalone>>>,
}

impl NodeCore {
    /// Local-sandbox limits shared by cli and mcp: loaded from `<state>/standalone.toml` on first use (a corrupt file is
    /// an error each time until fixed: fail closed) and then kept, with its reservation counter.
    pub(crate) fn standalone(&self) -> Result<Arc<crate::standalone::Standalone>, String> {
        let mut g = self.sa.lock().unwrap();
        if let Some(s) = g.as_ref() {
            return Ok(s.clone());
        }
        let s = crate::standalone::Standalone::new(crate::standalone::StandaloneCfg::load(
            &self.cfg.state_dir,
        )?);
        *g = Some(s.clone());
        Ok(s)
    }

    /// Non-blocking accessor for the package cache handle, if initialized.
    pub(crate) fn pkgcache_handle(&self) -> Option<Arc<PkgCacheHandle>> {
        self.net.get().and_then(|n| n.pk.clone())
    }

    /// Builds a `DriverRegistry`, attaching verified extension runtimes in parallel
    /// without overriding the default `gvisor`/Podman driver (built only when `cfg.driver == Podman`).
    /// Fail-closed: if `cfg.driver == RunscDirect`, verifies rootfs dir and `runsc` binary exist;
    /// never silently falls back to Podman.
    fn build_driver_registry(
        cfg: &AgentCfg,
        #[cfg(feature = "runtime-podman")] lp: &Arc<LocalPodman>,
        runtimes: &crate::runtime_ext::RuntimeRegistry,
        egress_table: Arc<crate::wire::SandboxTable>,
        pkgcache_ready: Arc<AtomicBool>,
        detect_crun: fn() -> Option<std::path::PathBuf>,
        // `CTNODE_ROOTFS_DIR`; None = `<state_dir>/rootfs`.
        rootfs_env: Option<std::path::PathBuf>,
        guards: &NodeGuards,
    ) -> Result<crate::driver::DriverRegistry, ctcommon::RtError> {
        #[cfg(not(feature = "runtime-podman"))]
        if cfg.driver == crate::driver::DriverKind::Podman {
            return Err(ctcommon::RtError::Rejected(PODMAN_NOT_BUILT.into()));
        }
        let mut reg = crate::driver::DriverRegistry::empty();
        #[cfg(feature = "runtime-podman")]
        if cfg.driver == crate::driver::DriverKind::Podman {
            reg = reg.with_default(Arc::new(crate::driver::PodmanDriver::new(lp.clone())));
        }
        if cfg.driver == crate::driver::DriverKind::RunscDirect {
            let rootfs_dir = rootfs_env
                .clone()
                .unwrap_or_else(|| cfg.state_dir.join("rootfs"));
            if !rootfs_dir.is_dir() {
                return Err(ctcommon::RtError::Rejected(format!(
                    "runsc-direct requires rootfs directory (missing: {}; set CTNODE_ROOTFS_DIR or create it)",
                    rootfs_dir.display()
                )));
            }
            let runsc_bin = resolve_runsc_bin(&cfg.state_dir, std::env::var_os("CTNODE_RUNSC_BIN"));
            let bin_found = if runsc_bin.components().count() > 1 {
                runsc_bin.is_file()
            } else {
                std::env::var_os("PATH")
                    .map(|p| std::env::split_paths(&p).any(|d| d.join(&runsc_bin).is_file()))
                    .unwrap_or(false)
            };
            if !bin_found {
                return Err(ctcommon::RtError::Rejected(format!(
                    "runsc-direct requires runsc binary (not found: {}; install gVisor or set CTNODE_RUNSC_BIN)",
                    runsc_bin.display()
                )));
            }
            let mut rcfg =
                crate::runsc_direct::RunscDirectCfg::new(cfg.state_dir.join("runsc"), rootfs_dir);
            rcfg.runsc_bin = runsc_bin;
            if std::env::var("CTNODE_RUNSC_IGNORE_CGROUPS")
                .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
                .unwrap_or(false)
            {
                tracing::warn!("CTNODE_RUNSC_IGNORE_CGROUPS enabled: runsc-direct will pass --ignore-cgroups (cgroup resource limits disabled)");
                rcfg.ignore_cgroups = true;
            }
            reg = reg.with_fast_lane(Arc::new(
                crate::runsc_direct::RunscDirectDriver::new(rcfg),
            ));
        }
        let crun_rootfs_dir = rootfs_env
            .clone()
            .unwrap_or_else(|| cfg.state_dir.join("rootfs"));
        if cfg.driver == crate::driver::DriverKind::CrunDirect {
            let Some(crun_bin) = detect_crun() else {
                return Err(ctcommon::RtError::Rejected(
                    "crun-direct requires crun binary (not found; install crun or set CTNODE_CRUN_BIN)".into(),
                ));
            };
            let mut ccfg = crate::crun_direct::CrunDirectCfg::new(
                cfg.state_dir.join("crun"),
                crun_rootfs_dir,
            );
            ccfg.crun_bin = crun_bin;
            ccfg.monitor_interval = cfg.monitor.interval;
            ccfg.layout = Some(crate::layout::HomeLayout::from_env());
            ccfg.egress_table = Some(egress_table.clone());
            ccfg.proxy_port = cfg.recipe.proxy_port;
            ccfg.port_policy = cfg.recipe.port_policy();
            ccfg.pkgcache_ready = pkgcache_ready.clone();
            ccfg.secrets_dir = Some(crate::secrets::store_dir_for(&cfg.recipe));
            if cfg.recipe.pkg_cache.enabled {
                ccfg.pkgcache_port = Some(cfg.recipe.pkg_cache.port);
                ccfg.pkgcache_routes = cfg.recipe.pkg_cache.routes.clone();
                ccfg.pkgcache_cfg_dir = Some(crate::spec::pkgcache_cfg_dir(&cfg.recipe));
            }
            reg = reg.with_crun_direct(Arc::new(
                crate::crun_direct::CrunDirectDriver::new(ccfg)
                    .with_guards(guards.clone())
                    ,
            ));
        } else if cfg.recipe.allow_unsafe_crun {
            if let Some(crun_bin) = detect_crun() {
                let mut ccfg = crate::crun_direct::CrunDirectCfg::new(
                    cfg.state_dir.join("crun"),
                    crun_rootfs_dir,
                );
                ccfg.crun_bin = crun_bin;
                ccfg.monitor_interval = cfg.monitor.interval;
                ccfg.layout = Some(crate::layout::HomeLayout::from_env());
                ccfg.egress_table = Some(egress_table.clone());
                ccfg.proxy_port = cfg.recipe.proxy_port;
                ccfg.port_policy = cfg.recipe.port_policy();
                ccfg.pkgcache_ready = pkgcache_ready.clone();
                ccfg.secrets_dir = Some(crate::secrets::store_dir_for(&cfg.recipe));
                if cfg.recipe.pkg_cache.enabled {
                    ccfg.pkgcache_port = Some(cfg.recipe.pkg_cache.port);
                    ccfg.pkgcache_routes = cfg.recipe.pkg_cache.routes.clone();
                    ccfg.pkgcache_cfg_dir = Some(crate::spec::pkgcache_cfg_dir(&cfg.recipe));
                }
                reg = reg.with_crun_direct(Arc::new(
                crate::crun_direct::CrunDirectDriver::new(ccfg)
                    .with_guards(guards.clone())
                    ,
            ));
            }
        }
        // Register verified extension runtimes alongside the built-in drivers (never overriding them).
        for rt in runtimes.runtimes() {
            if crate::driver::RESERVED_RUNTIME_NAMES.contains(&rt.name.as_str()) {
                tracing::warn!(
                    "extension runtime {} skipped: collides with reserved runtime name",
                    rt.name
                );
                continue;
            }
            if rt.kind == ctcommon::isolation::RuntimeKind::Driver {
                // Spawned asynchronously via `SocketDriver::spawn` in `register_socket_drivers`.
                continue;
            }
            // Non-podman node: a runtime below the create policy could never create, so it is not registered.
            if cfg.driver != crate::driver::DriverKind::Podman {
                if let Some(why) = ext_policy_refusal(&cfg.recipe, rt) {
                    tracing::warn!("extension runtime {} not registered: {why}", rt.name);
                    continue;
                }
            }
            // Non-podman node: a gVisor OCI runtime runs directly. Anything else needs the PodmanDriver below.
            // shortcut: the default build probes with PodmanCanary but this path runs the binary as runsc.
            let direct = ext_direct_driver(cfg, rt, rootfs_env.as_deref());
            if cfg.driver != crate::driver::DriverKind::Podman {
                if let Ok(d) = &direct {
                    if let Err(e) = reg.register_extension_with_kind(
                        rt.name.clone(),
                        crate::driver::RuntimeKind::Oci,
                        d.clone(),
                    ) {
                        tracing::warn!("extension runtime {} not registered: {e}", rt.name);
                    }
                    continue;
                }
            }
            #[cfg(not(feature = "runtime-podman"))]
            if let Err(e) = direct {
                tracing::warn!("extension runtime {} not registered: {e}", rt.name);
            }
            #[cfg(feature = "runtime-podman")]
            {
                let mut ext_recipe = cfg.recipe.clone();
                ext_recipe.ext_runtimes = vec![rt.clone()];
                ext_recipe.runtime_prefs = vec![rt.name.clone()];
                ext_recipe.allow_unsafe_crun = false;
                // Inherit all guards (egress gate, quota state, work meter, staging, busy, gv, direct_egress).
                let ext_lp = Arc::new(lp.with_recipe(ext_recipe));
                let ext_driver: Arc<dyn crate::driver::SandboxDriver> =
                    Arc::new(crate::driver::PodmanDriver::new(ext_lp));
                let ext_kind = if crate::kvm::is_vm_runtime_name(&rt.name) {
                    crate::driver::RuntimeKind::Vm
                } else {
                    crate::driver::RuntimeKind::Oci
                };
                if let Err(e) = reg.register_extension_with_kind(rt.name.clone(), ext_kind, ext_driver)
                {
                    tracing::warn!("extension runtime {} not registered: {e}", rt.name);
                }
            }
        }
        Ok(reg)
    }

    /// Spawn and register verified `RuntimeKind::Driver` extensions via `SocketDriver::spawn`.
    /// No-op when no `RuntimeKind::Driver` runtimes are installed; individual spawn failures are
    /// logged and skipped (fail-closed for that driver without blocking node startup).
    pub(crate) async fn register_socket_drivers(
        cfg: &AgentCfg,
        runtimes: &crate::runtime_ext::RuntimeRegistry,
        reg: &mut crate::driver::DriverRegistry,
    ) {
        for rt in runtimes.runtimes() {
            if rt.kind != ctcommon::isolation::RuntimeKind::Driver {
                continue;
            }
            if crate::driver::RESERVED_RUNTIME_NAMES.contains(&rt.name.as_str()) {
                tracing::warn!(
                    "extension driver {} skipped: collides with reserved runtime name",
                    rt.name
                );
                continue;
            }
            if let Some(why) = ext_policy_refusal(&cfg.recipe, rt) {
                tracing::warn!("extension driver {} not registered: {why}", rt.name);
                continue;
            }
            let sock_path = cfg
                .state_dir
                .join("ext-sock")
                .join(format!("rt-{}.sock", rt.name));
            let driver_state_dir = cfg.state_dir.join("ext-driver").join(&rt.name);
            match crate::socket_driver::SocketDriver::spawn(
                &rt.path,
                sock_path,
                &driver_state_dir,
                Some(&rt.name),
                std::time::Duration::from_secs(10),
            )
            .await
            {
                Ok(driver) => {
                    if let Err(e) = reg.register_extension(rt.name.clone(), Arc::new(driver)) {
                        tracing::warn!("extension driver {} not registered: {e}", rt.name);
                    }
                }
                Err(e) => {
                    tracing::warn!("extension driver {} failed to spawn: {e}", rt.name);
                }
            }
        }
    }

    /// Builds a `DriverRegistry`.
    /// Fail-closed: if `cfg.driver == RunscDirect`, verifies rootfs dir and `runsc` binary exist;
    /// never silently falls back to Podman.
    #[cfg(all(test, feature = "runtime-podman"))]
    pub(crate) fn driver_registry(
        &self,
    ) -> Result<crate::driver::DriverRegistry, ctcommon::RtError> {
        Self::build_driver_registry(
            &self.cfg,
            &self.lp,
            &self.runtimes,
            Arc::new(crate::wire::SandboxTable::default()),
            Arc::new(AtomicBool::new(false)),
            crate::crun_direct::detect_crun_bin,
            std::env::var_os("CTNODE_ROOTFS_DIR").map(std::path::PathBuf::from),
            &self.guards,
        )
    }

    /// Resolve a runtime choice against `RuntimeRegistry`.
    /// - `None`, `Some("gvisor")`, or `Some("ct-runsc")` selects default `gvisor` (fail-closed if not ready).
    /// - Any other explicit name must exist in `self.runtimes` (verified, no args, meets `min_isolation`);
    ///   otherwise returns `Err(RtError::Rejected(..))` without falling back to `runc` or any other runtime.
    #[cfg(all(test, feature = "runtime-podman"))]
    pub(crate) fn select_registered_runtime(
        &self,
        requested: Option<&str>,
    ) -> Result<crate::spec::SelectedRuntime, ctcommon::RtError> {
        use ctcommon::isolation::IsolationLevel as L;
        let recipe = self.lp.effective_recipe();
        match requested {
            None | Some("gvisor") | Some(crate::gvisor::RUNTIME_NAME) => {
                if !recipe.gvisor_ready || L::Gvisor < recipe.min_isolation {
                    return Err(ctcommon::RtError::Rejected(
                        "runtime unavailable: gvisor".into(),
                    ));
                }
                Ok(crate::spec::SelectedRuntime {
                    name: crate::gvisor::RUNTIME_NAME.into(),
                    oci: Some(crate::gvisor::RUNTIME_NAME.into()),
                    level: L::Gvisor,
                })
            }
            Some(name) => {
                let Some(ext) = self.runtimes.runtimes().iter().find(|r| r.name == name) else {
                    if let Some((_, code)) =
                        self.runtimes.rejected().iter().find(|(n, _)| n == name)
                    {
                        return Err(ctcommon::RtError::Rejected(format!(
                            "runtime unavailable: {name} (rejected: {code})"
                        )));
                    }
                    return Err(ctcommon::RtError::Rejected(format!(
                        "runtime unavailable: {name} (not registered)"
                    )));
                };
                if !ext.args.is_empty() {
                    return Err(ctcommon::RtError::Rejected(format!(
                        "runtime unavailable: {name} (args not supported)"
                    )));
                }
                if ext.verified < recipe.min_isolation {
                    return Err(ctcommon::RtError::Rejected(format!(
                        "runtime unavailable: {name} (isolation_below_floor)"
                    )));
                }
                Ok(crate::spec::SelectedRuntime {
                    name: ext.name.clone(),
                    oci: Some(ext.path.to_string_lossy().into_owned()),
                    level: ext.verified,
                })
            }
        }
    }

    #[cfg(feature = "runtime-podman")]
    /// Resolve a runtime driver for an optional explicit runtime name.
    /// Defaults to `active_runtime()` (`gvisor`/Podman or `runsc-direct`);
    /// explicit unknown/rejected names or unavailable KVM runtimes fail closed with a clear error.
    #[cfg(test)]
    pub(crate) fn runtime_for(
        &self,
        requested: Option<&str>,
    ) -> Result<Arc<dyn ctcommon::runtime::Runtime + Send + Sync>, ctcommon::RtError> {
        self.runtime_for_with_kvm_device(
            requested,
            std::path::Path::new(crate::kvm::DEFAULT_KVM_DEVICE),
        )
    }

    #[cfg(feature = "runtime-podman")]
    #[cfg(test)]
    pub(crate) fn runtime_for_with_kvm_device(
        &self,
        requested: Option<&str>,
        kvm_device: &std::path::Path,
    ) -> Result<Arc<dyn ctcommon::runtime::Runtime + Send + Sync>, ctcommon::RtError> {
        let Some(name) = requested else {
            return Ok(self.active_runtime());
        };
        let trimmed = name.trim();
        if matches!(trimmed, "gvisor" | crate::gvisor::RUNTIME_NAME) {
            self.select_registered_runtime(Some(trimmed))?;
        }
        if crate::kvm::is_kvm_runtime_name(trimmed) {
            crate::kvm::ensure_kvm_ready(kvm_device, trimmed)?;
        }
        let reg = self.driver_registry()?;
        reg.for_name(trimmed)
            .map(|d| d as Arc<dyn ctcommon::runtime::Runtime + Send + Sync>)
            .map_err(|orig| {
                if let Some((_, code)) = self.runtimes.rejected().iter().find(|(n, _)| n == trimmed)
                {
                    ctcommon::RtError::Rejected(format!(
                        "runtime unavailable: {trimmed} (rejected: {code})"
                    ))
                } else {
                    orig
                }
            })
    }

    #[cfg(test)]
    pub(crate) fn active_driver(&self) -> Arc<dyn crate::driver::SandboxDriver> {
        self.active_driver.clone()
    }

    /// Active runtime selected at `NodeCore::start` according to `cfg.driver`,
    /// wrapped with multi-driver routing when extension drivers are registered.
    pub fn active_runtime(&self) -> Arc<dyn ctcommon::runtime::Runtime + Send + Sync> {
        if self.drivers.extension_names().is_empty() {
            self.active_driver.clone()
        } else {
            Arc::new(MultiDriverRuntime {
                active: self.active_driver.clone(),
                drivers: self.drivers.clone(),
            })
        }
    }

    #[cfg(test)]
    pub(crate) async fn dispatch(
        &self,
        op: RpcOp,
    ) -> ctcommon::RtResult<ctcommon::proto::RpcOk> {
        crate::agent::dispatch_with_policy(
            self.active_runtime().as_ref(),
            op,
            &self.cfg.recipe.port_policy(),
        )
        .await
    }

    /// No I/O, no task: nothing heavy runs until a cell is asked for.
    #[cfg(test)]
    pub(crate) fn assemble_with_driver(
        cfg: AgentCfg,
        #[cfg(feature = "runtime-podman")] lp: Arc<LocalPodman>,
        limits: Arc<LimitStore>,
        boot: Arc<dyn Boot>,
        active_driver: Arc<dyn crate::driver::SandboxDriver>,
    ) -> Arc<NodeCore> {
        let drivers = Arc::new(crate::driver::DriverRegistry::new(active_driver.clone()));
        Self::assemble_with_drivers(
            cfg,
            #[cfg(feature = "runtime-podman")]
            lp,
            limits,
            boot,
            active_driver,
            drivers,
        )
    }

    #[cfg(test)]
    pub(crate) fn assemble_with_drivers(
        cfg: AgentCfg,
        #[cfg(feature = "runtime-podman")] lp: Arc<LocalPodman>,
        limits: Arc<LimitStore>,
        boot: Arc<dyn Boot>,
        active_driver: Arc<dyn crate::driver::SandboxDriver>,
        drivers: Arc<crate::driver::DriverRegistry>,
    ) -> Arc<NodeCore> {
        #[cfg(feature = "runtime-podman")]
        let guards = lp.guards().clone();
        #[cfg(not(feature = "runtime-podman"))]
        let guards = NodeGuards::new(Arc::new(WorkMeter::new(
            cfg.recipe.volumes_dir.clone(),
            cfg.monitor.interval,
        )));
        let ext_mgr = Arc::new(crate::ext_mgr::ExtensionManager::new(
            cfg.state_dir.clone(),
            Default::default(),
        ));
        let publish = Arc::new(crate::publish::PublishRegistry::new(
            cfg.recipe.port_policy(),
        ));
        Arc::new(NodeCore {
            cfg,
            guards,
            #[cfg(all(test, feature = "runtime-podman"))]
            lp,
            active_driver,
            drivers,
            limits,
            events: Default::default(),
            ext_features: vec![],
            ext_mgr,
            telemetry: Arc::new(crate::telemetry::TelemetryHub::new()),
            publish,
            publish_reaper: None,
            #[cfg(test)]
            runtimes: Default::default(),
            boot,
            net: OnceCell::new(),
            gv: OnceCell::new(),
            mon: OnceCell::new(),
            xfer: OnceCell::new(),
            sa: Default::default(),
        })
    }

    /// No I/O, no task: nothing heavy runs until a cell is asked for.
    #[cfg(test)]
    pub(crate) fn assemble(
        cfg: AgentCfg,
        #[cfg(feature = "runtime-podman")] lp: Arc<LocalPodman>,
        limits: Arc<LimitStore>,
        boot: Arc<dyn Boot>,
    ) -> Arc<NodeCore> {
        #[cfg(feature = "runtime-podman")]
        let active_driver: Arc<dyn crate::driver::SandboxDriver> = Arc::new(
            crate::driver::PodmanDriver::new(lp.clone()),
        );
        #[cfg(not(feature = "runtime-podman"))]
        let active_driver: Arc<dyn crate::driver::SandboxDriver> = Arc::new(
            crate::crun_direct::CrunDirectDriver::new(crate::crun_direct::CrunDirectCfg::new(
                cfg.state_dir.join("crun"),
                cfg.state_dir.join("rootfs"),
            )),
        );
        Self::assemble_with_driver(
            cfg,
            #[cfg(feature = "runtime-podman")]
            lp,
            limits,
            boot,
            active_driver,
        )
    }

    pub async fn start(cfg: AgentCfg) -> Result<Arc<NodeCore>> {
        Self::start_with_probe(cfg, &crate::runtime_ext::real_probe()).await
    }

    pub(crate) async fn start_with_probe(
        mut cfg: AgentCfg,
        probe: &dyn ctcommon::isolation::IsolationProbe,
    ) -> Result<Arc<NodeCore>> {
        if rustls::crypto::ring::default_provider()
            .install_default()
            .is_err()
        {
            tracing::debug!("rustls provider already installed");
        }
        // Wire topology + host_state_dir into recipe for bind-mount path translation.
        cfg.recipe.topology = cfg.topology;
        cfg.recipe.state_dir = Some(cfg.state_dir.clone());
        cfg.recipe.host_state_dir = match (cfg.topology, &cfg.host_state_dir) {
            (crate::recipe::Topology::Sibling, None) => {
                anyhow::bail!(
                    "--topology sibling requires --host-state-dir (or CTNODE_HOST_STATE_DIR)"
                );
            }
            (_, h) => h.clone(),
        };
        // Load extensions from --ext-dir when configured. A manifest that fails (signature, key, or content) is skipped and
        // listed in `rejected` (doctor); only an unreadable ext-dir stops the node. Nothing unsigned is ever loaded.
        let ext_reg = match &cfg.ext_dir {
            Some(dir) => {
                crate::ext_host::ExtensionRegistry::load_dir(dir, &cfg.ext_trusted_keys)
                    .map_err(|e| anyhow::anyhow!("load extensions from {}: {e}", dir.display()))?
            }
            None => crate::ext_host::ExtensionRegistry::default(),
        };
        let runtime_reg = load_runtimes(&cfg, &ext_reg, probe, crate::CHANNEL).await;
        // Verified runtimes join the recipe: `spec::select_runtime` picks per create and the gate uses the level of the runtime it picked.
        cfg.recipe.ext_runtimes = runtime_reg.runtimes().to_vec();
        let ext_features = ext_reg.feature_tags();
        cfg.recipe.ext_ro_mounts = ext_reg.sandbox_ro_mounts();
        cfg.recipe.ext_env = ext_reg.sandbox_env();
        cfg.recipe.gpu.ext = ext_reg.gpu_decl();
        let ext_mgr = Arc::new(crate::ext_mgr::ExtensionManager::new(
            cfg.state_dir.clone(),
            ext_reg,
        ));

        let mut real = RealBoot::new(&cfg);
        #[cfg(feature = "runtime-podman")]
        let lp = real.lp.clone();
        let limits = real.limits.clone();
        if let Some(why) = crate::channel_refusal(crate::CHANNEL, &cfg.driver.to_string()) {
            anyhow::bail!("driver init failed: {why}");
        }
        let mut reg = Self::build_driver_registry(
            &cfg,
            #[cfg(feature = "runtime-podman")]
            &lp,
            &runtime_reg,
            real.egress.table.clone(),
            real.pkgcache_ready.clone(),
            crate::crun_direct::detect_crun_bin,
            std::env::var_os("CTNODE_ROOTFS_DIR").map(std::path::PathBuf::from),
            &real.guards,
        )
        .map_err(|e| anyhow::anyhow!("driver init failed: {e}"))?;
        Self::register_socket_drivers(&cfg, &runtime_reg, &mut reg).await;
        let active_driver = reg
            .for_kind(cfg.driver)
            .map_err(|e| anyhow::anyhow!("driver init failed: {e}"))?;
        let crun_mon = crun_monitor_handle(&reg);
        let drivers = Arc::new(reg);
        real.caps = active_driver.capabilities();
        real.active_rt = Some(active_driver.clone());
        real.crun_mon = crun_mon;
        let events = real.events.clone();
        let publish = Arc::new(crate::publish::PublishRegistry::new(
            cfg.recipe.port_policy(),
        ));
        let publish_reaper = tokio::runtime::Handle::try_current()
            .ok()
            .map(|_| publish.spawn_reaper(Duration::from_secs(30)));
        let core = Arc::new(NodeCore {
            cfg,
            #[cfg(test)]
            guards: real.guards.clone(),
            #[cfg(all(test, feature = "runtime-podman"))]
            lp,
            active_driver,
            drivers,
            limits,
            events,
            ext_features,
            ext_mgr,
            telemetry: Arc::new(crate::telemetry::TelemetryHub::new()),
            publish,
            publish_reaper,
            #[cfg(test)]
            runtimes: runtime_reg,
            boot: Arc::new(real),
            net: OnceCell::new(),
            gv: OnceCell::new(),
            mon: OnceCell::new(),
            xfer: OnceCell::new(),
            sa: Default::default(),
        });
        if core.cfg.recipe.gpu.opts.contains(&crate::gpu::GpuOpt::Keeper) {
            tokio::spawn(crate::gpu::keeper::run(core.cfg.state_dir.clone(), "/dev".into(), core.cfg.recipe.gpu.clone(), Box::new(crate::gpu::inventory::NvidiaSmi::default())));
        }
        Ok(core)
    }

    pub(crate) fn events(&self) -> Arc<dyn EventSink> {
        sink_of(&self.events)
    }

    /// Egress bring_up + proxy + resync + pkgcache, once. A failed bring_up (fail closed) is retried by the next caller.
    pub(crate) async fn net(&self) -> Result<&NetState> {
        // detached task: a caller that is cancelled mid-init must not leave a half-started proxy for the next caller
        self.net
            .get_or_try_init(|| {
                let b = self.boot.clone();
                async move {
                    tokio::spawn(async move { b.net().await })
                        .await
                        .map_err(anyhow::Error::from)?
                }
            })
            .await
    }
    pub(crate) async fn close_ports(&self) {
        if self.net.get().is_some() {
            self.boot.close_ports().await;
        }
    }
    /// gVisor probe + retry, once.
    pub(crate) async fn gvisor(&self) {
        self.gv.get_or_init(|| self.boot.gvisor()).await;
    }
    /// Disk monitor task, once. Needs `net()` first (limits are seeded from the running sandboxes it finds).
    pub(crate) async fn monitor(&self) -> Result<()> {
        self.net().await?;
        self.mon.get_or_init(|| async { self.boot.monitor() }).await;
        Ok(())
    }
    /// Xfer staging sweeper, once.
    pub(crate) async fn xfer(&self) {
        self.xfer.get_or_init(|| async { self.boot.xfer() }).await;
    }

    /// Dispatch trigger: start only what `op` needs. create = net+gvisor+monitor; start/restart = net+monitor; xfer = sweeper.
    pub(crate) async fn ensure_for(&self, op: &RpcOp) -> Result<()> {
        match op {
            RpcOp::Create { .. } => {
                self.net().await?;
                self.gvisor().await;
                self.monitor().await?;
            }
            RpcOp::Start { .. } | RpcOp::Restart { .. } => {
                self.net().await?;
                self.monitor().await?;
            }
            RpcOp::XferPutOpen { .. }
            | RpcOp::XferPutChunk { .. }
            | RpcOp::XferPutCommit { .. }
            | RpcOp::XferGetOpen { .. }
            | RpcOp::XferGetRead { .. }
            | RpcOp::XferClose { .. } => self.xfer().await,
            _ => {}
        }
        Ok(())
    }

    /// Daemon start: sandboxes already running need the proxy/nft now (and never an empty ruleset over them).
    pub(crate) async fn start_if_running(&self) -> Result<()> {
        match self.boot.has_running().await {
            Ok(true) => {
                self.net().await?;
                self.monitor().await?;
            }
            Ok(false) => {}
            Err(e) => {
                // unknown state: fail closed (bring_up rebuilds from labels) and report the list error
                self.net().await?;
                return Err(e);
            }
        }
        Ok(())
    }

}

impl Drop for NodeCore {
    fn drop(&mut self) {
        if let Some(handle) = self.publish_reaper.take() {
            handle.abort();
        }
    }
}

/// Routes `Runtime` operations across the active driver and registered extension drivers.
/// - `list()` merges results from `active` and every extension driver (logging and skipping failing extensions).
/// - Per-`id` operations and `find()` with `ext:<driver_name>:` route directly to that extension driver (`find()` falls back to `drv.list()` only on `Ok(None)`).
/// - Everything else (`create`, `capacity`, unprefixed ids/keys) delegates to `active`.
pub struct MultiDriverRuntime {
    active: Arc<dyn crate::driver::SandboxDriver>,
    drivers: Arc<crate::driver::DriverRegistry>,
}

impl MultiDriverRuntime {
    pub fn new(
        active: Arc<dyn crate::driver::SandboxDriver>,
        drivers: Arc<crate::driver::DriverRegistry>,
    ) -> Self {
        Self { active, drivers }
    }

    fn resolve_for_id(&self, id: &str) -> ctcommon::RtResult<Arc<dyn crate::driver::SandboxDriver>> {
        if let Some(rest) = id.strip_prefix("ext:") {
            if let Some((driver_name, _)) = rest.split_once(':') {
                return self.drivers.for_name(driver_name);
            }
        }
        Ok(self.active.clone())
    }
}

#[async_trait::async_trait]
impl ctcommon::runtime::Runtime for MultiDriverRuntime {
    fn isolated_ready(&self) -> bool {
        self.active.isolated_ready()
    }
    fn supports(&self, feature: &str) -> bool {
        self.active.supports(feature)
    }
    fn driver_name(&self) -> &str {
        self.active.driver_name()
    }
    async fn create(&self, spec: &ctcommon::SandboxSpec) -> ctcommon::RtResult<String> {
        self.active.create(spec).await
    }
    async fn start(&self, id: &str) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.start(id).await
    }
    async fn stop(&self, id: &str, timeout_secs: u64) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.stop(id, timeout_secs).await
    }
    async fn pause(&self, id: &str) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.pause(id).await
    }
    async fn unpause(&self, id: &str) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.unpause(id).await
    }
    async fn update(&self, id: &str, patch: ctcommon::ResourceUpdate) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.update(id, patch).await
    }
    async fn restart(&self, id: &str) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.restart(id).await
    }
    async fn remove(&self, id: &str, purge_work: bool) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.remove(id, purge_work).await
    }
    async fn find(&self, key: &str) -> ctcommon::RtResult<Option<String>> {
        if let Some(rest) = key.strip_prefix("ext:") {
            if rest.contains(':') {
                let drv = self.resolve_for_id(key)?;
                return match drv.find(key).await? {
                    Some(id) => Ok(Some(id)),
                    None => {
                        let list = drv.list().await?;
                        Ok(list.into_iter().find(|s| s.id == key).map(|s| s.id))
                    }
                };
            }
        }
        self.active.find(key).await
    }
    async fn list(&self) -> ctcommon::RtResult<Vec<ctcommon::SandboxState>> {
        let mut items = self.active.list().await?;
        for drv in self.drivers.all_drivers() {
            if Arc::ptr_eq(&drv, &self.active) {
                continue;
            }
            match drv.list().await {
                Ok(ext_items) => items.extend(ext_items),
                Err(e) => tracing::warn!(
                    "extension driver {} list failed (skipping): {e}",
                    drv.name()
                ),
            }
        }
        Ok(items)
    }
    async fn inspect(&self, id: &str) -> ctcommon::RtResult<ctcommon::SandboxInfo> {
        self.resolve_for_id(id)?.inspect(id).await
    }
    async fn logs(&self, id: &str, tail: u32) -> ctcommon::RtResult<Vec<u8>> {
        self.resolve_for_id(id)?.logs(id, tail).await
    }
    async fn stats(&self, id: &str) -> ctcommon::RtResult<serde_json::Value> {
        self.resolve_for_id(id)?.stats(id).await
    }
    async fn disk_used(&self, id: &str) -> ctcommon::RtResult<Option<u64>> {
        self.resolve_for_id(id)?.disk_used(id).await
    }
    async fn cgroup_dir(&self, id: &str) -> Option<std::path::PathBuf> {
        self.resolve_for_id(id).ok()?.cgroup_dir(id).await
    }
    async fn exec(&self, id: &str, req: ctcommon::ExecReq) -> ctcommon::RtResult<ctcommon::ExecOut> {
        self.resolve_for_id(id)?.exec(id, req).await
    }
    async fn archive_put(
        &self,
        id: &str,
        dir: &str,
        tar: Vec<u8>,
    ) -> ctcommon::RtResult<()> {
        self.resolve_for_id(id)?.archive_put(id, dir, tar).await
    }
    async fn capacity(&self) -> ctcommon::RtResult<ctcommon::NodeCapacity> {
        self.active.capacity().await
    }
    async fn xfer_put_open(&self, xfer: &str, max: u64) -> ctcommon::RtResult<()> {
        self.active.xfer_put_open(xfer, max).await
    }
    async fn xfer_put_chunk(&self, xfer: &str, seq: u32, data: Vec<u8>) -> ctcommon::RtResult<()> {
        self.active.xfer_put_chunk(xfer, seq, data).await
    }
    async fn xfer_put_commit(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        unpacked_max: u64,
    ) -> ctcommon::RtResult<(u64, u64)> {
        self.resolve_for_id(id)?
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
    ) -> ctcommon::RtResult<u64> {
        self.resolve_for_id(id)?
            .xfer_get_open(id, xfer, path, archive, max)
            .await
    }
    async fn xfer_get_read(&self, xfer: &str, offset: u64, len: u32) -> ctcommon::RtResult<Vec<u8>> {
        self.active.xfer_get_read(xfer, offset, len).await
    }
    async fn xfer_close(&self, xfer: &str) -> ctcommon::RtResult<()> {
        self.active.xfer_close(xfer).await
    }
}

/// Failed measurements in a row after which a running crun-direct sandbox is stopped.
const CRUN_MEASURE_FAILS_STOP: u32 = 2;

/// Over-limit counters carried between crun-direct disk passes, by sandbox key.
#[derive(Default)]
struct CrunFails {
    sandbox: std::collections::HashMap<String, u32>,
}

/// One soft disk cap pass of crun-direct: bundle dirs against `disk_bytes`.
/// `crun` must be unscoped, or local sandboxes would escape the cap.
async fn crun_disk_pass(
    crun: &crate::crun_direct::CrunDirectDriver,
    limits: &LimitStore,
    fails: &mut CrunFails,
    cfg: &monitor::MonitorCfg,
) -> Vec<NodeEvent> {
    let t = std::time::Instant::now();
    let mut all = limits.snapshot();
    all.extend(crun.disk_limits()); // the bundle's meta.json wins
    crun.rotate_logs(&all).await;
    // unmeasurable = over the cap: a tree that outlasts the `du` timeout must not write on for long
    let cfg = &monitor::MonitorCfg {
        measure_fails_stop: cfg.measure_fails_stop.min(CRUN_MEASURE_FAILS_STOP),
        ..cfg.clone()
    };
    // each sandbox has its own `du` timeout, so a slow one holds one of the 4 slots and no more
    let ev =
        monitor::refresh_and_tick(crun, &crun.disk_meter, &all, 4, &mut fails.sandbox, cfg).await;
    tracing::debug!(
        "crun disk pass: n={} took={}ms",
        all.len(),
        t.elapsed().as_millis()
    );
    ev
}

/// The handle the disk monitor uses: any registry with a crun-direct driver, whatever the default driver is.
fn crun_monitor_handle(
    reg: &crate::driver::DriverRegistry,
) -> Option<Arc<crate::crun_direct::CrunDirectDriver>> {
    reg.for_kind(crate::driver::DriverKind::CrunDirect)
        .ok()?
        .crun_handle()
}

/// Every monitor event goes to the usage log.
fn report_node_events(ev: Vec<NodeEvent>, sink: &dyn EventSink) {
    for ev in ev {
        sink.emit(from_node_event(&ev));
    }
}

/// The real resources (podman, nft, proxy, pkgcache, monitor).
struct RealBoot {
    #[cfg(not(feature = "runtime-podman"))]
    driver: crate::driver::DriverKind,
    caps: crate::driver::DriverCapabilities,
    #[cfg(feature = "runtime-podman")]
    topology: crate::recipe::Topology,
    active_rt: Option<Arc<dyn Runtime>>,
    /// Unscoped crun-direct handle for the disk monitor; None without a crun-direct driver.
    crun_mon: Option<Arc<crate::crun_direct::CrunDirectDriver>>,
    #[cfg(feature = "runtime-podman")]
    cfg_sock: std::path::PathBuf,
    #[cfg(feature = "runtime-podman")]
    state_dir: std::path::PathBuf,
    mcfg: monitor::MonitorCfg,
    recipe: crate::recipe::NodeRecipe,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    egress: Arc<Egress>,
    pkgcache_ready: Arc<AtomicBool>,
    #[cfg(feature = "runtime-podman")]
    work: Arc<WorkMeter>,
    guards: NodeGuards,
    #[cfg(feature = "runtime-podman")]
    lp: Arc<LocalPodman>,
    #[cfg(feature = "runtime-podman")]
    lp_mon: Arc<LocalPodman>,
    limits: Arc<LimitStore>,
    events: EventCell,
}

impl RealBoot {
    fn new(cfg: &AgentCfg) -> RealBoot {
        let mut recipe = cfg.recipe.clone();
        let host_public = Arc::new(RwLock::new(wire::detect_host_public()));
        let applier = recipe
            .egress_apply_cmd
            .clone()
            .map(|c| Arc::new(CmdApplier(c)) as Arc<dyn Applier>);
        let egress = Arc::new(Egress::new(
            recipe.clone(),
            host_public.clone(),
            applier.clone(),
        ));
        if applier.is_none() {
            tracing::warn!(
                "egress_apply_cmd unset: Direct egress sandboxes are refused (fail closed)"
            );
        }
        gate_direct(&mut recipe, applier.is_some());
        let work = Arc::new(WorkMeter::new(
            recipe.volumes_dir.clone(),
            cfg.monitor.interval,
        ));
        let qs = Arc::new(crate::disk_quota::QuotaState::open(
            cfg.state_dir.join("disk-quota.json"),
        ));
        let guards = NodeGuards::new(work.clone())
            .with_quota_state(qs)
            .with_staging(cfg.state_dir.join("xfer"));
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(
            LocalPodman::new(cfg.sock.clone(), recipe.clone())
                .with_guards(guards.clone())
                .with_gate(egress.clone()),
        );
        // monitor only lists/stats/stops: its own (ungated) handle
        #[cfg(feature = "runtime-podman")]
        let lp_mon = Arc::new(
            LocalPodman::new(cfg.sock.clone(), recipe.clone()).with_guards(guards.clone()),
        );
        let limits = Arc::new(LimitStore::open(cfg.state_dir.join("limits.json")));
        RealBoot {
            #[cfg(not(feature = "runtime-podman"))]
            driver: cfg.driver,
            caps: cfg.driver.capabilities(),
            #[cfg(feature = "runtime-podman")]
            topology: cfg.topology,
            active_rt: None,
            crun_mon: None,
            #[cfg(feature = "runtime-podman")]
            cfg_sock: cfg.sock.clone(),
            #[cfg(feature = "runtime-podman")]
            state_dir: cfg.state_dir.clone(),
            mcfg: cfg.monitor.clone(),
            recipe,
            host_public,
            egress,
            pkgcache_ready: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "runtime-podman")]
            work,
            guards,
            #[cfg(feature = "runtime-podman")]
            lp,
            #[cfg(feature = "runtime-podman")]
            lp_mon,
            limits,
            events: Default::default(),
        }
    }

    #[cfg(feature = "runtime-podman")]
    /// Enables `direct_egress_ready` on `lp` only after `bring_up` has succeeded with an active applier.
    async fn confirm_direct_egress(&self) {
        if self.egress.has_applier().await {
            self.lp.set_direct_egress(true);
        }
    }
}

fn spawn_evict(h: Arc<PkgCacheHandle>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let st = h.store.clone();
            match tokio::task::spawn_blocking(move || st.evict_to_fit()).await {
                Ok(n) if n > 0 => tracing::info!("pkgcache evicted {n} objects"),
                Ok(_) => {}
                Err(e) => tracing::warn!("pkgcache evict task failed: {e}"),
            }
            Metrics::set(&h.metrics.evictions, h.store.evicted());
        }
    });
}

/// Fail closed: sandboxes forward to this port, so whoever else holds it would apply ITS policy to them.
async fn serve_proxy(cfg: ProxyCfg, table: Arc<crate::wire::SandboxTable>) -> Result<()> {
    let port = cfg.listen.port();
    proxy::serve_bound(cfg, table).await.map(drop).map_err(|e| {
        let why = match e.kind() {
            std::io::ErrorKind::AddrInUse => "is in use".to_string(),
            k => format!("cannot be bound ({k:?})"),
        };
        anyhow::anyhow!("proxy port {port} {why}; set proxy_port in the recipe ({e})")
    })
}

#[async_trait::async_trait]
impl Boot for RealBoot {
    async fn net(&self) -> Result<NetState> {
        match self.caps.net_boot {
            crate::driver::NetBootMode::None => {
                // runsc-direct runs sandboxes without Podman socket or nft egress
                return Ok(NetState { pk: None });
            }
            crate::driver::NetBootMode::LoopbackProxy => {
                // crun-direct skips Podman bridge & nftables, but still serves local proxy & pkgcache
                // for the loopback forwarders of allowlist sandboxes.
                let mut pc = ProxyCfg::new(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    self.recipe.proxy_port,
                )));
                pc.host_public = self.host_public.clone();
                serve_proxy(pc, self.egress.table.clone()).await?;
                let pk = start_pkgcache_on(
                    &self.recipe,
                    self.egress.table.clone(),
                    self.host_public.clone(),
                    [127, 0, 0, 1],
                )
                .await
                .map(Arc::new);
                if let Some(h) = pk.clone() {
                    self.pkgcache_ready.store(true, Ordering::Release);
                    spawn_evict(h);
                }
                if let Some(crun) = &self.crun_mon {
                    crun.rebind_allowlist().await;
                }
                return Ok(NetState { pk });
            }
            crate::driver::NetBootMode::PodmanEgress => {}
        }
        #[cfg(not(feature = "runtime-podman"))]
        {
            Err(anyhow::anyhow!("driver {} needs feature runtime-podman", self.driver))
        }
        #[cfg(feature = "runtime-podman")]
        {
            // (1) gVisor drop-in BEFORE podman is used, so the first boot can run ct-runsc (nested only; host Podman owns ct-runsc in sibling);
            // (2) egress bring_up; (3) proxy, pkgcache, resync, so running sandboxes keep egress.
            if self.topology == crate::recipe::Topology::Nested {
                crate::gvisor::ensure_installed(&self.state_dir, &self.recipe.gvisor);
            }
            // lazy nft auto-probe here (never in RealBoot::new) so read-only oneshots don't spawn nft or block Tokio
            if self.recipe.egress_apply_cmd.is_none() {
                let disable_autoprobe = std::env::var("CTNODE_NO_NFT_AUTOPROBE")
                    .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
                    .unwrap_or(false);
                if let Ok(Some(cmd)) = tokio::task::spawn_blocking(move || {
                    wire::resolve_egress_apply_cmd(None, disable_autoprobe)
                })
                .await
                {
                    self.egress
                        .set_applier(Some(Arc::new(CmdApplier(cmd))))
                        .await;
                }
            }
            // fail closed, but never apply an empty ruleset over running sandboxes: state from labels first, one apply
            self.egress.set_proxy_open(false).await; // no accept until this process holds the port
            let found = bring_up(&self.egress, &self.lp).await?;
            self.confirm_direct_egress().await;
            for f in &found {
                if let (None, Some(d)) = (self.limits.snapshot().get(&f.key), f.disk_bytes) {
                    self.limits.set(&f.key, d, f.free);
                }
            }
            let mut pc = ProxyCfg::new(std::net::SocketAddr::from((
                [0, 0, 0, 0],
                self.recipe.proxy_port,
            )));
            pc.host_public = self.host_public.clone();
            serve_proxy(pc, self.egress.table.clone()).await?;
            self.egress.set_proxy_open(true).await;
            let pk = start_pkgcache(
                &self.recipe,
                self.egress.table.clone(),
                self.host_public.clone(),
            )
            .await
            .map(Arc::new);
            if let Some(h) = &pk {
                self.egress.set_pkgcache_port(Some(h.addr.port())).await;
            }
            if let Err(e) = self.egress.resync().await {
                tracing::error!("egress apply for the bound ports: {e:#}");
            }
            pk.iter().cloned().for_each(spawn_evict);
            if let Some(crun) = &self.crun_mon {
                crun.rebind_allowlist().await;
            }
            let (egress, interval, host_public) = (
                self.egress.clone(),
                self.mcfg.interval,
                self.host_public.clone(),
            );
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    *host_public.write().unwrap() = wire::detect_host_public();
                    if let Err(e) = egress.resync().await {
                        tracing::error!("egress resync: {e:#}");
                    }
                }
            });
            Ok(NetState { pk })
        }
    }

    #[cfg(feature = "runtime-podman")]
    async fn close_ports(&self) {
        if !self.caps.uses_nft_ports {
            return; // only drivers that open ports in nft need to close them
        }
        self.egress.set_proxy_open(false).await;
        self.egress.set_pkgcache_port(None).await;
        if let Err(e) = self.egress.resync().await {
            tracing::error!("egress rules not closed on exit: {e:#}");
        }
    }

    async fn gvisor(&self) {
        if !self.caps.uses_podman_gvisor_probe {
            return;
        }
        // without Podman there is no probe: the create gate of `guards` stays closed
        #[cfg(feature = "runtime-podman")]
        {
            if self.topology == crate::recipe::Topology::Sibling {
                // Host Podman owns ct-runsc and cgroup delegation; container-local HostView does not reflect host cgroups/runsc.
                let mut recipe = self.recipe.clone();
                recipe.gvisor_ready = true;
                self.lp.set_gvisor(&recipe);
                return;
            }
            crate::gvisor::ensure_installed(&self.state_dir, &self.recipe.gvisor);
            let mut recipe = self.recipe.clone();
            crate::gvisor::probe_node(&self.cfg_sock, &self.state_dir, &mut recipe).await;
            self.lp.set_gvisor(&recipe); // opens (or keeps closed) the create gate for every clone of lp
            if !recipe.gvisor_ready {
                // A failure may be transient (podman not up yet, canary clash): retry with backoff until PASS (fail closed
                // meanwhile), then open the create gate.
                let (lp, sock, state) = (
                    self.lp.clone(),
                    self.cfg_sock.clone(),
                    self.state_dir.clone(),
                );
                let base = self.recipe.clone();
                tokio::spawn(async move {
                    let n = crate::gvisor::retry_until(
                        || {
                            let (lp, sock, state) = (lp.clone(), sock.clone(), state.clone());
                            let mut r = base.clone();
                            async move {
                                crate::gvisor::probe_node(&sock, &state, &mut r).await;
                                lp.set_gvisor(&r);
                                r.gvisor_ready
                            }
                        },
                        crate::gvisor::retry_delay,
                    )
                    .await;
                    tracing::info!("gvisor ready after {n} retries");
                });
            }
        }
    }

    fn monitor(&self) {
        if let Some(crun) = self.crun_mon.clone() {
            // shortcut: soft cap only (a sandbox can overshoot until the next pass). A hard per-sandbox quota needs
            // project quota (CAP_SYS_ADMIN); the root helper in `disk_quota` only covers podman's storage.
            let (limits, events, mcfg) = (
                self.limits.clone(),
                self.events.clone(),
                self.mcfg.clone(),
            );
            tokio::spawn(async move {
                let mut fails = CrunFails::default();
                let mut slow_warned = false;
                loop {
                    tokio::time::sleep(mcfg.interval).await;
                    let t = std::time::Instant::now();
                    let ev = crun_disk_pass(&crun, &limits, &mut fails, &mcfg).await;
                    if !slow_warned && t.elapsed() > mcfg.interval / 2 {
                        slow_warned = true;
                        tracing::warn!(
                            "crun disk pass took {}ms (interval {}ms): limits are enforced late",
                            t.elapsed().as_millis(),
                            mcfg.interval.as_millis()
                        );
                    }
                    report_node_events(ev, &*sink_of(&events));
                }
            });
        }
        if self.caps.owns_crun_monitor {
            if self.crun_mon.is_none() {
                tracing::error!("crun-direct: no driver handle, disk limits are not enforced");
            }
            return;
        }
        // shortcut: the disk monitor and quota bring-up only cover podman containers.
        #[cfg(feature = "runtime-podman")]
        {
            // hard disk cap bring-up lives here so every path that starts sandboxes (create, start) gets it
            start_disk_quota(self.lp.clone());
            let (lp, mcfg, limits, work) = (
                self.lp_mon.clone(),
                self.mcfg.clone(),
                self.limits.clone(),
                self.work.clone(),
            );
            let skip_work_du =
                self.topology == crate::recipe::Topology::Sibling && !self.recipe.volumes_dir.is_dir();
            let events = self.events.clone();
            // disk task: du of /work (<= 3 at a time) then the limit check; never blocks the egress loop
            tokio::spawn(async move {
                let mut fails = Default::default();
                loop {
                    tokio::time::sleep(mcfg.interval).await;
                    // keys whose hard cap (prjquota) the helper confirmed: measured for reporting only, no soft stops.
                    // Every other key (feature off, set failed, not applied yet) stays under the soft monitor.
                    let all = limits.snapshot();
                    let capped = lp.quota_state().capped(all.keys());
                    let soft: std::collections::HashMap<_, _> = all
                        .iter()
                        .filter(|(k, _)| !capped.contains(*k))
                        .map(|(k, v)| (k.clone(), *v))
                        .collect();
                    if !skip_work_du {
                        let ev = monitor::refresh_except(
                            &*lp,
                            &work,
                            &all,
                            3,
                            mcfg.measure_fails_stop,
                            &capped,
                        )
                        .await;
                        report_node_events(ev, &*sink_of(&events));
                    }
                    let ev = monitor::tick(&*lp, &soft, &mut fails, &mcfg).await;
                    report_node_events(ev, &*sink_of(&events));
                }
            });
        }
    }

    fn xfer(&self) {
        // the sweeper drops abandoned staging files
        if let Some(st) = self.guards.staging().cloned() {
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(300)).await;
                    let st = st.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        st.sweep_older(crate::xfer::staging::STAGING_TTL)
                    })
                    .await;
                }
            });
        }
    }

    async fn has_running(&self) -> Result<bool> {
        // crun sandboxes beside another default driver need the disk monitor too
        if !self.caps.owns_crun_monitor {
            if let Some(crun) = &self.crun_mon {
                let l = crun
                    .list()
                    .await
                    .map_err(|e| anyhow::anyhow!("startup list: {e}"))?;
                if l.iter().any(|s| s.state == "running") {
                    return Ok(true);
                }
            }
        }
        if self.caps.lists_via_active_rt {
            if let Some(rt) = &self.active_rt {
                let l = rt
                    .list()
                    .await
                    .map_err(|e| anyhow::anyhow!("startup list: {e}"))?;
                return Ok(l.iter().any(|s| s.state == "running"));
            }
        }
        #[cfg(not(feature = "runtime-podman"))]
        {
            Err(anyhow::anyhow!("startup list: driver {} has no runtime", self.driver))
        }
        #[cfg(feature = "runtime-podman")]
        {
            // gVisor drop-in before podman is touched (nested only; host Podman owns ct-runsc in sibling)
            if self.topology == crate::recipe::Topology::Nested {
                crate::gvisor::ensure_installed(&self.state_dir, &self.recipe.gvisor);
            }
            let l = self
                .lp
                .list()
                .await
                .map_err(|e| anyhow::anyhow!("startup list: {e}"))?;
            Ok(l.iter().any(|s| s.state == "running"))
        }
    }
}

// reason: helpers below are shared with sibling modules and intentionally follow the tests.
#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    struct MockDriver {
        name: &'static str,
        items: Vec<ctcommon::SandboxState>,
        fail_list: bool,
        paused: std::sync::Mutex<Vec<String>>,
        inspected: std::sync::Mutex<Vec<String>>,
    }

    impl MockDriver {
        fn new(name: &'static str, items: Vec<ctcommon::SandboxState>) -> Self {
            Self {
                name,
                items,
                fail_list: false,
                paused: Default::default(),
                inspected: Default::default(),
            }
        }
    }

    #[async_trait::async_trait]
    impl ctcommon::runtime::Runtime for MockDriver {
        async fn create(&self, _spec: &ctcommon::SandboxSpec) -> ctcommon::RtResult<String> {
            Ok(format!("{}-created", self.name))
        }
        async fn start(&self, _id: &str) -> ctcommon::RtResult<()> {
            Ok(())
        }
        async fn stop(&self, _id: &str, _timeout_secs: u64) -> ctcommon::RtResult<()> {
            Ok(())
        }
        async fn pause(&self, id: &str) -> ctcommon::RtResult<()> {
            self.paused.lock().unwrap().push(id.to_string());
            Ok(())
        }
        async fn unpause(&self, _id: &str) -> ctcommon::RtResult<()> {
            Ok(())
        }
        async fn restart(&self, _id: &str) -> ctcommon::RtResult<()> {
            Ok(())
        }
        async fn remove(&self, _id: &str, _purge_work: bool) -> ctcommon::RtResult<()> {
            Ok(())
        }
        async fn find(&self, _key: &str) -> ctcommon::RtResult<Option<String>> {
            Ok(None)
        }
        async fn list(&self) -> ctcommon::RtResult<Vec<ctcommon::SandboxState>> {
            if self.fail_list {
                return Err(ctcommon::RtError::Unavailable("ext offline".into()));
            }
            Ok(self.items.clone())
        }
        async fn inspect(&self, id: &str) -> ctcommon::RtResult<ctcommon::SandboxInfo> {
            self.inspected.lock().unwrap().push(id.to_string());
            Ok(ctcommon::SandboxInfo {
                key: id.to_string(),
                image: self.name.to_string(),
                state: "running".into(),
                started_at: None,
                limits: serde_json::json!({}),
            })
        }
        async fn logs(&self, _id: &str, _tail: u32) -> ctcommon::RtResult<Vec<u8>> {
            Ok(vec![])
        }
        async fn stats(&self, _id: &str) -> ctcommon::RtResult<serde_json::Value> {
            Ok(serde_json::json!({}))
        }
        async fn disk_used(&self, _id: &str) -> ctcommon::RtResult<Option<u64>> {
            Ok(None)
        }
        async fn exec(
            &self,
            _id: &str,
            _req: ctcommon::ExecReq,
        ) -> ctcommon::RtResult<ctcommon::ExecOut> {
            Err(ctcommon::RtError::Rejected("unsupported".into()))
        }
        async fn archive_put(
            &self,
            _id: &str,
            _dir: &str,
            _tar: Vec<u8>,
        ) -> ctcommon::RtResult<()> {
            Ok(())
        }
        async fn capacity(&self) -> ctcommon::RtResult<ctcommon::NodeCapacity> {
            Ok(ctcommon::NodeCapacity {
                cpus: 1.0,
                memory_bytes: 1024,
                disk_bytes: 1024,
                ram_used_pct: None,
            })
        }
    }

    #[async_trait::async_trait]
    impl crate::driver::SandboxDriver for MockDriver {
        fn kind(&self) -> crate::driver::DriverKind {
            crate::driver::DriverKind::External
        }
        fn name(&self) -> &'static str {
            self.name
        }
        fn supports_fast_lane(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn multi_driver_list_and_ext_routing() {
        let d = tempfile::tempdir().unwrap();
        let cfg = AgentCfg::test(d.path());
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(d.path().join("limits.json")));

        let def_drv = Arc::new(MockDriver::new(
            "default",
            vec![ctcommon::SandboxState {
                key: "oci-1".into(),
                id: "sb-oci-1".into(),
                state: "running".into(),
                ports: vec![],
            }],
        ));
        let ext_drv = Arc::new(MockDriver::new(
            "ext-mock",
            vec![ctcommon::SandboxState {
                key: "app-1".into(),
                id: "ext:ext-mock:app-1".into(),
                state: "running".into(),
                ports: vec![],
            }],
        ));
        let mut fail_drv = MockDriver::new("ext-fail", vec![]);
        fail_drv.fail_list = true;

        let mut reg = crate::driver::DriverRegistry::new(def_drv.clone());
        reg.register_extension("ext-mock", ext_drv.clone()).unwrap();
        reg.register_extension("ext-fail", Arc::new(fail_drv)).unwrap();
        assert_eq!(reg.all_drivers().len(), 3);

        let core = NodeCore::assemble_with_drivers(
            cfg,
            #[cfg(feature = "runtime-podman")]
            lp,
            limits,
            Arc::new(Count::default()),
            def_drv.clone(),
            Arc::new(reg),
        );

        // RpcOp::List merges default + ext-mock and tolerates ext-fail error.
        let list_ok = core.dispatch(RpcOp::List {}).await.unwrap();
        let ctcommon::proto::RpcOk::List { items } = list_ok else {
            panic!("expected RpcOk::List");
        };
        let ids: Vec<&str> = items.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["sb-oci-1", "ext:ext-mock:app-1"]);

        // RpcOp::Pause & RpcOp::Inspect route ext:ext-mock:* to ext_drv.
        core.dispatch(RpcOp::Pause {
            id: "ext:ext-mock:app-1".into(),
        })
        .await
        .unwrap();
        assert_eq!(
            ext_drv.paused.lock().unwrap().as_slice(),
            &["ext:ext-mock:app-1"]
        );
        assert!(def_drv.paused.lock().unwrap().is_empty());

        let info_ok = core
            .dispatch(RpcOp::Inspect {
                id: "ext:ext-mock:app-1".into(),
            })
            .await
            .unwrap();
        let ctcommon::proto::RpcOk::Info { info } = info_ok else {
            panic!("expected RpcOk::Info");
        };
        assert_eq!(info.image, "ext-mock");

        // Unprefixed id routes to default driver.
        let def_info = core
            .dispatch(RpcOp::Inspect {
                id: "sb-oci-1".into(),
            })
            .await
            .unwrap();
        let ctcommon::proto::RpcOk::Info { info } = def_info else {
            panic!("expected RpcOk::Info");
        };
        assert_eq!(info.image, "default");

        // Unknown extension driver fails closed.
        let err = core
            .dispatch(RpcOp::Pause {
                id: "ext:missing:app-1".into(),
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unsupported runtime: missing"), "{err}");

        // find() resolves ext:<driver>:<app> via the extension driver (fallback to list()).
        assert_eq!(
            core.active_runtime().find("ext:ext-mock:app-1").await.unwrap(),
            Some("ext:ext-mock:app-1".into())
        );
        assert_eq!(
            core.active_runtime().find("ext:ext-mock:nope").await.unwrap(),
            None
        );
        assert!(core.active_runtime().find("ext:missing:app-1").await.is_err());
    }

    #[derive(Default)]
    struct Count {
        net: AtomicUsize,
        gv: AtomicUsize,
        mon: AtomicUsize,
        xfer: AtomicUsize,
        running: bool,
        list_err: bool,
        /// the first `net_fail` calls of `net()` fail
        net_fail: usize,
    }
    #[async_trait::async_trait]
    impl Boot for Count {
        async fn net(&self) -> Result<NetState> {
            let n = self.net.fetch_add(1, SeqCst);
            tokio::task::yield_now().await;
            if n < self.net_fail {
                anyhow::bail!("bring_up boom");
            }
            Ok(NetState { pk: None })
        }
        async fn gvisor(&self) {
            self.gv.fetch_add(1, SeqCst);
            tokio::task::yield_now().await;
        }
        fn monitor(&self) {
            self.mon.fetch_add(1, SeqCst);
        }
        fn xfer(&self) {
            self.xfer.fetch_add(1, SeqCst);
        }
        async fn has_running(&self) -> Result<bool> {
            if self.list_err {
                anyhow::bail!("list boom");
            }
            Ok(self.running)
        }
    }

    fn core(b: Arc<Count>) -> (tempfile::TempDir, Arc<NodeCore>) {
        let d = tempfile::tempdir().unwrap();
        let cfg = AgentCfg::test(d.path());
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(d.path().join("l.json")));
        (
            d,
            NodeCore::assemble(cfg, #[cfg(feature = "runtime-podman")] lp, limits, b),
        )
    }

    fn joint_cfg(d: &std::path::Path, driver: crate::driver::DriverKind) -> AgentCfg {
        AgentCfg { driver, ..AgentCfg::test(d) }
    }

    #[cfg(not(feature = "runtime-podman"))]
    #[test]
    fn podman_driver_is_rejected_when_not_built() {
        use crate::driver::DriverKind;
        assert_eq!("podman".parse::<DriverKind>(), Ok(DriverKind::Podman));
        let d = tempfile::tempdir().unwrap();
        let err = NodeCore::build_driver_registry(
            &joint_cfg(d.path(), DriverKind::Podman),
            &Default::default(),
            Arc::new(crate::wire::SandboxTable::default()),
            Arc::new(AtomicBool::new(false)),
            || None,
            None,
            &NodeGuards::new(Arc::new(WorkMeter::new(
                d.path().into(),
                Duration::from_secs(3600),
            ))),
        )
        .err()
        .expect("podman driver must be refused");
        assert!(
            matches!(&err, ctcommon::RtError::Rejected(m)
                if m == "driver podman not built (enable feature runtime-podman)"),
            "{err:?}"
        );
    }

    /// The node's guards are one source: gates opened through any clone are seen by every driver handle.
    #[test]
    fn real_boot_handles_share_one_guard_source() {
        let d = tempfile::tempdir().unwrap();
        let boot = RealBoot::new(&joint_cfg(d.path(), crate::driver::DriverKind::CrunDirect));
        assert!(boot.guards.staging().is_some(), "xfer staging without podman");
        let base = crate::recipe::NodeRecipe::default();
        let ready = crate::recipe::NodeRecipe {
            gvisor_ready: true,
            ..Default::default()
        };
        boot.guards.clone().set_gvisor(&ready);
        assert!(boot.guards.effective_recipe(&base).gvisor_ready);
        #[cfg(feature = "runtime-podman")]
        {
            let scoped = boot.lp.clone();
            assert!(scoped.effective_recipe().gvisor_ready);
            assert!(Arc::ptr_eq(
                scoped.guards().staging().unwrap(),
                boot.guards.staging().unwrap()
            ));
        }
    }

    fn counts(b: &Count) -> [usize; 4] {
        [
            b.net.load(SeqCst),
            b.gv.load(SeqCst),
            b.mon.load(SeqCst),
            b.xfer.load(SeqCst),
        ]
    }
    fn create() -> RpcOp {
        RpcOp::Create {
            spec: ctcommon::SandboxSpec {
                ports: vec![],
                key: "l-k".into(),
                image: "i".into(),
                cpus: 1.0,
                cpu_weight: 1,
                memory_bytes: 1,
                swap_bytes: 1,
                pids: 1,
                nofile: 1,
                disk_bytes: 1,
                egress: ctcommon::EgressPolicy::ProxyAllowlist,
                egress_allow: vec![],
                labels: Default::default(),
                cpuset_cpus: None,
                io_weight: None,
                nice: None,
                gui: None,
                gpu: None,
                secrets: vec![],
                volumes: vec![],
                entrypoint: None,
            },
        }
    }

    #[test]
    fn each_refused_extension_is_reported_once_with_its_code() {
        let sink = crate::events::VecSink::default();
        report_rejected(&sink, &[("bad\n".into(), "manifest_invalid")]);
        let got = sink.0.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, EventKind::ExtRejected);
        assert_eq!(
            got[0].data,
            serde_json::json!({"ext": "bad", "code": "manifest_invalid"})
        );
    }

    #[test]
    fn standalone_cfg_corrupt_file_errors_until_fixed_then_is_shared() {
        let (d, c) = core(Arc::new(Count::default()));
        std::fs::write(d.path().join("standalone.toml"), "max_sandboxes = [").unwrap();
        assert!(c.standalone().is_err());
        std::fs::write(d.path().join("standalone.toml"), "max_sandboxes = 2").unwrap();
        let (a, b) = (c.standalone().unwrap(), c.standalone().unwrap());
        assert!(Arc::ptr_eq(&a, &b), "one counter for cli and mcp");
    }

    #[tokio::test]
    async fn nothing_starts_until_first_op() {
        let b = Arc::new(Count::default());
        let (_d, c) = core(b.clone());
        assert_eq!(counts(&b), [0, 0, 0, 0]);
        c.ensure_for(&RpcOp::List {}).await.unwrap();
        c.ensure_for(&RpcOp::Stats { id: "a".into() })
            .await
            .unwrap();
        c.start_if_running().await.unwrap(); // nothing running
        assert_eq!(counts(&b), [0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn create_starts_each_once_even_concurrently() {
        let b = Arc::new(Count::default());
        let (_d, c) = core(b.clone());
        let (c1, c2) = (c.clone(), c.clone());
        let (a, z) = tokio::join!(
            tokio::spawn(async move { c1.ensure_for(&create()).await }),
            tokio::spawn(async move { c2.ensure_for(&create()).await })
        );
        a.unwrap().unwrap();
        z.unwrap().unwrap();
        c.ensure_for(&create()).await.unwrap();
        assert_eq!(counts(&b), [1, 1, 1, 0]);
    }

    #[tokio::test]
    async fn start_needs_net_and_monitor_not_gvisor_and_xfer_only_sweeper() {
        let b = Arc::new(Count::default());
        let (_d, c) = core(b.clone());
        c.ensure_for(&RpcOp::Start { id: "a".into() })
            .await
            .unwrap();
        assert_eq!(counts(&b), [1, 0, 1, 0]);
        c.ensure_for(&RpcOp::XferClose { xfer: "x".into() })
            .await
            .unwrap();
        c.ensure_for(&RpcOp::XferClose { xfer: "x".into() })
            .await
            .unwrap();
        assert_eq!(counts(&b), [1, 0, 1, 1]);
    }

    #[tokio::test]
    async fn running_sandbox_at_startup_brings_net_up() {
        let b = Arc::new(Count {
            running: true,
            ..Default::default()
        });
        let (_d, c) = core(b.clone());
        c.start_if_running().await.unwrap();
        assert_eq!(counts(&b), [1, 0, 1, 0]);
    }

    #[tokio::test]
    async fn list_error_at_startup_fails_closed_via_net_and_returns_err() {
        let b = Arc::new(Count {
            list_err: true,
            ..Default::default()
        });
        let (_d, c) = core(b.clone());
        let e = c.start_if_running().await.unwrap_err().to_string();
        assert!(e.contains("list boom"), "{e}");
        assert_eq!(counts(&b), [1, 0, 0, 0]);
    }

    #[tokio::test]
    async fn failed_net_is_retried_by_the_next_caller() {
        let b = Arc::new(Count {
            net_fail: 1,
            ..Default::default()
        });
        let (_d, c) = core(b.clone());
        assert!(c
            .ensure_for(&RpcOp::Start { id: "a".into() })
            .await
            .is_err());
        c.ensure_for(&RpcOp::Start { id: "a".into() })
            .await
            .unwrap();
        c.ensure_for(&RpcOp::Start { id: "a".into() })
            .await
            .unwrap();
        assert_eq!(counts(&b), [2, 0, 1, 0]);
    }

    fn ext_rt(
        name: &str,
        path: std::path::PathBuf,
        kind: ctcommon::isolation::RuntimeKind,
        verified: ctcommon::isolation::IsolationLevel,
    ) -> crate::runtime_ext::RegisteredRuntime {
        crate::runtime_ext::RegisteredRuntime {
            name: name.into(),
            path,
            args: vec![],
            verified,
            kind,
            caps: Default::default(),
        }
    }

    /// Extension OCI gVisor runtime on a non-podman node: runsc-direct with the verified binary.
    #[tokio::test]
    async fn crun_direct_registry_runs_gvisor_ext_without_podman() {
        use crate::driver::DriverKind;
        use crate::runsc_direct::tests::{sample_spec, write_fake_runsc};
        use ctcommon::isolation::{IsolationLevel, RuntimeKind};
        let (_d, mut c) = core(Arc::new(Count::default()));
        let tmp = tempfile::tempdir().unwrap();
        let bin = write_fake_runsc(tmp.path());
        let cfg = &mut Arc::get_mut(&mut c).unwrap().cfg;
        cfg.driver = DriverKind::CrunDirect;
        cfg.state_dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(tmp.path().join("rootfs/alpine")).unwrap();
        let exts = crate::runtime_ext::RuntimeRegistry::from_runtimes(vec![ext_rt(
            "ct-gv",
            bin,
            RuntimeKind::Oci,
            IsolationLevel::Gvisor,
        )]);
        let reg = NodeCore::build_driver_registry(
            &c.cfg,
            #[cfg(feature = "runtime-podman")]
            &c.lp,
            &exts,
            Default::default(),
            Default::default(),
            || Some("/nonexistent/crun".into()),
            None,
            &c.guards,
        )
        .unwrap();
        let drv = reg.for_name("ct-gv").unwrap();
        assert_eq!(drv.kind(), DriverKind::RunscDirect);
        // the fake runsc at `rt.path` is what actually runs
        let id = drv.create(&sample_spec("l-a", "alpine")).await.unwrap();
        assert_eq!(id, "l-a");
        assert!(drv.create(&sample_spec("l-a", "alpine")).await.is_err());
    }

    /// `--driver runsc-direct`: only `l-` keys exist.
    #[tokio::test]
    async fn runsc_direct_handle_only_sees_local_keys() {
        use crate::driver::DriverKind;
        use crate::runsc_direct::tests::{sample_spec, write_fake_runsc};
        let (_d, mut c) = core(Arc::new(Count::default()));
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("gvisor").join("1");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::rename(write_fake_runsc(tmp.path()), bin_dir.join("runsc")).unwrap();
        std::fs::create_dir_all(tmp.path().join("rootfs/alpine")).unwrap();
        let core_mut = Arc::get_mut(&mut c).unwrap();
        core_mut.cfg.driver = DriverKind::RunscDirect;
        core_mut.cfg.state_dir = tmp.path().to_path_buf();
        let reg = NodeCore::build_driver_registry(
            &core_mut.cfg,
            #[cfg(feature = "runtime-podman")]
            &core_mut.lp,
            &Default::default(),
            Default::default(),
            Default::default(),
            || None,
            None,
            &core_mut.guards,
        )
        .unwrap();
        core_mut.active_driver = reg.for_kind(DriverKind::RunscDirect).unwrap();

        let rt = c.active_runtime();
        assert!(rt.create(&sample_spec("u1-a", "alpine")).await.is_err());
        rt.create(&sample_spec("l-b", "alpine")).await.unwrap();
        let keys: Vec<_> = rt.list().await.unwrap().into_iter().map(|s| s.key).collect();
        assert_eq!(keys, ["l-b"]);
        assert!(rt.remove("u1-a", true).await.is_err());
    }

    /// Without a direct path (VM, driver protocol, below gVisor) the refusal says why.
    #[test]
    fn ext_without_direct_path_is_refused_with_reason() {
        use ctcommon::isolation::{IsolationLevel as L, RuntimeKind as K};
        let (_d, c) = core(Arc::new(Count::default()));
        for (name, kind, level, why) in [
            ("qemu", K::Oci, L::Gvisor, "vm runtime needs driver socket"),
            ("ct-drv", K::Driver, L::Microvm, "needs driver socket"),
            ("crun-krun", K::Oci, L::Microvm, "needs_podman"),
            ("ct-weak", K::Oci, L::UsernsContainer, "needs_podman"),
        ] {
            let rt = ext_rt(name, "/nonexistent/rt".into(), kind, level);
            let e = ext_direct_driver(&c.cfg, &rt, None)
                .err()
                .unwrap();
            assert!(e.to_string().contains(why), "{name}: {e}");
        }
    }

    /// The direct path applies the create policy of `spec::select_runtime`: isolation floor and no args.
    #[test]
    fn ext_direct_driver_applies_isolation_floor_and_args_filter() {
        use crate::driver::DriverKind;
        use ctcommon::isolation::{IsolationLevel as L, RuntimeKind as K};
        let (_d, mut c) = core(Arc::new(Count::default()));
        let cfg = &mut Arc::get_mut(&mut c).unwrap().cfg;
        cfg.driver = DriverKind::CrunDirect;
        cfg.recipe.min_isolation = L::Microvm;
        let rt = ext_rt("ct-gv", "/nonexistent/rt".into(), K::Oci, L::Gvisor);
        let exts = crate::runtime_ext::RuntimeRegistry::from_runtimes(vec![rt.clone()]);
        let reg = NodeCore::build_driver_registry(
            &c.cfg,
            #[cfg(feature = "runtime-podman")]
            &c.lp,
            &exts,
            Default::default(),
            Default::default(),
            || Some("/nonexistent/crun".into()),
            None,
            &c.guards,
        )
        .unwrap();
        assert!(reg.for_name("ct-gv").is_err(), "below floor must not register");
        let why = |cfg: &AgentCfg, rt| {
            ext_direct_driver(cfg, rt, None)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        assert!(why(&c.cfg, &rt).contains("isolation_below_floor"));
        Arc::get_mut(&mut c).unwrap().cfg.recipe.min_isolation = L::Gvisor;
        let mut with_args = rt.clone();
        with_args.args = vec!["--platform=kvm".into()];
        assert!(why(&c.cfg, &with_args).contains("args not supported"));
    }

    #[test]
    fn crun_direct_registry_does_not_build_podman_driver() {
        use crate::driver::DriverKind;
        let (_d, mut c) = core(Arc::new(Count::default()));
        Arc::get_mut(&mut c).unwrap().cfg.driver = DriverKind::CrunDirect;
        let reg = NodeCore::build_driver_registry(
            &c.cfg,
            #[cfg(feature = "runtime-podman")]
            &c.lp,
            &c.runtimes,
            Default::default(),
            Default::default(),
            || Some("/nonexistent/crun".into()), // never executed here
            None,
            &c.guards,
        )
        .unwrap();
        assert!(reg.for_kind(DriverKind::CrunDirect).is_ok());
        for r in [reg.for_kind(DriverKind::Podman), reg.for_name("podman")] {
            let e = r.err().expect("podman must not be built under crun");
            assert!(e.to_string().contains("unsupported driver: podman"), "{e}");
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[test]
    fn node_core_driver_podman_default() {
        let (_d, c) = core(Arc::new(Count::default()));
        assert_eq!(c.active_driver().kind(), crate::driver::DriverKind::Podman);
        assert_eq!(c.active_driver().name(), "podman");
        assert!(!c.active_driver().supports_fast_lane());
        let reg = c.driver_registry().unwrap();
        assert_eq!(
            reg.for_kind(crate::driver::DriverKind::Podman)
                .unwrap()
                .kind(),
            crate::driver::DriverKind::Podman
        );
        assert!(reg
            .for_kind(crate::driver::DriverKind::RunscDirect)
            .is_err());
        let _rt: Arc<dyn ctcommon::runtime::Runtime + Send + Sync> = c.active_runtime();
        let _rt_local: Arc<dyn ctcommon::runtime::Runtime + Send + Sync> =
            c.active_runtime();
    }

    /// NodeCore over a real CrunDirect driver (server-scoped, as the registry builds it), a temp state dir and a
    /// fake crun: only `l-*` sandboxes report running.
    fn crun_core(d: &std::path::Path) -> (Arc<NodeCore>, AgentCfg) {
        use std::os::unix::fs::PermissionsExt;
        let state_root = d.join("crun");
        for (id, meta) in [
            ("u1-a", r#"{"owner":"server"}"#),
            ("l-a", r#"{"owner":"local"}"#),
            ("u1-junk", "not json"),
            ("u1-odd", r#"{"owner":"Local"}"#),
        ] {
            let b = state_root.join("bundles").join(id);
            std::fs::create_dir_all(&b).unwrap();
            std::fs::write(b.join("meta.json"), meta).unwrap();
        }
        let crun = d.join("fake-crun");
        std::fs::write(
            &crun,
            "#!/bin/sh\ncase \"$*\" in *\"state l-\"*) echo '{\"status\":\"running\"}';; *) echo '{\"status\":\"stopped\"}';; esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&crun, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut ccfg = crate::crun_direct::CrunDirectCfg::new(state_root, d.join("rootfs"));
        ccfg.crun_bin = crun;
        let drv: Arc<dyn crate::driver::SandboxDriver> = Arc::new(
            crate::crun_direct::CrunDirectDriver::new(ccfg),
        );
        let cfg = || AgentCfg { driver: crate::driver::DriverKind::CrunDirect, ..AgentCfg::test(d) };
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(LocalPodman::new(cfg().sock, cfg().recipe));
        let limits = Arc::new(LimitStore::open(d.join("l.json")));
        let core = NodeCore::assemble_with_driver(
            cfg(),
            #[cfg(feature = "runtime-podman")]
            lp,
            limits,
            Arc::new(Count::default()),
            drv,
        );
        (core, cfg())
    }

    async fn keys<T: Runtime + ?Sized>(rt: &Arc<T>) -> Vec<String> {
        let mut k: Vec<String> = rt.list().await.unwrap().into_iter().map(|s| s.key).collect();
        k.sort();
        k
    }

    #[tokio::test]
    async fn node_core_crun_sees_only_local_sandboxes() {
        let d = tempfile::tempdir().unwrap();
        let (c, cfg) = crun_core(d.path());

        let rt = c.active_runtime();
        assert_eq!(keys(&rt).await, ["l-a"]);
        for bad in ["u1-a", "u1-junk"] {
            assert!(matches!(rt.inspect(bad).await, Err(ctcommon::runtime::RtError::NotFound)));
        }

        let mut boot = RealBoot::new(&cfg);
        boot.active_rt = Some(c.active_driver.clone());
        assert_eq!(keys(boot.active_rt.as_ref().unwrap()).await, ["l-a"]);
        assert!(boot.has_running().await.unwrap());
    }

    /// Real crun-direct config over a fake crun (`kill` marks a sandbox stopped) with the bundles in `metas`.
    fn disk_fixture(d: &std::path::Path, metas: &[(&str, &str)]) -> crate::crun_direct::CrunDirectCfg {
        use std::os::unix::fs::PermissionsExt;
        let state_root = d.join("crun");
        for (id, meta) in metas {
            let bundle = state_root.join("bundles").join(id);
            std::fs::create_dir_all(bundle.join("upper")).unwrap();
            std::fs::write(bundle.join("meta.json"), meta).unwrap();
        }
        let script = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let home = d.join("home");
        let mut ccfg = crate::crun_direct::CrunDirectCfg::new(state_root, d.join("rootfs"));
        ccfg.layout = Some(crate::layout::HomeLayout::new(
            home.clone(),
            home.join("cache"),
            home.join("run"),
        ));
        ccfg.crun_bin = script(
            "fake-crun",
            r#"dir=$(dirname "$0"); cmd=$3; id=$4
[ "$cmd" = kill ] && touch "$dir/$id.dead"
[ "$cmd" = state ] || exit 0
if [ -e "$dir/$id.dead" ]; then echo '{"status":"stopped"}'; else echo '{"status":"running","pid":4242}'; fi"#,
        );
        ccfg.nsenter_bin = script("fake-nsenter", "exit 1");
        ccfg
    }

    /// The daemon's monitor enforces the soft cap through the registry driver.
    #[tokio::test]
    async fn crun_monitor_stops_over_cap() {
        use crate::events::{EventKind, VecSink};
        let d = tempfile::tempdir().unwrap();
        let ccfg = disk_fixture(
            d.path(),
            &[
                ("l-b", r#"{"owner":"server","disk_bytes":4096}"#),
                ("l-a", r#"{"owner":"local","disk_bytes":4096}"#),
                ("l-ok", r#"{"owner":"server"}"#),
            ],
        );
        for id in ["l-b", "l-a", "l-ok"] {
            let f = ccfg.state_root.join("bundles").join(id).join("upper/f");
            std::fs::write(f, vec![7u8; 100_000]).unwrap();
        }
        let drv: Arc<dyn crate::driver::SandboxDriver> = Arc::new(
            crate::crun_direct::CrunDirectDriver::new(ccfg),
        );
        let mut cfg = joint_cfg(d.path(), crate::driver::DriverKind::CrunDirect);
        cfg.monitor.interval = Duration::from_millis(50);
        let mut boot = RealBoot::new(&cfg);
        boot.crun_mon = drv.crun_handle();
        let sink = Arc::new(VecSink::default());
        assert!(boot.events.set(sink.clone()).is_ok());

        boot.monitor();
        let stopped = || {
            ["l-b", "l-a"]
                .iter()
                .all(|id| d.path().join(format!("{id}.dead")).exists())
        };
        for _ in 0..200 {
            if stopped() && sink.0.lock().unwrap().len() >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(stopped(), "over-cap sandboxes must be stopped");
        assert!(!d.path().join("l-ok.dead").exists(), "under the 2 GiB default");
        let mut over: Vec<String> = sink
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == EventKind::DiskOver)
            .filter_map(|e| e.sb.clone())
            .collect();
        over.sort();
        assert_eq!(over, ["l-a", "l-b"]);
        assert!(!boot.guards.quota_state().is_ready(), "a soft cap never advertises disk-hard");
    }

    #[tokio::test]
    async fn crun_disk_pass_stops_a_sandbox_that_stays_unmeasurable() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let d = tempfile::tempdir().unwrap();
        let ccfg = disk_fixture(d.path(), &[("l-a", r#"{"owner":"server"}"#)]);
        let locked = ccfg.state_root.join("bundles/l-a/upper/locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0)).unwrap();
        let crun = crate::crun_direct::CrunDirectDriver::new(ccfg);
        let limits = LimitStore::open(d.path().join("l.json"));
        // the node-wide default (6) does not apply to crun-direct
        let cfg = monitor::MonitorCfg::default();
        let mut fails = CrunFails::default();
        let dead = d.path().join("l-a.dead");
        let mut ev = vec![];
        for _ in 0..2 {
            assert!(!dead.exists(), "stopped too early: {ev:?}");
            ev.extend(crun_disk_pass(&crun, &limits, &mut fails, &cfg).await);
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(dead.exists(), "{ev:?}");
        assert!(
            ev.iter().any(|e| matches!(e, NodeEvent::DiskUnmeasurable { .. })),
            "{ev:?}"
        );
    }

    /// One sandbox whose `du` never returns: its own timeout (from the configured interval) ends it, the
    /// over-cap one is stopped in that same pass, and the slow one in the next.
    #[tokio::test]
    async fn crun_disk_pass_treats_a_du_timeout_as_over_cap() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let d = tempfile::tempdir().unwrap();
        let mut ccfg = disk_fixture(
            d.path(),
            &[
                ("l-slow", r#"{"owner":"server"}"#),
                ("l-big", r#"{"owner":"server","disk_bytes":4096}"#),
            ],
        );
        ccfg.monitor_interval = Duration::from_secs(5);
        std::fs::write(&ccfg.nsenter_bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::write(ccfg.state_root.join("bundles/l-big/upper/f"), vec![7u8; 100_000]).unwrap();
        let locked = ccfg.state_root.join("bundles/l-slow/upper/locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0)).unwrap();
        let crun = crate::crun_direct::CrunDirectDriver::new(ccfg);
        let limits = LimitStore::open(d.path().join("l.json"));
        let cfg = monitor::MonitorCfg::default();
        let mut fails = CrunFails::default();
        let dead = |id: &str| d.path().join(format!("{id}.dead")).exists();

        let t = std::time::Instant::now();
        crun_disk_pass(&crun, &limits, &mut fails, &cfg).await;
        let first = t.elapsed();
        let after_first = (dead("l-big"), dead("l-slow"));
        crun_disk_pass(&crun, &limits, &mut fails, &cfg).await;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(after_first, (true, false));
        assert!(dead("l-slow"));
        assert!(first < Duration::from_secs(8), "du timeout must follow the interval: {first:?}");
    }

    /// A podman node with `allow_unsafe = ["crun"]` also has crun sandboxes: they keep their soft cap, and a
    /// daemon restart finds them running.
    #[tokio::test]
    async fn crun_sandboxes_are_capped_when_the_default_driver_is_podman() {
        let d = tempfile::tempdir().unwrap();
        let ccfg = disk_fixture(d.path(), &[("l-a", r#"{"owner":"server","disk_bytes":4096}"#)]);
        std::fs::write(ccfg.state_root.join("bundles/l-a/upper/f"), vec![7u8; 100_000]).unwrap();
        let mut cfg = joint_cfg(d.path(), crate::driver::DriverKind::Podman);
        cfg.monitor.interval = Duration::from_millis(50);
        let mut boot = RealBoot::new(&cfg);
        boot.crun_mon = Some(Arc::new(crate::crun_direct::CrunDirectDriver::new(ccfg)));
        assert!(boot.has_running().await.unwrap(), "running crun sandbox needs the monitor");
        boot.monitor();
        let dead = d.path().join("l-a.dead");
        for _ in 0..100 {
            if dead.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(dead.exists(), "over-cap crun sandbox must be stopped on a podman node");
    }

    #[cfg(feature = "runtime-podman")]
    #[test]
    fn a_podman_registry_that_allows_crun_has_a_monitor_handle() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = joint_cfg(d.path(), crate::driver::DriverKind::Podman);
        let handle = |cfg: &AgentCfg| {
            let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
            let reg = NodeCore::build_driver_registry(
                cfg,
                &lp,
                &crate::runtime_ext::RuntimeRegistry::default(),
                Arc::new(crate::wire::SandboxTable::default()),
                Arc::new(AtomicBool::new(false)),
                || Some("/bin/true".into()),
                None,
                &RealBoot::new(cfg).guards,
            )
            .unwrap();
            crun_monitor_handle(&reg)
        };
        assert!(handle(&cfg).is_none());
        cfg.recipe.allow_unsafe_crun = true;
        assert!(handle(&cfg).is_some());
    }

    /// The over-cap sandbox is stopped when its own `du` returns, not when the slowest one does.
    #[tokio::test]
    async fn crun_disk_pass_stops_each_sandbox_without_waiting_for_the_slowest() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let d = tempfile::tempdir().unwrap();
        let mut ccfg = disk_fixture(
            d.path(),
            &[
                ("l-slow", r#"{"owner":"server"}"#),
                ("l-big", r#"{"owner":"server","disk_bytes":4096}"#),
            ],
        );
        ccfg.monitor_interval = Duration::from_secs(5);
        std::fs::write(&ccfg.nsenter_bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::write(ccfg.state_root.join("bundles/l-big/upper/f"), vec![7u8; 100_000]).unwrap();
        let locked = ccfg.state_root.join("bundles/l-slow/upper/locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0)).unwrap();
        let crun = crate::crun_direct::CrunDirectDriver::new(ccfg);
        let limits = LimitStore::open(d.path().join("l.json"));
        let cfg = monitor::MonitorCfg::default();
        let mut fails = CrunFails::default();
        let dead = d.path().join("l-big.dead");
        let t = std::time::Instant::now();
        let pass = async {
            crun_disk_pass(&crun, &limits, &mut fails, &cfg).await;
            t.elapsed()
        };
        let watch = async {
            while !dead.exists() && t.elapsed() < Duration::from_secs(20) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            t.elapsed()
        };
        let (total, stopped) = tokio::join!(pass, watch);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            stopped + Duration::from_secs(1) < total,
            "stopped at {stopped:?}, pass took {total:?}"
        );
    }

    /// `console.log` counts against `disk_bytes` and is rotated, so a long log does not stop the sandbox.
    #[tokio::test]
    async fn crun_disk_pass_rotates_the_console_log_and_counts_it() {
        let d = tempfile::tempdir().unwrap();
        let meta = r#"{"owner":"server","disk_bytes":400000}"#;
        let ccfg = disk_fixture(d.path(), &[("l-a", meta)]);
        let bundle = ccfg.state_root.join("bundles/l-a");
        std::fs::write(bundle.join("console.log"), vec![7u8; 1_000_000]).unwrap();
        let crun = crate::crun_direct::CrunDirectDriver::new(ccfg);
        let limits = LimitStore::open(d.path().join("l.json"));
        let ev = crun_disk_pass(&crun, &limits, &mut CrunFails::default(), &Default::default()).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(std::fs::metadata(bundle.join("console.log")).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(bundle.join("console.log.1")).unwrap().len(), 100_000);
        assert!(crun.disk_meter.work("l-a").await.unwrap() >= 100_000);
    }

    #[test]
    fn node_events_go_to_the_usage_log() {
        let sink = crate::events::VecSink::default();
        let ev = ["l-a", "l-b"]
            .into_iter()
            .flat_map(|k| {
                let key = k.to_string();
                [
                    NodeEvent::DiskOver { key: key.clone() },
                    NodeEvent::CpuHot { key: key.clone() },
                    NodeEvent::Stopped { key: key.clone() },
                    NodeEvent::MeasureFailed { key: key.clone() },
                    NodeEvent::DiskUnmeasurable { key },
                ]
            })
            .collect();
        report_node_events(ev, &sink);
        assert_eq!(sink.0.lock().unwrap().len(), 10);
        let got: Vec<_> = sink.0.lock().unwrap().iter().filter_map(|e| e.sb.clone()).collect();
        for k in ["l-a", "l-b"] {
            assert_eq!(got.iter().filter(|g| *g == k).count(), 5, "{got:?}");
        }
    }

    #[test]
    fn node_core_driver_runsc_direct_selected() {
        let d = tempfile::tempdir().unwrap();
        let rootfs = d.path().join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let fake_runsc = d.path().join("runsc");
        std::fs::write(&fake_runsc, "#!/bin/sh\nexit 0\n").unwrap();

        let mut rcfg =
            crate::runsc_direct::RunscDirectCfg::new(d.path().join("runsc-state"), rootfs);
        rcfg.runsc_bin = fake_runsc;
        let drv: Arc<dyn crate::driver::SandboxDriver> =
            Arc::new(crate::runsc_direct::RunscDirectDriver::new(rcfg));

        let cfg = AgentCfg { driver: crate::driver::DriverKind::RunscDirect, ..AgentCfg::test(d.path()) };
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(d.path().join("l.json")));
        let c = NodeCore::assemble_with_driver(
            cfg,
            #[cfg(feature = "runtime-podman")]
            lp,
            limits,
            Arc::new(Count::default()),
            drv,
        );

        assert_eq!(
            c.active_driver().kind(),
            crate::driver::DriverKind::RunscDirect
        );
        assert_eq!(c.active_driver().name(), "runsc-direct");
        assert!(c.active_driver().supports_fast_lane());
        let rt = c.active_runtime();
        assert!(rt.isolated_ready());
        let rt_local = c.active_runtime();
        assert!(rt_local.isolated_ready());
    }

    #[tokio::test]
    async fn real_boot_runsc_direct_net_skips_podman_socket() {
        let d = tempfile::tempdir().unwrap();
        let make_cfg = |driver| AgentCfg { sock: d.path().join("missing-podman.sock"), driver, ..AgentCfg::test(d.path()) };
        let boot_direct = RealBoot::new(&make_cfg(crate::driver::DriverKind::RunscDirect));
        let net = boot_direct
            .net()
            .await
            .expect("runsc-direct net() must not require podman.sock");
        assert!(net.pk.is_none());
        boot_direct.gvisor().await;

        // Podman driver must remain fail-closed when podman.sock is missing
        let boot_podman = RealBoot::new(&make_cfg(crate::driver::DriverKind::Podman));
        assert!(boot_podman.net().await.is_err());
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn node_core_start_wires_ext_dir_and_sibling_topology() {
        let d = tempfile::tempdir().unwrap();
        let ext_dir = d.path().join("ext.d");
        std::fs::create_dir_all(ext_dir.join("assets")).unwrap();
        std::fs::write(
            ext_dir.join("helper.toml"),
            r#"
name = "helper-1"
features = ["ext:helper-v1"]

[[ro_mounts]]
source = "assets"
destination = "/opt/helper"

[env]
HELPER_ON = "1"
"#,
        )
        .unwrap();
        crate::ext_host::test_sign::sign_file(
            crate::ext_host::test_sign::MK_SEED,
            &ext_dir.join("helper.toml"),
        );

        let cfg = AgentCfg { topology: crate::recipe::Topology::Sibling, host_state_dir: Some(std::path::PathBuf::from("/host/ctnode")), ext_dir: Some(ext_dir), ext_trusted_keys: vec![crate::ext_host::test_sign::mk_pub()], ..AgentCfg::test(d.path()) };
        let core = NodeCore::start(cfg).await.unwrap();
        assert_eq!(core.cfg.recipe.topology, crate::recipe::Topology::Sibling);
        assert_eq!(
            core.cfg.recipe.host_state_dir,
            Some(std::path::PathBuf::from("/host/ctnode"))
        );
        assert_eq!(core.ext_features, vec!["ext:helper-1", "ext:helper-v1"]);
        assert_eq!(
            core.cfg.recipe.ext_env,
            vec![("HELPER_ON".into(), "1".into())]
        );
        assert_eq!(core.cfg.recipe.ext_ro_mounts.len(), 1);
        assert_eq!(core.cfg.recipe.gpu.ext, None);
    }

    struct FixedProbe;
    #[async_trait::async_trait]
    impl ctcommon::isolation::IsolationProbe for FixedProbe {
        async fn probe(
            &self,
            d: &ctcommon::isolation::RuntimeDecl,
            _: &std::path::Path,
            _: &[String],
        ) -> ctcommon::isolation::ProbeVerdict {
            ctcommon::isolation::ProbeVerdict {
                runtime: d.name.clone(),
                declared: d.isolation,
                verified: Some(d.isolation),
                codes: vec![],
            }
        }
    }

    fn ext_cfg(d: &std::path::Path, ext_dir: std::path::PathBuf) -> AgentCfg {
        AgentCfg { ext_dir: Some(ext_dir), ext_trusted_keys: vec![
                crate::ext_host::test_sign::mk_pub(),
                crate::runtime_ext::tests::PK.to_string(),
            ], ..AgentCfg::test(d) }
    }

    /// An extension runtime that declares gVisor under any name is still runsc-direct: not on stable.
    #[tokio::test]
    async fn stable_channel_registers_no_extension_runtime() {
        let d = tempfile::tempdir().unwrap();
        let ext = d.path().join("ext.d");
        std::fs::create_dir_all(&ext).unwrap();
        write_rt_ext(&ext, "ct-gv", true);
        let cfg = ext_cfg(d.path(), ext.clone());
        let ext_reg =
            crate::ext_host::ExtensionRegistry::load_dir(&ext, &cfg.ext_trusted_keys).unwrap();
        let dev = load_runtimes(&cfg, &ext_reg, &FixedProbe, "dev").await;
        assert_eq!(dev.runtimes().len(), 1, "{:?}", dev.rejected());
        let stable = load_runtimes(&cfg, &ext_reg, &FixedProbe, "stable").await;
        assert!(stable.runtimes().is_empty());
        assert_eq!(
            stable.rejected(),
            &[("ct-gv".to_string(), "not_in_stable_channel".to_string())]
        );
    }

    /// The channel bail in the init, not only the pure `channel_refusal`.
    #[cfg(feature = "channel-stable")]
    #[tokio::test]
    async fn stable_start_refuses_unverified_driver() {
        use crate::driver::DriverKind;
        for driver in [DriverKind::RunscDirect, DriverKind::Podman] {
            let d = tempfile::tempdir().unwrap();
            let cfg = AgentCfg { driver, ..AgentCfg::test(d.path()) };
            let e = NodeCore::start(cfg).await.err().unwrap().to_string();
            assert!(e.contains("not in the stable channel"), "{e}");
        }
    }

    /// Runtime fixture: the binary carries a real (prehashed) minisign signature from runtime_ext tests; `sha_ok=false` declares a wrong digest.
    fn write_rt_ext(dir: &std::path::Path, name: &str, sha_ok: bool) {
        use sha2::Digest;
        let bin = format!("{name}.bin");
        std::fs::write(dir.join(&bin), crate::runtime_ext::tests::PAYLOAD).unwrap();
        std::fs::write(
            dir.join(format!("{bin}.minisig")),
            crate::runtime_ext::tests::SIG,
        )
        .unwrap();
        let sha: String = sha2::Sha256::digest(crate::runtime_ext::tests::PAYLOAD)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let sha = if sha_ok { sha } else { "00".repeat(32) };
        let toml = format!("name = \"{name}\"\n[runtime]\nkind = \"oci\"\nname = \"{name}\"\nbinary = \"{bin}\"\nsig = \"{bin}.minisig\"\nsha256 = \"{sha}\"\nisolation = \"gvisor\"\nargs = [\"--platform=systrap\"]\n");
        std::fs::write(dir.join(format!("{name}.toml")), toml).unwrap();
        crate::ext_host::test_sign::sign_file(
            crate::ext_host::test_sign::MK_SEED,
            &dir.join(format!("{name}.toml")),
        );
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn start_registers_good_runtime_and_survives_bad_ones() {
        let d = tempfile::tempdir().unwrap();
        let ext = d.path().join("ext.d");
        std::fs::create_dir_all(&ext).unwrap();
        write_rt_ext(&ext, "ct-good", true);
        write_rt_ext(&ext, "ct-badsha", false);
        // signed manifest that is broken after verify: must not stop the node
        std::fs::write(ext.join("broken.toml"), "name = \"x\"\napi = 7\n").unwrap();
        crate::ext_host::test_sign::sign_file(
            crate::ext_host::test_sign::MK_SEED,
            &ext.join("broken.toml"),
        );
        let er = crate::ext_host::ExtensionRegistry::load_dir(
            &ext,
            &[crate::ext_host::test_sign::mk_pub()],
        )
        .unwrap();
        assert_eq!(er.rejected(), &[("broken".to_string(), "manifest_invalid")]);
        assert_eq!(er.extensions().len(), 2);
        let core = NodeCore::start_with_probe(ext_cfg(d.path(), ext), &FixedProbe)
            .await
            .unwrap();
        assert_eq!(
            core.runtimes.runtimes().len(),
            1,
            "{:?}",
            core.runtimes.rejected()
        );
        assert_eq!(core.runtimes.runtimes()[0].name, "ct-good");
        assert_eq!(
            core.runtimes.rejected(),
            &[("ct-badsha".to_string(), "runtime_sha_mismatch".to_string())]
        );
        assert_eq!(core.cfg.recipe.ext_runtimes.len(), 1);
        assert_eq!(
            core.runtimes.best(),
            Some((
                "ct-good".to_string(),
                ctcommon::isolation::IsolationLevel::Gvisor
            ))
        );
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn ext_runtime_not_in_prefs_does_not_open_create_gate() {
        let d = tempfile::tempdir().unwrap();
        let ext = d.path().join("ext.d");
        std::fs::create_dir_all(&ext).unwrap();
        write_rt_ext(&ext, "ct-good", true);
        let core = NodeCore::start_with_probe(ext_cfg(d.path(), ext), &FixedProbe)
            .await
            .unwrap();
        assert_eq!(core.runtimes.runtimes().len(), 1);
        let mut r = core.cfg.recipe.clone();
        r.gvisor_ready = false;
        let s = ctcommon::SandboxSpec {
            ports: vec![],
            key: "l-k".into(),
            image: "i".into(),
            cpus: 1.0,
            cpu_weight: 1,
            memory_bytes: 1,
            swap_bytes: 1,
            pids: 1,
            nofile: 1,
            disk_bytes: 1,
            egress: ctcommon::EgressPolicy::ProxyAllowlist,
            egress_allow: vec![],
            labels: Default::default(),
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
            volumes: vec![],
            entrypoint: None,
        };
        assert_eq!(
            crate::spec::check_create(&s, &r),
            Err("isolation_below_floor".to_string())
        );
    }

    #[tokio::test]
    async fn node_core_start_sibling_without_host_state_dir_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let cfg = AgentCfg { topology: crate::recipe::Topology::Sibling, ..AgentCfg::test(d.path()) };
        let err = NodeCore::start(cfg)
            .await
            .err()
            .expect("sibling without host_state_dir must fail closed");
        assert!(err.to_string().contains("host-state-dir"), "{err}");
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn lazy_applier_enables_direct_egress_ready() {
        let d = tempfile::tempdir().unwrap();
        let recipe = crate::recipe::NodeRecipe {
            allow_crun_for_tests: true,
            ..Default::default()
        };
        let cfg = AgentCfg { recipe, ..AgentCfg::test(d.path()) };
        let boot = RealBoot::new(&cfg);
        let scoped = boot.lp.clone();
        assert!(!boot.lp.effective_recipe().direct_egress_ready);
        assert!(!scoped.effective_recipe().direct_egress_ready);

        boot.egress
            .set_applier(Some(Arc::new(CmdApplier(vec!["/bin/true".into()]))))
            .await;
        assert!(
            !boot.lp.effective_recipe().direct_egress_ready,
            "must stay false until bring_up confirms"
        );
        boot.confirm_direct_egress().await;
        assert!(boot.lp.effective_recipe().direct_egress_ready);
        assert!(scoped.effective_recipe().direct_egress_ready);
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn runtime_registry_defaults_to_gvisor_and_fails_closed_for_unknown() {
        let d = tempfile::tempdir().unwrap();
        let ext = d.path().join("ext.d");
        std::fs::create_dir_all(&ext).unwrap();
        write_rt_ext(&ext, "ct-kvm", true);
        write_rt_ext(&ext, "ct-badsha", false);

        let mut cfg = ext_cfg(d.path(), ext);
        cfg.recipe.gvisor_ready = false;
        let core = NodeCore::start_with_probe(cfg, &FixedProbe).await.unwrap();

        // Default when gvisor is not ready must fail closed (never fall back to runc/crun/ct-kvm).
        let err = core
            .select_registered_runtime(None)
            .expect_err("gvisor unavailable must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("gvisor")),
            "{err}"
        );
        let err = core
            .runtime_for(Some("gvisor"))
            .err()
            .expect("explicit gvisor when not ready must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("gvisor")),
            "{err}"
        );

        // Once gvisor is ready, default is gvisor (ct-runsc), never overridden by registered ct-kvm.
        let mut ready_recipe = core.cfg.recipe.clone();
        ready_recipe.gvisor_ready = true;
        core.lp.set_gvisor(&ready_recipe);
        let default_rt = core.select_registered_runtime(None).unwrap();
        assert_eq!(default_rt.name, crate::gvisor::RUNTIME_NAME);
        assert_eq!(default_rt.oci.as_deref(), Some(crate::gvisor::RUNTIME_NAME));
        assert!(core
            .runtime_for(Some("gvisor"))
            .is_ok());

        // Extension runtime is registered in parallel and only selected when explicitly requested.
        let fake_kvm = d.path().join("fake-kvm");
        std::fs::write(&fake_kvm, b"").unwrap();
        let reg = core.driver_registry().unwrap();
        assert_eq!(reg.extension_names(), vec!["ct-kvm"]);
        assert_eq!(reg.default_driver().unwrap().name(), "podman");
        assert!(core
            .runtime_for_with_kvm_device(Some("ct-kvm"), &fake_kvm,)
            .is_ok());

        // Extension driver must inherit direct_egress guard state from core.lp.
        core.lp.set_direct_egress(true);
        let ext_lp = core
            .lp
            .with_recipe(core.cfg.recipe.clone());
        assert!(ext_lp.effective_recipe().direct_egress_ready);
        assert!(ext_lp.effective_recipe().gvisor_ready);

        // Unknown runtime fails closed with clear message (preserving DriverRegistry error).
        let err = core
            .select_registered_runtime(Some("no-such-rt"))
            .expect_err("unknown runtime must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("not registered")),
            "{err}"
        );
        let err = core
            .runtime_for(Some("no-such-rt"))
            .err()
            .expect("unknown driver runtime must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("unsupported runtime")),
            "{err}"
        );

        // Explicit KVM runtime must fail closed when /dev/kvm is unavailable (never downgrade to gvisor/runc).
        let missing_kvm = d.path().join("no-kvm");
        let err = core
            .runtime_for_with_kvm_device(Some("ct-kvm"), &missing_kvm)
            .err()
            .expect("ct-kvm without /dev/kvm must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("kvm runtime unavailable: ct-kvm")),
            "{err}"
        );

        // Explicit unregistered VM runtime must also fail closed even when /dev/kvm is accessible.
        let err = core
            .runtime_for_with_kvm_device(
                Some("firecracker"),
                &fake_kvm,
            )
            .err()
            .expect("unregistered firecracker must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("unsupported runtime: firecracker")),
            "{err}"
        );

        // Rejected runtime fails closed with its rejection code.
        let err = core
            .select_registered_runtime(Some("ct-badsha"))
            .expect_err("rejected runtime must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("runtime_sha_mismatch")),
            "{err}"
        );
        let err = core
            .runtime_for(Some("ct-badsha"))
            .err()
            .expect("rejected driver runtime must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("runtime_sha_mismatch")),
            "{err}"
        );
    }

    #[test]
    fn resolve_runsc_bin_prefers_state_gvisor_install() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let old_dir = d.path().join("gvisor/20250101.0");
        let new_dir = d.path().join("gvisor/20261109.0");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();
        for dir in [&old_dir, &new_dir] {
            let bin = dir.join("runsc");
            std::fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let got = resolve_runsc_bin(d.path(), None);
        assert_eq!(got, new_dir.join("runsc"));

        // Explicit env override still wins
        let custom = std::ffi::OsString::from("/custom/runsc");
        assert_eq!(
            resolve_runsc_bin(d.path(), Some(custom)),
            std::path::PathBuf::from("/custom/runsc")
        );

        // Empty state falls back to "runsc"
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_runsc_bin(empty.path(), None),
            std::path::PathBuf::from("runsc")
        );
    }

    #[tokio::test]
    async fn real_boot_net_refuses_a_taken_proxy_port() {
        let d = tempfile::tempdir().unwrap();
        let foreign = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut recipe = crate::recipe::NodeRecipe::default();
        recipe.proxy_port = foreign.local_addr().unwrap().port();
        recipe.pkg_cache.enabled = false;
        let cfg = AgentCfg { recipe, driver: crate::driver::DriverKind::CrunDirect, ..AgentCfg::test(d.path()) };
        // net() runs before any create/start dispatch, so its error means nothing gets registered
        let e = RealBoot::new(&cfg).net().await.err().expect("a foreign proxy must not be used");
        assert!(e.to_string().contains("set proxy_port in the recipe"), "{e:#}");
    }

    /// Podman-branch config: empty fake podman, no-op applier (no nft probe), sibling (no gVisor install).
    #[cfg(feature = "runtime-podman")]
    fn podman_cfg(d: &std::path::Path, proxy_port: u16, cache_port: u16) -> AgentCfg {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock = d.join("p.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let _ = s.read(&mut [0u8; 4096]).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]")
                    .await;
            }
        });
        let mut recipe = crate::recipe::NodeRecipe::default();
        recipe.proxy_port = proxy_port;
        recipe.pkg_cache.port = cache_port;
        recipe.pkg_cache.dir = d.join("pkgcache").to_string_lossy().into();
        recipe.egress_apply_cmd = Some(["sh", "-c", "cat >/dev/null"].map(String::from).to_vec());
        AgentCfg {
            recipe,
            sock,
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Sibling,
            ..AgentCfg::test(d)
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn real_boot_net_podman_refuses_a_taken_proxy_port() {
        let d = tempfile::tempdir().unwrap();
        let foreign = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let cfg = podman_cfg(d.path(), foreign.local_addr().unwrap().port(), 0);
        let e = RealBoot::new(&cfg).net().await.err().expect("a foreign proxy must not be used");
        assert!(e.to_string().contains("is in use; set proxy_port"), "{e:#}");
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn real_boot_net_podman_opens_the_cache_port_only_when_bound() {
        let d = tempfile::tempdir().unwrap();
        let foreign = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let boot = RealBoot::new(&podman_cfg(d.path(), 0, foreign.local_addr().unwrap().port()));
        assert!(boot.net().await.unwrap().pk.is_none());
        assert_eq!(boot.egress.pkgcache_port().await, None);

        let d = tempfile::tempdir().unwrap();
        let boot = RealBoot::new(&podman_cfg(d.path(), 0, 0));
        let pk = boot.net().await.unwrap().pk.expect("cache up");
        assert_eq!(boot.egress.pkgcache_port().await, Some(pk.addr.port()));
    }

    /// Records each ruleset with whether the proxy port had a listener when it was applied.
    #[cfg(feature = "runtime-podman")]
    struct Order(u16, std::sync::Mutex<Vec<(String, bool)>>);
    #[cfg(feature = "runtime-podman")]
    #[async_trait::async_trait]
    impl Applier for Order {
        async fn apply(&self, text: &str) -> Result<()> {
            let bound = std::net::TcpStream::connect(("127.0.0.1", self.0)).is_ok();
            self.1.lock().unwrap().push((text.to_string(), bound));
            Ok(())
        }
    }

    /// The accept of the proxy port exists only while this daemon holds the port.
    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn real_boot_net_podman_accepts_the_proxy_port_only_while_it_holds_it() {
        for taken in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let holder = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
            let port = holder.local_addr().unwrap().port();
            let holder = taken.then_some(holder);
            let boot = RealBoot::new(&podman_cfg(d.path(), port, 0));
            let rec = Arc::new(Order(port, Default::default()));
            boot.egress.set_applier(Some(rec.clone())).await;
            let sandbox = serde_json::json!({"Config": {"Labels": {"ct.subnet": "10.89.1.0/24", "ct.bridge": "br0"}}});
            boot.egress.rebuild_from(vec![("k1".into(), sandbox)]).await.unwrap();
            rec.1.lock().unwrap().clear();
            assert_eq!(boot.net().await.is_ok(), !taken);
            let accept = format!("tcp dport {port} accept");
            let applied = rec.1.lock().unwrap().clone();
            assert!(!applied.is_empty() && !applied[0].0.contains(&accept), "{applied:?}");
            for (text, bound) in &applied {
                assert!(!text.contains(&accept) || (*bound && !taken), "{text}");
            }
            assert_eq!(applied.last().unwrap().0.contains(&accept), !taken);
            boot.close_ports().await;
            assert!(!rec.1.lock().unwrap().last().unwrap().0.contains(&accept));
            drop(holder);
        }
    }

    #[tokio::test]
    async fn proxy_bind_errors_are_told_apart() {
        // TEST-NET-1 is never a local address
        let pc = ProxyCfg::new("192.0.2.1:0".parse().unwrap());
        let e = serve_proxy(pc, Arc::new(crate::wire::SandboxTable::default()))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("AddrNotAvailable") && !e.contains("in use"), "{e}");
    }

    #[tokio::test]
    async fn real_boot_net_crun_direct_starts_proxy_without_podman_or_nft() {
        let d = tempfile::tempdir().unwrap();
        let mut recipe = crate::recipe::NodeRecipe::default();
        recipe.proxy_port = 0; // ephemeral port so test never collides
        recipe.pkg_cache.enabled = false;
        let cfg = AgentCfg { recipe, sock: d.path().join("nonexistent-podman.sock"), driver: crate::driver::DriverKind::CrunDirect, ..AgentCfg::test(d.path()) };
        let boot = RealBoot::new(&cfg);
        let net = boot.net().await.expect("CrunDirect RealBoot::net must succeed without podman/nft");
        assert!(net.pk.is_none());
    }
}

/// Highest verified level among the extension runtimes this node can register and select (used by `doctor`).
pub fn usable_ext_level(
    recipe: &crate::recipe::NodeRecipe,
    runtimes: &[crate::runtime_ext::RegisteredRuntime],
) -> Option<ctcommon::isolation::IsolationLevel> {
    runtimes
        .iter()
        .filter(|rt| {
            !crate::driver::RESERVED_RUNTIME_NAMES.contains(&rt.name.as_str())
                && ext_policy_refusal(recipe, rt).is_none()
                // without podman only the direct path registers a runtime
                && (cfg!(feature = "runtime-podman") || ext_direct_refusal(rt).is_none())
        })
        .map(|rt| rt.verified)
        .max()
}

/// Runtimes declared by extensions: verified + probed by the core (the manifest's own level claim is never trusted),
/// minus what `channel` does not offer.
async fn load_runtimes(
    cfg: &AgentCfg,
    ext_reg: &crate::ext_host::ExtensionRegistry,
    probe: &dyn ctcommon::isolation::IsolationProbe,
    channel: &str,
) -> crate::runtime_ext::RuntimeRegistry {
    let Some(dir) = &cfg.ext_dir else {
        return Default::default();
    };
    crate::runtime_ext::load_extension_runtimes(
        ext_reg.extensions(),
        dir,
        &cfg.ext_trusted_keys,
        &cfg.state_dir,
        probe,
    )
    .await
    .offered_on(channel)
}

/// Same filter as `spec::select_runtime` for extension runtimes: isolation floor, and no args.
fn ext_policy_refusal(
    recipe: &crate::recipe::NodeRecipe,
    rt: &crate::runtime_ext::RegisteredRuntime,
) -> Option<&'static str> {
    if rt.verified < recipe.min_isolation {
        Some("isolation_below_floor")
    } else if !rt.args.is_empty() {
        Some("args not supported yet")
    } else {
        None
    }
}

/// Why a runtime cannot run through the direct (no Podman) path, whatever the policy.
fn ext_direct_refusal(rt: &crate::runtime_ext::RegisteredRuntime) -> Option<&'static str> {
    use ctcommon::isolation::{IsolationLevel, RuntimeKind};
    if crate::kvm::is_vm_runtime_name(&rt.name) {
        Some("vm runtime needs driver socket")
    } else if rt.kind == RuntimeKind::Driver {
        // shortcut: driver-protocol runtimes are not wired to SocketDriver (needs async spawn + child lifetime).
        Some("driver runtime needs driver socket")
    } else if rt.verified != IsolationLevel::Gvisor || crate::kvm::is_kvm_runtime_name(&rt.name) {
        // shortcut: arbitrary OCI runtimes do not run through crun-direct yet.
        Some("needs_podman: only gVisor-level OCI runtimes run without podman")
    } else {
        None
    }
}

/// Direct driver for an extension OCI runtime, used when it does not go through Podman: only a runtime
/// verified at gVisor level speaks the runsc CLI. It runs the verified copy (`rt.path`), never a PATH lookup,
/// with no network (`--network=none`), and sees only `l-*` sandboxes.
// shortcut: no disk quota on the rw `/work` bind (disk_used/stats unsupported, capacity not reduced):
// do not wire this into production dispatch until disk quota exists.
fn ext_direct_driver(
    cfg: &AgentCfg,
    rt: &crate::runtime_ext::RegisteredRuntime,
    rootfs_env: Option<&std::path::Path>,
) -> Result<Arc<dyn crate::driver::SandboxDriver>, ctcommon::RtError> {
    let refuse = |m: &str| Err(ctcommon::RtError::Rejected(m.into()));
    if let Some(why) = ext_direct_refusal(rt).or_else(|| ext_policy_refusal(&cfg.recipe, rt)) {
        return refuse(why);
    }
    let rootfs_dir = rootfs_env
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| cfg.state_dir.join("rootfs"));
    let mut rcfg = crate::runsc_direct::RunscDirectCfg::new(
        cfg.state_dir.join("ext-runsc").join(&rt.name),
        rootfs_dir,
    );
    rcfg.runsc_bin = rt.path.clone();
    Ok(Arc::new(
        crate::runsc_direct::RunscDirectDriver::new(rcfg),
    ))
}

pub fn resolve_runsc_bin(
    state_dir: &std::path::Path,
    env_override: Option<std::ffi::OsString>,
) -> std::path::PathBuf {
    if let Some(v) = env_override.filter(|v| !v.is_empty()) {
        return std::path::PathBuf::from(v);
    }
    let gvisor_root = state_dir.join("gvisor");
    if let Ok(rd) = std::fs::read_dir(&gvisor_root) {
        use std::os::unix::fs::PermissionsExt;
        let mut versions: Vec<(String, std::path::PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let bin = e.path().join("runsc");
                let meta = std::fs::metadata(&bin).ok()?;
                if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                    Some((name, bin))
                } else {
                    None
                }
            })
            .collect();
        versions.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, bin)) = versions.into_iter().next() {
            return bin;
        }
    }
    if let Some(portable) = crate::crun_direct::portable_runsc_bin() {
        return portable;
    }
    std::path::PathBuf::from("runsc")
}
