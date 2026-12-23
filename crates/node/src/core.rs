//! NodeCore: one shared runtime + node resources; frontends (link, later cli/mcp) only borrow it.
//! Heavy resources start lazily, once, concurrency-safe (`tokio::sync::OnceCell`): `net()` (egress + proxy + resync + pkgcache),
//! `gvisor()` (probe + retry), `monitor()` (disk task), `xfer()` (staging sweeper). `ensure_for(op)` is the trigger point for
//! dispatch; the `link` frontend calls `eager()` so `ctnode run/join` behaves as before.
//! shortcut: the xfer staging dir is still created at construction (it decides the `xfer1` Hello tag); only the sweeper is lazy.
use crate::agent::*;
use crate::events::from_node_event;
use crate::events::{clean_text, EventKind, EventSink, NoopSink, UsageEvent};
use crate::egress::proxy::{self, ProxyCfg};
use crate::guards::NodeGuards;
#[cfg(feature = "runtime-podman")]
use crate::local::LocalPodman;
use crate::monitor::{self, LimitStore, WorkMeter};
use crate::pkgcache::metrics::Metrics;
#[cfg(feature = "runtime-podman")]
use crate::pty_table::PodmanBackend;
use crate::pty_table::PtyBackend;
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
/// Result of `gvisor()`: probe tags for the Hello (replaced by a late PASS).
pub(crate) struct GvState {
    pub(crate) gv: Arc<RwLock<Vec<String>>>,
}

/// What the lazy cells run. The real impl talks to podman/nft; tests count calls.
#[async_trait::async_trait]
pub(crate) trait Boot: Send + Sync {
    async fn net(&self) -> Result<NetState>;
    async fn gvisor(&self) -> GvState;
    fn monitor(&self);
    fn xfer(&self);
    /// Any managed sandbox running now (they need the proxy/nft up at once).
    async fn has_running(&self) -> Result<bool>;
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

/// Podman handle of a build without podman: every call is refused (start already rejects the driver).
#[cfg(not(feature = "runtime-podman"))]
struct NoPodman;

#[cfg(not(feature = "runtime-podman"))]
fn no_podman<T>() -> ctcommon::runtime::RtResult<T> {
    Err(ctcommon::RtError::Rejected(PODMAN_NOT_BUILT.into()))
}

#[cfg(not(feature = "runtime-podman"))]
#[async_trait::async_trait]
impl Runtime for NoPodman {
    fn isolated_ready(&self) -> bool {
        false
    }
    async fn create(&self, _: &ctcommon::limits::SandboxSpec) -> ctcommon::runtime::RtResult<String> {
        no_podman()
    }
    async fn start(&self, _: &str) -> ctcommon::runtime::RtResult<()> {
        no_podman()
    }
    async fn stop(&self, _: &str, _: u64) -> ctcommon::runtime::RtResult<()> {
        no_podman()
    }
    async fn restart(&self, _: &str) -> ctcommon::runtime::RtResult<()> {
        no_podman()
    }
    async fn remove(&self, _: &str, _: bool) -> ctcommon::runtime::RtResult<()> {
        no_podman()
    }
    async fn find(&self, _: &str) -> ctcommon::runtime::RtResult<Option<String>> {
        no_podman()
    }
    async fn list(&self) -> ctcommon::runtime::RtResult<Vec<ctcommon::runtime::SandboxState>> {
        no_podman()
    }
    async fn inspect(&self, _: &str) -> ctcommon::runtime::RtResult<ctcommon::runtime::SandboxInfo> {
        no_podman()
    }
    async fn logs(&self, _: &str, _: u32) -> ctcommon::runtime::RtResult<Vec<u8>> {
        no_podman()
    }
    async fn stats(&self, _: &str) -> ctcommon::runtime::RtResult<serde_json::Value> {
        no_podman()
    }
    async fn disk_used(&self, _: &str) -> ctcommon::runtime::RtResult<Option<u64>> {
        no_podman()
    }
    async fn exec(&self, _: &str, _: ctcommon::runtime::ExecReq) -> ctcommon::runtime::RtResult<ctcommon::runtime::ExecOut> {
        no_podman()
    }
    async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> ctcommon::runtime::RtResult<()> {
        no_podman()
    }
    async fn capacity(&self) -> ctcommon::runtime::RtResult<ctcommon::runtime::NodeCapacity> {
        no_podman()
    }
}

/// crun is below every isolation floor unless the owner opted in (`spec::select_runtime`).
fn crun_refuses_server(r: &crate::recipe::NodeRecipe) -> bool {
    !(r.allow_unsafe_crun || r.allow_crun_for_tests)
}

pub(crate) struct NodeCore {
    pub(crate) cfg: AgentCfg,
    #[cfg(feature = "runtime-podman")]
    pub(crate) lp: Arc<LocalPodman>,
    /// Safety state: one source, cloned into every driver handle.
    pub(crate) guards: NodeGuards,
    pub(crate) active_driver: Arc<dyn crate::driver::SandboxDriver>,
    pub(crate) limits: Arc<LimitStore>,
    pub(crate) gv_changed: Arc<tokio::sync::Notify>,
    pub(crate) outbox: Outbox,
    /// Usage event sink: empty (discard) until the daemon opens it (`front::open_events`).
    pub(crate) events: EventCell,
    pub pty: Arc<dyn PtyBackend>,
    pub(crate) ext_features: Vec<String>,
    pub(crate) ext_mgr: Arc<crate::ext_mgr::ExtensionManager>,
    pub(crate) telemetry: Arc<crate::telemetry::TelemetryHub>,
    #[cfg(test)]
    pub(crate) runtimes: crate::runtime_ext::RuntimeRegistry,
    boot: Arc<dyn Boot>,
    net: OnceCell<NetState>,
    gv: OnceCell<GvState>,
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
        self.guards.set_local_use(s.clone());
        Ok(s)
    }

    /// Runtime handle that only sees (and creates) containers of `owner`; frontends use this, never `lp` directly.
    #[cfg(feature = "runtime-podman")]
    pub(crate) fn runtime(&self, owner: crate::front::Owner) -> Arc<LocalPodman> {
        Arc::new(self.lp.scoped(owner))
    }

    /// Non-blocking accessor for the package cache handle, if initialized.
    pub(crate) fn pkgcache_handle(&self) -> Option<Arc<PkgCacheHandle>> {
        self.net.get().and_then(|n| n.pk.clone())
    }

    /// Builds a `DriverRegistry` for `owner`, attaching verified extension runtimes in parallel
    /// without overriding the default `gvisor`/Podman driver (built only when `cfg.driver == Podman`).
    /// Fail-closed: if `cfg.driver == RunscDirect`, verifies rootfs dir and `runsc` binary exist;
    /// never silently falls back to Podman.
    fn build_driver_registry(
        cfg: &AgentCfg,
        #[cfg(feature = "runtime-podman")] lp: &Arc<LocalPodman>,
        runtimes: &crate::runtime_ext::RuntimeRegistry,
        egress_table: Arc<crate::wire::SandboxTable>,
        pkgcache_ready: Arc<AtomicBool>,
        owner: crate::front::Owner,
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
            reg = reg.with_default(Arc::new(crate::driver::PodmanDriver::new(Arc::new(
                lp.scoped(owner),
            ))));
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
                crate::runsc_direct::RunscDirectDriver::new(rcfg).scoped_to(Some(owner)),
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
            ccfg.refuse_server = crun_refuses_server(&cfg.recipe);
            ccfg.monitor_interval = cfg.monitor.interval;
            ccfg.layout = Some(crate::layout::HomeLayout::from_env());
            if !cfg.creds.node_id.is_empty() {
                ccfg.node_id = cfg.creds.node_id.clone();
            }
            ccfg.egress_table = Some(egress_table.clone());
            ccfg.proxy_port = cfg.recipe.proxy_port;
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
                    .scoped_to(Some(owner)),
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
                if !cfg.creds.node_id.is_empty() {
                    ccfg.node_id = cfg.creds.node_id.clone();
                }
                ccfg.egress_table = Some(egress_table.clone());
                ccfg.proxy_port = cfg.recipe.proxy_port;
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
                    .scoped_to(Some(owner)),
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
            // Non-podman node: a runtime below the create policy could never create, so it is not registered.
            if cfg.driver != crate::driver::DriverKind::Podman {
                if let Some(why) = ext_policy_refusal(&cfg.recipe, rt) {
                    tracing::warn!("extension runtime {} not registered: {why}", rt.name);
                    continue;
                }
            }
            // Non-podman node: a gVisor OCI runtime runs directly. Anything else needs the PodmanDriver below.
            // shortcut: the default build probes with PodmanCanary but this path runs the binary as runsc.
            let direct = ext_direct_driver(cfg, rt, rootfs_env.as_deref(), owner);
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
                // Inherit all guards (egress gate, quota state, work meter, staging, local_use, busy, gv, direct_egress).
                let ext_lp = Arc::new(lp.scoped_with_recipe(owner, ext_recipe));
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

    /// Builds a `DriverRegistry` for `owner`.
    /// Fail-closed: if `cfg.driver == RunscDirect`, verifies rootfs dir and `runsc` binary exist;
    /// never silently falls back to Podman.
    #[cfg(all(test, feature = "runtime-podman"))]
    pub(crate) fn driver_registry(
        &self,
        owner: crate::front::Owner,
    ) -> Result<crate::driver::DriverRegistry, ctcommon::RtError> {
        Self::build_driver_registry(
            &self.cfg,
            &self.lp,
            &self.runtimes,
            Arc::new(crate::wire::SandboxTable::default()),
            Arc::new(AtomicBool::new(false)),
            owner,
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
    /// Resolve a runtime driver for `owner` and an optional explicit runtime name.
    /// Defaults to `active_runtime_for(owner)` (`gvisor`/Podman or `runsc-direct`);
    /// explicit unknown/rejected names or unavailable KVM runtimes fail closed with a clear error.
    #[cfg(test)]
    pub(crate) fn runtime_for(
        &self,
        owner: crate::front::Owner,
        requested: Option<&str>,
    ) -> Result<Arc<dyn ctcommon::runtime::Runtime + Send + Sync>, ctcommon::RtError> {
        self.runtime_for_with_kvm_device(
            owner,
            requested,
            std::path::Path::new(crate::kvm::DEFAULT_KVM_DEVICE),
        )
    }

    #[cfg(feature = "runtime-podman")]
    #[cfg(test)]
    pub(crate) fn runtime_for_with_kvm_device(
        &self,
        owner: crate::front::Owner,
        requested: Option<&str>,
        kvm_device: &std::path::Path,
    ) -> Result<Arc<dyn ctcommon::runtime::Runtime + Send + Sync>, ctcommon::RtError> {
        let Some(name) = requested else {
            return Ok(self.active_runtime_for(owner));
        };
        let trimmed = name.trim();
        if matches!(trimmed, "gvisor" | crate::gvisor::RUNTIME_NAME) {
            self.select_registered_runtime(Some(trimmed))?;
        }
        if crate::kvm::is_kvm_runtime_name(trimmed) {
            crate::kvm::ensure_kvm_ready(kvm_device, trimmed)?;
        }
        let reg = self.driver_registry(owner)?;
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

    /// Daemon boot: server sandboxes still running on crun-direct below the floor (created before it was enforced, or
    /// while the policy allowed crun) are stopped. Not for one-shot CLI calls, whose policy may differ from the daemon's.
    pub(crate) async fn stop_below_floor(&self) {
        if self.cfg.driver != crate::driver::DriverKind::CrunDirect
            || !crun_refuses_server(&self.cfg.recipe)
        {
            return;
        }
        let rt = self.active_runtime(); // server-scoped
        let list = match rt.list().await {
            Ok(l) => l,
            Err(e) => return tracing::error!("isolation floor: cannot list server sandboxes: {e}"),
        };
        for s in list {
            // a frozen sandbox ignores TERM: kill at once
            let wait = match s.state.as_str() {
                "running" => 10,
                "paused" => 0,
                _ => continue,
            };
            tracing::warn!(target: "audit", "stopping server sandbox {} running below the isolation floor", s.id);
            if let Err(e) = rt.stop(&s.id, wait).await {
                tracing::error!("isolation floor: stop {}: {e}", s.id);
            }
        }
    }

    /// Active runtime selected at `NodeCore::start` according to `cfg.driver`.
    pub fn active_runtime(&self) -> Arc<dyn ctcommon::runtime::Runtime + Send + Sync> {
        self.active_driver.clone()
    }

    /// Owner-scoped runtime for frontends: preserves `Owner` isolation on Podman, crun and runsc.
    pub(crate) fn active_runtime_for(
        &self,
        owner: crate::front::Owner,
    ) -> Arc<dyn ctcommon::runtime::Runtime + Send + Sync> {
        match self.cfg.driver {
            #[cfg(feature = "runtime-podman")]
            crate::driver::DriverKind::Podman => {
                Arc::new(crate::driver::PodmanDriver::new(self.runtime(owner)))
            }
            #[cfg(not(feature = "runtime-podman"))]
            crate::driver::DriverKind::Podman => Arc::new(NoPodman),
            crate::driver::DriverKind::CrunDirect | crate::driver::DriverKind::RunscDirect => {
                match self.active_driver.scoped(Some(owner)) {
                    Some(d) => d,
                    None => self.active_runtime(),
                }
            }
            crate::driver::DriverKind::External => self.active_runtime(),
        }
    }

    /// Runtime `has_running` lists: unscoped, so local sandboxes count too.
    fn boot_runtime(driver: &Arc<dyn crate::driver::SandboxDriver>) -> Arc<dyn Runtime> {
        match driver.scoped(None) {
            Some(d) => d,
            None => driver.clone(),
        }
    }

    fn make_pty_backend(
        cfg: &AgentCfg,
        #[cfg(feature = "runtime-podman")] lp: &Arc<LocalPodman>,
    ) -> Arc<dyn PtyBackend> {
        use crate::driver::DriverKind;
        match cfg.driver {
            DriverKind::CrunDirect => {
                let crun_bin = crate::crun_direct::detect_crun_bin()
                    .unwrap_or_else(|| std::path::PathBuf::from("crun"));
                Arc::new(
                    crate::pty_table::CrunPtyBackend::new(
                        crun_bin,
                        cfg.state_dir.join("crun").join("root"),
                    )
                    .refusing_server(crun_refuses_server(&cfg.recipe)),
                )
            }
            #[cfg(feature = "runtime-podman")]
            DriverKind::Podman => Arc::new(PodmanBackend(Arc::new(
                lp.scoped(crate::front::Owner::Server),
            ))),
            #[cfg(not(feature = "runtime-podman"))]
            DriverKind::Podman => Arc::new(crate::pty_table::UnsupportedPty::new(cfg.driver)),
            DriverKind::RunscDirect | DriverKind::External => {
                Arc::new(crate::pty_table::UnsupportedPty::new(cfg.driver))
            }
        }
    }

    /// No I/O, no task: nothing heavy runs until a cell is asked for.
    #[cfg(test)]
    pub(crate) fn assemble_with_driver(
        cfg: AgentCfg,
        #[cfg(feature = "runtime-podman")] lp: Arc<LocalPodman>,
        limits: Arc<LimitStore>,
        outbox: Outbox,
        gv_changed: Arc<tokio::sync::Notify>,
        boot: Arc<dyn Boot>,
        active_driver: Arc<dyn crate::driver::SandboxDriver>,
    ) -> Arc<NodeCore> {
        let pty = Self::make_pty_backend(
            &cfg,
            #[cfg(feature = "runtime-podman")]
            &lp,
        );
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
        Arc::new(NodeCore {
            cfg,
            guards,
            #[cfg(feature = "runtime-podman")]
            lp,
            active_driver,
            limits,
            gv_changed,
            outbox,
            events: Default::default(),
            pty,
            ext_features: vec![],
            ext_mgr,
            telemetry: Arc::new(crate::telemetry::TelemetryHub::new()),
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
        outbox: Outbox,
        gv_changed: Arc<tokio::sync::Notify>,
        boot: Arc<dyn Boot>,
    ) -> Arc<NodeCore> {
        #[cfg(feature = "runtime-podman")]
        let active_driver: Arc<dyn crate::driver::SandboxDriver> = Arc::new(
            crate::driver::PodmanDriver::new(Arc::new(lp.scoped(crate::front::Owner::Server))),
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
            outbox,
            gv_changed,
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
        // Runtimes declared by extensions: verified + probed by the core (the manifest's own level claim is never trusted).
        let runtime_reg = match &cfg.ext_dir {
            Some(dir) => {
                crate::runtime_ext::load_extension_runtimes(
                    ext_reg.extensions(),
                    dir,
                    &cfg.ext_trusted_keys,
                    &cfg.state_dir,
                    probe,
                )
                .await
            }
            None => Default::default(),
        };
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
        let (limits, outbox, gvc) = (
            real.limits.clone(),
            real.outbox.clone(),
            real.gv_changed.clone(),
        );
        let active_driver = Self::build_driver_registry(
            &cfg,
            #[cfg(feature = "runtime-podman")]
            &lp,
            &runtime_reg,
            real.egress.table.clone(),
            real.pkgcache_ready.clone(),
            crate::front::Owner::Server,
            crate::crun_direct::detect_crun_bin,
            std::env::var_os("CTNODE_ROOTFS_DIR").map(std::path::PathBuf::from),
            &real.guards,
        )
        .and_then(|reg| Ok((reg.for_kind(cfg.driver)?, crun_monitor_handle(&reg))))
        .map_err(|e| anyhow::anyhow!("driver init failed: {e}"))?;
        let (active_driver, crun_mon) = active_driver;
        // unscoped: `has_running` must also see local sandboxes
        real.active_rt = Some(Self::boot_runtime(&active_driver));
        real.crun_mon = crun_mon;
        let events = real.events.clone();
        let pty = Self::make_pty_backend(
            &cfg,
            #[cfg(feature = "runtime-podman")]
            &lp,
        );
        let core = Arc::new(NodeCore {
            cfg,
            guards: real.guards.clone(),
            #[cfg(feature = "runtime-podman")]
            lp,
            active_driver,
            limits,
            gv_changed: gvc,
            outbox,
            events,
            pty,
            ext_features,
            ext_mgr,
            telemetry: Arc::new(crate::telemetry::TelemetryHub::new()),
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
    /// gVisor probe + retry, once.
    pub(crate) async fn gvisor(&self) -> &GvState {
        self.gv.get_or_init(|| self.boot.gvisor()).await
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

    /// Everything, as the old `agent::run` did (the `link` frontend: Hello needs the gvisor flag).
    pub(crate) async fn eager(&self) -> Result<()> {
        self.net().await?;
        self.gvisor().await;
        self.monitor().await?;
        self.xfer().await;
        Ok(())
    }

    /// Hooks for the WS loop; call after `eager()`.
    pub(crate) async fn hooks(&self) -> Result<Arc<NodeHooks>> {
        let pk = self.net().await?.pk.clone();
        let gv = self.gvisor().await.gv.clone();
        Ok(Arc::new(NodeHooks {
            guards: self.guards.clone(),
            rt: self.active_runtime(),
            limits: self.limits.clone(),
            pk,
            gv,
            gv_changed: self.gv_changed.clone(),
            roles: self.cfg.roles.clone(),
            tier: self.cfg.tier,
            topology: self.cfg.topology,
            ext_features: self.ext_features.clone(),
        }))
    }
}

/// Failed measurements in a row after which a running crun-direct sandbox is stopped.
const CRUN_MEASURE_FAILS_STOP: u32 = 2;

/// Over-limit counters carried between crun-direct disk passes: by sandbox key and by `vol_id`.
#[derive(Default)]
struct CrunFails {
    sandbox: std::collections::HashMap<String, u32>,
    volume: std::collections::HashMap<String, u32>,
}

/// One soft disk cap pass of crun-direct: bundle dirs against `disk_bytes`, then `/data` against its quota.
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
    let sandboxes =
        monitor::refresh_and_tick(crun, &crun.disk_meter, &all, 4, &mut fails.sandbox, cfg);
    let vols: Vec<_> = all
        .keys()
        .filter_map(|id| {
            let (vol, quota) = crun.volume_of(id)?;
            Some((id.clone(), id.clone(), vol, quota)) // crun-direct: key == id
        })
        .collect();
    let meter = &crun.volume_meter;
    // side by side: a slow sandbox `du` must not hold back a volume stop.
    // shortcut: one over both caps at once can be reported twice; and `volume_pass` still waits for the
    // slowest volume, as does the next pass for the slowest measurement.
    let volumes =
        crate::crun_direct::volumes::volume_pass(crun, &vols, meter, &mut fails.volume, cfg);
    let (mut ev, vol_ev) = tokio::join!(sandboxes, volumes);
    ev.extend(vol_ev);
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
        .crun_unscoped()
}

/// The usage log gets every event; the server never hears about local (`l-`) sandboxes.
fn report_node_events(ev: Vec<NodeEvent>, sink: &dyn EventSink, outbox: &Outbox) {
    for ev in ev {
        sink.emit(from_node_event(&ev));
        let (NodeEvent::DiskOver { key }
        | NodeEvent::CpuHot { key }
        | NodeEvent::Stopped { key }
        | NodeEvent::MeasureFailed { key }
        | NodeEvent::DiskUnmeasurable { key }) = &ev;
        if !key.starts_with("l-") {
            outbox.push(ev);
        }
    }
}

/// The real resources (podman, nft, proxy, pkgcache, monitor).
struct RealBoot {
    driver: crate::driver::DriverKind,
    topology: crate::recipe::Topology,
    active_rt: Option<Arc<dyn Runtime>>,
    /// Unscoped crun-direct handle for the disk monitor; None without a crun-direct driver.
    crun_mon: Option<Arc<crate::crun_direct::CrunDirectDriver>>,
    cfg_sock: std::path::PathBuf,
    state_dir: std::path::PathBuf,
    mcfg: monitor::MonitorCfg,
    recipe: crate::recipe::NodeRecipe,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    egress: Arc<Egress>,
    pkgcache_ready: Arc<AtomicBool>,
    work: Arc<WorkMeter>,
    guards: NodeGuards,
    #[cfg(feature = "runtime-podman")]
    lp: Arc<LocalPodman>,
    #[cfg(feature = "runtime-podman")]
    lp_mon: Arc<LocalPodman>,
    limits: Arc<LimitStore>,
    outbox: Outbox,
    events: EventCell,
    gv_changed: Arc<tokio::sync::Notify>,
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
            driver: cfg.driver,
            topology: cfg.topology,
            active_rt: None,
            crun_mon: None,
            cfg_sock: cfg.sock.clone(),
            state_dir: cfg.state_dir.clone(),
            mcfg: cfg.monitor.clone(),
            recipe,
            host_public,
            egress,
            pkgcache_ready: Arc::new(AtomicBool::new(false)),
            work,
            guards,
            #[cfg(feature = "runtime-podman")]
            lp,
            #[cfg(feature = "runtime-podman")]
            lp_mon,
            limits,
            outbox: Default::default(),
            events: Default::default(),
            gv_changed: Default::default(),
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

#[async_trait::async_trait]
impl Boot for RealBoot {
    async fn net(&self) -> Result<NetState> {
        if self.driver == crate::driver::DriverKind::RunscDirect {
            // runsc-direct runs sandboxes without Podman socket or nft egress
            return Ok(NetState { pk: None });
        }
        if self.driver == crate::driver::DriverKind::CrunDirect {
            // crun-direct skips Podman bridge & nftables, but still serves local proxy & pkgcache
            // for pasta --splice-only loopback forwarders.
            let mut pc = ProxyCfg::new(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                self.recipe.proxy_port,
            )));
            pc.host_public = self.host_public.clone();
            proxy::serve(pc, self.egress.table.clone());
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
            return Ok(NetState { pk });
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
            let found = bring_up(&self.egress, &self.lp).await?;
            self.confirm_direct_egress().await;
            for f in found {
                if let (None, Some(d)) = (self.limits.snapshot().get(&f.key), f.disk_bytes) {
                    self.limits.set(&f.key, d, f.free);
                }
            }
            let mut pc = ProxyCfg::new(std::net::SocketAddr::from((
                [0, 0, 0, 0],
                self.recipe.proxy_port,
            )));
            pc.host_public = self.host_public.clone();
            proxy::serve(pc, self.egress.table.clone());
            let pk = start_pkgcache(
                &self.recipe,
                self.egress.table.clone(),
                self.host_public.clone(),
            )
            .await
            .map(Arc::new);
            if let Some(h) = pk.clone() {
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

    async fn gvisor(&self) -> GvState {
        if self.driver == crate::driver::DriverKind::RunscDirect {
            // runsc binary was already verified fail-closed in NodeCore::new; do not probe podman.sock
            return GvState {
                gv: Arc::new(RwLock::new(vec!["gvisor".to_string()])),
            };
        }
        if self.driver == crate::driver::DriverKind::CrunDirect {
            // crun-direct does not use Podman or gVisor; do not probe podman.sock
            return GvState {
                gv: Arc::new(RwLock::new(vec![])),
            };
        }
        #[cfg(not(feature = "runtime-podman"))]
        {
            // no probe: the create gate of `guards` stays closed
            GvState {
                gv: Arc::new(RwLock::new(vec![])),
            }
        }
        #[cfg(feature = "runtime-podman")]
        {
            if self.topology == crate::recipe::Topology::Sibling {
                // Host Podman owns ct-runsc and cgroup delegation; container-local HostView does not reflect host cgroups/runsc.
                let mut recipe = self.recipe.clone();
                recipe.gvisor_ready = true;
                self.lp.set_gvisor(&recipe);
                return GvState {
                    gv: Arc::new(RwLock::new(vec!["gvisor".to_string()])),
                };
            }
            crate::gvisor::ensure_installed(&self.state_dir, &self.recipe.gvisor);
            let mut recipe = self.recipe.clone();
            let gv = crate::gvisor::probe_node(&self.cfg_sock, &self.state_dir, &mut recipe).await;
            self.lp.set_gvisor(&recipe); // opens (or keeps closed) the create gate for every clone of lp
            let gv = Arc::new(RwLock::new(gv));
            if !recipe.gvisor_ready {
                // A failure may be transient (podman not up yet, canary clash): retry with backoff until PASS (fail closed meanwhile),
                // then open the create gate and force a reconnect so the next Hello advertises `gvisor`.
                let (gvs, lp, sock, state, changed) = (
                    gv.clone(),
                    self.lp.clone(),
                    self.cfg_sock.clone(),
                    self.state_dir.clone(),
                    self.gv_changed.clone(),
                );
                let base = self.recipe.clone();
                tokio::spawn(async move {
                    let n = crate::gvisor::retry_until(
                        || {
                            let (gvs, lp, sock, state) =
                                (gvs.clone(), lp.clone(), sock.clone(), state.clone());
                            let mut r = base.clone();
                            async move {
                                let f = crate::gvisor::probe_node(&sock, &state, &mut r).await;
                                lp.set_gvisor(&r); // gate first: never advertise before creates are accepted
                                *gvs.write().unwrap() = f;
                                r.gvisor_ready
                            }
                        },
                        crate::gvisor::retry_delay,
                    )
                    .await;
                    tracing::info!("gvisor ready after {n} retries; re-advertising");
                    changed.notify_one();
                });
            }
            GvState { gv }
        }
    }

    fn monitor(&self) {
        if let Some(crun) = self.crun_mon.clone() {
            // shortcut: soft cap only (a sandbox can overshoot until the next pass). A hard per-sandbox quota needs
            // project quota (CAP_SYS_ADMIN); the root helper in `disk_quota` only covers podman's storage.
            let (limits, outbox, events, mcfg) = (
                self.limits.clone(),
                self.outbox.clone(),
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
                    report_node_events(ev, &*sink_of(&events), &outbox);
                }
            });
        }
        if self.driver == crate::driver::DriverKind::CrunDirect {
            if self.crun_mon.is_none() {
                tracing::error!("crun-direct: no driver handle, disk limits are not enforced");
            }
            return;
        }
        // shortcut: the disk monitor and quota bring-up only cover podman containers.
        #[cfg(feature = "runtime-podman")]
        {
            // hard disk cap bring-up lives here so every path that starts sandboxes (create, start, link) gets it
            start_disk_quota(self.lp.clone(), self.gv_changed.clone());
            let (lp, outbox, mcfg, limits, work) = (
                self.lp_mon.clone(),
                self.outbox.clone(),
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
                        report_node_events(ev, &*sink_of(&events), &outbox);
                    }
                    let ev = monitor::tick(&*lp, &soft, &mut fails, &mcfg).await;
                    report_node_events(ev, &*sink_of(&events), &outbox);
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
        if self.driver != crate::driver::DriverKind::CrunDirect {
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
        if matches!(
            self.driver,
            crate::driver::DriverKind::RunscDirect | crate::driver::DriverKind::CrunDirect
        ) {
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
        async fn gvisor(&self) -> GvState {
            self.gv.fetch_add(1, SeqCst);
            tokio::task::yield_now().await;
            GvState {
                gv: Arc::new(RwLock::new(vec!["gvisor".into()])),
            }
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
        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.path().join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(d.path().join("l.json")));
        (
            d,
            NodeCore::assemble(cfg, #[cfg(feature = "runtime-podman")] lp, limits, Default::default(), Default::default(), b),
        )
    }

    fn joint_cfg(d: &std::path::Path, driver: crate::driver::DriverKind) -> AgentCfg {
        AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        }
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
            crate::front::Owner::Server,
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
            let scoped = boot.lp.scoped(crate::front::Owner::Local);
            assert!(scoped.effective_recipe().gvisor_ready);
            assert!(Arc::ptr_eq(
                scoped.guards().staging().unwrap(),
                boot.guards.staging().unwrap()
            ));
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[test]
    fn standalone_limits_reach_scoped_runtime_handles() {
        let (_d, c) = core(Default::default());
        let server = c.runtime(crate::front::Owner::Server);
        assert!(server.guards().local_use().is_none());
        let sa = c.standalone().unwrap();
        assert!(Arc::ptr_eq(server.guards().local_use().unwrap(), &sa));
        assert!(Arc::ptr_eq(c.guards.local_use().unwrap(), &sa));
    }

    #[cfg(not(feature = "runtime-podman"))]
    #[tokio::test]
    async fn podman_runtime_handle_rejects_instead_of_panicking() {
        let (_d, c) = core(Arc::new(Count::default()));
        let rt = c.active_runtime_for(crate::front::Owner::Local);
        assert!(!rt.isolated_ready());
        assert!(matches!(
            rt.list().await,
            Err(ctcommon::RtError::Rejected(m)) if m == "driver podman not built (enable feature runtime-podman)"
        ));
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
                key: "k".into(),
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
                data: None,
                cpuset_cpus: None,
                io_weight: None,
                nice: None,
                gui: None,
                gpu: None,
                secrets: vec![],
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

    #[tokio::test]
    async fn eager_starts_everything_once_and_hooks_follow() {
        let b = Arc::new(Count::default());
        let (_d, c) = core(b.clone());
        c.eager().await.unwrap();
        c.eager().await.unwrap();
        let h = c.hooks().await.unwrap();
        assert_eq!(counts(&b), [1, 1, 1, 1]);
        assert!(h.pk.is_none() && h.gv.read().unwrap().contains(&"gvisor".to_string()));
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

    /// Extension OCI gVisor runtime on a non-podman node: runsc-direct with the verified binary, owner-scoped.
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
            crate::front::Owner::Server,
            || Some("/nonexistent/crun".into()),
            None,
            &c.guards,
        )
        .unwrap();
        let drv = reg.for_name("ct-gv").unwrap();
        assert_eq!(drv.kind(), DriverKind::RunscDirect);
        // the fake runsc at `rt.path` is what actually runs; the server handle refuses local keys
        let id = drv.create(&sample_spec("u1-a", "alpine")).await.unwrap();
        assert_eq!(id, "u1-a");
        assert!(drv.create(&sample_spec("l-a", "alpine")).await.is_err());
    }

    /// `--driver runsc-direct`: the link handle is Server-scoped, the local frontend gets its own Local scope.
    #[tokio::test]
    async fn runsc_direct_handles_are_owner_scoped() {
        use crate::driver::DriverKind;
        use crate::front::Owner;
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
            Owner::Server,
            || None,
            None,
            &core_mut.guards,
        )
        .unwrap();
        core_mut.active_driver = reg.for_kind(DriverKind::RunscDirect).unwrap();

        let link = c.active_runtime();
        let local = c.active_runtime_for(Owner::Local);
        link.create(&sample_spec("u1-a", "alpine")).await.unwrap();
        assert!(link.create(&sample_spec("l-a", "alpine")).await.is_err());
        local.create(&sample_spec("l-b", "alpine")).await.unwrap();
        let keys = |v: Vec<ctcommon::runtime::SandboxState>| {
            v.into_iter().map(|s| s.key).collect::<Vec<_>>()
        };
        assert_eq!(keys(local.list().await.unwrap()), ["l-b"]);
        assert_eq!(keys(link.list().await.unwrap()), ["u1-a"]);
        let server = c.active_runtime_for(Owner::Server);
        assert_eq!(keys(server.list().await.unwrap()), ["u1-a"]);
        assert!(local.remove("u1-a", true).await.is_err());
        // `has_running` sees both owners
        let boot = NodeCore::boot_runtime(&c.active_driver);
        assert_eq!(boot.list().await.unwrap().len(), 2);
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
            let e = ext_direct_driver(&c.cfg, &rt, None, crate::front::Owner::Server)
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
            crate::front::Owner::Server,
            || Some("/nonexistent/crun".into()),
            None,
            &c.guards,
        )
        .unwrap();
        assert!(reg.for_name("ct-gv").is_err(), "below floor must not register");
        let why = |cfg: &AgentCfg, rt| {
            ext_direct_driver(cfg, rt, None, crate::front::Owner::Server)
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
            crate::front::Owner::Server,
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

    #[tokio::test]
    async fn pty_backend_fails_closed_without_a_pty_path() {
        use crate::driver::DriverKind;
        for kind in [DriverKind::RunscDirect, DriverKind::External] {
            let (_d, mut c) = core(Arc::new(Count::default()));
            Arc::get_mut(&mut c).unwrap().cfg.driver = kind;
            let pty = NodeCore::make_pty_backend(&c.cfg, #[cfg(feature = "runtime-podman")] &c.lp);
            let e = pty.open("sb", 80, 24).await.err().expect("must refuse");
            assert_eq!(
                e,
                ctcommon::RtError::Rejected("terminal_unsupported".into())
            );
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[test]
    fn node_core_driver_podman_default() {
        let (_d, c) = core(Arc::new(Count::default()));
        assert_eq!(c.active_driver().kind(), crate::driver::DriverKind::Podman);
        assert_eq!(c.active_driver().name(), "podman");
        assert!(!c.active_driver().supports_fast_lane());
        let reg = c.driver_registry(crate::front::Owner::Server).unwrap();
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
            c.active_runtime_for(crate::front::Owner::Local);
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
            ("l-odd", r#"{"owner":"Local"}"#),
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
            crate::crun_direct::CrunDirectDriver::new(ccfg)
                .scoped_to(Some(crate::front::Owner::Server)),
        );
        let cfg = || AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::CrunDirect,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(LocalPodman::new(cfg().sock, cfg().recipe));
        let limits = Arc::new(LimitStore::open(d.join("l.json")));
        let core = NodeCore::assemble_with_driver(
            cfg(),
            #[cfg(feature = "runtime-podman")]
            lp,
            limits,
            Default::default(),
            Default::default(),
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
    async fn node_core_crun_splits_owners_and_boot_sees_both() {
        use crate::front::Owner;
        let d = tempfile::tempdir().unwrap();
        let (c, cfg) = crun_core(d.path());

        let local = c.active_runtime_for(Owner::Local);
        assert_eq!(keys(&local).await, ["l-a"]);
        let link = c.active_runtime();
        assert_eq!(keys(&link).await, ["u1-a"]);
        let hooks = c.hooks().await.unwrap();
        assert_eq!(keys(&hooks.rt).await, ["u1-a"]);
        for bad in ["u1-junk", "l-odd"] {
            for rt in [&local, &link] {
                assert!(matches!(rt.inspect(bad).await, Err(ctcommon::runtime::RtError::NotFound)));
            }
        }

        // the only running sandbox is local
        let mut boot = RealBoot::new(&cfg);
        boot.active_rt = Some(NodeCore::boot_runtime(&c.active_driver));
        assert_eq!(keys(boot.active_rt.as_ref().unwrap()).await, ["l-a", "u1-a"]);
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

    /// The daemon's monitor enforces the soft cap on local and server sandboxes, through the server-scoped
    /// registry driver, and only tells the server about its own.
    #[tokio::test]
    async fn crun_monitor_stops_over_cap_and_keeps_local_off_the_outbox() {
        use crate::events::{EventKind, VecSink};
        const VOL: &str = "0123456789abcdef0123456789abcdef";
        let d = tempfile::tempdir().unwrap();
        let vol_meta = format!(r#"{{"owner":"server","vol_id":"{VOL}","quota_bytes":1000}}"#);
        let ccfg = disk_fixture(
            d.path(),
            &[
                ("u1-a", r#"{"owner":"server","disk_bytes":4096}"#),
                ("l-a", r#"{"owner":"local","disk_bytes":4096}"#),
                ("u1-ok", r#"{"owner":"server"}"#),
                ("u1-v", &vol_meta),
            ],
        );
        for id in ["u1-a", "l-a", "u1-ok"] {
            let f = ccfg.state_root.join("bundles").join(id).join("upper/f");
            std::fs::write(f, vec![7u8; 100_000]).unwrap();
        }
        let volumes = ccfg.layout.as_ref().unwrap().volumes_dir();
        let data = crate::crun_direct::volumes::ensure_volume(&volumes, VOL, "n", 1000)
            .unwrap()
            .data_dir;
        std::fs::write(data.join("f"), vec![7u8; 100_000]).unwrap();
        let drv: Arc<dyn crate::driver::SandboxDriver> = Arc::new(
            crate::crun_direct::CrunDirectDriver::new(ccfg)
                .scoped_to(Some(crate::front::Owner::Server)),
        );
        let mut cfg = joint_cfg(d.path(), crate::driver::DriverKind::CrunDirect);
        cfg.monitor.interval = Duration::from_millis(50);
        let mut boot = RealBoot::new(&cfg);
        boot.crun_mon = drv.crun_unscoped();
        let sink = Arc::new(VecSink::default());
        assert!(boot.events.set(sink.clone()).is_ok());

        boot.monitor();
        let stopped = || {
            ["u1-a", "l-a", "u1-v"]
                .iter()
                .all(|id| d.path().join(format!("{id}.dead")).exists())
        };
        for _ in 0..200 {
            if stopped() && sink.0.lock().unwrap().len() >= 6 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(stopped(), "over-cap sandboxes must be stopped");
        assert!(!d.path().join("u1-ok.dead").exists(), "under the 2 GiB default");
        let mut over: Vec<String> = sink
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == EventKind::DiskOver)
            .filter_map(|e| e.sb.clone())
            .collect();
        over.sort();
        assert_eq!(over, ["l-a", "u1-a", "u1-v"]);
        let sent = format!("{:?}", boot.outbox.drain());
        assert!(sent.contains("\"u1-a\"") && sent.contains("\"u1-v\""), "{sent}");
        assert!(!sent.contains("\"l-a\""), "{sent}");
        assert!(!boot.guards.quota_state().is_ready(), "a soft cap never advertises disk-hard");
    }

    #[tokio::test]
    async fn crun_disk_pass_stops_a_sandbox_that_stays_unmeasurable() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let d = tempfile::tempdir().unwrap();
        let ccfg = disk_fixture(d.path(), &[("u1-a", r#"{"owner":"server"}"#)]);
        let locked = ccfg.state_root.join("bundles/u1-a/upper/locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0)).unwrap();
        let crun = crate::crun_direct::CrunDirectDriver::new(ccfg);
        let limits = LimitStore::open(d.path().join("l.json"));
        // the node-wide default (6) does not apply to crun-direct
        let cfg = monitor::MonitorCfg::default();
        let mut fails = CrunFails::default();
        let dead = d.path().join("u1-a.dead");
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
                ("u1-slow", r#"{"owner":"server"}"#),
                ("u1-big", r#"{"owner":"server","disk_bytes":4096}"#),
            ],
        );
        ccfg.monitor_interval = Duration::from_secs(5);
        std::fs::write(&ccfg.nsenter_bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::write(ccfg.state_root.join("bundles/u1-big/upper/f"), vec![7u8; 100_000]).unwrap();
        let locked = ccfg.state_root.join("bundles/u1-slow/upper/locked");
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
        let after_first = (dead("u1-big"), dead("u1-slow"));
        crun_disk_pass(&crun, &limits, &mut fails, &cfg).await;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(after_first, (true, false));
        assert!(dead("u1-slow"));
        assert!(first < Duration::from_secs(8), "du timeout must follow the interval: {first:?}");
    }

    /// A podman node with `allow_unsafe = ["crun"]` also has crun sandboxes: they keep their soft cap, and a
    /// daemon restart finds them running.
    #[tokio::test]
    async fn crun_sandboxes_are_capped_when_the_default_driver_is_podman() {
        let d = tempfile::tempdir().unwrap();
        let ccfg = disk_fixture(d.path(), &[("u1-a", r#"{"owner":"server","disk_bytes":4096}"#)]);
        std::fs::write(ccfg.state_root.join("bundles/u1-a/upper/f"), vec![7u8; 100_000]).unwrap();
        let mut cfg = joint_cfg(d.path(), crate::driver::DriverKind::Podman);
        cfg.monitor.interval = Duration::from_millis(50);
        let mut boot = RealBoot::new(&cfg);
        boot.crun_mon = Some(Arc::new(crate::crun_direct::CrunDirectDriver::new(ccfg)));
        assert!(boot.has_running().await.unwrap(), "running crun sandbox needs the monitor");
        boot.monitor();
        let dead = d.path().join("u1-a.dead");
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
                crate::front::Owner::Server,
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
                ("u1-slow", r#"{"owner":"server"}"#),
                ("u1-big", r#"{"owner":"server","disk_bytes":4096}"#),
            ],
        );
        ccfg.monitor_interval = Duration::from_secs(5);
        std::fs::write(&ccfg.nsenter_bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::write(ccfg.state_root.join("bundles/u1-big/upper/f"), vec![7u8; 100_000]).unwrap();
        let locked = ccfg.state_root.join("bundles/u1-slow/upper/locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0)).unwrap();
        let crun = crate::crun_direct::CrunDirectDriver::new(ccfg);
        let limits = LimitStore::open(d.path().join("l.json"));
        let cfg = monitor::MonitorCfg::default();
        let mut fails = CrunFails::default();
        let dead = d.path().join("u1-big.dead");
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
        let ccfg = disk_fixture(d.path(), &[("u1-a", meta)]);
        let bundle = ccfg.state_root.join("bundles/u1-a");
        std::fs::write(bundle.join("console.log"), vec![7u8; 1_000_000]).unwrap();
        let crun = crate::crun_direct::CrunDirectDriver::new(ccfg);
        let limits = LimitStore::open(d.path().join("l.json"));
        let ev = crun_disk_pass(&crun, &limits, &mut CrunFails::default(), &Default::default()).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(std::fs::metadata(bundle.join("console.log")).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(bundle.join("console.log.1")).unwrap().len(), 100_000);
        assert!(crun.disk_meter.work("u1-a").await.unwrap() >= 100_000);
    }

    #[test]
    fn local_events_never_reach_the_outbox() {
        let sink = crate::events::VecSink::default();
        let outbox = Outbox::default();
        let ev = ["l-a", "u1-a"]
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
        report_node_events(ev, &sink, &outbox);
        assert_eq!(sink.0.lock().unwrap().len(), 10);
        let sent = format!("{:?}", outbox.drain());
        assert!(sent.contains("u1-a") && !sent.contains("l-a"), "{sent}");
    }

    /// A linked node that also runs local sandboxes must not advertise what they hold to the server.
    #[tokio::test]
    async fn crun_server_capacity_subtracts_local_use() {
        use crate::front::Owner;
        let d = tempfile::tempdir().unwrap();
        let (mut c, _) = crun_core(d.path());
        let reg = NodeCore::build_driver_registry(
            &c.cfg,
            #[cfg(feature = "runtime-podman")]
            &c.lp,
            &c.runtimes,
            Default::default(),
            Default::default(),
            Owner::Server,
            || Some("/bin/true".into()),
            None,
            &c.guards,
        )
        .unwrap();
        Arc::get_mut(&mut c).unwrap().active_driver =
            reg.for_kind(crate::driver::DriverKind::CrunDirect).unwrap();
        let sa = c.standalone().unwrap();
        let local = c.active_runtime_for(Owner::Local);
        // the seeded `l-a` sandbox is what local use holds
        let used = sa.used(&*local).await.unwrap();
        assert!(used.0 > 0.0 && used.1 > 0, "{used:?}");

        let total = local.capacity().await.unwrap();
        let server = c.active_runtime().capacity().await.unwrap();
        assert_eq!(server.memory_bytes, total.memory_bytes - used.1);
        assert_eq!(server.cpus, (total.cpus - used.0).max(0.0));
        // free space may move a little between the two calls, far less than the local disk limit
        assert!(used.2 > 1 << 30, "{used:?}");
        assert!(
            server.disk_bytes.abs_diff(total.disk_bytes) < used.2 / 2,
            "server={} total={} local={}",
            server.disk_bytes,
            total.disk_bytes,
            used.2
        );
    }

    /// Default policy (min_isolation = gvisor, no allow_unsafe): crun-direct refuses server sandboxes (create, start,
    /// restart) and still runs local ones.
    #[tokio::test]
    async fn crun_direct_server_honours_isolation_floor() {
        use crate::front::Owner;
        use crate::runsc_direct::tests::sample_spec;
        let d = tempfile::tempdir().unwrap();
        // local rootfs + existing bundles: a create that passes the floor stops at "already exists", no pull
        std::fs::create_dir_all(d.path().join("rootfs/alpine")).unwrap();
        for id in ["u1-new", "l-new"] {
            std::fs::create_dir_all(d.path().join("crun/bundles").join(id)).unwrap();
        }
        let (mut c, _) = crun_core(d.path());
        // (policy allow_unsafe crun, test switch)
        for (unsafe_crun, for_tests) in [(false, false), (true, false), (false, true)] {
            let recipe = &mut Arc::get_mut(&mut c).unwrap().cfg.recipe;
            (recipe.allow_unsafe_crun, recipe.allow_crun_for_tests) = (unsafe_crun, for_tests);
            let allow = unsafe_crun || for_tests;
            let reg = NodeCore::build_driver_registry(
                &c.cfg,
                #[cfg(feature = "runtime-podman")]
                &c.lp,
                &c.runtimes,
                Default::default(),
                Default::default(),
                Owner::Server,
                || Some("/bin/true".into()),
                None,
                &c.guards,
            )
            .unwrap();
            let link = reg.for_kind(crate::driver::DriverKind::CrunDirect).unwrap();
            let local = link.scoped(Some(Owner::Local)).unwrap();
            for (rt, id) in [(link.scoped(Some(Owner::Server)).unwrap(), "u1-new"), (local, "l-new")] {
                let e = rt.create(&sample_spec(id, "alpine")).await.unwrap_err();
                let refused = !allow && id == "u1-new";
                let want = if refused { "isolation_below_floor" } else { "already exists" };
                assert!(e.to_string().contains(want), "allow={allow} {id}: {e}");
                for r in [rt.start(id).await, rt.restart(id).await] {
                    let got = r.err().map(|e| e.to_string()).unwrap_or_default();
                    assert_eq!(got.contains("isolation_below_floor"), refused, "allow={allow} {id}: {got}");
                }
            }
        }
    }

    /// Server sandboxes left over below the floor: no op runs or feeds them, and daemon boot stops the running ones.
    #[tokio::test]
    async fn crun_server_leftovers_below_floor_are_refused_and_stopped() {
        use crate::front::Owner;
        use crate::pty_table::PtyBackend as _;
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let (mut c, _) = crun_core(d.path());
        let log = d.path().join("calls");
        let crun = d.path().join("logging-crun");
        std::fs::write(
            &crun,
            format!(
                "#!/bin/sh\necho \"$*\" >> {}\ncase \"$*\" in *\" state \"*) echo '{{\"status\":\"running\"}}';; esac\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&crun, std::fs::Permissions::from_mode(0o755)).unwrap();
        for allow in [true, false] {
            std::fs::write(&log, "").unwrap();
            Arc::get_mut(&mut c).unwrap().cfg.recipe.allow_unsafe_crun = allow;
            let crun = crun.clone();
            let mut ccfg = crate::crun_direct::CrunDirectCfg::new(d.path().join("crun"), d.path().join("rootfs"));
            ccfg.crun_bin = crun;
            ccfg.refuse_server = !allow;
            Arc::get_mut(&mut c).unwrap().active_driver = Arc::new(
                crate::crun_direct::CrunDirectDriver::new(ccfg).scoped_to(Some(Owner::Server)),
            );
            c.stop_below_floor().await;
            let calls = std::fs::read_to_string(&log).unwrap();
            assert_eq!(calls.contains("kill u1-a"), !allow, "allow={allow}: {calls}");
            assert!(!calls.contains("l-a"), "local sandboxes are left alone: {calls}");

            let rt = c.active_runtime();
            let req = ctcommon::ExecReq {
                argv: vec!["true".into()],
                env: Default::default(),
                workdir: None,
                timeout_secs: 5,
                cap: 1024,
            };
            let results = [
                ("exec", rt.exec("u1-a", req).await.err()),
                ("unpause", rt.unpause("u1-a").await.err()),
                ("archive_put", rt.archive_put("u1-a", "/work", vec![]).await.err()),
                ("xfer_put_commit", rt.xfer_put_commit("u1-a", "x", "/work/f", false, 1).await.err()),
                ("xfer_get_open", rt.xfer_get_open("u1-a", "x", "/work/f", false, 1).await.err()),
            ];
            for (op, e) in results {
                let got = e.map(|e| e.to_string()).unwrap_or_default();
                assert_eq!(got.contains("isolation_below_floor"), !allow, "allow={allow} {op}: {got}");
            }
        }
        let pty = crate::pty_table::CrunPtyBackend::new("/bin/true".into(), d.path().join("crun").join("root"))
            .refusing_server(true);
        let e = pty.open("u1-a", 80, 24).await.err().expect("pty must be refused");
        assert!(e.to_string().contains("isolation_below_floor"), "{e}");
    }

    #[tokio::test]
    async fn crun_pty_opens_server_sandboxes_only() {
        use crate::pty_table::PtyBackend as _;
        let d = tempfile::tempdir().unwrap();
        crun_core(d.path());
        let pty = crate::pty_table::CrunPtyBackend::new(
            std::path::PathBuf::from("/bin/true"),
            d.path().join("crun").join("root"),
        );
        assert!(pty.open("u1-a", 80, 24).await.is_ok());
        for id in ["l-a", "u1-junk", "l-odd"] {
            assert!(matches!(pty.open(id, 80, 24).await, Err(ctcommon::runtime::RtError::NotFound)));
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

        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.path().join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::RunscDirect,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        #[cfg(feature = "runtime-podman")]
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(d.path().join("l.json")));
        let c = NodeCore::assemble_with_driver(
            cfg,
            #[cfg(feature = "runtime-podman")]
            lp,
            limits,
            Default::default(),
            Default::default(),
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
        let rt_local = c.active_runtime_for(crate::front::Owner::Local);
        assert!(rt_local.isolated_ready());
    }

    #[tokio::test]
    async fn real_boot_runsc_direct_net_skips_podman_socket() {
        let d = tempfile::tempdir().unwrap();
        let make_cfg = |driver| AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.path().join("missing-podman.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        let boot_direct = RealBoot::new(&make_cfg(crate::driver::DriverKind::RunscDirect));
        let net = boot_direct
            .net()
            .await
            .expect("runsc-direct net() must not require podman.sock");
        assert!(net.pk.is_none());
        let gv = boot_direct.gvisor().await;
        assert!(gv.gv.read().unwrap().contains(&"gvisor".to_string()));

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

        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.path().join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Sibling,
            host_state_dir: Some(std::path::PathBuf::from("/host/ctnode")),
            ext_dir: Some(ext_dir),
            ext_trusted_keys: vec![crate::ext_host::test_sign::mk_pub()],
        };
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
        AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: Some(ext_dir),
            ext_trusted_keys: vec![
                crate::ext_host::test_sign::mk_pub(),
                crate::runtime_ext::tests::PK.to_string(),
            ],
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
            key: "k".into(),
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
            data: None,
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
        };
        assert_eq!(
            crate::spec::check_create(&s, &r),
            Err("isolation_below_floor".to_string())
        );
    }

    #[tokio::test]
    async fn node_core_start_sibling_without_host_state_dir_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe: Default::default(),
            sock: d.path().join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Sibling,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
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
        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe,
            sock: d.path().join("no.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        let boot = RealBoot::new(&cfg);
        let scoped = boot.lp.scoped(crate::front::Owner::Local);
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
            .runtime_for(crate::front::Owner::Server, Some("gvisor"))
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
            .runtime_for(crate::front::Owner::Server, Some("gvisor"))
            .is_ok());

        // Extension runtime is registered in parallel and only selected when explicitly requested.
        let fake_kvm = d.path().join("fake-kvm");
        std::fs::write(&fake_kvm, b"").unwrap();
        let reg = core.driver_registry(crate::front::Owner::Server).unwrap();
        assert_eq!(reg.extension_names(), vec!["ct-kvm"]);
        assert_eq!(reg.default_driver().unwrap().name(), "podman");
        assert!(core
            .runtime_for_with_kvm_device(crate::front::Owner::Server, Some("ct-kvm"), &fake_kvm,)
            .is_ok());

        // Extension driver must inherit direct_egress guard state from core.lp.
        core.lp.set_direct_egress(true);
        let ext_lp = core
            .lp
            .scoped_with_recipe(crate::front::Owner::Server, core.cfg.recipe.clone());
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
            .runtime_for(crate::front::Owner::Server, Some("no-such-rt"))
            .err()
            .expect("unknown driver runtime must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("unsupported runtime")),
            "{err}"
        );

        // Explicit KVM runtime must fail closed when /dev/kvm is unavailable (never downgrade to gvisor/runc).
        let missing_kvm = d.path().join("no-kvm");
        let err = core
            .runtime_for_with_kvm_device(crate::front::Owner::Server, Some("ct-kvm"), &missing_kvm)
            .err()
            .expect("ct-kvm without /dev/kvm must fail closed");
        assert!(
            matches!(err, ctcommon::RtError::Rejected(ref m) if m.contains("kvm runtime unavailable: ct-kvm")),
            "{err}"
        );

        // Explicit unregistered VM runtime must also fail closed even when /dev/kvm is accessible.
        let err = core
            .runtime_for_with_kvm_device(
                crate::front::Owner::Server,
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
            .runtime_for(crate::front::Owner::Server, Some("ct-badsha"))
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
    async fn real_boot_net_crun_direct_starts_proxy_without_podman_or_nft() {
        let d = tempfile::tempdir().unwrap();
        let mut recipe = crate::recipe::NodeRecipe::default();
        recipe.proxy_port = 0; // ephemeral port so test never collides
        recipe.pkg_cache.enabled = false;
        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "https://s.example/node".parse().unwrap(),
                node_id: "n".into(),
                node_token: "t".into(),
                server_secret: "s".into(),
            },
            recipe,
            sock: d.path().join("nonexistent-podman.sock"),
            monitor: monitor::MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: d.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::Burst,
            driver: crate::driver::DriverKind::CrunDirect,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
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
/// with no network (`--network=none`), and sees only `owner`'s sandboxes.
// shortcut: no disk quota on the rw `/work` bind (disk_used/stats unsupported, capacity not reduced):
// do not wire this into production dispatch until disk quota exists.
fn ext_direct_driver(
    cfg: &AgentCfg,
    rt: &crate::runtime_ext::RegisteredRuntime,
    rootfs_env: Option<&std::path::Path>,
    owner: crate::front::Owner,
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
        crate::runsc_direct::RunscDirectDriver::new(rcfg).scoped_to(Some(owner)),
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
