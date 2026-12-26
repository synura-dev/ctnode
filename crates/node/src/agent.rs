//! RPC dispatch onto a `Runtime`, after-op bookkeeping, egress and package cache wiring.
use crate::egress::proxy::{SystemResolver, TcpConnector};
#[cfg(feature = "runtime-podman")]
use crate::local::LocalPodman;
use crate::monitor::{LimitStore, MonitorCfg};
use crate::pkgcache::{
    metrics::Metrics, serve_bound, server::ServerCfg, store::Store, upstream::UpstreamCfg,
};
use crate::recipe::NodeRecipe;
use crate::spec::{aptroot_cfg_dir, aptroot_cfg_files, pkgcache_cfg_dir, pkgcache_cfg_files};
#[cfg(all(test, feature = "runtime-podman"))]
use crate::wire::Applier;
use crate::wire::SandboxTable;
#[cfg(feature = "runtime-podman")]
use crate::wire::{self, Egress};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ctcommon::proto::{RpcOk, RpcOp};
use ctcommon::{EgressPolicy, RtError, Runtime};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
#[cfg(any(test, feature = "runtime-podman"))]
use std::time::Duration;

pub struct AgentCfg {
    pub recipe: NodeRecipe,
    pub sock: PathBuf,
    pub monitor: MonitorCfg,
    /// limits.json lives here
    pub state_dir: PathBuf,
    /// Sandbox runtime driver (default: podman)
    pub driver: crate::driver::DriverKind,
    /// Node container topology (default: nested)
    pub topology: crate::recipe::Topology,
    /// Host path corresponding to `state_dir` when `topology == Topology::Sibling`
    pub host_state_dir: Option<PathBuf>,
    /// Optional directory containing extension manifests (`*.toml`)
    pub ext_dir: Option<PathBuf>,
    /// Minisign pubkeys (base64) the node owner trusts for extension binaries; never read from manifests
    pub ext_trusted_keys: Vec<String>,
}

#[cfg(test)]
impl AgentCfg {
    /// Podman, nested, default recipe, monitor effectively idle; override with struct update syntax.
    pub(crate) fn test(state_dir: &std::path::Path) -> AgentCfg {
        AgentCfg {
            recipe: Default::default(),
            sock: state_dir.join("no.sock"),
            monitor: MonitorCfg {
                interval: Duration::from_secs(3600),
                disk_fails_stop: 3,
                measure_fails_stop: 6,
                cpu_hot_secs: 0,
            },
            state_dir: state_dir.to_path_buf(),
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        }
    }
}

pub async fn dispatch(rt: &dyn Runtime, op: RpcOp) -> Result<RpcOk, RtError> {
    dispatch_with_policy(rt, op, &ctcommon::PortPolicy::default()).await
}

pub async fn dispatch_with_policy(
    rt: &dyn Runtime,
    op: RpcOp,
    port_policy: &ctcommon::PortPolicy,
) -> Result<RpcOk, RtError> {
    Ok(match op {
        RpcOp::Create { spec } => {
            if spec.egress == ctcommon::EgressPolicy::None && !rt.supports("egress_none") {
                return Err(RtError::Rejected(format!(
                    "egress none not supported by driver {}",
                    rt.driver_name()
                )));
            }
            if !spec.ports.is_empty() {
                ctcommon::validate_ports_with_policy(&spec.ports, port_policy)
                    .map_err(RtError::Rejected)?;
                if !rt.supports("ports") {
                    return Err(RtError::Rejected(format!(
                        "ports not supported yet by driver {}",
                        rt.driver_name()
                    )));
                }
            }
            RpcOk::Id {
                id: rt.create(&spec).await?,
            }
        }
        RpcOp::Start { id } => unit(rt.start(&id).await)?,
        RpcOp::Stop { id, timeout_secs } => unit(rt.stop(&id, timeout_secs).await)?,
        RpcOp::Pause { id } => unit(rt.pause(&id).await)?,
        RpcOp::Unpause { id } => unit(rt.unpause(&id).await)?,
        RpcOp::Update { id, patch } => unit(rt.update(&id, patch).await)?,
        RpcOp::Restart { id } => unit(rt.restart(&id).await)?,
        RpcOp::Remove { id, purge_work } => unit(rt.remove(&id, purge_work).await)?,
        RpcOp::Find { key } => RpcOk::MaybeId {
            id: rt.find(&key).await?,
        },
        RpcOp::List {} => RpcOk::List {
            items: rt.list().await?,
        },
        RpcOp::Inspect { id } => RpcOk::Info {
            info: rt.inspect(&id).await?,
        },
        RpcOp::Logs { id, tail } => RpcOk::Bytes {
            data: rt.logs(&id, tail).await?,
        },
        RpcOp::Stats { id } => RpcOk::Json {
            v: rt.stats(&id).await?,
        },
        RpcOp::DiskUsed { id } => RpcOk::Disk {
            bytes: rt.disk_used(&id).await?,
        },
        RpcOp::Exec { id, req } => RpcOk::Exec {
            out: rt.exec(&id, req).await?,
        },
        RpcOp::ArchivePut { id, dir, tar_b64 } => {
            let tar = STANDARD
                .decode(tar_b64.as_bytes())
                .map_err(|_| RtError::Rejected("bad base64".into()))?;
            unit(rt.archive_put(&id, &dir, tar).await)?
        }
        RpcOp::Capacity {} => RpcOk::Capacity {
            cap: rt.capacity().await?,
        },
        // answered by `Hooks::local` (needs the node-side cache handle), never by the runtime
        RpcOp::PkgCacheStats {} | RpcOp::PkgCacheSet { .. } | RpcOp::Shell { .. } => {
            return Err(RtError::Rejected("unsupported_op".into()))
        }
        RpcOp::XferPutOpen { xfer, max } => unit(rt.xfer_put_open(&xfer, max).await)?,
        RpcOp::XferPutChunk {
            xfer,
            seq,
            data_b64,
        } => {
            let data = STANDARD
                .decode(data_b64.as_bytes())
                .map_err(|_| RtError::Rejected("bad base64".into()))?;
            unit(rt.xfer_put_chunk(&xfer, seq, data).await)?
        }
        RpcOp::XferPutCommit {
            id,
            xfer,
            path,
            archive,
            unpacked_max,
        } => {
            let (bytes, unpacked) = rt
                .xfer_put_commit(&id, &xfer, &path, archive, unpacked_max)
                .await?;
            RpcOk::XferDone { bytes, unpacked }
        }
        RpcOp::XferGetOpen {
            id,
            xfer,
            path,
            archive,
            max,
        } => RpcOk::XferSize {
            bytes: rt.xfer_get_open(&id, &xfer, &path, archive, max).await?,
        },
        RpcOp::XferGetRead { xfer, offset, len } => RpcOk::Bytes {
            data: rt.xfer_get_read(&xfer, offset, len).await?,
        },
        RpcOp::XferClose { xfer } => unit(rt.xfer_close(&xfer).await)?,
    })
}
fn unit(r: Result<(), RtError>) -> Result<RpcOk, RtError> {
    r.map(|_| RpcOk::Unit {})
}

/// Side effects around an RPC (egress table, limits). May turn a success into an error (fail closed).
#[async_trait::async_trait]
pub trait Hooks: Send + Sync {
    async fn after(&self, _op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
        res
    }
    /// Ops answered locally by the node (not the runtime); None = not mine.
    async fn local(&self, _op: &RpcOp) -> Option<Result<RpcOk, RtError>> {
        None
    }
}

/// Direct egress needs the node-side filter: only an applier command that worked enables it.
pub fn gate_direct(recipe: &mut NodeRecipe, applied: bool) {
    recipe.direct_egress_ready = applied;
}

/// The creating handle must carry the probed recipe (gvisor_ready gate used by check_create).
#[cfg(all(test, feature = "runtime-podman"))]
pub(crate) fn with_recipe(mut lp: LocalPodman, recipe: &NodeRecipe) -> Arc<LocalPodman> {
    lp.recipe = recipe.clone();
    Arc::new(lp)
}

/// Hard disk cap bring-up (no-op when `[disk_quota]` is off): ping the helper until it answers prjquota=true, then mark the
/// quota ready and re-apply the cap to existing containers that have no
/// confirmed record. Until then (or if a re-apply fails) those keys stay under the soft monitor.
#[cfg(feature = "runtime-podman")]
pub(crate) fn start_disk_quota(lp: Arc<LocalPodman>) {
    let Some(dq) = crate::disk_quota::DiskQuota::from_cfg(&lp.recipe.disk_quota) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            match dq.ping().await {
                Ok(()) => break,
                Err(e) => tracing::warn!("disk quota helper not ready: {e}; soft monitor stays on"),
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        lp.quota_state().set_ready(true);
        lp.reapply_disk_quota().await;
    });
}

/// Per-sandbox limits bookkeeping (egress state lives in `Egress`, driven by LocalPodman).
pub(crate) struct NodeHooks {
    /// Runtime of the active driver, given by the caller; there is no fallback.
    pub(crate) rt: Arc<dyn Runtime>,
    pub(crate) limits: Arc<LimitStore>,
    pub(crate) pk: Option<Arc<PkgCacheHandle>>,
}
#[async_trait::async_trait]
impl Hooks for NodeHooks {
    async fn local(&self, op: &RpcOp) -> Option<Result<RpcOk, RtError>> {
        local_pkgcache(self.pk.as_deref(), op)
    }
    async fn after(&self, op: &RpcOp, res: Result<RpcOk, RtError>) -> Result<RpcOk, RtError> {
        match (op, &res) {
            (RpcOp::Create { spec }, Ok(_)) => {
                self.limits.set(
                    &spec.key,
                    spec.disk_bytes,
                    spec.egress == EgressPolicy::ProxyAllowlist,
                );
            }
            (RpcOp::Remove { .. }, Ok(_)) => match self.rt.list().await {
                Ok(l) => {
                    let live: Vec<_> = l.iter().map(|s| s.key.clone()).collect();
                    for k in self.limits.snapshot().keys().filter(|k| !live.contains(k)) {
                        self.limits.remove(k);
                    }
                }
                Err(e) => tracing::warn!("limits cleanup after remove: {e}"),
            },
            _ => {}
        }
        res
    }
}

/// Startup egress: state from container labels first, then ONE apply; on failure nothing was applied.
// shortcut: Podman-only (egress rebuild reads container labels).
#[cfg(feature = "runtime-podman")]
pub async fn bring_up(egress: &Egress, lp: &LocalPodman) -> Result<Vec<wire::Found>> {
    egress
        .rebuild(lp)
        .await
        .context("egress state rebuild/apply")
}

/// Running package cache: bound address, its store/metrics, and the listener task.
pub struct PkgCacheHandle {
    /// Runtime override, memory only; false => pass-through (no store).
    pub enabled: Arc<std::sync::atomic::AtomicBool>,
    pub addr: std::net::SocketAddr,
    pub store: Arc<Store>,
    pub metrics: Arc<Metrics>,
    pub serve: tokio::task::JoinHandle<()>,
}

impl PkgCacheHandle {
    /// Aggregate counters + store totals only (no names, keys or paths).
    pub fn stats_json(&self) -> serde_json::Value {
        let mut v = self.metrics.snapshot();
        let s = self.store.stats();
        v["entries"] = s.entries.into();
        v["bytes"] = s.total_bytes.into();
        v
    }
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Writes the apt root-sandbox-user config that cache-off sandboxes mount (spec.rs mounts it only if the file exists).
/// Each step is attempted independently; failures are logged, never fatal.
pub fn write_aptroot_cfg(recipe: &NodeRecipe) {
    use std::os::unix::fs::PermissionsExt;
    let d = aptroot_cfg_dir(recipe);
    let (name, body) = aptroot_cfg_files();
    let f = d.join(&name);
    if let Err(e) = std::fs::create_dir_all(&d) {
        tracing::error!("aptroot cfg: mkdir {}: {e}", d.display());
        return;
    }
    if let Err(e) = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)) {
        tracing::error!("aptroot cfg: chmod dir {}: {e}", d.display());
    }
    if let Err(e) = std::fs::write(&f, body) {
        tracing::error!("aptroot cfg: write {}: {e}", f.display());
        return;
    }
    if let Err(e) = std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)) {
        tracing::error!("aptroot cfg: chmod {}: {e}", f.display());
    }
}

/// Starts the package cache if enabled, binding `0.0.0.0:<port>`. None when disabled, or on a setup/bind error (the cache is optional).
pub async fn start_pkgcache(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
) -> Option<PkgCacheHandle> {
    start_pkgcache_on(recipe, table, host_public, [0, 0, 0, 0]).await
}

/// Starts the package cache if enabled, binding `bind_ip:<port>`.
pub async fn start_pkgcache_on(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    bind_ip: [u8; 4],
) -> Option<PkgCacheHandle> {
    start_pkgcache_with_bind(
        recipe,
        table,
        host_public,
        Arc::new(SystemResolver),
        bind_ip,
    )
    .await
}

/// `start_pkgcache` with an injectable upstream resolver (tests must not touch real DNS/network).
#[cfg(test)]
async fn start_pkgcache_with(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    resolver: Arc<dyn crate::egress::proxy::Resolver>,
) -> Option<PkgCacheHandle> {
    start_pkgcache_with_bind(recipe, table, host_public, resolver, [0, 0, 0, 0]).await
}

async fn start_pkgcache_with_bind(
    recipe: &NodeRecipe,
    table: Arc<SandboxTable>,
    host_public: Arc<RwLock<Vec<std::net::IpAddr>>>,
    resolver: Arc<dyn crate::egress::proxy::Resolver>,
    bind_ip: [u8; 4],
) -> Option<PkgCacheHandle> {
    let pk = recipe.pkg_cache.clone();
    write_aptroot_cfg(recipe);
    if !pk.enabled {
        return None;
    }
    let res: Result<PkgCacheHandle> = async {
        let store = Arc::new(
            Store::open(std::path::Path::new(&pk.dir), pk.clone()).context("pkgcache store")?,
        );
        // exactly the dir spec.rs mounts at /etc/ctcache (sibling of pkg_cache.dir; default dir = <state>/pkgcache)
        let cfgdir = pkgcache_cfg_dir(recipe);
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&cfgdir)?;
        std::fs::set_permissions(&cfgdir, std::fs::Permissions::from_mode(0o755))?;
        // shortcut: written in place (same inode). New sandboxes get their own copy at create time (spec::write_cfgs); the
        // in-place rewrite only matters for sandboxes created before that, which still bind-mount this dir/file;
        // a reader racing a node restart may briefly see an empty file.
        for (name, body) in pkgcache_cfg_files(pk.port) {
            let f = cfgdir.join(name);
            std::fs::write(&f, body)?;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644))?;
            // umask 077 must not hide them
        }
        let mut up = UpstreamCfg::new(resolver, Arc::new(TcpConnector));
        up.host_public = host_public;
        let metrics = Arc::new(Metrics::default());
        let scfg = ServerCfg::new(std::net::SocketAddr::from((bind_ip, pk.port)), pk);
        let enabled = scfg.enabled.clone();
        let (addr, serve) = serve_bound(scfg, store.clone(), table, Arc::new(up), metrics.clone())
            .await
            .context("pkgcache bind")?;
        Ok(PkgCacheHandle {
            enabled,
            addr,
            store,
            metrics,
            serve,
        })
    }
    .await;
    match res {
        Ok(h) => Some(h),
        Err(e) => {
            tracing::warn!("pkgcache disabled, port {} is not opened to sandboxes: {e:#}", recipe.pkg_cache.port);
            None
        }
    }
}

/// PkgCacheStats/PkgCacheSet; None when the cache is not running (or the op is not a cache op).
pub fn local_pkgcache(h: Option<&PkgCacheHandle>, op: &RpcOp) -> Option<Result<RpcOk, RtError>> {
    match (op, h) {
        (RpcOp::PkgCacheStats {}, Some(h)) => Some(Ok(RpcOk::Json { v: h.stats_json() })),
        (RpcOp::PkgCacheSet { enabled }, Some(h)) => {
            h.set_enabled(*enabled);
            Some(Ok(RpcOk::Unit {}))
        }
        (RpcOp::PkgCacheStats {} | RpcOp::PkgCacheSet { .. }, None) => {
            Some(Err(RtError::Rejected("pkgcache_off".into())))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::{ExecOut, ExecReq, NodeCapacity, SandboxInfo, SandboxSpec, SandboxState};
    use std::sync::Mutex;

    /// Records the op name; every call answers with a fixed value.
    struct Fake(Mutex<Vec<&'static str>>);
    impl Fake {
        fn n(&self, s: &'static str) {
            self.0.lock().unwrap().push(s)
        }
    }
    #[async_trait::async_trait]
    impl Runtime for Fake {
        async fn create(&self, _: &SandboxSpec) -> Result<String, RtError> {
            self.n("create");
            Ok("c1".into())
        }
        async fn start(&self, _: &str) -> Result<(), RtError> {
            self.n("start");
            Ok(())
        }
        async fn stop(&self, _: &str, _: u64) -> Result<(), RtError> {
            self.n("stop");
            Ok(())
        }
        async fn restart(&self, _: &str) -> Result<(), RtError> {
            self.n("restart");
            Ok(())
        }
        async fn remove(&self, _: &str, _: bool) -> Result<(), RtError> {
            self.n("remove");
            Ok(())
        }
        async fn find(&self, _: &str) -> Result<Option<String>, RtError> {
            self.n("find");
            Ok(Some("c1".into()))
        }
        async fn list(&self) -> Result<Vec<SandboxState>, RtError> {
            self.n("list");
            Ok(vec![])
        }
        async fn inspect(&self, _: &str) -> Result<SandboxInfo, RtError> {
            self.n("inspect");
            Ok(SandboxInfo {
                key: "l-k".into(),
                image: "i".into(),
                state: "running".into(),
                started_at: None,
                limits: serde_json::json!({}),
            })
        }
        async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
            self.n("logs");
            Ok(b"x".to_vec())
        }
        async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
            self.n("stats");
            Ok(serde_json::json!({"a":1}))
        }
        async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
            self.n("disk");
            Ok(Some(7))
        }
        async fn exec(&self, _: &str, _: ExecReq) -> Result<ExecOut, RtError> {
            self.n("exec");
            Ok(ExecOut {
                stdout: vec![1],
                stderr: vec![],
                exit_code: Some(0),
                truncated: false,
                timed_out: false,
            })
        }
        async fn archive_put(&self, _: &str, _: &str, t: Vec<u8>) -> Result<(), RtError> {
            self.n("archive");
            assert_eq!(t, b"hi");
            Ok(())
        }
        async fn capacity(&self) -> Result<NodeCapacity, RtError> {
            self.n("cap");
            Ok(NodeCapacity {
                cpus: 1.0,
                memory_bytes: 2,
                disk_bytes: 3,
                ram_used_pct: None,
            })
        }
        async fn xfer_put_open(&self, x: &str, m: u64) -> Result<(), RtError> {
            self.n("xput_open");
            assert_eq!((x, m), ("a", 9));
            Ok(())
        }
        async fn xfer_put_chunk(&self, _: &str, q: u32, d: Vec<u8>) -> Result<(), RtError> {
            self.n("xput_chunk");
            assert_eq!((q, d.as_slice()), (2, &b"hi"[..]));
            Ok(())
        }
        async fn xfer_put_commit(
            &self,
            _: &str,
            _: &str,
            _: &str,
            ar: bool,
            _: u64,
        ) -> Result<(u64, u64), RtError> {
            self.n("xput_commit");
            Ok((5, if ar { 6 } else { 0 }))
        }
        async fn xfer_get_open(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: bool,
            _: u64,
        ) -> Result<u64, RtError> {
            self.n("xget_open");
            Ok(4)
        }
        async fn xfer_get_read(&self, _: &str, o: u64, l: u32) -> Result<Vec<u8>, RtError> {
            self.n("xget_read");
            assert_eq!((o, l), (3, 4));
            Ok(b"zz".to_vec())
        }
        async fn xfer_close(&self, _: &str) -> Result<(), RtError> {
            self.n("xclose");
            Ok(())
        }
    }

    #[tokio::test]
    async fn dispatch_routes_xfer_ops() {
        let f = Fake(Default::default());
        let ops = vec![
            (
                RpcOp::XferPutOpen {
                    xfer: "a".into(),
                    max: 9,
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::XferPutChunk {
                    xfer: "a".into(),
                    seq: 2,
                    data_b64: STANDARD.encode(b"hi"),
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::XferPutCommit {
                    id: "i".into(),
                    xfer: "a".into(),
                    path: "/w".into(),
                    archive: true,
                    unpacked_max: 1,
                },
                RpcOk::XferDone {
                    bytes: 5,
                    unpacked: 6,
                },
            ),
            (
                RpcOp::XferGetOpen {
                    id: "i".into(),
                    xfer: "a".into(),
                    path: "/w".into(),
                    archive: false,
                    max: 1,
                },
                RpcOk::XferSize { bytes: 4 },
            ),
            (
                RpcOp::XferGetRead {
                    xfer: "a".into(),
                    offset: 3,
                    len: 4,
                },
                RpcOk::Bytes {
                    data: b"zz".to_vec(),
                },
            ),
            (RpcOp::XferClose { xfer: "a".into() }, RpcOk::Unit {}),
        ];
        for (op, want) in ops {
            assert_eq!(dispatch(&f, op.clone()).await.unwrap(), want, "{op:?}");
        }
        assert_eq!(f.0.lock().unwrap().len(), 6);
        let bad = RpcOp::XferPutChunk {
            xfer: "a".into(),
            seq: 0,
            data_b64: "!!".into(),
        };
        assert!(matches!(dispatch(&f, bad).await, Err(RtError::Rejected(_))));
    }

    #[tokio::test]
    async fn hooks_remove_drops_dead_limits() {
        let d = tempfile::tempdir().unwrap();
        let rt = Arc::new(Fake(Default::default()));
        let hooks = NodeHooks {
            rt: rt.clone(),
            limits: Arc::new(LimitStore::open(d.path().join("l.json"))),
            pk: None,
        };
        hooks.limits.set("gone", 1, false);
        let rm = RpcOp::Remove {
            id: "c1".into(),
            purge_work: false,
        };
        hooks.after(&rm, Ok(RpcOk::Unit {})).await.unwrap();
        assert_eq!(*rt.0.lock().unwrap(), ["list"]);
        assert!(!hooks.limits.snapshot().contains_key("gone"));
    }

    fn spec() -> SandboxSpec {
        SandboxSpec {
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
            egress: EgressPolicy::ProxyAllowlist,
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
        }
    }

    #[tokio::test]
    async fn dispatch_maps_all_ops() {
        let f = Fake(Default::default());
        let ereq = ExecReq {
            argv: vec![],
            workdir: None,
            env: vec![],
            timeout_secs: 1,
            cap: 1,
        };
        let ops = vec![
            (
                RpcOp::Create { spec: spec() },
                RpcOk::Id { id: "c1".into() },
            ),
            (RpcOp::Start { id: "a".into() }, RpcOk::Unit {}),
            (
                RpcOp::Stop {
                    id: "a".into(),
                    timeout_secs: 1,
                },
                RpcOk::Unit {},
            ),
            (RpcOp::Restart { id: "a".into() }, RpcOk::Unit {}),
            (
                RpcOp::Remove {
                    id: "a".into(),
                    purge_work: true,
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::Find { key: "l-k".into() },
                RpcOk::MaybeId {
                    id: Some("c1".into()),
                },
            ),
            (RpcOp::List {}, RpcOk::List { items: vec![] }),
            (
                RpcOp::Logs {
                    id: "a".into(),
                    tail: 1,
                },
                RpcOk::Bytes {
                    data: b"x".to_vec(),
                },
            ),
            (
                RpcOp::Stats { id: "a".into() },
                RpcOk::Json {
                    v: serde_json::json!({"a":1}),
                },
            ),
            (
                RpcOp::DiskUsed { id: "a".into() },
                RpcOk::Disk { bytes: Some(7) },
            ),
            (
                RpcOp::ArchivePut {
                    id: "a".into(),
                    dir: "/w".into(),
                    tar_b64: STANDARD.encode(b"hi"),
                },
                RpcOk::Unit {},
            ),
            (
                RpcOp::Capacity {},
                RpcOk::Capacity {
                    cap: NodeCapacity {
                        cpus: 1.0,
                        memory_bytes: 2,
                        disk_bytes: 3,
                        ram_used_pct: None,
                    },
                },
            ),
        ];
        for (op, want) in ops {
            assert_eq!(dispatch(&f, op.clone()).await.unwrap(), want, "{op:?}");
        }
        assert!(matches!(
            dispatch(&f, RpcOp::Inspect { id: "a".into() })
                .await
                .unwrap(),
            RpcOk::Info { .. }
        ));
        assert!(matches!(
            dispatch(
                &f,
                RpcOp::Exec {
                    id: "a".into(),
                    req: ereq
                }
            )
            .await
            .unwrap(),
            RpcOk::Exec { .. }
        ));
        assert_eq!(f.0.lock().unwrap().len(), 14);
        let bad = RpcOp::ArchivePut {
            id: "a".into(),
            dir: "/w".into(),
            tar_b64: "!!".into(),
        };
        assert!(matches!(dispatch(&f, bad).await, Err(RtError::Rejected(_))));
    }

    /// Upstream that fails instantly: these tests check routing/policy, not a real registry fetch.
    struct NoDns;
    #[async_trait::async_trait]
    impl crate::egress::proxy::Resolver for NoDns {
        async fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::IpAddr>> {
            Err(std::io::Error::other("no upstream in test"))
        }
    }

    fn pk_recipe(enabled: bool, port: u16, state: &std::path::Path) -> NodeRecipe {
        let mut r = NodeRecipe::default();
        r.pkg_cache.enabled = enabled;
        r.pkg_cache.port = port;
        r.pkg_cache.dir = state.join("pkgcache").to_string_lossy().into();
        r
    }

    #[tokio::test]
    async fn pkgcache_enabled_writes_cfg_and_denies_unknown_source() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = tempfile::tempdir().unwrap();
        let hp = Arc::new(RwLock::new(vec![]));
        let h = start_pkgcache(
            &pk_recipe(true, 0, d.path()),
            Arc::new(SandboxTable::default()),
            hp,
        )
        .await
        .expect("handle");
        let c = std::fs::read_to_string(d.path().join("pkgcache-cfg/cargo.toml")).unwrap();
        assert!(c.contains("replace-with = \"ctcache\""));
        assert!(
            std::fs::read_to_string(d.path().join("pkgcache-cfg/apt.conf"))
                .unwrap()
                .contains("deb.debian.org")
        );
        assert!(d.path().join("pkgcache/objects").is_dir()); // store at pkg_cache.dir; cfg in its sibling
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", h.addr.port()))
            .await
            .unwrap();
        s.write_all(b"GET /npm/x HTTP/1.1\r\nHost: ctcache\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        h.serve.abort();
    }

    #[tokio::test]
    async fn pkgcache_known_source_is_not_forbidden() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(SandboxTable::default());
        table.set("l-k", EgressPolicy::ProxyAllowlist, &[]);
        table.bind("l-k", "127.0.0.1".parse().unwrap());
        let h = start_pkgcache_with(
            &pk_recipe(true, 0, d.path()),
            table,
            Arc::new(RwLock::new(vec![])),
            Arc::new(NoDns),
        )
        .await
        .expect("handle");
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", h.addr.port()))
            .await
            .unwrap();
        s.write_all(b"GET /npm/x HTTP/1.1\r\nHost: ctcache\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
        assert!(
            out.starts_with("HTTP/1.1 ") && !out.starts_with("HTTP/1.1 403"),
            "{out}"
        );
        h.serve.abort();
    }

    async fn raw_status(port: u16) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        s.write_all(b"GET /npm/x HTTP/1.1\r\nHost: ctcache\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
        out.lines().next().unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn pkgcache_rpc_stats_keys_and_set_override() {
        let d = tempfile::tempdir().unwrap();
        let table = Arc::new(SandboxTable::default());
        table.set("l-k", EgressPolicy::ProxyAllowlist, &[]);
        table.bind("l-k", "127.0.0.1".parse().unwrap());
        let h = start_pkgcache_with(
            &pk_recipe(true, 0, d.path()),
            table,
            Arc::new(RwLock::new(vec![])),
            Arc::new(NoDns),
        )
        .await
        .expect("handle");
        let Some(Ok(RpcOk::Json { v })) = local_pkgcache(Some(&h), &RpcOp::PkgCacheStats {}) else {
            panic!()
        };
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        let mut want: Vec<String> = [
            "hits",
            "misses",
            "stale_served",
            "revalidated",
            "passthrough",
            "verify_fail",
            "upstream_err",
            "denied",
            "bytes_served",
            "bytes_upstream",
            "stored_bytes",
            "objects",
            "evictions",
            "store_skipped_low_disk",
            "hit_rate",
            "entries",
            "bytes",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        want.sort();
        assert_eq!(keys, want);
        assert_eq!(
            local_pkgcache(Some(&h), &RpcOp::PkgCacheSet { enabled: false }),
            Some(Ok(RpcOk::Unit {}))
        );
        assert!(!h.enabled.load(std::sync::atomic::Ordering::Relaxed));
        assert!(
            !raw_status(h.addr.port()).await.contains(" 503"),
            "disabled = pass-through, never 503"
        );
        assert_eq!(
            local_pkgcache(Some(&h), &RpcOp::PkgCacheSet { enabled: true }),
            Some(Ok(RpcOk::Unit {}))
        );
        assert!(!raw_status(h.addr.port()).await.contains(" 503"));
        assert!(matches!(
            local_pkgcache(None, &RpcOp::PkgCacheStats {}),
            Some(Err(RtError::Rejected(_)))
        ));
        assert!(local_pkgcache(Some(&h), &RpcOp::Capacity {}).is_none());
        h.serve.abort();
    }

    #[tokio::test]
    async fn pkgcache_disabled_is_none_and_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let hp = Arc::new(RwLock::new(vec![]));
        assert!(start_pkgcache(
            &pk_recipe(false, 0, d.path()),
            Arc::new(SandboxTable::default()),
            hp
        )
        .await
        .is_none());
        // no cache files; only the apt root-sandbox-user config for cache-off sandboxes
        let names: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("aptroot-cfg")]);
        assert_eq!(
            std::fs::read_to_string(d.path().join("aptroot-cfg/apt.conf")).unwrap(),
            "APT::Sandbox::User \"root\";\n"
        );
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn late_probe_pass_opens_the_create_gate() {
        use crate::gvisor::fakes::{C, V};
        let mut bad = NodeRecipe::default();
        let f = crate::gvisor::startup(&mut bad, Arc::new(V(false)), &C).await;
        assert_eq!(f, vec!["gvisor-err:hash".to_string()]);
        let lp = with_recipe(LocalPodman::new("/x".into(), NodeRecipe::default()), &bad);
        let mut s = spec();
        s.egress = EgressPolicy::ProxyAllowlist;
        assert!(!lp.effective_recipe().gvisor_ready);
        let mut good = bad.clone();
        let f = crate::gvisor::startup(&mut good, Arc::new(V(true)), &C).await;
        assert_eq!(f, vec!["gvisor".to_string()]);
        lp.set_gvisor(&good);
        assert!(lp.effective_recipe().gvisor_ready);
        assert!(crate::spec::check_create(&s, &lp.effective_recipe()).is_ok());
    }

    #[test]
    fn direct_egress_refused_without_applier() {
        let mut r = NodeRecipe {
            direct_egress_ready: true,
            ..Default::default()
        };
        assert!(r.egress_apply_cmd.is_none());
        gate_direct(&mut r, false); // what run() does when no applier ran
        let mut s = spec();
        s.egress = EgressPolicy::Direct;
        assert!(crate::spec::check_create(&s, &r).is_err());
        gate_direct(&mut r, true);
        assert!(r.direct_egress_ready);
    }

    #[cfg(feature = "runtime-podman")]
    struct CountApply(Mutex<usize>);
    #[cfg(feature = "runtime-podman")]
    #[async_trait::async_trait]
    impl Applier for CountApply {
        async fn apply(&self, _: &str) -> Result<()> {
            *self.0.lock().unwrap() += 1;
            Ok(())
        }
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn startup_failed_rebuild_applies_nothing() {
        let a = Arc::new(CountApply(Mutex::new(0)));
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(a.clone()));
        let lp = LocalPodman::new("/nonexistent/podman.sock".into(), NodeRecipe::default());
        assert!(bring_up(&eg, &lp).await.is_err());
        assert_eq!(
            *a.0.lock().unwrap(),
            0,
            "an empty ruleset must never replace the kernel rules"
        );
    }

    /// A driver that does (`true`) or does not declare the optional capabilities.
    struct PortRt(bool);

    #[async_trait::async_trait]
    impl Runtime for PortRt {
        fn supports(&self, f: &str) -> bool {
            self.0 && (f == "ports" || f == "egress_none")
        }
        async fn create(&self, s: &ctcommon::SandboxSpec) -> Result<String, RtError> {
            Ok(s.key.clone())
        }
        async fn start(&self, _: &str) -> Result<(), RtError> {
            unimplemented!()
        }
        async fn stop(&self, _: &str, _: u64) -> Result<(), RtError> {
            unimplemented!()
        }
        async fn restart(&self, _: &str) -> Result<(), RtError> {
            unimplemented!()
        }
        async fn remove(&self, _: &str, _: bool) -> Result<(), RtError> {
            unimplemented!()
        }
        async fn find(&self, _: &str) -> Result<Option<String>, RtError> {
            unimplemented!()
        }
        async fn list(&self) -> Result<Vec<ctcommon::SandboxState>, RtError> {
            unimplemented!()
        }
        async fn inspect(&self, _: &str) -> Result<ctcommon::SandboxInfo, RtError> {
            unimplemented!()
        }
        async fn logs(&self, _: &str, _: u32) -> Result<Vec<u8>, RtError> {
            unimplemented!()
        }
        async fn stats(&self, _: &str) -> Result<serde_json::Value, RtError> {
            unimplemented!()
        }
        async fn disk_used(&self, _: &str) -> Result<Option<u64>, RtError> {
            unimplemented!()
        }
        async fn exec(&self, _: &str, _: ctcommon::ExecReq) -> Result<ctcommon::ExecOut, RtError> {
            unimplemented!()
        }
        async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> Result<(), RtError> {
            unimplemented!()
        }
        async fn capacity(&self) -> Result<ctcommon::NodeCapacity, RtError> {
            unimplemented!()
        }
    }

    async fn create_ports(supports: bool, ports: &[&str]) -> Result<RpcOk, RtError> {
        let mut s = spec();
        s.ports = ports.iter().map(|p| p.parse().unwrap()).collect();
        dispatch(&PortRt(supports), RpcOp::Create { spec: s }).await
    }

    #[tokio::test]
    async fn create_egress_none_refused_by_driver_without_support() {
        let mut s = spec();
        s.egress = ctcommon::EgressPolicy::None;
        let e = dispatch(&PortRt(false), RpcOp::Create { spec: s.clone() }).await.unwrap_err();
        assert!(
            matches!(&e, RtError::Rejected(m) if m == "egress none not supported by driver PortRt"),
            "{e:?}"
        );
        assert!(dispatch(&PortRt(true), RpcOp::Create { spec: s }).await.is_ok());
    }

    #[tokio::test]
    async fn create_ports_refused_by_driver_without_support() {
        assert!(create_ports(false, &[]).await.is_ok());
        let e = create_ports(false, &["18080:8080"]).await.unwrap_err();
        assert!(
            matches!(&e, RtError::Rejected(m) if m == "ports not supported yet by driver PortRt"),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn create_ports_checked_at_daemon() {
        assert!(create_ports(true, &["18080:8080"]).await.is_ok());
        for bad in [&["80:80"][..], &["2000:80", "2000:81"], &["0.0.0.0:2000:80"]] {
            assert!(create_ports(true, bad).await.is_err(), "{bad:?}");
        }
    }

}
