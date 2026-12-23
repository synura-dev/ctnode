use crate::net::{names, network_spec};
use crate::podman::{is_not_found, Podman};
use crate::recipe::{NodeRecipe, GVISOR_RUNTIME};
use crate::spec::{
    allowed_runtimes, check_create, create_spec_with, etc_dir, etc_mounts_for_recipe, place_init,
    select_runtime, translate_bind_path, write_cfgs, write_etc,
};
use crate::xfer::staging::Staging;
use ctcommon::proto::{MAX_BLOB, MAX_PAYLOAD};
use ctcommon::*;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// File next to `_data` (outside the guest's reach) holding "<uid_base> <gid_base>" the /work volume was last owned under.
const WORK_MARKER: &str = ".ct-userns-base";

/// Disk cap of the shared GPU JIT-cache volume.
const JIT_CAP_BYTES: u64 = 1 << 30;

/// Keys with a create (incl. the /work shift) in flight on this node.
type BusySet = Arc<std::sync::Mutex<std::collections::HashSet<String>>>;

/// Removes its key from the busy set when dropped (also on error/cancel paths).
pub struct BusyGuard {
    set: BusySet,
    key: String,
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.set.lock() {
            s.remove(&self.key);
        }
    }
}

/// Cap for the /work ownership walk. MUST stay below the server's `CREATE_TIMEOUT` (nodehub/remote.rs, 600 s) minus a
/// margin for image pull/network/start: once the server gives up, a still-running shift would race its retry.
const SHIFT_TIMEOUT: Duration = Duration::from_secs(420);

/// tmp (fsynced) + rename + dir fsync: a crash leaves the old marker or the new one, never half a line or a lost rename.
fn write_marker(p: &std::path::Path, m: &crate::workshift::Mark) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = p.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(m.render().as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, p)?;
    if let Some(d) = p.parent() {
        std::fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}

type GvGate = Option<(bool, Vec<String>, String)>;

/// Podman-backed `Runtime`. Every id argument must belong to a managed container (label),
/// otherwise the answer is `NotFound` (no oracle for foreign containers).
pub struct LocalPodman {
    pub sock: PathBuf,
    pub recipe: NodeRecipe,
    podman: Podman,
    gate: Option<Arc<dyn Gate>>,
    work: Arc<crate::monitor::WorkMeter>,
    busy: BusySet,
    /// Late gvisor gate (ready, probe_unsupported) set by `set_gvisor`; None = the base recipe's.
    gv: Arc<std::sync::RwLock<GvGate>>,
    /// Late direct-egress readiness set by `set_direct_egress` (e.g. after lazy nft auto-probe); None = the base recipe's.
    direct_egress: Arc<std::sync::RwLock<Option<bool>>>,
    /// None = sees every managed container (node internals); Some = only that owner's (`core.runtime(owner)`).
    owner: Option<crate::front::Owner>,
    quota: Arc<crate::disk_quota::QuotaState>,
    /// None = no file transfer (no `xfer1` in Hello).
    staging: Option<Arc<crate::xfer::staging::FsStaging>>,
    /// Local-sandbox counter (set once by `NodeCore::standalone`, shared by every scoped handle): the owner=Server view of
    /// `capacity()` is the total minus what it holds. Unset = nothing local is accounted (link-only node).
    local_use: Arc<std::sync::OnceLock<Arc<crate::standalone::Standalone>>>,
    /// VRAM source for GPU admission (nvidia-smi on a real node).
    gpu_inv: Arc<dyn crate::gpu::GpuInventory>,
}

/// `set` must finish (or time out) before the create-time /work shift limit, which is below the server's create timeout.
/// The whole create (/work shift + all `set` calls) must end before the server's create timeout (crates/server
/// nodehub/remote.rs CREATE_TIMEOUT = 600 s), with a margin for podman create/start.
const SERVER_CREATE_TIMEOUT_SECS: u64 = 600;
const _: () = assert!(
    SHIFT_TIMEOUT.as_secs() + crate::disk_quota::CREATE_TOTAL_TIMEOUT.as_secs() + 20
        < SERVER_CREATE_TIMEOUT_SECS
);

/// `isolation_below_floor` keeps its code as prefix; when the gVisor probe failed the reason and the next step are appended.
fn explain_floor(e: String, r: &NodeRecipe) -> String {
    if e == "isolation_below_floor"
        && !r.gvisor_ready
        && !r.gvisor_reason.is_empty()
        && ctcommon::isolation::IsolationLevel::Gvisor >= r.min_isolation
    {
        format!(
            "{e}: gvisor not ready ({}); run `ctnode doctor`",
            r.gvisor_reason
        )
    } else {
        e
    }
}

/// Gate error -> create error. The caller only sees the stable `gateway-guard` code, so the cause is logged here.
fn gate_err(key: &str, e: String) -> RtError {
    if e.starts_with("gateway-guard") {
        tracing::warn!("create {key}: {e}");
        RtError::Rejected("gateway-guard".into())
    } else {
        RtError::Unavailable(format!("egress filter: {e}"))
    }
}

/// A managed sandbox network as the gate needs it: subnet, bridge interface (for the `iifname` INPUT drop) and gateway IP.
#[derive(Debug, Clone)]
pub struct NetRef {
    pub subnet: (IpAddr, u8),
    pub bridge: Option<String>,
    pub gateway: Option<IpAddr>,
}

/// Node-side egress filter hook. The sandbox network's subnet is registered (and the host rules applied)
/// BEFORE the container is started; any error means: do not start.
#[async_trait::async_trait]
pub trait Gate: Send + Sync {
    async fn add(
        &self,
        key: &str,
        net: NetRef,
        egress: EgressPolicy,
        allow: &[String],
    ) -> Result<(), String>;
    /// After the container started (the bridge exists only now): the rules must act on the netns holding the gateway.
    async fn verify(&self, _key: &str) -> Result<(), String> {
        Ok(())
    }
    /// Re-applies the rules; must succeed before a (re)start.
    async fn ready(&self, key: &str) -> Result<(), String>;
    /// Container address after start (proxy source lookup).
    async fn bind(&self, key: &str, ip: IpAddr);
    async fn remove(&self, key: &str) -> Result<(), String>;
}

impl LocalPodman {
    pub fn new(sock: PathBuf, recipe: NodeRecipe) -> Self {
        let podman = Podman::new(sock.clone());
        let work = Arc::new(crate::monitor::WorkMeter::new(
            recipe.volumes_dir.clone(),
            std::time::Duration::from_secs(10),
        ));
        Self {
            sock,
            recipe,
            podman,
            gate: None,
            work,
            busy: Default::default(),
            gv: Default::default(),
            direct_egress: Default::default(),
            owner: None,
            quota: Default::default(),
            staging: None,
            local_use: Default::default(),
            gpu_inv: Arc::new(crate::gpu::inventory::NvidiaSmi::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_gpu_inventory(mut self, inv: Arc<dyn crate::gpu::GpuInventory>) -> Self {
        self.gpu_inv = inv;
        self
    }

    /// Enables the xfer1 ops, staging files under `dir`.
    /// An unusable dir leaves transfer off (fail closed, no `xfer1`).
    pub fn with_staging(mut self, dir: PathBuf) -> Self {
        match crate::xfer::staging::FsStaging::new(dir) {
            Ok(s) => self.staging = Some(Arc::new(s)),
            Err(e) => tracing::error!("xfer disabled: cannot create staging dir: {e}"),
        }
        self
    }

    pub fn staging(&self) -> Option<&Arc<crate::xfer::staging::FsStaging>> {
        self.staging.as_ref()
    }

    /// Handle over the same podman/gate/quota/busy state that only sees containers of `owner`
    /// (label `ct.owner`, absent = server); anything else answers NotFound.
    pub(crate) fn scoped(&self, owner: crate::front::Owner) -> LocalPodman {
        LocalPodman {
            sock: self.sock.clone(),
            recipe: self.recipe.clone(),
            podman: self.podman.clone(),
            gate: self.gate.clone(),
            work: self.work.clone(),
            busy: self.busy.clone(),
            gv: self.gv.clone(),
            direct_egress: self.direct_egress.clone(),
            owner: Some(owner),
            quota: self.quota.clone(),
            staging: self.staging.clone(),
            local_use: self.local_use.clone(),
            gpu_inv: self.gpu_inv.clone(),
        }
    }

    /// Same as `scoped(owner)` (preserving all guards: gate, quota, work, staging, local_use, busy, gv, direct_egress)
    /// with a replaced `NodeRecipe` (e.g. pinned to one verified extension runtime).
    pub(crate) fn scoped_with_recipe(
        &self,
        owner: crate::front::Owner,
        recipe: NodeRecipe,
    ) -> LocalPodman {
        let mut lp = self.scoped(owner);
        lp.recipe = recipe;
        lp
    }

    /// Registers the local-sandbox counter once (first one wins).
    pub(crate) fn set_local_use(&self, sa: Arc<crate::standalone::Standalone>) {
        let _ = self.local_use.set(sa);
    }

    /// `scoped = false`: any owner counts (a key is one namespace across owners).
    async fn find_by(&self, key: &str, scoped: bool) -> RtResult<Option<String>> {
        let l = self
            .podman
            .list(
                &[
                    (self.recipe.managed_label.as_str(), "true"),
                    ("ct.key", key),
                ],
                true,
            )
            .await
            .map_err(map_err)?;
        Ok(l.into_iter()
            .find(|c| {
                c.labels.get("ct.key").is_none_or(|k| k == key)
                    && (!scoped || self.owns(c.labels.get("ct.owner").map(String::as_str)))
            })
            .map(|c| c.id))
    }

    /// True when a container whose `ct.owner` label is `label` belongs to this handle's owner (always, when unscoped).
    fn owns(&self, label: Option<&str>) -> bool {
        self.owner
            .is_none_or(|o| crate::front::Owner::of(label) == o)
    }

    /// Claims `key` for a create; None when one is already running for it.
    fn hold(&self, key: &str) -> Option<BusyGuard> {
        let mut s = self.busy.lock().ok()?;
        s.insert(key.to_string()).then(|| BusyGuard {
            set: self.busy.clone(),
            key: key.to_string(),
        })
    }

    /// start/restart/remove of a key whose create (or /work shift) is still running -> `Rejected("busy")`; the caller retries.
    fn ensure_idle(&self, key: &str) -> RtResult<()> {
        let busy = self
            .busy
            .lock()
            .map_err(|_| RtError::Unavailable("busy set poisoned".into()))?
            .contains(key);
        if busy {
            Err(RtError::Rejected("busy".into()))
        } else {
            Ok(())
        }
    }

    /// Share the node's /work meter (cache filled by the disk task).
    pub fn with_work_meter(mut self, w: Arc<crate::monitor::WorkMeter>) -> Self {
        self.work = w;
        self
    }

    pub fn with_gate(mut self, g: Arc<dyn Gate>) -> Self {
        self.gate = Some(g);
        self
    }

    /// Gate ready-check before (re)starting an existing sandbox.
    async fn gate_ready(&self, key: &str) -> RtResult<()> {
        match &self.gate {
            Some(g) => g
                .ready(key)
                .await
                .map_err(|e| RtError::Unavailable(format!("egress filter: {e}"))),
            None => Ok(()),
        }
    }

    /// After start: tell the gate the container's address.
    async fn gate_bind(&self, key: &str, id: &str) {
        let Some(g) = &self.gate else { return };
        match self.podman.inspect(id).await {
            Ok(v) => match v
                .pointer(&format!(
                    "/NetworkSettings/Networks/{}/IPAddress",
                    names(key).0
                ))
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
            {
                Some(ip) => g.bind(key, ip).await,
                None => tracing::warn!("no address for {key} after start"),
            },
            Err(e) => tracing::warn!("inspect {key} after start: {e:#}"),
        }
    }

    /// Start/restart: the container's runtime must be in the set the policy allows NOW (fail closed on an empty set).
    fn runtime_ok(&self, v: &Value) -> bool {
        let r = self.effective_recipe();
        // host tests with no pinned runtime run under the host default: any runtime (flag is serde(skip), debug/test only)
        if r.allow_crun_for_tests && r.oci_runtime.is_none() {
            return true;
        }
        let allowed = allowed_runtimes(&r);
        v["OCIRuntime"]
            .as_str()
            .is_some_and(|rt| allowed.iter().any(|a| a == rt))
    }

    /// `want` = the runtime selected for the create (None only for host tests with no pinned runtime): always compared when set.
    fn runtime_matches(want: &Option<String>, v: &Value) -> bool {
        want.as_ref()
            .is_none_or(|rt| v["OCIRuntime"].as_str() == Some(rt.as_str()))
    }

    /// Late probe PASS: from now on creates see the gvisor gate of `r` (shared by every clone of the Arc).
    pub fn set_gvisor(&self, r: &NodeRecipe) {
        *self.gv.write().unwrap() = Some((
            r.gvisor_ready,
            r.probe_unsupported.clone(),
            r.gvisor_reason.clone(),
        ));
    }

    /// Late nft applier probe: updates `direct_egress_ready` for every clone/scoped handle of this runtime.
    pub fn set_direct_egress(&self, ready: bool) {
        *self.direct_egress.write().unwrap() = Some(ready);
    }

    /// The recipe with the current gvisor and direct-egress gates (base recipe until a late update).
    pub fn effective_recipe(&self) -> NodeRecipe {
        let mut r = self.recipe.clone();
        if let Some((ready, unsup, why)) = self.gv.read().unwrap().clone() {
            r.gvisor_ready = ready;
            r.probe_unsupported = unsup;
            r.gvisor_reason = why;
        }
        if let Some(ready) = *self.direct_egress.read().unwrap() {
            r.direct_egress_ready = ready;
        }
        r
    }

    pub fn podman(&self) -> &Podman {
        &self.podman
    }

    /// Before the first start of a (re)created container: its `userns=auto` range may differ from the one the
    /// existing /work volume was written under (runsc maps guest uid N to host base+N, G0 C8).
    /// The marker file is two-phase so an interrupted shift converges: `pending <ranges that may hold files>` is
    /// written (atomically) BEFORE any chown and `base <range>` after the last one. A later attempt with yet another
    /// range moves every listed range straight to its target; partial overlaps are refused (ids ambiguous).
    /// Without a marker (volume from before it) the owner of `_data` is the only source range.
    /// Any failure (marker, overlap, chown, timeout) -> error: the sandbox is not started.
    /// No userns configured (shared-userns tests) -> nothing to do; configured but no usable map -> error.
    /// shortcut: 600 s cap for the whole walk, so an extremely large volume cannot be recreated; the way out is to
    /// pin the userns range per sandbox (no shift needed). A legacy volume whose `_data` owner was changed inside
    /// the guest gets a wrong source range; the marker closes this after the first recreate.
    async fn sync_work_owner(&self, key: &str, made: &Value, vol_new: bool) -> RtResult<()> {
        use crate::workshift as ws;
        use std::os::unix::fs::MetadataExt;
        let fail = |what: &str, e: &dyn std::fmt::Display| {
            RtError::Unavailable(format!("/work owner shift: {what}: {e}"))
        };
        let Some((target, size)) = ws::new_range(made) else {
            if self.recipe.userns.is_empty() {
                return Ok(());
            }
            return Err(fail(
                "userns map",
                &"missing, multi-segment or uid/gid size mismatch in inspect",
            ));
        };
        let dir = self.recipe.volumes_dir.join(names(key).1);
        let (marker, data) = (dir.join(WORK_MARKER), dir.join("_data"));
        if self.recipe.topology == crate::recipe::Topology::Sibling && !data.exists() {
            tracing::debug!("sibling topology: skipping /work owner shift (volume path {} not visible in node container)", data.display());
            return Ok(());
        }
        let sources = if vol_new {
            vec![]
        } else {
            match std::fs::read_to_string(&marker) {
                Ok(t) => match ws::Mark::parse(&t) {
                    Some(ws::Mark::Base(b)) => vec![b],
                    Some(ws::Mark::Pending(v)) => v,
                    None => return Err(fail("marker", &"unreadable")),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let m = std::fs::symlink_metadata(&data).map_err(|e| fail("stat _data", &e))?;
                    vec![(m.uid(), m.gid())]
                }
                Err(e) => return Err(fail("marker", &e)),
            }
        };
        let plan = ws::plan(&sources, target, size).map_err(|e| fail("plan", &e))?;
        if !plan.is_empty() {
            write_marker(&marker, &ws::Mark::Pending(plan.clone()))
                .map_err(|e| fail("write marker", &e))?;
            let shifts: Vec<ws::Shift> = plan
                .iter()
                .filter(|s| **s != target)
                .map(|s| ws::Shift {
                    uid: (s.0, target.0),
                    gid: (s.1, target.1),
                    size,
                })
                .collect();
            tokio::task::spawn_blocking(move || {
                ws::shift_tree(&data, &shifts, SHIFT_TIMEOUT, &mut ws::lchown)
            })
            .await
            .map_err(|e| fail("task", &e))?
            .map_err(|e| fail("chown", &e))?;
        }
        match write_marker(&marker, &ws::Mark::Base(target)) {
            Ok(()) => Ok(()),
            // a fresh volume has nothing to shift yet; a node whose volumes_dir is not visible keeps working (WorkMeter has the same limit)
            Err(e) if vol_new => {
                tracing::warn!("/work marker for {key}: {e}");
                Ok(())
            }
            Err(e) => Err(fail("write marker", &e)),
        }
    }

    /// Shares the node's persisted key -> project state (the monitor and the Hello features read it).
    pub fn with_quota_state(mut self, q: Arc<crate::disk_quota::QuotaState>) -> Self {
        self.quota = q;
        self
    }

    pub fn quota_state(&self) -> &Arc<crate::disk_quota::QuotaState> {
        &self.quota
    }

    /// GPU admission for create (see `gpu_lock_admit`).
    async fn gpu_admit(&self, s: &SandboxSpec, r: &NodeRecipe) -> RtResult<Option<std::fs::File>> {
        let (Some(g), true) = (&s.gpu, r.gpu.opts.contains(&crate::gpu::GpuOpt::Admission)) else {
            return Ok(None);
        };
        let dev = g.device.clone().ok_or_else(|| RtError::Rejected(crate::gpu::E_GPU_INVENTORY_UNAVAILABLE.into()))?;
        self.gpu_lock_admit(&dev, g.gpu_mem_mb, r, true).await
    }

    /// Start/restart of an existing container labelled `ct.gpu`: same lock + admission as create, with the container's own
    /// `ct.gpu.mem` promise (bad/missing label = whole device, fail closed). `check` false (restart of a container that is
    /// running now: its VRAM is already its own) only takes the lock. Not a GPU container -> None.
    async fn gpu_admit_existing(&self, v: &Value, r: &NodeRecipe, check: bool) -> RtResult<Option<std::fs::File>> {
        let Some(dev) = v.pointer("/Config/Labels/ct.gpu").and_then(Value::as_str) else {
            return Ok(None);
        };
        let mem = v
            .pointer("/Config/Labels/ct.gpu.mem")
            .and_then(Value::as_str)
            .and_then(|m| m.parse::<u32>().ok())
            .unwrap_or(u32::MAX);
        self.gpu_lock_admit(dev, mem, r, check).await
    }

    /// GPU admission under `<state>/gpu-<idx>.lock` (flock, polled up to 30 s). Returns the held lock (drop = release);
    /// None when the `admission` opt is off. Counts only RUNNING containers' `ct.gpu*` labels (bad label = fail closed).
    /// `check` false: lock only, no inventory read.
    async fn gpu_lock_admit(&self, dev: &str, req_mb: u32, r: &NodeRecipe, check: bool) -> RtResult<Option<std::fs::File>> {
        use crate::gpu::{admit::admit, admit::reserved_mb, Admit, GpuOpt};
        use std::os::fd::AsRawFd;
        if !r.gpu.opts.contains(&GpuOpt::Admission) {
            return Ok(None);
        }
        let unavailable = || RtError::Rejected(crate::gpu::E_GPU_INVENTORY_UNAVAILABLE.into());
        let idx: u32 = dev.rsplit('=').next().and_then(|i| i.parse().ok()).ok_or_else(unavailable)?;
        let dir = r.state_dir.clone().ok_or_else(unavailable)?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("gpu-{idx}.lock")))
            .map_err(|e| {
                tracing::warn!("gpu lock open: {e}");
                unavailable()
            })?;
        let mut tries = 0;
        while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            tries += 1;
            if tries > 300 {
                return Err(RtError::Unavailable("gpu admission lock busy".into()));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !check {
            return Ok(Some(f));
        }
        let reading = self.gpu_inv.read(idx).await.map_err(|e| {
            tracing::warn!("gpu inventory: {e}");
            unavailable()
        })?;
        let running = self
            .podman
            .list(&[(self.recipe.managed_label.as_str(), "true"), ("ct.gpu", dev)], false)
            .await
            .map_err(map_err)?;
        let reserved = reserved_mb(running.iter().map(|c| &c.labels), dev, r.gpu.ctx_overhead_mb);
        match admit(req_mb, &reading, reserved, r.gpu.vram_reserve_mb, r.gpu.ctx_overhead_mb) {
            Admit::Ok => Ok(Some(f)),
            Admit::Reject(code) => Err(RtError::Rejected(code.into())),
        }
    }

    /// Shared JIT-cache volume for (owner, image): created once, never rolled back (other sandboxes share it).
    /// Capped with a project quota like `/work` (`JIT_CAP_BYTES`). Any failure -> Err (fail closed, create aborts).
    async fn ensure_jit_volume(&self, image: &str) -> RtResult<String> {
        let id = self.podman.image_id(image).await.map_err(map_err)?;
        let owner = self.owner.unwrap_or(crate::front::Owner::Server).as_str();
        let name = crate::gpu::spec::jit_volume_name(owner, &id);
        // managed label: uninstall cleanup finds it like every other ctnode volume
        let lab: std::collections::BTreeMap<String, String> = [
            ("ct.gpu.jit".to_string(), "1".to_string()),
            (self.recipe.managed_label.clone(), "true".to_string()),
        ]
        .into();
        self.podman.volume_create(&name, &lab).await.map_err(map_err)?;
        // shortcut: without a disk-quota helper the volume driver cannot enforce a cap here, so the JIT
        // volume is uncapped on such nodes (applies to every sandbox of this owner+image); `ctnode doctor` flags it
        if let Some(dq) = crate::disk_quota::DiskQuota::from_cfg(&self.recipe.disk_quota) {
            let data = self.recipe.volumes_dir.join(&name).join("_data");
            let pid = self.quota.alloc(&name);
            match dq.set(&data, pid, JIT_CAP_BYTES).await {
                Ok(()) => self.quota.confirm(&name),
                Err(e) => {
                    self.quota.abort(&name);
                    return Err(RtError::Unavailable(format!("gpu jit volume quota: {e}")));
                }
            }
        }
        Ok(name)
    }

    /// Start/restart gate: a GPU container's device must still be allowed by policy AND the ext.
    fn gpu_device_still_allowed(&self, v: &Value) -> bool {
        let Some(d) = v.pointer("/Config/Labels/ct.gpu").and_then(Value::as_str) else {
            return true;
        };
        let r = self.effective_recipe();
        crate::gpu::gpu_device_ok(d)
            && r.gpu.devices.iter().any(|x| x == d)
            && r.gpu.ext.as_ref().is_some_and(|e| e.cdi_devices.iter().any(|x| x == d))
    }

    /// Hard cap (XFS prjquota via the root helper): the /work volume `_data` and the container's overlay dir
    /// (`overlay/<id>` = parent of UpperDir, holding `diff` AND `work`) share one project, so `/` and `/work` count against
    /// one `disk_bytes`. The PARENT is tagged, not `diff`: overlayfs renames work -> diff (copy-up, whiteouts) and XFS
    /// refuses a rename between directories with different project ids when PROJINHERIT is set (EXDEV). For the volume,
    /// `_data` is enough: podman bind-mounts it and every rename the container does stays inside it.
    /// Feature off -> no-op; `bytes == 0` (no disk limit) -> nothing is set; configured but any helper failure -> error
    /// (create fails closed). The project is recorded only after both sets succeeded.
    async fn apply_disk_quota(&self, key: &str, made: &Value, bytes: u64) -> RtResult<()> {
        let Some(dq) = crate::disk_quota::DiskQuota::from_cfg(&self.recipe.disk_quota) else {
            return Ok(());
        };
        let fail = |e: String| RtError::Unavailable(format!("disk quota: {e}"));
        // 0 means "no quota": fail closed (the resolver already rejects it; this guards specs arriving by other paths)
        if bytes == 0 {
            return Err(fail("disk_bytes must be >= 1".into()));
        }
        let upper = made
            .pointer("/GraphDriver/Data/UpperDir")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("no UpperDir in inspect".into()))?;
        let overlay_dir = std::path::Path::new(upper)
            .parent()
            .ok_or_else(|| fail("UpperDir has no parent".into()))?;
        let data = self.recipe.volumes_dir.join(names(key).1).join("_data");
        let pid = self.quota.alloc(key);
        let both = async {
            dq.set(&data, pid, bytes).await?;
            dq.set(overlay_dir, pid, bytes).await
        };
        // one shared deadline for both sets
        let r = tokio::time::timeout(crate::disk_quota::CREATE_TOTAL_TIMEOUT, both)
            .await
            .unwrap_or_else(|_| Err("helper timeout (create budget)".to_string()));
        match r {
            Ok(()) => {
                self.quota.confirm(key);
                Ok(())
            }
            Err(e) => {
                self.quota.abort(key);
                Err(fail(e))
            }
        }
    }

    /// Tags the per-sandbox etc dir with the sandbox's project before create (same id `apply_disk_quota` confirms later:
    /// `alloc` is stable per key). Feature off or no disk limit -> no-op. Failure -> create fails closed; the pending
    /// reservation is dropped (rollback also clears the project).
    async fn tag_etc_dir(&self, key: &str, dir: &std::path::Path, bytes: u64) -> RtResult<()> {
        let Some(dq) = crate::disk_quota::DiskQuota::from_cfg(&self.recipe.disk_quota) else {
            return Ok(());
        };
        if bytes == 0 {
            return Ok(());
        }
        let pid = self.quota.alloc(key);
        match dq.set(dir, pid, bytes).await {
            Ok(()) => Ok(()),
            Err(e) => {
                self.quota.abort(key);
                Err(RtError::Unavailable(format!("disk quota: etc dir: {e}")))
            }
        }
    }

    /// Best effort (logged): releases the sandbox's project when it is removed or its create rolled back; the id is
    /// cleared only when no other key holds it, then the record is dropped.
    async fn clear_disk_quota(&self, key: &str) {
        let Some(dq) = crate::disk_quota::DiskQuota::from_cfg(&self.recipe.disk_quota) else {
            return;
        };
        if let Some(pid) = self.quota.clear_target(key) {
            if let Err(e) = dq.clear(pid).await {
                tracing::warn!("disk quota clear {key}: {e}");
            }
        }
        self.quota.forget(key);
    }

    /// Agent start (best effort): re-applies the cap to managed containers without a confirmed record (created before the
    /// feature, or a set that failed). A failure is logged and that key stays on the soft monitor.
    pub async fn reapply_disk_quota(&self) {
        if self.recipe.disk_quota.socket.is_none() {
            return;
        }
        let list = match self
            .podman
            .list(&[(self.recipe.managed_label.as_str(), "true")], true)
            .await
        {
            Ok(l) => l,
            Err(e) => return tracing::warn!("disk quota re-apply: list: {e:#}"),
        };
        for c in list
            .into_iter()
            .filter(|c| !c.labels.contains_key(CANARY_LABEL))
        {
            let key = c
                .labels
                .get("ct.key")
                .cloned()
                .unwrap_or_else(|| c.name.trim_start_matches('/').to_string());
            if self.quota.is_confirmed(&key) {
                continue;
            }
            // a create/start of the same key is running: skip (it sets the cap itself)
            let Some(_guard) = self.hold(&key) else {
                continue;
            };
            let bytes: u64 = c
                .labels
                .get("ct.disk")
                .and_then(|d| d.parse().ok())
                .unwrap_or(0);
            if bytes == 0 {
                continue;
            }
            let made = match self.podman.inspect(&c.id).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("disk quota re-apply {key}: inspect: {e:#}");
                    continue;
                }
            };
            if let Err(e) = self.apply_disk_quota(&key, &made, bytes).await {
                tracing::warn!("disk quota re-apply {key}: {e}; soft monitor stays on");
                continue;
            }
            // same project for the per-sandbox bind-source dir (if this sandbox has one), so statfs on those files shows the quota
            let ed = etc_dir(&self.effective_recipe(), &key);
            if ed.is_dir() {
                if let Err(e) = self.tag_etc_dir(&key, &ed, bytes).await {
                    tracing::warn!("disk quota re-apply {key}: {e:?}");
                }
            }
        }
    }

    /// (canonical id, inspect JSON) of `id` if it is a managed container, else NotFound.
    pub(crate) async fn managed(&self, id: &str) -> RtResult<(String, Value)> {
        let v = self.podman.inspect(id).await.map_err(map_err)?;
        let ok = v
            .pointer("/Config/Labels")
            .and_then(|l| l.get(&self.recipe.managed_label))
            .and_then(Value::as_str)
            == Some("true");
        let canary = v
            .pointer("/Config/Labels")
            .and_then(|l| l.get(CANARY_LABEL))
            .is_some();
        let mine = self.owns(v.pointer("/Config/Labels/ct.owner").and_then(Value::as_str));
        match v["Id"].as_str() {
            Some(cid) if ok && !canary && mine => Ok((cid.to_string(), v.clone())),
            _ => Err(RtError::NotFound),
        }
    }

    /// True only when podman positively says the container is not running (unknown -> false: a plain error stays plain).
    async fn stopped(&self, id: &str) -> bool {
        match self.podman.inspect(id).await {
            Ok(v) => v.pointer("/State/Running").and_then(Value::as_bool) == Some(false),
            Err(_) => false,
        }
    }

    fn key_of(v: &Value) -> String {
        v.pointer("/Config/Labels/ct.key")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                v["Name"]
                    .as_str()
                    .unwrap_or_default()
                    .trim_start_matches('/')
                    .to_string()
            })
    }

    /// Force-removes a container id (already verified managed).
    /// shortcut: rootless podman sometimes fails the removal with a transient
    /// "rootless netns: kill network process" 500 when the last bridge user goes away; retry.
    async fn remove_ct(&self, id: &str) -> anyhow::Result<()> {
        let mut tries = 0;
        loop {
            match self.podman.remove(id, true).await {
                Ok(()) => return Ok(()),
                Err(e) if is_not_found(&e) => return Ok(()), // already gone (earlier attempt)
                Err(e) if tries < 8 && format!("{e:#}").contains("rootless netns") => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Keeps an `RtError` raised inside the exec stream (e.g. too_large), maps the rest like `map_err`.
fn xfer_err(e: anyhow::Error) -> RtError {
    match e.downcast_ref::<RtError>() {
        Some(r) => r.clone(),
        None => map_err(e),
    }
}

impl LocalPodman {
    fn stage(&self) -> RtResult<&Arc<crate::xfer::staging::FsStaging>> {
        self.staging
            .as_ref()
            .ok_or_else(|| RtError::Rejected("xfer_unsupported".into()))
    }

    /// Writes the staged file into the sandbox. Paths travel as `$0` (never interpolated); user "0" like archive_put.
    async fn xfer_commit(
        &self,
        id: &str,
        path: &str,
        archive: bool,
        unpacked_max: u64,
        f: &std::path::Path,
    ) -> RtResult<(u64, u64)> {
        let size = std::fs::metadata(f).map_err(|_| RtError::NotFound)?.len();
        let mut unpacked = 0;
        if archive {
            let (p, f2) = (unpacked_max, f.to_path_buf());
            unpacked =
                tokio::task::spawn_blocking(move || crate::xfer::targz::validate_targz(&f2, p))
                    .await
                    .map_err(|e| RtError::Other(format!("validate task: {e}")))?
                    .map_err(|why| RtError::Rejected(format!("bad_archive: {why}")))?;
        }
        let (cid, v) = self.managed(id).await?;
        let n = size.to_string();
        // `head -c $1` bounds the read: exec_stdin_from_file does not rely on stdin half-close
        let script = if archive {
            r#"mkdir -p -- "$0" && head -c "$1" | tar -xzf - -C "$0" --no-same-owner --no-same-permissions"#
        } else {
            // `[ -d ]` instead of `mv -T`: works on busybox and GNU; mv into an existing dir would nest the file
            r#"t="$0.ctx.$$"; [ ! -d "$0" ] && mkdir -p -- "$(dirname -- "$0")" && head -c "$1" > "$t" && mv -f -- "$t" "$0" || { rm -f -- "$t"; exit 1; }"#
        };
        if let Err(e) = self
            .podman
            .exec_stdin_from_file(&cid, "0", &["/bin/sh", "-c", script, path, &n], f)
            .await
        {
            if self.stopped(&cid).await {
                return Err(RtError::Rejected("sandbox_stopped".into()));
            }
            return Err(xfer_err(e));
        }
        self.work.bump(&Self::key_of(&v), size);
        Ok((size, unpacked))
    }
}

fn map_err(e: anyhow::Error) -> RtError {
    if is_not_found(&e) {
        return RtError::NotFound;
    }
    let m = format!("{e:#}");
    if m.contains("connect podman socket") || m.contains("podman timeout") {
        RtError::Unavailable(m)
    } else {
        RtError::Other(m)
    }
}

fn limits(v: &Value) -> Value {
    let h = &v["HostConfig"];
    json!({
        "memory": h["Memory"], "memory_swap": h["MemorySwap"], "cpu_quota": h["CpuQuota"],
        "cpu_period": h["CpuPeriod"], "cpu_shares": h["CpuShares"], "pids": h["PidsLimit"],
        // raw node-written labels (strings or null); the standalone counter parses them strictly
        "cap": {"cpus": v.pointer("/Config/Labels/ct.cap.cpus"), "mem": v.pointer("/Config/Labels/ct.cap.mem"), "disk": v.pointer("/Config/Labels/ct.cap.disk"), "pids": v.pointer("/Config/Labels/ct.cap.pids")},
    })
}

/// Keeps the tail of `s` within `max` bytes (char boundary).
fn clamp_tail(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut i = s.len() - max;
    while !s.is_char_boundary(i) {
        i += 1;
    }
    s[i..].to_string()
}

#[async_trait::async_trait]
impl Runtime for LocalPodman {
    fn supports(&self, feature: &str) -> bool {
        feature == "xfer1"
    }
    async fn data_restore(
        &self,
        _vol: &str,
        _url: &str,
        _unpacked_max: u64,
    ) -> RtResult<(u64, String)> {
        // fail closed: only the hosted Server owner keeps the old answer; Local/None -> blocked until reseed is proven (D13)
        if self.owner == Some(crate::front::Owner::Server) {
            return Err(RtError::Rejected("data_unsupported".into()));
        }
        Err(RtError::Rejected("restore-disabled: rng".into()))
    }
    async fn create(&self, s: &SandboxSpec) -> RtResult<String> {
        crate::net::valid_key(&s.key).map_err(RtError::Rejected)?;
        // key namespaces never overlap: local keys are `l-*`, server keys (u<id>-..) never are; unscoped handles are unchecked
        if let Some(o) = self.owner {
            if s.key.starts_with("l-") != (o == crate::front::Owner::Local) {
                return Err(RtError::Rejected("key prefix does not match owner".into()));
            }
        }
        validate_egress_allow(&s.egress_allow).map_err(RtError::Rejected)?;
        // taken ONCE: check_create and the runtime selection below judge the same recipe
        let mut recipe = self.effective_recipe();
        check_create(s, &recipe).map_err(|e| {
            let e = explain_floor(e, &recipe);
            tracing::warn!("create {}: {e}", s.key);
            RtError::Rejected(e)
        })?;
        // one device string for the label, admission and the CDI device (resolved from policy ∩ ext)
        let s_dev;
        let s = match &s.gpu {
            Some(g) => {
                let mut c = s.clone();
                c.gpu.as_mut().unwrap().device = crate::spec::resolve_gpu_device(g, &recipe);
                s_dev = c;
                &s_dev
            }
            None => s,
        };
        // held until create returns (also on error): start/restart/remove of this key answer "busy" meanwhile
        let _busy = self
            .hold(&s.key)
            .ok_or_else(|| RtError::Rejected("busy".into()))?;
        let p = &self.podman;
        // never roll back (= delete) a sandbox that already exists under this key
        if self.find_by(&s.key, false).await?.is_some() {
            return Err(RtError::Rejected("sandbox already exists".into()));
        }
        // flock held until this fn returns (container started): concurrent GPU creates see each other's labels
        let _gpu_lock = self.gpu_admit(s, &recipe).await?;
        // Validate & resolve secrets fail-closed before creating volume/network/container.
        let secret_names = crate::secrets::unique_names(&s.secrets);
        if !secret_names.is_empty() {
            let store = crate::secrets::store_dir_for(&recipe);
            crate::secrets::resolve(&store, &secret_names).map_err(|e| {
                tracing::warn!(key = %s.key, field = %e.field, reason = %e.reason, "create secret rejected");
                RtError::Rejected(format!("{}: {} ({})", e.asked, e.reason, e.hint))
            })?;
        }
        if !p.image_exists(&s.image).await.map_err(map_err)? {
            p.pull(&s.image)
                .await
                .map_err(|e| RtError::Unavailable(format!("{e:#}")))?;
        }
        let (net, vol) = names(&s.key);
        // selected ONCE: the spec and the post-create runtime check use this same value
        let sel = match crate::spec::sandbox_runtime_override(s) {
            // GPU sandbox: crun for this one only (check_create ensured policy allows it); host tests keep their runtime
            Some(rt) if !recipe.allow_crun_for_tests => crate::spec::SelectedRuntime {
                name: rt.into(),
                oci: Some(rt.into()),
                level: ctcommon::isolation::IsolationLevel::None,
            },
            _ => select_runtime(&recipe).map_err(RtError::Rejected)?,
        };
        let jit_vol = match (&s.gpu, recipe.gpu.opts.contains(&crate::gpu::GpuOpt::JitCache)) {
            (Some(_), true) => Some(self.ensure_jit_volume(&s.image).await?),
            _ => None,
        };
        let vol_new = p
            .volume_create(
                &vol,
                &labels_map(&crate::net::labels(&s.key, &s.labels, &recipe)),
            )
            .await
            .map_err(map_err)?;
        let mut net_made = false;
        let mut gate_added = false;
        let mut bridge_label: Option<String> = None;
        let mut gateway_label: Option<IpAddr> = None;
        let r: RtResult<String> = async {
            let nspec = network_spec(&s.key, s.egress, &s.labels, &recipe);
            // An internal network with an auto-allocated subnet gets NO gateway through the API (the bridge has
            // no IP and the first container takes .1), so the sandbox could not reach the proxy. Recreate the
            // still-empty network with the subnet it picked plus an explicit gateway (first host). A parallel
            // create may grab the freed subnet: then start over with a fresh auto subnet (bounded).
            let mut attempt = 0;
            let n = loop {
                let n = p.network_create(&nspec).await.map_err(map_err)?;
                net_made = true;
                let sn = n.pointer("/subnets/0/subnet").and_then(Value::as_str).and_then(crate::wire::parse_subnet);
                let need = s.egress == EgressPolicy::ProxyAllowlist && n.pointer("/subnets/0/gateway").is_none();
                let (Some((std::net::IpAddr::V4(ip), len)), true) = (sn, need) else { break n };
                let gw = std::net::Ipv4Addr::from(u32::from(ip) + 1);
                p.network_remove(&net).await.map_err(map_err)?;
                net_made = false;
                let mut pinned = nspec.clone();
                pinned["subnets"] = json!([{"subnet": format!("{ip}/{len}"), "gateway": gw.to_string()}]);
                match p.network_create(&pinned).await {
                    Ok(x) => {
                        net_made = true;
                        break x;
                    }
                    Err(e) if attempt >= 4 => return Err(map_err(e)),
                    Err(e) => {
                        tracing::warn!("pinned network create for {} (try {attempt}): {e:#}", s.key);
                        attempt += 1;
                    }
                }
            };
            // the sandbox reaches the egress proxy at its network gateway (P0 R4)
            let gw_str = n.pointer("/subnets/0/gateway").and_then(Value::as_str);
            recipe.proxy_host = gw_str.map(str::to_string);
            gateway_label = gw_str.and_then(|g| g.parse().ok());
            // host filter first: subnet comes from the managed network, the container does not exist yet
            let subnet = n.pointer("/subnets/0/subnet").and_then(Value::as_str).and_then(crate::wire::parse_subnet);
            if let Some(g) = &self.gate {
                let sn = subnet.ok_or_else(|| RtError::Unavailable("network has no subnet".into()))?;
                gate_added = true;
                let str_at = |p: &str| n.pointer(p).and_then(Value::as_str).map(str::to_string);
                let net_ref = crate::local::NetRef {
                    subnet: sn,
                    bridge: str_at("/network_interface"),
                    gateway: str_at("/subnets/0/gateway").and_then(|g| g.parse().ok()),
                };
                bridge_label = net_ref.bridge.clone();
                g.add(&s.key, net_ref, s.egress, &s.egress_allow).await.map_err(|e| gate_err(&s.key, e))?;
            }
            let mut cs = create_spec_with(s, &recipe, &net, &vol, &sel);
            crate::gpu::spec::apply_gpu(&mut cs, s, &recipe, jit_vol.as_deref());
            // node-owned ro /etc/hosts|hostname|resolv.conf + /run/.containerenv (podman's rw copies sit on the host root disk)
            let ed = etc_dir(&recipe, &s.key);
            let ha: Vec<String> = cs["hostadd"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
            // the dir joins the sandbox's project (PROJINHERIT) BEFORE the files exist, so every single-file bind source
            // reports the sandbox quota in statfs instead of the node disk
            crate::spec::mkdir_755(&ed).map_err(|e| RtError::Unavailable(format!("sandbox etc dir: {e}")))?;
            self.tag_etc_dir(&s.key, &ed, s.disk_bytes).await?;
            write_etc(&ed, &s.key, &ha, s.egress).map_err(|e| RtError::Unavailable(format!("sandbox etc files: {e}")))?;
            write_cfgs(&recipe, &ed, false).map_err(|e| RtError::Unavailable(format!("sandbox cfg copies: {e}")))?;
            // libpod binds its init (catatonit) at /run/podman-init from this path
            if let Some(ip) = place_init(&ed).map_err(|e| RtError::Unavailable(format!("sandbox init copy: {e}")))? {
                let host_ip = translate_bind_path(&recipe, &ip);
                cs["init_path"] = json!(host_ip.to_string_lossy());
            }
            let em = etc_mounts_for_recipe(&recipe, &ed, &s.key);
            match cs.get_mut("mounts").and_then(Value::as_array_mut) {
                Some(a) => a.extend(em),
                None => cs["mounts"] = json!(em),
            }
            if !secret_names.is_empty() {
                let store = crate::secrets::store_dir_for(&recipe);
                let staged = crate::secrets::stage_for_sandbox(&store, &ed, &secret_names)
                    .map_err(|e| {
                        tracing::warn!(key = %s.key, field = %e.field, reason = %e.reason, "stage secret failed");
                        RtError::Rejected(format!("{}: {} ({})", e.asked, e.reason, e.hint))
                    })?;
                let sm: Vec<Value> = staged
                    .into_iter()
                    .map(|(name, path)| {
                        let host_p = translate_bind_path(&recipe, &path);
                        crate::spec::ro_bind(
                            &format!("{}/{name}", crate::secrets::SANDBOX_SECRETS_MOUNT),
                            &host_p.to_string_lossy(),
                        )
                    })
                    .collect();
                match cs.get_mut("mounts").and_then(Value::as_array_mut) {
                    Some(a) => a.extend(sm),
                    None => cs["mounts"] = json!(sm),
                }
                // Names only; values never enter labels, env, argv, or logs.
                cs["labels"]["ct.secrets"] = json!(secret_names.join(","));
            }
            // reserved labels set by the node itself (user labels may not use ct.*): survive agent restarts
            cs["labels"]["ct.egress"] = json!(if s.egress == EgressPolicy::Direct { "direct" } else { "proxy" });
            cs["labels"]["ct.owner"] = json!(self.owner.unwrap_or(crate::front::Owner::Server).as_str());
            cs["labels"]["ct.disk"] = json!(s.disk_bytes.to_string());
            // granted ceilings, read back by the standalone counter after a restart (user labels cannot use ct.*)
            cs["labels"]["ct.cap.cpus"] = json!(((s.cpus * 1000.0).round() as u64).to_string());
            cs["labels"]["ct.cap.mem"] = json!(s.memory_bytes.to_string());
            cs["labels"]["ct.cap.disk"] = json!(s.disk_bytes.to_string());
            cs["labels"]["ct.cap.pids"] = json!(crate::spec::effective_pids(s.pids).to_string());
            cs["labels"]["ct.allow"] = json!(s.egress_allow.join(","));
            if let Some((ip, len)) = subnet {
                cs["labels"]["ct.subnet"] = json!(format!("{ip}/{len}"));
            }
            // read back by Egress::rebuild_from so the iifname INPUT drop survives an agent restart
            if let Some(b) = &bridge_label {
                cs["labels"]["ct.bridge"] = json!(b);
            }
            // read back by Egress::rebuild_from so ready() can re-verify gateway locality after restart
            if let Some(gw) = gateway_label {
                cs["labels"]["ct.gateway"] = json!(gw.to_string());
            }
            // runtime below gVisor (allow_unsafe crun/hostinet, ext runtime with a lower level): marked + audited
            if crate::spec::mark_unsafe(&mut cs, &sel) {
                tracing::warn!(target: "audit", key = %s.key, runtime = %sel.name, "sandbox_unsafe_runtime");
            }
            if let Some(g) = &s.gpu {
                // no env, no values: key, device and the VRAM promise only
                tracing::warn!(target: "audit", key = %s.key, device = g.device.as_deref().unwrap_or(""), gpu_mem_mb = g.gpu_mem_mb, "sandbox_gpu_granted");
            }
            let id = p.create(&cs).await.map_err(map_err)?;
            // a node that silently fell back to another runtime must not run tenant code: rollback removes it
            let made = p.inspect(&id).await.map_err(map_err)?;
            if !Self::runtime_matches(&sel.oci, &made) {
                return Err(RtError::Rejected("runtime_mismatch".into()));
            }
            self.sync_work_owner(&s.key, &made, vol_new).await?;
            if !secret_names.is_empty() {
                if let Some(((uid, gid), _size)) = crate::workshift::new_range(&made) {
                    crate::secrets::shift_sandbox_dir(&ed, uid, gid).map_err(|e| {
                        tracing::warn!(key = %s.key, "shift secret owner failed: {e}");
                        RtError::Unavailable(format!("sandbox secret owner shift: {e}"))
                    })?;
                }
            }
            self.apply_disk_quota(&s.key, &made, s.disk_bytes).await?;
            if let Some(g) = &self.gate {
                if recipe.gateway_guard {
                    // create network/bridge first without running tenant code; verify the guard acts on this netns
                    p.init(&id).await.map_err(map_err)?;
                    g.verify(&s.key).await.map_err(|e| gate_err(&s.key, e))?; // Err = rollback removes the initialized container
                    p.start(&id).await.map_err(map_err)?;
                } else {
                    p.start(&id).await.map_err(map_err)?;
                    g.verify(&s.key).await.map_err(|e| gate_err(&s.key, e))?; // Err = rollback removes the started container
                }
            } else {
                p.start(&id).await.map_err(map_err)?;
            }
            self.gate_bind(&s.key, &id).await;
            Ok(id)
        }
        .await;
        match r {
            Ok(id) => Ok(id),
            Err(e) => {
                // container first (a timed-out create may have produced one): rules stay until it is confirmed gone
                let mut gone = false;
                for attempt in 0..3 {
                    match self.find(&s.key).await {
                        Ok(None) => {
                            gone = true;
                            break;
                        }
                        Ok(Some(id)) => {
                            if let Err(re) = self.remove_ct(&id).await {
                                tracing::warn!(
                                    "create rollback: remove container {} (try {attempt}): {re:#}",
                                    s.key
                                );
                            }
                        }
                        Err(fe) => tracing::warn!("create rollback: find {}: {fe}", s.key),
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                if !gone {
                    tracing::error!(
                        "create rollback: container {} not removed; egress rules kept",
                        s.key
                    );
                    return Err(RtError::Unavailable(format!(
                        "create failed ({e}); rollback incomplete: container {} still present",
                        s.key
                    )));
                }
                if gate_added {
                    if let Some(g) = &self.gate {
                        if let Err(ge) = g.remove(&s.key).await {
                            tracing::warn!("create rollback: egress remove {}: {ge}", s.key);
                        }
                    }
                }
                self.clear_disk_quota(&s.key).await;
                // only once the container is confirmed gone (its bind sources); same derivation as create/remove
                let ed = etc_dir(&self.effective_recipe(), &s.key);
                crate::secrets::clean_sandbox_dir(&ed);
                let _ = std::fs::remove_dir_all(ed);
                if net_made {
                    if let Err(ne) = p.network_remove(&net).await {
                        tracing::warn!("create rollback: remove network {net}: {ne:#}");
                    }
                }
                if vol_new {
                    if let Err(ve) = p.volume_remove(&vol).await {
                        tracing::warn!("create rollback: remove volume {vol}: {ve:#}");
                    }
                }
                Err(e)
            }
        }
    }

    async fn start(&self, id: &str) -> RtResult<()> {
        let (id, v) = self.managed(id).await?;
        let key = Self::key_of(&v);
        self.ensure_idle(&key)?;
        if !self.runtime_ok(&v) {
            return Err(RtError::Rejected("runtime_mismatch".into()));
        }
        if !self.gpu_device_still_allowed(&v) {
            return Err(RtError::Rejected(crate::gpu::E_GPU_DEVICE_NOT_ALLOWED.into()));
        }
        // flock held until this fn returns (podman start done): a concurrent GPU create/start sees this container's VRAM
        let _gpu_lock = self.gpu_admit_existing(&v, &self.effective_recipe(), true).await?;
        self.gate_ready(&key).await?;
        if let Some(raw) = v
            .pointer("/Config/Labels/ct.secrets")
            .and_then(Value::as_str)
        {
            let names = crate::secrets::parse_label(raw);
            if !names.is_empty() {
                let recipe = self.effective_recipe();
                let store = crate::secrets::store_dir_for(&recipe);
                let ed = etc_dir(&recipe, &key);
                crate::secrets::stage_for_sandbox(&store, &ed, &names).map_err(|e| {
                    tracing::warn!(key = %key, reason = %e.reason, "start secret restage failed");
                    RtError::Rejected(format!("{}: {} ({})", e.asked, e.reason, e.hint))
                })?;
                if let Some(((uid, gid), _size)) = crate::workshift::new_range(&v) {
                    crate::secrets::shift_sandbox_dir(&ed, uid, gid).map_err(|e| {
                        tracing::warn!(key = %key, "start secret owner shift failed: {e}");
                        RtError::Unavailable(format!("sandbox secret owner shift: {e}"))
                    })?;
                }
            }
        }
        if let Some(g) = &self.gate {
            if self.effective_recipe().gateway_guard {
                self.podman.init(&id).await.map_err(map_err)?;
                g.verify(&key).await.map_err(|e| gate_err(&key, e))?;
            }
        }
        self.podman.start(&id).await.map_err(map_err)?;
        self.gate_bind(&key, &id).await;
        Ok(())
    }

    async fn pause(&self, id: &str) -> RtResult<()> {
        let (id, _) = self.managed(id).await?;
        self.podman.pause(&id).await.map_err(map_err)
    }

    async fn unpause(&self, id: &str) -> RtResult<()> {
        let (id, v) = self.managed(id).await?;
        if !self.runtime_ok(&v) {
            return Err(RtError::Rejected("runtime_mismatch".into()));
        }
        self.podman.unpause(&id).await.map_err(map_err)
    }

    async fn update(&self, id: &str, patch: ResourceUpdate) -> RtResult<()> {
        if patch.is_empty() {
            return Err(RtError::Rejected("empty resource update".into()));
        }
        patch.validate().map_err(RtError::Rejected)?;
        let (id, v) = self.managed(id).await?;
        if !self.runtime_ok(&v) {
            return Err(RtError::Rejected("runtime_mismatch".into()));
        }
        let mut body = serde_json::Map::new();
        let mut cpu = serde_json::Map::new();
        if let Some(c) = patch.cpus {
            cpu.insert(
                "quota".into(),
                json!((c * 100_000.0).round().max(1.0) as i64),
            );
            cpu.insert("period".into(), json!(100_000));
        }
        if let Some(w) = patch.cpu_weight {
            cpu.insert("shares".into(), json!(crate::spec::shares(w)));
        }
        if let Some(ref cs) = patch.cpuset_cpus {
            cpu.insert("cpus".into(), json!(cs));
        }
        if !cpu.is_empty() {
            body.insert("cpu".into(), Value::Object(cpu));
        }
        if let Some(m) = patch.memory_bytes {
            body.insert("memory".into(), json!({"limit": m, "swap": m}));
        }
        if let Some(w) = patch.io_weight {
            body.insert("blockIO".into(), json!({"weight": w}));
        }
        self.podman
            .update(&id, &Value::Object(body))
            .await
            .map_err(map_err)
    }

    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        let (id, v) = self.managed(id).await?;
        let key = Self::key_of(&v);
        let res = match self.podman.stop(&id, timeout_secs as u32).await {
            // shortcut: rootless podman can report a netns-cleanup 500 although the container did stop;
            // accept only when the state proves it.
            Err(e) if format!("{e:#}").contains("rootless netns") => {
                let (_, v) = self.managed(&id).await?;
                match v.pointer("/State/Status").and_then(Value::as_str) {
                    Some("exited" | "stopped" | "created" | "configured") => Ok(()),
                    _ => Err(map_err(e)),
                }
            }
            r => r.map_err(map_err),
        };
        if res.is_ok() {
            crate::secrets::clean_sandbox_dir(&etc_dir(&self.effective_recipe(), &key));
        }
        res
    }

    async fn restart(&self, id: &str) -> RtResult<()> {
        let (id, v) = self.managed(id).await?;
        let key = Self::key_of(&v);
        self.ensure_idle(&key)?;
        if !self.runtime_ok(&v) {
            return Err(RtError::Rejected("runtime_mismatch".into()));
        }
        if !self.gpu_device_still_allowed(&v) {
            return Err(RtError::Rejected(crate::gpu::E_GPU_DEVICE_NOT_ALLOWED.into()));
        }
        let running = v.pointer("/State/Running").and_then(Value::as_bool).unwrap_or(false);
        let _gpu_lock = self.gpu_admit_existing(&v, &self.effective_recipe(), !running).await?;
        self.gate_ready(&key).await?;
        if let Some(raw) = v
            .pointer("/Config/Labels/ct.secrets")
            .and_then(Value::as_str)
        {
            let names = crate::secrets::parse_label(raw);
            if !names.is_empty() {
                let recipe = self.effective_recipe();
                let store = crate::secrets::store_dir_for(&recipe);
                let ed = etc_dir(&recipe, &key);
                crate::secrets::ensure_staged_for_sandbox(&store, &ed, &names).map_err(|e| {
                    tracing::warn!(key = %key, reason = %e.reason, "restart secret restage failed");
                    RtError::Rejected(format!("{}: {} ({})", e.asked, e.reason, e.hint))
                })?;
                if let Some(((uid, gid), _size)) = crate::workshift::new_range(&v) {
                    crate::secrets::shift_sandbox_dir(&ed, uid, gid).map_err(|e| {
                        tracing::warn!(key = %key, "restart secret owner shift failed: {e}");
                        RtError::Unavailable(format!("sandbox secret owner shift: {e}"))
                    })?;
                }
            }
        }
        self.podman.restart(&id).await.map_err(map_err)?;
        self.gate_bind(&key, &id).await;
        Ok(())
    }

    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()> {
        let (id, v) = self.managed(id).await?;
        let key = Self::key_of(&v);
        self.ensure_idle(&key)?;
        let (net, vol) = names(&key);
        self.remove_ct(&id).await.map_err(map_err)?;
        self.clear_disk_quota(&key).await;
        // regenerated on every create
        let ed = etc_dir(&self.effective_recipe(), &key);
        crate::secrets::clean_sandbox_dir(&ed);
        let _ = std::fs::remove_dir_all(ed);
        if let Some(g) = &self.gate {
            if let Err(e) = g.remove(&key).await {
                tracing::warn!("egress remove {key}: {e}");
            }
        }
        match self.podman.network_remove(&net).await {
            Err(e) if !is_not_found(&e) => return Err(map_err(e)),
            _ => {}
        }
        if purge_work {
            match self.podman.volume_remove(&vol).await {
                Err(e) if !is_not_found(&e) => return Err(map_err(e)),
                _ => {}
            }
        }
        Ok(())
    }

    async fn find(&self, key: &str) -> RtResult<Option<String>> {
        self.find_by(key, true).await
    }

    async fn list(&self) -> RtResult<Vec<SandboxState>> {
        let l = self
            .podman
            .list(&[(self.recipe.managed_label.as_str(), "true")], true)
            .await
            .map_err(map_err)?;
        Ok(l.into_iter()
            .filter(|c| {
                !c.labels.contains_key(CANARY_LABEL)
                    && self.owns(c.labels.get("ct.owner").map(String::as_str))
            })
            .map(|c| SandboxState {
                key: c
                    .labels
                    .get("ct.key")
                    .cloned()
                    .unwrap_or_else(|| c.name.trim_start_matches('/').to_string()),
                id: c.id,
                state: c.state,
            })
            .collect())
    }

    async fn inspect(&self, id: &str) -> RtResult<SandboxInfo> {
        let (_, v) = self.managed(id).await?;
        Ok(SandboxInfo {
            key: Self::key_of(&v),
            image: v["ImageName"].as_str().unwrap_or_default().to_string(),
            state: v
                .pointer("/State/Status")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            started_at: v
                .pointer("/State/StartedAt")
                .and_then(Value::as_str)
                .map(str::to_string),
            limits: limits(&v),
        })
    }

    async fn logs(&self, id: &str, tail: u32) -> RtResult<Vec<u8>> {
        let (id, _) = self.managed(id).await?;
        let s = self.podman.logs(&id, tail).await.map_err(map_err)?;
        // lossy UTF-8 can expand bytes: enforce the frame bound on the final string
        Ok(clamp_tail(s, MAX_BLOB).into_bytes())
    }

    async fn stats(&self, id: &str) -> RtResult<Value> {
        let (id, _) = self.managed(id).await?;
        self.podman.stats(&id).await.map_err(map_err)
    }

    async fn cgroup_dir(&self, id: &str) -> Option<std::path::PathBuf> {
        let (id, v) = self.managed(id).await.ok()?;
        // empty while stopped (libpod removes the scope with the container)
        crate::events::health::sandbox_cgroup_dir(v.pointer("/State/CgroupPath")?.as_str()?, &id)
    }

    /// Writable layer + /work volume (everything the sandbox can write).
    async fn disk_used(&self, id: &str) -> RtResult<Option<u64>> {
        let (id, v) = self.managed(id).await?;
        let rw = self.podman.size_rw(&id).await.map_err(map_err)?;
        // cached /work size (fresh within 2 x interval), else one bounded du; unknown -> None (monitor keeps its counter)
        let Ok(work) = self.work.work(&Self::key_of(&v)).await else {
            return Ok(None);
        };
        Ok(Some(crate::monitor::total_used(rw, Some(work))))
    }

    async fn exec(&self, id: &str, req: ExecReq) -> RtResult<ExecOut> {
        let (id, _) = self.managed(id).await?;
        let cap = req.cap.min(MAX_PAYLOAD);
        let r = self
            .podman
            .exec(
                &id,
                &req.argv,
                req.workdir.as_deref(),
                &req.env,
                Duration::from_secs(req.timeout_secs),
                cap,
            )
            .await;
        // gVisor kills the whole sandbox on OOM/pids: the exec ends 128 (`WaitPID EOF`) or fails outright
        let suspect = match &r {
            Err(_) => true,
            Ok(o) => !o.timed_out && o.exit_code == Some(128),
        };
        if suspect && self.stopped(&id).await {
            return Err(RtError::Rejected("sandbox_stopped".into()));
        }
        let o = r.map_err(map_err)?;
        Ok(ExecOut {
            stdout: o.stdout,
            stderr: o.stderr,
            exit_code: o.exit_code,
            truncated: o.truncated,
            timed_out: o.timed_out,
        })
    }

    async fn archive_put(&self, id: &str, dir: &str, tar: Vec<u8>) -> RtResult<()> {
        let (id, v) = self.managed(id).await?;
        let n = tar.len() as u64;
        if let Err(e) = self.podman.archive_put(&id, dir, tar).await {
            if self.stopped(&id).await {
                return Err(RtError::Rejected("sandbox_stopped".into()));
            }
            return Err(map_err(e));
        }
        self.work.bump(&Self::key_of(&v), n); // cache sees the write before the next du pass
        Ok(())
    }

    async fn xfer_put_open(&self, xfer: &str, max: u64) -> RtResult<()> {
        self.stage()?.open(xfer, max).map(|_| ())
    }

    async fn xfer_put_chunk(&self, xfer: &str, seq: u32, data: Vec<u8>) -> RtResult<()> {
        // the cap is the max given at put_open (kept in the slot), plus the commit's `head -c`; per-chunk size by the proto
        self.stage()?.append(xfer, seq, &data)
    }

    async fn xfer_put_commit(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        unpacked_max: u64,
    ) -> RtResult<(u64, u64)> {
        let st = self.stage()?.clone();
        let f = st.path(xfer)?;
        let r = self.xfer_commit(id, path, archive, unpacked_max, &f).await;
        st.remove(xfer);
        r
    }

    async fn xfer_get_open(
        &self,
        id: &str,
        xfer: &str,
        path: &str,
        archive: bool,
        max: u64,
    ) -> RtResult<u64> {
        let st = self.stage()?.clone();
        let f = st.open(xfer, max)?;
        let r = async {
            let (cid, _) = self.managed(id).await?;
            let argv: Vec<&str> = if archive {
                vec![
                    "/bin/sh",
                    "-c",
                    r#"[ -d "$0" ] || exit 44; tar -czf - -C "$0" ."#,
                    path,
                ]
            } else {
                vec![
                    "/bin/sh",
                    "-c",
                    r#"[ -f "$0" ] || exit 44; cat -- "$0""#,
                    path,
                ]
            };
            // user "0": same choice as archive_put
            self.podman
                .exec_stdout_to_file(&cid, "0", &argv, &f, max)
                .await
                .map_err(xfer_err)
        }
        .await;
        if r.is_err() {
            st.remove(xfer);
        }
        r
    }

    async fn xfer_get_read(&self, xfer: &str, offset: u64, len: u32) -> RtResult<Vec<u8>> {
        self.stage()?.read_at(xfer, offset, len as usize)
    }

    async fn xfer_close(&self, xfer: &str) -> RtResult<()> {
        self.stage()?.remove(xfer);
        Ok(())
    }

    async fn capacity(&self) -> RtResult<NodeCapacity> {
        let total = self.raw_capacity().await?;
        // THE one place the server's view is reduced (Hello and RpcOp::Capacity both land here): owner=Local sees the total
        match (self.owner, self.local_use.get()) {
            (Some(crate::front::Owner::Server), Some(sa)) => {
                let used = sa.used(&self.scoped(crate::front::Owner::Local)).await?;
                Ok(crate::standalone::advertised(total, used))
            }
            _ => Ok(total),
        }
    }
}

impl LocalPodman {
    async fn raw_capacity(&self) -> RtResult<NodeCapacity> {
        let i = self.podman.info().await.map_err(map_err)?;
        let st = &i["store"];
        let (total, used) = (
            st["graphRootAllocated"].as_u64().unwrap_or(0),
            st["graphRootUsed"].as_u64().unwrap_or(0),
        );
        let images = match self.podman.images_bytes().await {
            Ok(b) => Some(b),
            Err(e) => {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| eprintln!("capacity: cannot read image store size ({e}); advertising free space instead"));
                None
            }
        };
        let disk = crate::disk_quota::advertised_disk(self.quota.is_ready(), total, used, images);
        Ok(NodeCapacity {
            cpus: i
                .pointer("/host/cpus")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            memory_bytes: i
                .pointer("/host/memTotal")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            disk_bytes: disk,
            ram_used_pct: crate::hostmem::ram_used_pct(),
        })
    }
}

fn labels_map(v: &Value) -> std::collections::BTreeMap<String, String> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Canary sandboxes for the gVisor probe: real libpod + ct-runsc, tiny limits, always removed.
/// Name `ct-canary-<rand>`, labels `<managed>=true` + `ct.canary=1`; every run has its own deadline (see `criteria`).
pub struct PodmanCanary {
    podman: Podman,
    image: String,
    recipe: NodeRecipe,
}

const CANARY_LABEL: &str = "ct.canary";
/// Cleanup (removes) gets its own cap on top of the 60s work budget: total <= 60 + 2 * 10 s.
const CANARY_REMOVE_CAP: Duration = Duration::from_secs(10);

/// A leftover canary may be removed only when it is old: a fresh one belongs to a live run (probe or doctor).
/// Name `ct-canary-<unix secs hex>-<rand>`; no readable stamp (legacy/foreign) counts as old.
pub fn stale_canary(name: &str, now_secs: u64) -> bool {
    let stamp = name
        .trim_start_matches('/')
        .strip_prefix("ct-canary-")
        .and_then(|r| r.split_once('-'))
        .and_then(|(t, _)| u64::from_str_radix(t, 16).ok());
    stamp.is_none_or(|t| now_secs.saturating_sub(t) > CANARY_STALE_SECS)
}

/// A canary lives at most pull + 2 runs + removes (< 3 min); older ones are leftovers of a dead process.
const CANARY_STALE_SECS: u64 = 600;

/// Sandbox spec the canary runs with: the tenant spec (`create_spec`: userns, cpu, init, rlimits,
/// hardening, runtime ct-runsc) with ONLY command, labels and network/volumes overridden.
/// Network is `none` (the canary needs no egress; the tenant bridge/volume do not exist yet).
pub fn canary_sandbox_spec(name: &str, image: &str, mem: u64, pids: u32) -> SandboxSpec {
    SandboxSpec {
        key: name.into(),
        image: image.into(),
        cpus: 1.0,
        cpu_weight: 100,
        memory_bytes: mem,
        swap_bytes: 0,
        pids,
        nofile: 1024,
        disk_bytes: 0,
        egress: EgressPolicy::ProxyAllowlist,
        egress_allow: vec![],
        labels: Default::default(),
        data: None,
        cpuset_cpus: None,
        io_weight: None,
        nice: None,
        gui: None,
        gpu: None,
        secrets: vec![],
    }
}

pub fn canary_spec(r: &NodeRecipe, s: &SandboxSpec, script: &str) -> Value {
    // pinned: the canary decides gvisor_ready, so it never goes through select_runtime (could pick crun/ext)
    let pin = crate::spec::SelectedRuntime {
        name: GVISOR_RUNTIME.into(),
        oci: Some(GVISOR_RUNTIME.into()),
        level: ctcommon::isolation::IsolationLevel::Gvisor,
    };
    let mut v = create_spec_with(s, r, "ct-canary-net", "ct-canary-vol", &pin);
    v["command"] = json!(["/bin/sh", "-c", script]);
    v["labels"] = json!({r.managed_label.as_str(): "true", CANARY_LABEL: "1"});
    v["netns"] = json!({"nsmode": "none"});
    let o = v.as_object_mut().expect("spec is an object");
    o.remove("networks");
    o.remove("volumes");
    v
}

/// Canary spec plus its per-sandbox dir content (the cfg bind sources `create_spec` mounts); same as the agent's create.
pub fn prepare_canary_spec(
    r: &NodeRecipe,
    s: &SandboxSpec,
    script: &str,
) -> std::io::Result<Value> {
    // spec first, then the copies (same order as create: the spec decides what gets mounted, the copy follows the same state)
    let v = canary_spec(r, s, script);
    let ed = etc_dir(r, &s.key);
    crate::spec::mkdir_755(&ed)?;
    if let Err(e) = write_cfgs(r, &ed, true) {
        let _ = std::fs::remove_dir_all(&ed);
        return Err(e);
    }
    Ok(v)
}

impl PodmanCanary {
    pub fn new(sock: PathBuf, recipe: &NodeRecipe) -> Self {
        use crate::gvisor::probe::criteria as c;
        Self {
            podman: Podman::new(sock),
            image: recipe
                .gvisor
                .canary_image
                .clone()
                .unwrap_or_else(|| c::DEFAULT_IMAGE.into()),
            recipe: recipe.clone(),
        }
    }

    /// Remove canaries left by a dead probe (by label AND age): a fresh one is another live run's (node probe vs `doctor`).
    pub async fn cleanup_stale(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match self.podman.list(&[(CANARY_LABEL, "1")], true).await {
            Ok(l) => {
                for c in l.into_iter().filter(|c| stale_canary(&c.name, now)) {
                    let _ = self.podman.remove(&c.id, true).await;
                }
            }
            Err(e) => tracing::warn!("canary cleanup: {e:#}"),
        }
    }

    /// Run `script` in a fresh canary with its own `secs` deadline; the container is ALWAYS removed (also on timeout).
    async fn run_once(
        &self,
        script: &str,
        mem: u64,
        pids: u32,
        secs: u64,
    ) -> Result<(i64, String), String> {
        self.run_once_oom(script, mem, pids, secs)
            .await
            .map(|(c, l, _)| (c, l))
    }

    /// Like `run_once` plus `State.OOMKilled` (tells a pids-cap kill from an OOM kill; both can be exit 137).
    async fn run_once_oom(
        &self,
        script: &str,
        mem: u64,
        pids: u32,
        secs: u64,
    ) -> Result<(i64, String, bool), String> {
        use crate::gvisor::probe::criteria as c;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let name = format!("ct-canary-{now:x}-{:016x}", rand::random::<u64>());
        let spec = prepare_canary_spec(
            &self.recipe,
            &canary_sandbox_spec(&name, &self.image, mem, pids),
            script,
        )
        .map_err(|e| format!("canary cfg copies: {e}"))?;
        // image pull is not part of the run deadline (own cap)
        let img = tokio::time::timeout(Duration::from_secs(c::PULL_SECS), async {
            if !self
                .podman
                .image_exists(&self.image)
                .await
                .map_err(|e| e.to_string())?
            {
                self.podman
                    .pull(&self.image)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok::<(), String>(())
        })
        .await
        .unwrap_or_else(|_| Err("canary image pull timeout".to_string()));
        if let Err(e) = img {
            let _ = std::fs::remove_dir_all(etc_dir(&self.recipe, &name));
            return Err(e);
        }
        // by name: create may not have returned an id
        bounded_with_cleanup(
            Duration::from_secs(secs),
            async {
                let id = self.podman.create(&spec).await.map_err(|e| e.to_string())?;
                self.podman.start(&id).await.map_err(|e| e.to_string())?;
                loop {
                    let v = self.podman.inspect(&id).await.map_err(|e| e.to_string())?;
                    if v.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
                        let code = v
                            .pointer("/State/ExitCode")
                            .and_then(Value::as_i64)
                            .unwrap_or(-1);
                        let oom =
                            v.pointer("/State/OOMKilled").and_then(Value::as_bool) == Some(true);
                        let logs = self.podman.logs(&id, 50).await.unwrap_or_default();
                        return Ok((code, logs, oom));
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
            async {
                let _ =
                    tokio::time::timeout(CANARY_REMOVE_CAP, self.podman.remove(&name, true)).await;
                let _ = std::fs::remove_dir_all(etc_dir(&self.recipe, &name)); // the canary's per-sandbox dir goes with it
            },
        )
        .await
    }
}

const CANARY_TIMEOUT: &str = "canary timeout";

/// `work` under `limit`, then `cleanup` ALWAYS (success, error, timeout): a cancelled run must still remove its container.
async fn bounded_with_cleanup<T>(
    limit: Duration,
    work: impl std::future::Future<Output = Result<T, String>>,
    cleanup: impl std::future::Future<Output = ()>,
) -> Result<T, String> {
    let r = tokio::time::timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err(CANARY_TIMEOUT.to_string()));
    cleanup.await;
    r
}

/// C2: the hog must die with 137; one that outlives its deadline is exit -1 (-> `canary-mem`), not "cannot run".
fn hog_result(r: Result<(i64, String), String>) -> Result<i64, String> {
    match r {
        Err(e) if e == CANARY_TIMEOUT => Ok(-1),
        r => r.map(|(code, _)| code),
    }
}

/// Fork canary script: background sleeps must not hold the `$()` pipe (redirected), counting uses shell
/// builtins only. FORK_START is printed first so a syntax error (also exit 2) is told apart from a cap kill.
/// With native cgroups, hitting the cap kills the whole sandbox (G0c): no COUNT line at all.
fn fork_script(n: u32, sleep_secs: u32) -> String {
    format!(
        "echo FORK_START; o=$( ( i=0; while [ $i -lt {n} ]; do sleep {sleep_secs} >/dev/null 2>&1 & i=$((i+1)); done ) 2>&1 ); \
n=0; for d in /proc/[0-9]*; do n=$((n+1)); done; echo COUNT=$n"
    )
}

fn parse_count(logs: &str) -> u32 {
    logs.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("COUNT=")?.trim().parse().ok())
        .unwrap_or(u32::MAX)
}

/// Fork canary verdict input: the COUNT line if the script finished. No COUNT counts as "killed by the pids cap"
/// (0, PASS) ONLY with FORK_START seen and exit 2 (G0c spike) or 137 without OOMKilled; everything else is
/// `u32::MAX` (= refuse): syntax error, exec failure 126/127, OOM, missing inspect ExitCode (-1).
fn parse_fork(code: i64, logs: &str, oom: bool) -> u32 {
    match parse_count(logs) {
        u32::MAX if logs.contains("FORK_START") && (code == 2 || (code == 137 && !oom)) => 0,
        n => n,
    }
}

#[cfg(test)]
mod canary_tests {
    use super::*;
    use crate::spec::create_spec;

    #[test]
    fn canary_pins_runsc_even_when_select_would_pick_crun_or_ext() {
        use ctcommon::isolation::IsolationLevel as L;
        let ext = crate::runtime_ext::RegisteredRuntime {
            name: "x".into(),
            path: "/state/runtimes/x/a/x".into(),
            args: vec![],
            verified: L::Gvisor,
            kind: ctcommon::isolation::RuntimeKind::Oci,
            caps: ctcommon::isolation::RuntimeCaps::default(),
        };
        let r = NodeRecipe {
            gvisor_ready: false,
            allow_unsafe_crun: true,
            ext_runtimes: vec![ext],
            runtime_prefs: vec!["x".into()],
            ..NodeRecipe::default()
        };
        let s = canary_sandbox_spec("ct-canary-1", "img", 64 << 20, 32);
        assert_eq!(
            canary_spec(&r, &s, "true")["oci_runtime"],
            json!(GVISOR_RUNTIME)
        );
        let r2 = NodeRecipe {
            gvisor_ready: false,
            allow_unsafe_crun: true,
            ..NodeRecipe::default()
        };
        assert_eq!(
            canary_spec(&r2, &s, "true")["oci_runtime"],
            json!(GVISOR_RUNTIME)
        );
    }

    #[test]
    fn canary_spec_is_tenant_spec_except_overrides() {
        let r = NodeRecipe {
            userns: "auto".into(),
            ..NodeRecipe::default()
        };
        let s = canary_sandbox_spec("ct-canary-1", "img", 64 << 20, 32);
        let tenant = create_spec(&s, &r, "ct-canary-net", "ct-canary-vol");
        let c = canary_spec(&r, &s, "echo hi");
        let (t, c) = (tenant.as_object().unwrap(), c.as_object().unwrap());
        for (k, v) in t {
            if ["command", "labels", "netns", "networks", "volumes"].contains(&k.as_str()) {
                continue;
            }
            assert_eq!(c.get(k), Some(v), "key {k} must match the tenant spec");
        }
        assert!(c.keys().all(|k| t.contains_key(k)), "canary adds no keys");
        assert_eq!(c["oci_runtime"], json!(crate::gvisor::RUNTIME_NAME));
        assert_eq!(c["userns"]["nsmode"], json!("auto"));
        assert_eq!(c["labels"][CANARY_LABEL], json!("1"));
        assert_eq!(c["command"], json!(["/bin/sh", "-c", "echo hi"]));
    }

    #[test]
    fn canary_bind_sources_exist_before_create() {
        for (cache, apt_cfg) in [(true, false), (true, true), (false, true), (false, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let mut r = NodeRecipe {
                userns: "auto".into(),
                proxy_host: Some("10.89.0.1".into()),
                ..NodeRecipe::default()
            };
            r.pkg_cache.enabled = cache;
            r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
            if apt_cfg {
                std::fs::create_dir_all(crate::spec::aptroot_cfg_dir(&r)).unwrap();
                std::fs::write(crate::spec::aptroot_cfg_dir(&r).join("apt.conf"), "x").unwrap();
            }
            let s = canary_sandbox_spec("ct-canary-1", "img", 64 << 20, 32);
            let v = prepare_canary_spec(&r, &s, "x").unwrap();
            let ed = etc_dir(&r, "ct-canary-1");
            for m in v["mounts"].as_array().into_iter().flatten() {
                let src = std::path::Path::new(m["source"].as_str().unwrap_or("/"));
                if src.starts_with(&ed) {
                    assert!(
                        src.exists(),
                        "cache={cache} apt_cfg={apt_cfg}: {src:?} missing"
                    );
                }
            }
        }
    }

    #[test]
    fn fork_parse_three_outcomes() {
        let st = "FORK_START\n";
        assert_eq!(parse_fork(0, "FORK_START\nCOUNT=100\n", false), 100); // finished under the cap
        assert_eq!(parse_fork(0, "FORK_START\nCOUNT=300\n", false), 300); // cap not enforced -> probe refuses
        assert_eq!(parse_fork(0, "FORK_START\nCOUNT=128\n", false), 128); // == cap (probe: PASS)
        assert_eq!(parse_fork(0, "FORK_START\nCOUNT=129\n", false), 129); // > cap (probe: FAIL)
        assert_eq!(parse_fork(2, st, false), 0); // marker + exit 2: killed by the cap (G0c) -> pass
        assert_eq!(parse_fork(137, st, false), 0); // marker + 137 without OOM -> pass
        assert_eq!(parse_fork(2, "sh: syntax error\n", false), u32::MAX); // no marker + 2: syntax error -> fail
        assert_eq!(parse_fork(2, "", false), u32::MAX);
        assert_eq!(parse_fork(137, st, true), u32::MAX); // OOMKilled -> fail
        assert_eq!(parse_fork(126, st, false), u32::MAX);
        assert_eq!(parse_fork(127, st, false), u32::MAX); // exec failure is not a kill
        assert_eq!(parse_fork(0, st, false), u32::MAX); // finished without COUNT: unmeasurable
        assert_eq!(parse_fork(-1, st, false), u32::MAX); // inspect had no ExitCode
    }

    /// busybox ash (the canary image shell) must parse the script: syntax errors there are exit 2 too.
    #[test]
    fn fork_script_parses_in_busybox_ash() {
        let Ok(o) = std::process::Command::new("busybox")
            .args(["sh", "-c", &fork_script(3, 1)])
            .output()
        else {
            return;
        };
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(
            out.starts_with("FORK_START") && parse_count(&out) != u32::MAX,
            "{out} {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }

    #[test]
    fn canary_pids_are_clamped_to_the_floor() {
        let r = NodeRecipe {
            userns: "auto".into(),
            ..NodeRecipe::default()
        };
        let s = canary_sandbox_spec(
            "ct-canary-1",
            "img",
            64 << 20,
            crate::gvisor::probe::criteria::PIDS_LIMIT,
        );
        assert_eq!(
            canary_spec(&r, &s, "x")["resource_limits"]["pids"]["limit"],
            json!(128)
        );
        let s = canary_sandbox_spec("ct-canary-1", "img", 64 << 20, 32);
        assert_eq!(
            canary_spec(&r, &s, "x")["resource_limits"]["pids"]["limit"],
            json!(128),
            "tenant-equivalent clamp"
        );
    }

    /// The real fork script run by the test host's sh (no pids limit, tiny loop): format parses, no fork error.
    #[test]
    fn fork_script_output_parses() {
        let Ok(o) = std::process::Command::new("sh")
            .arg("-c")
            .arg(fork_script(3, 1))
            .output()
        else {
            return;
        };
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(
            parse_count(&out) >= 1 && parse_count(&out) != u32::MAX,
            "{out}"
        );
        assert_eq!(parse_fork(0, &out, false), parse_count(&out));
    }

    #[tokio::test]
    async fn timed_out_run_is_still_cleaned_up_and_hog_maps_to_exit_minus_one() {
        let removed = std::sync::atomic::AtomicBool::new(false);
        let r: Result<(i64, String), String> =
            bounded_with_cleanup(Duration::from_millis(50), std::future::pending(), async {
                removed.store(true, std::sync::atomic::Ordering::SeqCst)
            })
            .await;
        assert_eq!(r, Err(CANARY_TIMEOUT.to_string()));
        assert!(
            removed.load(std::sync::atomic::Ordering::SeqCst),
            "container must be removed after timeout"
        );
        assert_eq!(hog_result(r), Ok(-1)); // -> canary-mem, not canary-image
        assert_eq!(hog_result(Ok((137, String::new()))), Ok(137));
        assert_eq!(hog_result(Err("boom".into())), Err("boom".into()));
    }

    #[test]
    fn count_parse() {
        assert_eq!(parse_count("sh: can't fork\nCOUNT=7\n"), 7);
        assert_eq!(parse_count("garbage"), u32::MAX);
    }
}

#[async_trait::async_trait]
impl crate::gvisor::probe::Canary for PodmanCanary {
    async fn mem_hog(&self) -> Result<i64, String> {
        use crate::gvisor::probe::criteria as c;
        let s = format!(
            "x=$(head -c {} /dev/zero | tr '\\0' a); echo done",
            c::MEM_HOG_BYTES
        );
        // C2: must die (137) within MEM_HOG_SECS; the deadline lives inside run_once so the canary is still removed
        hog_result(
            self.run_once(&s, c::MEM_LIMIT, c::PIDS_LIMIT * 4, c::MEM_HOG_SECS)
                .await,
        )
    }

    async fn leaks(&self) -> Result<String, String> {
        use crate::gvisor::probe::criteria as c;
        self.run_once(
            crate::gvisor::probe::LEAK_SCRIPT,
            c::MEM_LIMIT,
            c::PIDS_LIMIT * 4,
            c::LEAK_SECS,
        )
        .await
        .map(|(_, logs)| logs)
    }

    async fn fork_bomb(&self) -> Result<u32, String> {
        use crate::gvisor::probe::criteria as c;
        // fork loop in a subshell (a failing fork must not abort the parent), always print a COUNT line
        // C3 (G0): the loop must never get past the cap; hitting it kills the sandbox (no COUNT line).
        let s = fork_script(c::FORK_COUNT, 30);
        let (code, logs, oom) = self
            .run_once_oom(&s, c::MEM_LIMIT * 4, c::PIDS_LIMIT, c::FORK_SECS)
            .await?;
        // killed by the cap -> 0 (pass); finished with count > limit or unmeasurable -> the probe reports `canary-pids`
        Ok(parse_fork(code, &logs, oom))
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Log = Arc<Mutex<Vec<String>>>;

    /// Minimal fake podman API on a unix socket: `h(method, path, log) -> (status, body)`; every request is logged as "METHOD path".
    fn fake_podman(
        h: impl Fn(&str, &str, &Log) -> (u16, String) + Send + Sync + 'static,
    ) -> (tempfile::TempDir, PathBuf, Log) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("p.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        let log: Log = Default::default();
        let (lg, h) = (log.clone(), Arc::new(h));
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let (lg, h) = (lg.clone(), h.clone());
                tokio::spawn(async move {
                    let mut buf = vec![];
                    let mut b = [0u8; 4096];
                    let head_end = loop {
                        let n = s.read(&mut b).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&b[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let clen: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + clen {
                        let n = s.read(&mut b).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&b[..n]);
                    }
                    let mut it = head.lines().next().unwrap_or_default().split(' ');
                    let m = it.next().unwrap_or_default().to_string();
                    let p = it.next().unwrap_or_default().replace("/v5.0.0/libpod", "");
                    lg.lock().unwrap().push(format!("{m} {p}"));
                    if p == "/volumes/create" {
                        lg.lock().unwrap().push(format!(
                            "VBODY {}",
                            String::from_utf8_lossy(&buf[head_end..])
                        ));
                    }
                    if p == "/containers/create" {
                        lg.lock().unwrap().push(format!(
                            "BODY {}",
                            String::from_utf8_lossy(&buf[head_end..])
                        ));
                    }
                    let (st, body) = h(&m, &p, &lg);
                    let r = format!("HTTP/1.1 {st} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        (dir, sock, log)
    }

    fn recipe() -> NodeRecipe {
        // the agent's shared cfg dir must exist for a real create with the cache on (fail closed otherwise)
        static TD: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        // one dir per call: tests share key "k" and create/remove wipe etc_dir (sibling of pkg_cache.dir): a shared dir races
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let base = TD.get_or_init(|| tempfile::tempdir().unwrap());
        let td = base.path().join(
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .to_string(),
        );
        std::fs::create_dir_all(td.join("pkgcache-cfg")).unwrap();
        let mut r = NodeRecipe {
            gvisor_ready: true,
            direct_egress_ready: true,
            ..NodeRecipe::default()
        };
        r.pkg_cache.dir = td.join("pkgcache").to_string_lossy().into();
        r
    }

    fn inspect_body(rt: &str) -> String {
        let l = NodeRecipe::default().managed_label;
        json!({"Id": "cid", "OCIRuntime": rt, "Name": "/k", "Config": {"Labels": {l: "true", "ct.key": "k"}}}).to_string()
    }

    fn owner_podman() -> (tempfile::TempDir, PathBuf, Log) {
        let m = NodeRecipe::default().managed_label;
        let lab = move |key: &str, owner: Option<&str>| {
            let mut l = json!({m.clone(): "true", "ct.key": key});
            if let Some(o) = owner {
                l["ct.owner"] = json!(o);
            }
            l
        };
        fake_podman(move |_, p, _| {
            let all = [
                ("a", lab("a", None)),
                ("b", lab("b", Some("server"))),
                ("c", lab("c", Some("local"))),
            ];
            if p.starts_with("/containers/json") {
                return (200, Value::Array(all.iter().map(|(id, l)| json!({"Id": id, "Names": [id], "State": "running", "Labels": l})).collect()).to_string());
            }
            match all
                .iter()
                .find(|(id, _)| p.contains(&format!("/containers/{id}/json")))
            {
                Some((id, l)) => (
                    200,
                    json!({"Id": id, "Name": format!("/{id}"), "Config": {"Labels": l}})
                        .to_string(),
                ),
                None => (200, "{}".into()),
            }
        })
    }

    #[tokio::test]
    async fn owner_list_only_returns_that_owner_and_unlabelled_is_server() {
        let (_d, sock, _log) = owner_podman();
        let lp = LocalPodman::new(sock, recipe());
        let keys = |v: Vec<SandboxState>| v.into_iter().map(|s| s.key).collect::<Vec<_>>();
        assert_eq!(
            keys(lp.scoped(crate::front::Owner::Server).list().await.unwrap()),
            vec!["a", "b"]
        );
        assert_eq!(
            keys(lp.scoped(crate::front::Owner::Local).list().await.unwrap()),
            vec!["c"]
        );
        assert_eq!(
            keys(lp.list().await.unwrap()),
            vec!["a", "b", "c"],
            "unscoped handle sees all"
        );
    }

    #[tokio::test]
    async fn owner_foreign_container_is_not_found() {
        let (_d, sock, _log) = owner_podman();
        let lp = LocalPodman::new(sock, recipe());
        let (srv, loc) = (
            lp.scoped(crate::front::Owner::Server),
            lp.scoped(crate::front::Owner::Local),
        );
        assert!(matches!(loc.inspect("a").await, Err(RtError::NotFound)));
        assert!(matches!(loc.inspect("b").await, Err(RtError::NotFound)));
        assert!(matches!(srv.inspect("c").await, Err(RtError::NotFound)));
        assert!(loc.inspect("c").await.is_ok() && srv.inspect("a").await.is_ok());
    }

    #[tokio::test]
    async fn owner_find_ignores_other_owner() {
        let (_d, sock, _log) = owner_podman();
        let lp = LocalPodman::new(sock, recipe());
        assert!(lp
            .scoped(crate::front::Owner::Local)
            .find("a")
            .await
            .unwrap()
            .is_none());
        assert!(lp
            .scoped(crate::front::Owner::Server)
            .find("a")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn owner_pty_open_refuses_foreign_owner_and_unmanaged() {
        use crate::pty_table::{PodmanBackend, PtyBackend};
        let (_d, sock, log) = owner_podman();
        let lp = LocalPodman::new(sock, recipe());
        let loc = PodmanBackend(Arc::new(lp.scoped(crate::front::Owner::Local)));
        for id in ["a", "b", "zz"] {
            assert!(
                matches!(loc.open(id, 80, 24).await, Err(RtError::NotFound)),
                "{id}"
            );
        }
        assert!(
            !has(&log, "/exec"),
            "no exec may reach podman: {:?}",
            log.lock().unwrap()
        );
    }

    fn spec_for(key: &str) -> SandboxSpec {
        SandboxSpec {
            key: key.into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 64 << 20,
            swap_bytes: 0,
            pids: 32,
            nofile: 1024,
            disk_bytes: 0,
            egress: EgressPolicy::ProxyAllowlist,
            egress_allow: vec![],
            labels: Default::default(),
            data: None,
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
        }
    }

    #[tokio::test]
    async fn owner_create_enforces_key_prefix() {
        let (_d, sock, log) = owner_podman();
        let lp = LocalPodman::new(sock, recipe());
        let (srv, loc) = (
            lp.scoped(crate::front::Owner::Server),
            lp.scoped(crate::front::Owner::Local),
        );
        assert!(matches!(
            loc.create(&spec_for("u1-x")).await,
            Err(RtError::Rejected(_))
        ));
        assert!(matches!(
            srv.create(&spec_for("l-x")).await,
            Err(RtError::Rejected(_))
        ));
        assert!(
            !has(&log, "/containers/create") && !has(&log, "/volumes/create"),
            "{:?}",
            log.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn owner_create_refuses_key_that_exists_under_another_owner() {
        let m = NodeRecipe::default().managed_label;
        let (_d, sock, log) = fake_podman(move |_, p, _| {
            if p.starts_with("/containers/json") {
                let l = json!({m.clone(): "true", "ct.key": "l-x", "ct.owner": "server"});
                return (
                    200,
                    json!([{"Id": "old", "Names": ["l-x"], "State": "running", "Labels": l}])
                        .to_string(),
                );
            }
            (200, "{}".into())
        });
        let loc = LocalPodman::new(sock, recipe()).scoped(crate::front::Owner::Local);
        assert!(
            matches!(loc.create(&spec_for("l-x")).await, Err(RtError::Rejected(m)) if m == "sandbox already exists")
        );
        assert!(
            !has(&log, "/volumes/create") && !has(&log, "DELETE"),
            "{:?}",
            log.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn restore_local_owner_rejected_rng() {
        let (_d, sock, log) = fake_podman(|_, _, _| (200, "{}".into()));
        let lp = LocalPodman::new(sock, recipe());
        let loc = lp.scoped(crate::front::Owner::Local);
        assert!(
            matches!(loc.data_restore("v", "http://x/y", 8).await, Err(RtError::Rejected(m)) if m == "restore-disabled: rng")
        );
        // server owner keeps the old answer (hosted path untouched)
        let srv = lp.scoped(crate::front::Owner::Server);
        assert!(
            matches!(srv.data_restore("v", "http://x/y", 8).await, Err(RtError::Rejected(m)) if m == "data_unsupported")
        );
        assert!(log.lock().unwrap().is_empty(), "no podman call on restore");
    }

    #[tokio::test]
    async fn restore_unscoped_owner_rejected_rng() {
        let (_d, sock, log) = fake_podman(|_, _, _| (200, "{}".into()));
        let lp = LocalPodman::new(sock, recipe());
        assert!(
            matches!(lp.data_restore("v", "http://x/y", 8).await, Err(RtError::Rejected(m)) if m == "restore-disabled: rng")
        );
        assert!(log.lock().unwrap().is_empty(), "no podman call on restore");
    }

    #[tokio::test]
    async fn owner_create_labels_container_with_its_owner() {
        for (owner, key, want) in [
            (crate::front::Owner::Local, "l-k", "\"ct.owner\":\"local\""),
            (
                crate::front::Owner::Server,
                "u1-k",
                "\"ct.owner\":\"server\"",
            ),
        ] {
            let (_d, sock, log) = fake_podman(move |m, p, _| match (m, p) {
                ("GET", p) if p.contains("/volumes/") => (404, "{}".into()),
                ("POST", "/networks/create") => (
                    200,
                    json!({"subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]})
                        .to_string(),
                ),
                ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
                ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
                ("GET", p) if p.ends_with("/json") => (200, inspect_body("crun")),
                _ => (200, "{}".into()),
            });
            let mut r = recipe();
            r.userns = "auto".into();
            let _ = LocalPodman::new(sock, r)
                .scoped(owner)
                .create(&spec_for(key))
                .await;
            let body = log
                .lock()
                .unwrap()
                .iter()
                .find(|l| l.starts_with("BODY "))
                .cloned()
                .unwrap_or_default();
            assert!(body.contains(want), "{body}");
        }
    }

    fn has(log: &Log, s: &str) -> bool {
        log.lock().unwrap().iter().any(|l| l.contains(s))
    }

    #[tokio::test]
    async fn start_and_restart_refuse_crun_container() {
        let (_d, sock, log) = fake_podman(|_, p, _| {
            if p.ends_with("/json") {
                (200, inspect_body("crun"))
            } else {
                (200, "{}".into())
            }
        });
        let lp = LocalPodman::new(sock, recipe());
        assert!(
            matches!(lp.start("cid").await, Err(RtError::Rejected(m)) if m == "runtime_mismatch")
        );
        assert!(
            matches!(lp.restart("cid").await, Err(RtError::Rejected(m)) if m == "runtime_mismatch")
        );
        assert!(
            !has(&log, "/start") && !has(&log, "/restart"),
            "podman start must not be called: {:?}",
            log.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn start_restart_remove_are_busy_while_key_is_being_created() {
        let (_d, sock, log) = fake_podman(|_, p, _| {
            if p.ends_with("/json") {
                (200, inspect_body(crate::gvisor::RUNTIME_NAME))
            } else {
                (200, "{}".into())
            }
        });
        let lp = LocalPodman::new(sock, recipe());
        let g = lp.hold("k").expect("first claim");
        assert!(lp.hold("k").is_none(), "second claim of the same key");
        assert!(matches!(lp.start("cid").await, Err(RtError::Rejected(m)) if m == "busy"));
        assert!(matches!(lp.restart("cid").await, Err(RtError::Rejected(m)) if m == "busy"));
        assert!(matches!(lp.remove("cid", false).await, Err(RtError::Rejected(m)) if m == "busy"));
        assert!(
            !has(&log, "POST /containers/cid/start")
                && !has(&log, "restart")
                && !has(&log, "DELETE"),
            "{:?}",
            log.lock().unwrap()
        );
        drop(g);
        lp.start("cid").await.unwrap();
        assert!(has(&log, "POST /containers/cid/start"));
    }

    #[tokio::test]
    async fn create_releases_its_key_afterwards() {
        let (res, _log, _vd) = create_tenant(false, None, Some((5000, 6000))).await;
        res.unwrap();
        // create_tenant drops its LocalPodman; the guard must not leak across: covered by BusyGuard::drop
        let lp = LocalPodman::new(PathBuf::from("/nonexistent"), recipe());
        drop(lp.hold("k"));
        assert!(
            lp.hold("k").is_some(),
            "key free again after the guard dropped"
        );
    }

    #[tokio::test]
    async fn start_allows_tenant_runtime() {
        let (_d, sock, log) = fake_podman(|_, p, _| {
            if p.ends_with("/json") {
                (200, inspect_body(crate::gvisor::RUNTIME_NAME))
            } else {
                (200, "{}".into())
            }
        });
        LocalPodman::new(sock, recipe()).start("cid").await.unwrap();
        assert!(has(&log, "POST /containers/cid/start"));
    }

    #[tokio::test]
    async fn start_allows_crun_when_test_flag() {
        let (_d, sock, log) = fake_podman(|_, p, _| {
            if p.ends_with("/json") {
                (200, inspect_body("crun"))
            } else {
                (200, "{}".into())
            }
        });
        let r = NodeRecipe {
            allow_crun_for_tests: true,
            oci_runtime: Some("crun".into()),
            ..recipe()
        };
        LocalPodman::new(sock, r).start("cid").await.unwrap();
        assert!(has(&log, "POST /containers/cid/start"));
    }

    async fn start_refused(rt: &'static str, r: NodeRecipe) -> bool {
        let (_d, sock, log) = fake_podman(move |_, p, _| {
            if p.ends_with("/json") {
                (200, inspect_body(rt))
            } else {
                (200, "{}".into())
            }
        });
        let res = LocalPodman::new(sock, r).start("cid").await;
        let refused = matches!(res, Err(RtError::Rejected(_)));
        assert_eq!(refused, !has(&log, "POST /containers/cid/start"), "{res:?}");
        refused
    }

    /// Policy revoked after create: a crun container must not start without allow_unsafe, with or without gvisor_ready.
    #[tokio::test]
    async fn start_refuses_crun_container_when_not_in_allowed_set() {
        assert!(
            start_refused(
                "crun",
                NodeRecipe {
                    gvisor_ready: false,
                    ..recipe()
                }
            )
            .await
        );
        assert!(
            start_refused(
                "crun",
                NodeRecipe {
                    gvisor_ready: true,
                    ..recipe()
                }
            )
            .await
        );
        assert!(
            !start_refused(
                "crun",
                NodeRecipe {
                    gvisor_ready: false,
                    allow_unsafe_crun: true,
                    ..recipe()
                }
            )
            .await
        );
    }

    #[tokio::test]
    async fn start_allows_ext_and_runsc_containers_in_allowed_set() {
        use ctcommon::isolation::IsolationLevel as L;
        let ext = crate::runtime_ext::RegisteredRuntime {
            name: "x".into(),
            path: "/state/runtimes/x/a/x".into(),
            args: vec![],
            verified: L::Gvisor,
            kind: ctcommon::isolation::RuntimeKind::Oci,
            caps: ctcommon::isolation::RuntimeCaps::default(),
        };
        let r = NodeRecipe {
            gvisor_ready: true,
            ext_runtimes: vec![ext.clone()],
            ..recipe()
        };
        assert!(!start_refused("/state/runtimes/x/a/x", r).await);
        let low = crate::runtime_ext::RegisteredRuntime {
            verified: L::None,
            ..ext
        };
        let r = NodeRecipe {
            gvisor_ready: true,
            ext_runtimes: vec![low],
            ..recipe()
        };
        assert!(start_refused("/state/runtimes/x/a/x", r).await);
        assert!(
            !start_refused(
                GVISOR_RUNTIME,
                NodeRecipe {
                    gvisor_ready: true,
                    ..recipe()
                }
            )
            .await
        );
        assert!(
            start_refused(
                GVISOR_RUNTIME,
                NodeRecipe {
                    gvisor_ready: false,
                    ..recipe()
                }
            )
            .await
        );
    }

    #[tokio::test]
    async fn start_allows_test_flag_without_pinned_runtime() {
        let r = NodeRecipe {
            allow_crun_for_tests: true,
            oci_runtime: None,
            ..recipe()
        };
        assert!(!start_refused("crun", r).await);
    }

    #[test]
    fn allowed_set_excludes_ext_with_args_and_floor_above_gvisor_drops_runsc() {
        use ctcommon::isolation::IsolationLevel as L;
        let ext = crate::runtime_ext::RegisteredRuntime {
            name: "x".into(),
            path: "/state/runtimes/x/a/x".into(),
            args: vec!["--a".into()],
            verified: L::Gvisor,
            kind: ctcommon::isolation::RuntimeKind::Oci,
            caps: ctcommon::isolation::RuntimeCaps::default(),
        };
        let r = NodeRecipe {
            gvisor_ready: true,
            ext_runtimes: vec![ext],
            ..recipe()
        };
        assert_eq!(allowed_runtimes(&r), vec![GVISOR_RUNTIME.to_string()]);
        let r = NodeRecipe {
            gvisor_ready: true,
            min_isolation: L::Microvm,
            ..recipe()
        };
        assert!(allowed_runtimes(&r).is_empty());
    }

    #[tokio::test]
    async fn restart_uses_allowed_set_and_unpause_checks_runtime() {
        let rec = |rt: &'static str| {
            fake_podman(move |_, p, _| {
                if p.ends_with("/json") {
                    (200, inspect_body(rt))
                } else {
                    (200, "{}".into())
                }
            })
        };
        let (_d, sock, log) = rec("crun");
        let lp = LocalPodman::new(
            sock,
            NodeRecipe {
                gvisor_ready: true,
                ..recipe()
            },
        );
        assert!(
            matches!(lp.restart("cid").await, Err(RtError::Rejected(m)) if m == "runtime_mismatch")
        );
        assert!(
            matches!(lp.unpause("cid").await, Err(RtError::Rejected(m)) if m == "runtime_mismatch")
        );
        assert!(
            !has(&log, "POST /containers/cid/restart")
                && !has(&log, "POST /containers/cid/unpause")
        );
        let (_d, sock, log) = rec(GVISOR_RUNTIME);
        let lp = LocalPodman::new(
            sock,
            NodeRecipe {
                gvisor_ready: true,
                ..recipe()
            },
        );
        lp.restart("cid").await.unwrap();
        lp.unpause("cid").await.unwrap();
        assert!(
            has(&log, "POST /containers/cid/restart") && has(&log, "POST /containers/cid/unpause")
        );
    }

    /// A late probe PASS (`set_gvisor`) must open the REAL `create` path of a node that started with a failed probe.
    #[tokio::test]
    async fn create_refused_until_late_gvisor_pass_then_reaches_podman() {
        let (_d, sock, log) = fake_podman(|m, p, _| match (m, p) {
            ("GET", p) if p.contains("/images/") => (200, "".into()),
            ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
            ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
            _ => (200, "{}".into()),
        });
        let s = SandboxSpec {
            key: "k".into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 64 << 20,
            swap_bytes: 0,
            pids: 32,
            nofile: 1024,
            disk_bytes: 0,
            egress: EgressPolicy::ProxyAllowlist,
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
        let mut r = recipe();
        r.userns = "auto".into();
        r.gvisor_ready = false;
        let lp = LocalPodman::new(sock, r.clone());
        assert!(
            matches!(lp.create(&s).await, Err(RtError::Rejected(m)) if m == "isolation_below_floor")
        );
        assert!(!has(&log, "POST /containers/create"));
        // a known probe failure is explained in the (prefix-compatible) error
        let mut why = r.clone();
        why.gvisor_reason = "hash: mismatch".into();
        lp.set_gvisor(&why);
        match lp.create(&s).await {
            Err(RtError::Rejected(m)) => assert_eq!(
                m,
                "isolation_below_floor: gvisor not ready (hash: mismatch); run `ctnode doctor`"
            ),
            o => panic!("{o:?}"),
        }
        r.gvisor_ready = true;
        lp.set_gvisor(&r);
        let res = lp.create(&s).await;
        assert!(
            !matches!(&res, Err(RtError::Rejected(m)) if m == "isolation_below_floor"),
            "{res:?}"
        );
        assert!(
            has(&log, "POST /containers/create") || has(&log, "/networks/create"),
            "{:?}",
            log.lock().unwrap()
        );
    }

    /// ctmgr-0026: self-host (gateway_guard) with no nft applier must refuse a networked sandbox before any container exists.
    #[tokio::test]
    async fn create_rejected_gateway_guard_without_applier() {
        let (_d, sock, log) = fake_podman(|m, p, _| match (m, p) {
            ("GET", p) if p.contains("/images/") => (200, "".into()),
            ("GET", p) if p.contains("/volumes/") => (404, "{}".into()),
            ("POST", "/networks/create") => (
                200,
                json!({"subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]}).to_string(),
            ),
            ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
            _ => (200, "{}".into()),
        });
        let s = SandboxSpec {
            key: "k".into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 64 << 20,
            swap_bytes: 0,
            pids: 32,
            nofile: 1024,
            disk_bytes: 0,
            egress: EgressPolicy::ProxyAllowlist,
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
        let mut r = recipe();
        r.userns = "auto".into();
        r.gateway_guard = true;
        let gate = Arc::new(crate::wire::Egress::new(
            r.clone(),
            Default::default(),
            None,
        ));
        let lp = LocalPodman::new(sock, r).with_gate(gate);
        let res = lp.create(&s).await;
        assert!(
            matches!(&res, Err(RtError::Rejected(m)) if m == "gateway-guard"),
            "{res:?}"
        );
        assert!(
            !has(&log, "POST /containers/create"),
            "{:?}",
            log.lock().unwrap()
        );
    }

    /// Thấp-1 & Thấp-2: gateway_guard runs podman init -> verify -> start and stores ct.gateway.
    #[tokio::test]
    async fn create_gateway_guard_init_verify_start_and_saves_gateway_label() {
        let events: Arc<Mutex<Vec<String>>> = Default::default();
        let ev_http = events.clone();
        let (_d, sock, _log) = fake_podman(move |m, p, _| {
            if p == "/containers/cid/init" || p == "/containers/cid/start" {
                ev_http.lock().unwrap().push(format!("{m} {p}"));
            }
            match (m, p) {
                ("GET", p) if p.contains("/images/") => (200, "".into()),
                ("GET", p) if p.contains("/volumes/") => (404, "{}".into()),
                ("POST", "/networks/create") => (
                    200,
                    json!({
                        "network_interface": "podman9",
                        "subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]
                    })
                    .to_string(),
                ),
                ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
                ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
                ("GET", "/containers/cid/json") => (200, inspect_body("crun")),
                _ => (200, "{}".into()),
            }
        });
        struct OrderGate(Arc<Mutex<Vec<String>>>);
        #[async_trait::async_trait]
        impl Gate for OrderGate {
            async fn add(
                &self,
                _: &str,
                _: NetRef,
                _: EgressPolicy,
                _: &[String],
            ) -> Result<(), String> {
                Ok(())
            }
            async fn verify(&self, _: &str) -> Result<(), String> {
                self.0.lock().unwrap().push("verify".into());
                Ok(())
            }
            async fn ready(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            async fn bind(&self, _: &str, _: IpAddr) {}
            async fn remove(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
        }
        let s = SandboxSpec {
            key: "k".into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 64 << 20,
            swap_bytes: 0,
            pids: 32,
            nofile: 1024,
            disk_bytes: 0,
            egress: EgressPolicy::ProxyAllowlist,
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
        let mut r = recipe();
        r.userns = String::new();
        r.allow_shared_userns_for_tests = true;
        r.allow_crun_for_tests = true;
        r.gateway_guard = true;
        let lp = LocalPodman::new(sock, r).with_gate(Arc::new(OrderGate(events.clone())));
        let _id = lp
            .create(&s)
            .await
            .expect("create with init->verify->start");
        let seq = events.lock().unwrap().clone();
        assert_eq!(
            seq,
            vec![
                "POST /containers/cid/init",
                "verify",
                "POST /containers/cid/start"
            ],
            "unexpected order: {seq:?}"
        );
    }

    /// Thấp-3: missing ct.bridge label falls back to podman network inspect during Egress::rebuild.
    #[tokio::test]
    async fn egress_rebuild_missing_bridge_uses_network_inspect() {
        let net_name = names("k1").0;
        let net_path = format!("/networks/{net_name}/json");
        let (_d, sock, log) = fake_podman(move |m, p, _| {
            match (m, p) {
            ("GET", p) if p.starts_with("/containers/json") => (
                200,
                json!([{"Id": "cid", "Names": ["k1"], "State": "running", "Labels": {"ct.managed": "1", "ct.key": "k1"}}]).to_string(),
            ),
            ("GET", "/containers/cid/json") => (
                200,
                json!({
                    "Id": "cid",
                    "Config": {"Labels": {"ct.managed": "1", "ct.key": "k1", "ct.subnet": "10.89.1.0/24"}},
                    "NetworkSettings": {"Networks": {}}
                })
                .to_string(),
            ),
            ("GET", p) if p == net_path => (
                200,
                json!({
                    "network_interface": "podman7",
                    "subnets": [{"subnet": "10.89.1.0/24", "gateway": "10.89.1.1"}]
                })
                .to_string(),
            ),
            _ => (200, "{}".into()),
        }
        });
        struct CapApplier(Arc<Mutex<String>>);
        #[async_trait::async_trait]
        impl crate::wire::Applier for CapApplier {
            async fn apply(&self, ruleset: &str) -> anyhow::Result<()> {
                *self.0.lock().unwrap() = ruleset.to_string();
                Ok(())
            }
        }
        let mut r = recipe();
        r.gateway_guard = true;
        let rules = Arc::new(Mutex::new(String::new()));
        let eg = crate::wire::Egress::new(
            r.clone(),
            Default::default(),
            Some(Arc::new(CapApplier(rules.clone()))),
        );
        let lp = LocalPodman::new(sock, r);
        eg.rebuild(&lp).await.expect("rebuild via network inspect");
        assert!(
            rules.lock().unwrap().contains("iifname \"podman7\" drop"),
            "expected iifname podman7 drop in ruleset: {}",
            rules.lock().unwrap()
        );
        assert!(has(&log, "/networks/"), "{:?}", log.lock().unwrap());
        // ct.gateway was also recovered from network inspect (10.89.1.1 is non-loopback, so BindGateway fails with a real IP rather than "no gateway")
        let ve = eg.verify("k1").await.unwrap_err();
        assert!(
            !ve.contains("no gateway"),
            "expected recovered gateway IP, got: {ve}"
        );
    }

    async fn create_with_crun(vol_exists: bool) -> (RtResult<String>, Log) {
        let (_d, sock, log) = fake_podman(move |m, p, lg| {
            let created = lg
                .lock()
                .unwrap()
                .iter()
                .any(|l| l == "POST /containers/create")
                && !lg
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l.starts_with("DELETE /containers/cid"));
            match (m, p) {
                ("GET", p) if p.contains("/images/") => (200, "".into()),
                ("GET", p) if p.contains("/volumes/") => {
                    (if vol_exists { 200 } else { 404 }, "{}".into())
                }
                ("POST", "/networks/create") => (
                    200,
                    json!({"subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]})
                        .to_string(),
                ),
                ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
                ("GET", p) if p.starts_with("/containers/json") => (
                    200,
                    if created {
                        json!([{"Id": "cid", "Names": ["k"], "State": "created", "Labels": {}}])
                            .to_string()
                    } else {
                        "[]".into()
                    },
                ),
                ("GET", p) if p.ends_with("/json") => (200, inspect_body("crun")),
                _ => (200, "{}".into()),
            }
        });
        let s = SandboxSpec {
            key: "k".into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 64 << 20,
            swap_bytes: 0,
            pids: 32,
            nofile: 1024,
            disk_bytes: 0,
            egress: EgressPolicy::ProxyAllowlist,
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
        let mut r = recipe();
        r.userns = "auto".into();
        let res = LocalPodman::new(sock, r).create(&s).await;
        (res, log)
    }

    /// Create under the tenant runtime whose userns range is `target` (uid, gid; None = inspect has no map);
    /// `volumes_dir` is a tempdir whose `_data` is owned by the test user.
    async fn create_tenant(
        vol_exists: bool,
        marker: Option<&str>,
        target: Option<(u32, u32)>,
    ) -> (RtResult<String>, Log, tempfile::TempDir) {
        let vd = tempfile::tempdir().unwrap();
        let vol = names("k").1;
        std::fs::create_dir_all(vd.path().join(&vol).join("_data")).unwrap();
        if let Some(m) = marker {
            std::fs::write(vd.path().join(&vol).join(WORK_MARKER), m).unwrap();
        }
        let (_d, sock, log) = fake_podman(move |m, p, _| match (m, p) {
            ("GET", p) if p.contains("/images/") => (200, "".into()),
            ("GET", p) if p.contains("/volumes/") => {
                (if vol_exists { 200 } else { 404 }, "{}".into())
            }
            ("POST", "/networks/create") => (
                200,
                json!({"subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]}).to_string(),
            ),
            ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
            ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
            ("GET", p) if p.ends_with("/json") => {
                let mut v: Value =
                    serde_json::from_str(&inspect_body(crate::gvisor::RUNTIME_NAME)).unwrap();
                if let Some((u, g)) = target {
                    v["HostConfig"] = json!({"IDMappings": {"UidMap": [format!("0:{u}:1024")], "GidMap": [format!("0:{g}:1024")]}});
                }
                (200, v.to_string())
            }
            _ => (200, "{}".into()),
        });
        let s = SandboxSpec {
            key: "k".into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 64 << 20,
            swap_bytes: 0,
            pids: 32,
            nofile: 1024,
            disk_bytes: 0,
            egress: EgressPolicy::ProxyAllowlist,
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
        let mut r = recipe();
        r.userns = "auto".into();
        r.volumes_dir = vd.path().to_path_buf();
        let res = LocalPodman::new(sock, r).create(&s).await;
        let _keep = _d;
        (res, log, vd)
    }

    /// Create with `[disk_quota]` on: helper answers via `reply`; root_in_node = a tempdir holding volumes + overlay.
    async fn create_dq(
        reply: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> (RtResult<String>, Log, Vec<String>) {
        create_dq_bytes(reply, 777).await
    }

    async fn create_dq_bytes(
        reply: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
        disk_bytes: u64,
    ) -> (RtResult<String>, Log, Vec<String>) {
        let root = tempfile::tempdir().unwrap();
        let vols = root.path().join("storage/volumes");
        std::fs::create_dir_all(vols.join(names("k").1).join("_data")).unwrap();
        let upper = root.path().join("storage/overlay/x/diff");
        let (_h, hsock, seen) = crate::disk_quota::tests::fake_helper(reply);
        let (_d, sock, log) = fake_podman(move |m, p, _| match (m, p) {
            ("GET", p) if p.contains("/images/") => (200, "".into()),
            ("GET", p) if p.contains("/volumes/") => (404, "{}".into()),
            ("POST", "/networks/create") => (
                200,
                json!({"subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]}).to_string(),
            ),
            ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
            ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
            ("GET", p) if p.ends_with("/json") => {
                let mut v: Value =
                    serde_json::from_str(&inspect_body(crate::gvisor::RUNTIME_NAME)).unwrap();
                v["HostConfig"] =
                    json!({"IDMappings": {"UidMap": ["0:5000:1024"], "GidMap": ["0:6000:1024"]}});
                v["GraphDriver"] = json!({"Data": {"UpperDir": upper.to_string_lossy()}});
                (200, v.to_string())
            }
            _ => (200, "{}".into()),
        });
        let s = SandboxSpec {
            key: "k".into(),
            image: "img".into(),
            cpus: 1.0,
            cpu_weight: 100,
            memory_bytes: 64 << 20,
            swap_bytes: 0,
            pids: 32,
            nofile: 1024,
            disk_bytes,
            egress: EgressPolicy::ProxyAllowlist,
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
        let mut r = recipe();
        r.userns = "auto".into();
        r.volumes_dir = vols;
        r.pkg_cache.dir = root.path().join("ctnode/pkgcache").to_string_lossy().into();
        std::fs::create_dir_all(root.path().join("ctnode/pkgcache-cfg")).unwrap();
        r.disk_quota = crate::disk_quota::DiskQuotaCfg {
            socket: Some(hsock),
            root_in_node: root.path().to_path_buf(),
        };
        let res = LocalPodman::new(sock, r).create(&s).await;
        let reqs = seen.lock().unwrap().clone();
        (res, log, reqs)
    }

    #[tokio::test]
    async fn create_with_disk_quota_sets_volume_and_upper_with_one_project() {
        let (res, log, reqs) = create_dq(|_| Some(r#"{"ok":true}"#.into())).await;
        res.unwrap();
        let sets: Vec<Value> = reqs
            .iter()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|v| v["op"] == "set")
            .collect();
        assert_eq!(sets.len(), 3, "{reqs:?}");
        let pid = crate::disk_quota::project_id("k");
        assert!(sets
            .iter()
            .all(|v| v["project"] == pid && v["bytes"] == 777));
        assert_eq!(
            sets[0]["rel"], "ctnode/sandbox-etc/k",
            "etc dir is tagged first, before its files exist"
        );
        let sets = &sets[1..];
        assert_eq!(
            sets[0]["rel"],
            format!("storage/volumes/{}/_data", names("k").1)
        );
        // parent of UpperDir (holds diff AND work): XFS refuses cross-project renames (EXDEV) for overlay copy-up/whiteouts
        assert_eq!(sets[1]["rel"], "storage/overlay/x");
        assert!(has(&log, "POST /containers/cid/start"));
    }

    #[tokio::test]
    async fn reapply_sets_unconfirmed_keys_once_and_skips_busy_ones() {
        let root = tempfile::tempdir().unwrap();
        let upper = root.path().join("storage/overlay/x/diff");
        let (_h, hsock, seen) =
            crate::disk_quota::tests::fake_helper(|_| Some(r#"{"ok":true}"#.into()));
        let l = NodeRecipe::default().managed_label;
        let labels = json!({l.clone(): "true", "ct.key": "k", "ct.disk": "777"});
        let (_d, sock, _log) = fake_podman(move |m, p, _| match (m, p) {
            ("GET", p) if p.starts_with("/containers/json") => (
                200,
                json!([{"Id": "cid", "Names": ["k"], "State": "running", "Labels": labels}])
                    .to_string(),
            ),
            ("GET", p) if p.ends_with("/json") => {
                let mut v: Value =
                    serde_json::from_str(&inspect_body(crate::gvisor::RUNTIME_NAME)).unwrap();
                v["GraphDriver"] = json!({"Data": {"UpperDir": upper.to_string_lossy()}});
                (200, v.to_string())
            }
            _ => (200, "{}".into()),
        });
        let mut r = recipe();
        r.volumes_dir = root.path().join("storage/volumes");
        r.disk_quota = crate::disk_quota::DiskQuotaCfg {
            socket: Some(hsock),
            root_in_node: root.path().to_path_buf(),
        };
        let lp = LocalPodman::new(sock, r);
        let sets = || {
            seen.lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains("\"set\""))
                .count()
        };
        let guard = lp.hold("k").unwrap();
        lp.reapply_disk_quota().await;
        assert_eq!(sets(), 0, "busy key skipped");
        drop(guard);
        lp.reapply_disk_quota().await;
        assert_eq!(sets(), 2);
        assert!(lp.quota_state().is_confirmed("k"));
        lp.reapply_disk_quota().await;
        assert_eq!(sets(), 2, "confirmed key is not re-applied");
    }

    #[tokio::test]
    async fn reapply_also_tags_existing_etc_dir_with_same_project() {
        let root = tempfile::tempdir().unwrap();
        let upper = root.path().join("storage/overlay/x/diff");
        let (_h, hsock, seen) =
            crate::disk_quota::tests::fake_helper(|_| Some(r#"{"ok":true}"#.into()));
        let l = NodeRecipe::default().managed_label;
        let labels = json!({l.clone(): "true", "ct.key": "k", "ct.disk": "777"});
        let (_d, sock, _log) = fake_podman(move |m, p, _| match (m, p) {
            ("GET", p) if p.starts_with("/containers/json") => (
                200,
                json!([{"Id": "cid", "Names": ["k"], "State": "running", "Labels": labels}])
                    .to_string(),
            ),
            ("GET", p) if p.ends_with("/json") => {
                let mut v: Value =
                    serde_json::from_str(&inspect_body(crate::gvisor::RUNTIME_NAME)).unwrap();
                v["GraphDriver"] = json!({"Data": {"UpperDir": upper.to_string_lossy()}});
                (200, v.to_string())
            }
            _ => (200, "{}".into()),
        });
        let mut r = recipe();
        r.volumes_dir = root.path().join("storage/volumes");
        r.pkg_cache.dir = root.path().join("ctnode/pkgcache").to_string_lossy().into();
        std::fs::create_dir_all(root.path().join("ctnode/pkgcache-cfg")).unwrap();
        r.disk_quota = crate::disk_quota::DiskQuotaCfg {
            socket: Some(hsock),
            root_in_node: root.path().to_path_buf(),
        };
        std::fs::create_dir_all(etc_dir(&r, "k")).unwrap();
        LocalPodman::new(sock, r).reapply_disk_quota().await;
        let sets: Vec<Value> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|v| v["op"] == "set")
            .collect();
        assert_eq!(sets.len(), 3, "{sets:?}");
        assert_eq!(sets[2]["rel"], "ctnode/sandbox-etc/k");
        assert!(sets
            .iter()
            .all(|v| v["project"] == sets[0]["project"] && v["bytes"] == 777));
    }

    #[tokio::test]
    async fn create_with_zero_disk_bytes_fails_closed() {
        let (res, log, reqs) = create_dq_bytes(|_| Some(r#"{"ok":true}"#.into()), 0).await;
        assert!(
            matches!(&res, Err(RtError::Unavailable(m)) if m.contains("disk quota") && m.contains(">= 1")),
            "{res:?}"
        );
        assert!(reqs.iter().all(|l| !l.contains("\"set\"")), "{reqs:?}");
        assert!(
            !has(&log, "POST /containers/cid/start"),
            "{:?}",
            log.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn create_with_disk_quota_fails_closed_on_helper_error() {
        let (res, log, reqs) = create_dq(|l| {
            Some(if l.contains("clear") {
                r#"{"ok":true}"#.into()
            } else {
                r#"{"ok":false,"err":"boom"}"#.into()
            })
        })
        .await;
        assert!(
            matches!(&res, Err(RtError::Unavailable(m)) if m.contains("disk quota") && m.contains("boom")),
            "{res:?}"
        );
        assert!(
            !has(&log, "POST /containers/cid/start"),
            "{:?}",
            log.lock().unwrap()
        );
        assert!(
            reqs.iter().any(|l| l.contains("\"clear\"")),
            "rollback releases the project: {reqs:?}"
        );
    }

    fn me() -> (u32, u32) {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir().unwrap();
        let m = std::fs::metadata(t.path()).unwrap();
        (m.uid(), m.gid())
    }

    fn marker_of(vd: &tempfile::TempDir) -> String {
        std::fs::read_to_string(vd.path().join(names("k").1).join(WORK_MARKER))
            .unwrap()
            .trim()
            .to_string()
    }

    #[tokio::test]
    async fn recreate_with_unreadable_marker_does_not_start() {
        let (res, log, _vd) = create_tenant(true, Some("garbage"), Some((5000, 6000))).await;
        assert!(res.is_err(), "{res:?}");
        assert!(!has(&log, "/start"), "{:?}", log.lock().unwrap());
    }

    #[tokio::test]
    async fn recreate_in_same_range_starts_without_shift() {
        let (res, log, vd) = create_tenant(true, Some("base 5000 6000"), Some((5000, 6000))).await;
        res.unwrap();
        assert!(
            has(&log, "POST /containers/cid/start"),
            "{:?}",
            log.lock().unwrap()
        );
        assert_eq!(marker_of(&vd), "base 5000 6000");
    }

    #[tokio::test]
    async fn new_volume_records_its_range() {
        let (res, _log, vd) = create_tenant(false, None, Some((5000, 6000))).await;
        res.unwrap();
        assert_eq!(marker_of(&vd), "base 5000 6000");
    }

    #[tokio::test]
    async fn recreate_in_another_range_shifts_then_records_base_then_starts() {
        let (u, g) = me();
        // old range elsewhere, files already in the target range: the walk runs, nothing needs chown (works without root)
        let (res, log, vd) = create_tenant(
            true,
            Some(&format!("base {} {}", u + 5000, g + 5000)),
            Some((u, g)),
        )
        .await;
        res.unwrap();
        assert!(has(&log, "POST /containers/cid/start"));
        assert_eq!(marker_of(&vd), format!("base {u} {g}"));
    }

    #[tokio::test]
    async fn legacy_volume_without_marker_uses_data_owner() {
        let (u, g) = me();
        let (res, log, vd) = create_tenant(true, None, Some((u, g))).await;
        res.unwrap();
        assert!(has(&log, "/start"));
        assert_eq!(marker_of(&vd), format!("base {u} {g}"));
    }

    #[tokio::test]
    async fn overlapping_ranges_are_refused() {
        let (u, g) = me();
        let (res, log, vd) = create_tenant(
            true,
            Some(&format!("base {} {}", u + 10, g + 10)),
            Some((u, g)),
        )
        .await;
        assert!(res.is_err(), "{res:?}");
        assert!(!has(&log, "/start"));
        assert_eq!(
            marker_of(&vd),
            format!("base {} {}", u + 10, g + 10),
            "marker untouched"
        );
    }

    #[tokio::test]
    async fn pending_marker_is_resumed_to_the_new_range() {
        let (u, g) = me();
        let m = format!(
            "pending {} {} {} {}",
            u + 5000,
            g + 5000,
            u + 9000,
            g + 9000
        );
        let (res, log, vd) = create_tenant(true, Some(&m), Some((u, g))).await;
        res.unwrap();
        assert!(has(&log, "/start"));
        assert_eq!(marker_of(&vd), format!("base {u} {g}"));
    }

    #[tokio::test]
    async fn failed_chown_keeps_pending_and_does_not_start() {
        let (u, g) = me();
        if u == 0 {
            return; // root can chown anywhere: nothing fails
        }
        let (res, log, vd) = create_tenant(
            true,
            Some(&format!("base {u} {g}")),
            Some((u + 5000, g + 5000)),
        )
        .await;
        assert!(res.is_err(), "{res:?}");
        assert!(!has(&log, "/start"));
        assert_eq!(
            marker_of(&vd),
            format!("pending {u} {g} {} {}", u + 5000, g + 5000)
        );
    }

    #[tokio::test]
    async fn userns_configured_but_no_map_does_not_start() {
        let (res, log, _vd) = create_tenant(false, None, None).await;
        assert!(res.is_err(), "{res:?}");
        assert!(!has(&log, "/start"));
    }

    #[tokio::test]
    async fn create_with_wrong_runtime_rolls_back_new_volume() {
        let (res, log) = create_with_crun(false).await;
        assert!(
            res.is_err(),
            "wrong runtime after create must fail: {res:?}"
        );
        assert!(!has(&log, "/start"), "{:?}", log.lock().unwrap());
        assert!(
            has(&log, "DELETE /containers/cid"),
            "{:?}",
            log.lock().unwrap()
        );
        assert!(
            has(&log, &format!("DELETE /volumes/{}", names("k").1)),
            "new volume must go: {:?}",
            log.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn create_with_wrong_runtime_keeps_old_volume() {
        let (res, log) = create_with_crun(true).await;
        assert!(res.is_err());
        assert!(has(&log, "DELETE /containers/cid"));
        assert!(
            !has(&log, "DELETE /volumes/"),
            "existing volume must be kept: {:?}",
            log.lock().unwrap()
        );
    }

    /// Fake podman with an upgradable exec start: logs "METHOD path body" and captures raw stdin bytes (`n` expected).
    fn fake_exec(exit: i64, n: usize) -> (tempfile::TempDir, PathBuf, Log, Arc<Mutex<Vec<u8>>>) {
        fake_exec_state(exit, n, None)
    }

    /// `running`: `State.Running` reported by inspect (None = no State block).
    fn fake_exec_state(
        exit: i64,
        n: usize,
        running: Option<bool>,
    ) -> (tempfile::TempDir, PathBuf, Log, Arc<Mutex<Vec<u8>>>) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("p.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        let log: Log = Default::default();
        let stdin: Arc<Mutex<Vec<u8>>> = Default::default();
        let (lg, si) = (log.clone(), stdin.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let (lg, si) = (lg.clone(), si.clone());
                tokio::spawn(async move {
                    let mut buf = vec![];
                    let mut b = [0u8; 4096];
                    let head_end = loop {
                        let k = s.read(&mut b).await.unwrap_or(0);
                        if k == 0 {
                            return;
                        }
                        buf.extend_from_slice(&b[..k]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let clen: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + clen {
                        let k = s.read(&mut b).await.unwrap_or(0);
                        if k == 0 {
                            break;
                        }
                        buf.extend_from_slice(&b[..k]);
                    }
                    let mut it = head.lines().next().unwrap_or_default().split(' ');
                    let m = it.next().unwrap_or_default().to_string();
                    let p = it.next().unwrap_or_default().replace("/v5.0.0/libpod", "");
                    let body = String::from_utf8_lossy(&buf[head_end..head_end + clen]).to_string();
                    lg.lock().unwrap().push(format!("{m} {p} {body}"));
                    if p.ends_with("/start") && p.starts_with("/exec/") {
                        let _ = s.write_all(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n").await;
                        let mut got = buf[head_end + clen..].to_vec();
                        while got.len() < n {
                            let k = s.read(&mut b).await.unwrap_or(0);
                            if k == 0 {
                                break;
                            }
                            got.extend_from_slice(&b[..k]);
                        }
                        *si.lock().unwrap() = got;
                        return; // closing = end of the exec stream
                    }
                    let (st, out) = if p.ends_with("/exec") {
                        (200, json!({"Id": "e1"}).to_string())
                    } else if p.starts_with("/exec/") {
                        (200, json!({"Running": false, "ExitCode": exit}).to_string())
                    } else if p.ends_with("/json") {
                        let mut v: Value =
                            serde_json::from_str(&inspect_body(crate::gvisor::RUNTIME_NAME))
                                .unwrap();
                        if let Some(r) = running {
                            v["State"] = json!({"Running": r, "Status": if r { "running" } else { "exited" }});
                        }
                        (200, v.to_string())
                    } else {
                        (500, json!({"message": "unexpected"}).to_string())
                    };
                    let r = format!("HTTP/1.1 {st} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        (dir, sock, log, stdin)
    }

    #[tokio::test]
    async fn archive_put_streams_tar_through_exec_not_archive_api() {
        let tar: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let (_d, sock, log, stdin) = fake_exec(0, tar.len());
        LocalPodman::new(sock, recipe())
            .archive_put("cid", "/work", tar.clone())
            .await
            .unwrap();
        let l = log.lock().unwrap().clone();
        assert!(
            !l.iter().any(|x| x.contains("/archive")),
            "archive API must not be used: {l:?}"
        );
        let c = l
            .iter()
            .find(|x| x.starts_with("POST /containers/cid/exec"))
            .expect("exec create");
        let v: Value = serde_json::from_str(c.splitn(3, ' ').nth(2).unwrap()).unwrap();
        assert_eq!(v["AttachStdin"], true);
        let cmd: Vec<&str> = v["Cmd"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert!(
            cmd[2].contains("tar -x") && cmd[2].contains("-C \"$0\""),
            "{cmd:?}"
        );
        assert_eq!(
            &cmd[3..],
            ["/work", "3000"],
            "dir and size are positional args, never interpolated"
        );
        assert_eq!(*stdin.lock().unwrap(), tar);
    }

    #[tokio::test]
    async fn archive_put_nonzero_exit_is_error() {
        let (_d, sock, _l, _s) = fake_exec(2, 4);
        let r = LocalPodman::new(sock, recipe())
            .archive_put("cid", "/nope", vec![1, 2, 3, 4])
            .await;
        assert!(r.is_err(), "{r:?}");
    }

    fn xreq() -> ExecReq {
        ExecReq {
            argv: vec!["true".into()],
            workdir: None,
            env: vec![],
            timeout_secs: 5,
            cap: 1024,
        }
    }

    #[tokio::test]
    async fn exec_wrapper_removes_its_pid_file_and_keeps_the_exit_code() {
        // (the fake's exec start fails, so the cleanup exec after a failed start is expected: 2 creates; the wrapper itself carries the rm)
        let (_d, sock, log, _s) = fake_exec_state(0, 0, Some(true));
        let _ = LocalPodman::new(sock, recipe()).exec("cid", xreq()).await;
        let l = log.lock().unwrap().clone();
        let first = l
            .iter()
            .find(|x| x.starts_with("POST /containers/cid/exec"))
            .expect("exec create");
        let v: Value = serde_json::from_str(first.splitn(3, ' ').nth(2).unwrap()).unwrap();
        let script = v["Cmd"][2].as_str().unwrap();
        assert!(
            script.contains("rm -f $f")
                && script.contains("exit $c")
                && script.contains("(exec \"$@\""),
            "{script}"
        );
    }

    #[tokio::test]
    async fn exec_on_dead_container_is_sandbox_stopped() {
        // gVisor killed the sandbox (OOM/pids): the exec reports 128 (WaitPID EOF) and the container is no longer running
        let (_d, sock, _l, _s) = fake_exec_state(128, 0, Some(false));
        let r = LocalPodman::new(sock, recipe()).exec("cid", xreq()).await;
        assert!(
            matches!(r, Err(RtError::Rejected(ref m)) if m == "sandbox_stopped"),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn failed_exec_in_running_container_is_not_sandbox_stopped() {
        // (the fake's upgrade-style exec start makes exec fail; the container is running, so no reclassification)
        let (_d, sock, _l, _s) = fake_exec_state(128, 0, Some(true));
        let r = LocalPodman::new(sock, recipe()).exec("cid", xreq()).await;
        assert!(matches!(r, Err(RtError::Other(_))), "{r:?}");
    }

    #[tokio::test]
    async fn failed_file_write_to_dead_container_is_sandbox_stopped() {
        let (_d, sock, _l, _s) = fake_exec_state(2, 4, Some(false));
        let r = LocalPodman::new(sock, recipe())
            .archive_put("cid", "/work", vec![1, 2, 3, 4])
            .await;
        assert!(
            matches!(r, Err(RtError::Rejected(ref m)) if m == "sandbox_stopped"),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn failed_file_write_without_state_info_stays_a_plain_error() {
        let (_d, sock, _l, _s) = fake_exec_state(2, 4, None);
        let r = LocalPodman::new(sock, recipe())
            .archive_put("cid", "/work", vec![1, 2, 3, 4])
            .await;
        assert!(matches!(r, Err(RtError::Other(_))), "{r:?}");
    }

    #[test]
    fn explain_floor_with_long_reasons_fits_mcp_cap_and_keeps_doctor_tail() {
        use crate::gvisor::probe::{reason, Refusal};
        let long = "é".repeat(400);
        let rs = [
            Refusal {
                code: "canary-image",
                detail: long.clone(),
            },
            Refusal {
                code: "hash",
                detail: long,
            },
        ];
        let r = NodeRecipe {
            gvisor_ready: false,
            gvisor_reason: reason(&rs),
            ..NodeRecipe::default()
        };
        let m = explain_floor("isolation_below_floor".into(), &r);
        assert!(m.chars().count() <= 200, "{}", m.chars().count());
        assert!(m.ends_with("run `ctnode doctor`"), "{m}");
    }

    #[test]
    fn floor_above_gvisor_has_no_gvisor_hint() {
        use ctcommon::isolation::IsolationLevel as L;
        let mk = |min| NodeRecipe {
            gvisor_ready: false,
            gvisor_reason: "hash: mismatch".into(),
            min_isolation: min,
            ..NodeRecipe::default()
        };
        let e = || "isolation_below_floor".to_string();
        assert_eq!(explain_floor(e(), &mk(L::Microvm)), "isolation_below_floor");
        assert!(explain_floor(e(), &mk(L::Gvisor)).contains("gvisor not ready"));
        assert!(explain_floor(e(), &mk(L::UsernsContainer)).contains("gvisor not ready"));
    }

    #[tokio::test]
    async fn create_with_secrets_mounts_ro_never_leaks_and_cleans_lifecycle() {
        use std::os::unix::fs::PermissionsExt;
        let sec_td = tempfile::tempdir().unwrap();
        let sec_store = crate::secrets::store_dir(sec_td.path());
        crate::secrets::set(&sec_store, "API_KEY", b"super-secret-value-999").unwrap();
        let mut r = recipe();
        r.secrets_dir = Some(sec_store.clone());
        let ed = etc_dir(&r, "k");

        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let (_d, sock, log) = fake_podman(move |m, p, _lg| {
            match (m, p) {
            ("GET", p) if p.contains("/images/") => (200, "".into()),
            ("GET", p) if p.contains("/volumes/") => (404, "{}".into()),
            ("POST", "/networks/create") => (
                200,
                json!({"subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]})
                    .to_string(),
            ),
            ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
            ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
            ("GET", p) if p.ends_with("/json") => (
                200,
                json!({
                    "Id": "cid",
                    "OCIRuntime": "ct-runsc",
                    "Name": "/k",
                    "Config": {"Labels": {"ct.managed": "true", "ct.key": "k", "ct.secrets": "API_KEY"}},
                    "HostConfig": {
                        "Runtime": "ct-runsc",
                        "IDMappings": {
                            "UidMap": [format!("0:{euid}:1024")],
                            "GidMap": [format!("0:{egid}:1024")]
                        }
                    },
                    "State": {"Status": "running"}
                })
                .to_string(),
            ),
            _ => (200, "{}".into()),
        }
        });
        let lp = LocalPodman::new(sock, r.clone());
        let mut s = spec_for("k");
        s.secrets = vec!["API_KEY".into(), "API_KEY".into()];
        let id = lp.create(&s).await.unwrap();
        assert_eq!(id, "cid");

        // Secret value never appears anywhere in the podman create request body.
        let body = log
            .lock()
            .unwrap()
            .iter()
            .find(|l| l.starts_with("BODY "))
            .unwrap()
            .clone();
        assert!(!body.contains("super-secret-value-999"));
        let cs: Value = serde_json::from_str(body.strip_prefix("BODY ").unwrap()).unwrap();
        assert_eq!(cs["labels"]["ct.secrets"], json!("API_KEY"));
        let mounts = cs["mounts"].as_array().unwrap();
        let sm = mounts
            .iter()
            .find(|m| m["destination"] == "/run/secrets/API_KEY")
            .expect("secret mount missing");
        assert_eq!(sm["type"], "bind");
        assert!(sm["options"].as_array().unwrap().contains(&json!("ro")));

        // Staged directory is 0700 and file is 0400 with exact value.
        let sdir = crate::secrets::sandbox_dir(&ed);
        let sfile = sdir.join("API_KEY");
        assert_eq!(
            std::fs::metadata(&sdir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&sfile).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(std::fs::read(&sfile).unwrap(), b"super-secret-value-999");

        // Restart preserves existing staged secret files (no wipe before restart completes).
        let ino_before = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sfile).unwrap());
        lp.restart(&id).await.unwrap();
        let ino_after = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&sfile).unwrap());
        assert_eq!(ino_before, ino_after);

        // Stop cleans up staged secret files.
        lp.stop(&id, 5).await.unwrap();
        assert!(!sdir.exists());

        // Start re-stages secrets from the store.
        lp.start(&id).await.unwrap();
        assert_eq!(std::fs::read(&sfile).unwrap(), b"super-secret-value-999");
        assert_eq!(
            std::fs::metadata(&sfile).unwrap().permissions().mode() & 0o777,
            0o400
        );

        // Remove cleans up staged secret files and etc_dir.
        lp.remove(&id, false).await.unwrap();
        assert!(!sdir.exists());
    }

    #[tokio::test]
    async fn create_with_missing_secret_fails_closed_before_podman() {
        let sec_td = tempfile::tempdir().unwrap();
        let mut r = recipe();
        r.secrets_dir = Some(crate::secrets::store_dir(sec_td.path()));
        let (_d, sock, log) = fake_podman(move |m, p, _lg| match (m, p) {
            ("GET", p) if p.starts_with("/containers/json") => (200, "[]".into()),
            _ => (500, "should not be called".into()),
        });
        let lp = LocalPodman::new(sock, r);
        let mut s = spec_for("k");
        s.secrets = vec!["MISSING_KEY".into()];
        let err = lp.create(&s).await.unwrap_err();
        assert!(matches!(err, RtError::Rejected(ref m) if m.contains("MISSING_KEY")));
        // Only the initial existence check ran; no image pull, volume, network, or container create.
        assert!(log
            .lock()
            .unwrap()
            .iter()
            .all(|l| l.starts_with("GET /containers/json")));
    }

    // ---- GPU wiring (ext-gpu): admission, JIT volume, crun per sandbox, device recheck on start ----

    struct FakeInv(Result<crate::gpu::VramReading, String>);
    #[async_trait::async_trait]
    impl crate::gpu::GpuInventory for FakeInv {
        async fn read(&self, _: u32) -> Result<crate::gpu::VramReading, String> {
            self.0.clone()
        }
    }

    fn vram(free: u32) -> Result<crate::gpu::VramReading, String> {
        Ok(crate::gpu::VramReading {
            total_mb: 3072,
            free_mb: free,
            persistence_enabled: false,
            compute_cap: (6, 1),
        })
    }

    fn gpu_recipe(state: &std::path::Path) -> NodeRecipe {
        use crate::gpu::{GpuExtDecl, GpuOpt, GpuRecipe};
        let mut r = recipe();
        r.userns = "auto".into();
        r.allow_unsafe_crun = true;
        r.state_dir = Some(state.to_path_buf());
        r.gpu = GpuRecipe {
            devices: vec!["nvidia.com/gpu=0".into()],
            vram_reserve_mb: 0,
            ctx_overhead_mb: 0,
            opts: [GpuOpt::Admission, GpuOpt::JitCache].into(),
            ext: Some(GpuExtDecl {
                cdi_devices: vec!["nvidia.com/gpu=0".into()],
                env: Default::default(),
            }),
        };
        r
    }

    fn gpu_spec(gpu: bool) -> SandboxSpec {
        let mut s = spec_for("l-g");
        if gpu {
            s.gpu = Some(GpuSpec { gpu_mem_mb: 512, device: None });
        }
        s
    }

    /// Fake podman for a GPU create: `running` = labels of running GPU containers; `fail_create` = POST create answers 500.
    fn gpu_podman(
        running: Vec<Value>,
        fail_create: bool,
    ) -> (tempfile::TempDir, PathBuf, Log) {
        fake_podman(move |m, p, lg| {
            let created = lg.lock().unwrap().iter().any(|l| l == "POST /containers/create");
            match (m, p) {
                ("GET", p) if p.contains("/images/") && p.ends_with("/json") => {
                    (200, json!({"Id": "sha256:abc"}).to_string())
                }
                ("GET", p) if p.contains("/images/") => (200, "".into()),
                ("GET", p) if p.contains("/volumes/") => (404, "{}".into()),
                ("POST", "/networks/create") => (
                    200,
                    json!({"subnets": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.1"}]}).to_string(),
                ),
                ("POST", "/containers/create") if fail_create => (500, json!({"message": "boom"}).to_string()),
                ("POST", "/containers/create") => (200, json!({"Id": "cid"}).to_string()),
                ("GET", p) if p.starts_with("/containers/json") && p.contains("all=false") => {
                    (200, Value::Array(running.clone()).to_string())
                }
                ("GET", p) if p.starts_with("/containers/json") => (
                    200,
                    if created && !fail_create {
                        json!([{"Id": "cid", "Names": ["k"], "State": "created", "Labels": {}}]).to_string()
                    } else {
                        "[]".into()
                    },
                ),
                ("GET", p) if p.ends_with("/json") => {
                    // userns=auto: the /work owner shift needs a single uid/gid range (our own ids: chown is a no-op)
                    let mut v: Value = serde_json::from_str(&inspect_body("crun")).unwrap();
                    let (u, g) = unsafe { (libc::geteuid(), libc::getegid()) };
                    v["HostConfig"] = json!({"IDMappings": {"UidMap": [format!("0:{u}:1024")], "GidMap": [format!("0:{g}:1024")]}});
                    (200, v.to_string())
                }
                _ => (200, "{}".into()),
            }
        })
    }

    fn body(log: &Log) -> String {
        log.lock().unwrap().iter().find(|l| l.starts_with("BODY ")).cloned().unwrap_or_default()
    }

    #[tokio::test]
    async fn gpu_create_writes_device_labels_and_crun() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_podman(vec![], false);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(3000))));
        let r = lp.create(&gpu_spec(true)).await;
        assert!(r.is_ok(), "{r:?}");
        let b = body(&log);
        assert!(b.contains("\"ct.isolation.reduced\":\"gpu\"") && b.contains("\"ct.unsafe\""), "{b}");
        let jv = log.lock().unwrap().iter().find(|l| l.starts_with("VBODY ") && l.contains("ct.gpu.jit")).cloned().unwrap_or_default();
        assert!(jv.contains("ct.managed"), "jit volume must carry the managed label: {jv}");
        assert!(b.contains("\"oci_runtime\":\"crun\""), "{b}");
        assert!(b.contains("\"path\":\"nvidia.com/gpu=0\""), "{b}");
        assert!(b.contains("\"ct.gpu\":\"nvidia.com/gpu=0\"") && b.contains("\"ct.gpu.mem\":\"512\""), "{b}");
        assert!(b.contains("ctgpu-jit-") && b.contains("CUDA_CACHE_PATH"), "{b}");
        assert!(has(&log, "POST /volumes/create"), "{:?}", log.lock().unwrap());
        assert!(st.path().join("gpu-0.lock").exists(), "per-device flock file");
    }

    #[tokio::test]
    async fn non_gpu_create_keeps_node_runtime() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_podman(vec![], false);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(3000))));
        let _ = lp.create(&gpu_spec(false)).await;
        let b = body(&log);
        assert!(b.contains(&format!("\"oci_runtime\":\"{GVISOR_RUNTIME}\"")), "{b}");
        assert!(!b.contains("nvidia.com") && !b.contains("ct.gpu"), "{b}");
    }

    #[tokio::test]
    async fn gpu_create_rejected_when_vram_short_never_reaches_create() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_podman(vec![], false);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(100))));
        let r = lp.create(&gpu_spec(true)).await;
        assert!(matches!(&r, Err(RtError::Rejected(c)) if c == "gpu_vram_insufficient"), "{r:?}");
        assert!(!has(&log, "POST /containers/create") && !has(&log, "POST /volumes/create"), "{:?}", log.lock().unwrap());
    }

    #[tokio::test]
    async fn gpu_create_counts_running_gpu_containers() {
        let st = tempfile::tempdir().unwrap();
        let l = NodeRecipe::default().managed_label;
        let run = json!({"Id": "x", "Names": ["x"], "State": "running",
            "Labels": {l: "true", "ct.gpu": "nvidia.com/gpu=0", "ct.gpu.mem": "2900"}});
        let (_d, sock, log) = gpu_podman(vec![run], false);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(3000))));
        let r = lp.create(&gpu_spec(true)).await;
        assert!(matches!(&r, Err(RtError::Rejected(c)) if c == "gpu_vram_insufficient"), "{r:?}");
        assert!(!has(&log, "POST /containers/create"));
    }

    #[tokio::test]
    async fn gpu_inventory_error_fails_closed() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_podman(vec![], false);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(Err("x".into()))));
        let r = lp.create(&gpu_spec(true)).await;
        assert!(matches!(&r, Err(RtError::Rejected(c)) if c == "gpu_inventory_unavailable"), "{r:?}");
        assert!(!has(&log, "POST /containers/create"));
    }

    #[tokio::test]
    async fn gpu_rollback_keeps_shared_jit_volume() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_podman(vec![], true);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(3000))));
        assert!(lp.create(&gpu_spec(true)).await.is_err());
        assert!(has(&log, "POST /volumes/create"));
        let l = log.lock().unwrap().clone();
        assert!(l.iter().any(|x| x == &format!("DELETE /volumes/{}", names("l-g").1)), "work volume rolled back: {l:?}");
        assert!(!l.iter().any(|x| x.starts_with("DELETE /volumes/ctgpu-jit")), "jit volume must stay: {l:?}");
    }

    #[tokio::test]
    async fn start_refuses_gpu_container_whose_device_left_the_policy() {
        let l = NodeRecipe::default().managed_label;
        let body = json!({"Id": "cid", "OCIRuntime": "crun", "Name": "/k",
            "Config": {"Labels": {l: "true", "ct.key": "l-g", "ct.gpu": "nvidia.com/gpu=0"}}})
        .to_string();
        let st = tempfile::tempdir().unwrap();
        for allowed in [false, true] {
            let b = body.clone();
            let (_d, sock, log) = fake_podman(move |_, p, _| {
                if p.ends_with("/json") && p.starts_with("/containers/") { (200, b.clone()) } else { (200, "{}".into()) }
            });
            let mut r = gpu_recipe(st.path());
            if !allowed {
                r.gpu.devices.clear();
            }
            let lp = LocalPodman::new(sock, r);
            let (s, rs) = (lp.start("cid").await, lp.restart("cid").await);
            let denied = |x: &RtResult<()>| matches!(x, Err(RtError::Rejected(c)) if c == "gpu_device_not_allowed");
            assert_eq!((denied(&s), denied(&rs)), (!allowed, !allowed), "{s:?} {rs:?}");
            if !allowed {
                assert!(!has(&log, "/start") && !has(&log, "/restart"));
            }
        }
    }

    #[tokio::test]
    async fn start_refuses_gpu_container_when_device_left_the_ext() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_start_podman(false, vec![]);
        let mut r = gpu_recipe(st.path());
        r.gpu.ext.as_mut().unwrap().cdi_devices.clear();
        let lp = LocalPodman::new(sock, r).with_gpu_inventory(Arc::new(FakeInv(vram(3000))));
        let (s, rs) = (lp.start("cid").await, lp.restart("cid").await);
        let denied = |x: &RtResult<()>| matches!(x, Err(RtError::Rejected(c)) if c == "gpu_device_not_allowed");
        assert!(denied(&s) && denied(&rs), "{s:?} {rs:?}");
        assert!(!has(&log, "/start") && !has(&log, "/restart"));
    }

    /// Stopped GPU container whose own promise is `mem` MB; `others` = running GPU containers.
    fn gpu_start_podman(running_self: bool, others: Vec<Value>) -> (tempfile::TempDir, PathBuf, Log) {
        let l = NodeRecipe::default().managed_label;
        let body = json!({"Id": "cid", "OCIRuntime": "crun", "Name": "/k", "State": {"Running": running_self},
            "Config": {"Labels": {l: "true", "ct.key": "l-g", "ct.gpu": "nvidia.com/gpu=0", "ct.gpu.mem": "2900"}}})
        .to_string();
        fake_podman(move |_, p, _| {
            if p.starts_with("/containers/json") && p.contains("all=false") {
                (200, Value::Array(others.clone()).to_string())
            } else if p.ends_with("/json") && p.starts_with("/containers/") {
                (200, body.clone())
            } else {
                (200, "{}".into())
            }
        })
    }

    fn other_gpu_running() -> Value {
        let l = NodeRecipe::default().managed_label;
        json!({"Id": "b", "Names": ["b"], "State": "running",
            "Labels": {l: "true", "ct.gpu": "nvidia.com/gpu=0", "ct.gpu.mem": "2900"}})
    }

    #[tokio::test]
    async fn start_gpu_container_runs_admission_and_refuses_when_vram_taken() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_start_podman(false, vec![other_gpu_running()]);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(172))));
        let (s, rs) = (lp.start("cid").await, lp.restart("cid").await);
        let no = |x: &RtResult<()>| matches!(x, Err(RtError::Rejected(c)) if c == "gpu_vram_insufficient");
        assert!(no(&s) && no(&rs), "{s:?} {rs:?}");
        assert!(!has(&log, "POST /containers/cid/start") && !has(&log, "/restart"), "{:?}", log.lock().unwrap());
        assert!(st.path().join("gpu-0.lock").exists());
    }

    #[tokio::test]
    async fn start_gpu_container_ok_when_vram_free() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_start_podman(false, vec![]);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(3000))));
        let s = lp.start("cid").await;
        assert!(s.is_ok(), "{s:?}");
        assert!(has(&log, "POST /containers/cid/start"), "{:?}", log.lock().unwrap());
    }

    #[tokio::test]
    async fn restart_of_running_gpu_container_does_not_count_itself() {
        let st = tempfile::tempdir().unwrap();
        // its own 2900 MB is already in use (free 172) and listed as running: must not block its own restart
        let mut me = other_gpu_running();
        me["Id"] = json!("cid");
        let (_d, sock, log) = gpu_start_podman(true, vec![me]);
        let lp = LocalPodman::new(sock, gpu_recipe(st.path())).with_gpu_inventory(Arc::new(FakeInv(vram(172))));
        let r = lp.restart("cid").await;
        assert!(r.is_ok(), "{r:?}");
        assert!(has(&log, "/restart"));
    }

    #[tokio::test]
    async fn volume_create_409_is_success() {
        let (_d, sock, _log) = fake_podman(|m, p, _| match (m, p) {
            ("GET", p) if p.contains("/volumes/") => (404, "{}".into()),
            ("POST", "/volumes/create") => (409, json!({"message": "volume already exists"}).to_string()),
            _ => (200, "{}".into()),
        });
        let lp = LocalPodman::new(sock, recipe());
        let r = lp.podman.volume_create("v", &Default::default()).await;
        assert!(matches!(r, Ok(false)), "{r:?}");
    }

    #[tokio::test]
    async fn gpu_create_fails_closed_when_jit_quota_fails() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_podman(vec![], false);
        let mut r = gpu_recipe(st.path());
        r.disk_quota.socket = Some(st.path().join("no-such-helper.sock"));
        let lp = LocalPodman::new(sock, r).with_gpu_inventory(Arc::new(FakeInv(vram(3000))));
        let e = lp.create(&gpu_spec(true)).await;
        assert!(matches!(&e, Err(RtError::Unavailable(m)) if m.contains("gpu jit volume quota")), "{e:?}");
        assert!(!has(&log, "POST /containers/create"), "{:?}", log.lock().unwrap());
    }

    #[tokio::test]
    async fn gpu_create_without_admission_opt_never_reads_inventory() {
        let st = tempfile::tempdir().unwrap();
        let (_d, sock, log) = gpu_podman(vec![], false);
        let mut r = gpu_recipe(st.path());
        r.gpu.opts = [crate::gpu::GpuOpt::JitCache].into();
        // an inventory that would fail closed if it were read
        let lp = LocalPodman::new(sock, r).with_gpu_inventory(Arc::new(FakeInv(Err("must not be read".into()))));
        let e = lp.create(&gpu_spec(true)).await;
        assert!(e.is_ok(), "{e:?}");
        assert!(has(&log, "POST /containers/create"));
    }
}
