//! Node safety state shared by every runtime handle: gVisor/direct-egress gates, disk quota, xfer staging,
//! local-sandbox accounting and the /work meter. Kept apart from `LocalPodman` so it outlives any single driver.
use crate::recipe::NodeRecipe;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};

/// (ready, probe_unsupported, reason)
type GvGate = Option<(bool, Vec<String>, String)>;

/// Clones share the late gates and the local-use counter; the `with_*` builders replace state on this handle only.
#[derive(Clone)]
pub struct NodeGuards {
    /// Late gvisor gate set by `set_gvisor`; None = the base recipe's.
    gv: Arc<RwLock<GvGate>>,
    /// Late direct-egress readiness set by `set_direct_egress` (e.g. after lazy nft auto-probe); None = the base recipe's.
    direct_egress: Arc<RwLock<Option<bool>>>,
    quota: Arc<crate::disk_quota::QuotaState>,
    /// None = no file transfer (no `xfer1` in Hello).
    staging: Option<Arc<crate::xfer::staging::FsStaging>>,
    /// Local-sandbox counter (set once by `NodeCore::standalone`, shared by every scoped handle): the owner=Server view of
    /// `capacity()` is the total minus what it holds. Unset = nothing local is accounted (link-only node).
    local_use: Arc<OnceLock<Arc<crate::standalone::Standalone>>>,
    work: Arc<crate::monitor::WorkMeter>,
}

impl NodeGuards {
    pub fn new(work: Arc<crate::monitor::WorkMeter>) -> Self {
        Self {
            gv: Default::default(),
            direct_egress: Default::default(),
            quota: Default::default(),
            staging: None,
            local_use: Default::default(),
            work,
        }
    }

    /// Enables the xfer1 ops, staging files under `dir`.
    /// An unusable dir leaves transfer off (fail closed, no `xfer1`).
    pub(crate) fn with_staging(mut self, dir: PathBuf) -> Self {
        match crate::xfer::staging::FsStaging::new(dir) {
            Ok(s) => self.staging = Some(Arc::new(s)),
            Err(e) => tracing::error!("xfer disabled: cannot create staging dir: {e}"),
        }
        self
    }

    pub fn staging(&self) -> Option<&Arc<crate::xfer::staging::FsStaging>> {
        self.staging.as_ref()
    }

    /// Shares the node's persisted key -> project state.
    pub(crate) fn with_quota_state(mut self, q: Arc<crate::disk_quota::QuotaState>) -> Self {
        self.quota = q;
        self
    }

    pub fn quota_state(&self) -> &Arc<crate::disk_quota::QuotaState> {
        &self.quota
    }

    #[cfg(test)]
    /// Shares the node's /work meter (cache filled by the disk task).
    pub(crate) fn with_work_meter(mut self, w: Arc<crate::monitor::WorkMeter>) -> Self {
        self.work = w;
        self
    }

    pub(crate) fn work(&self) -> &crate::monitor::WorkMeter {
        &self.work
    }

    /// Registers the local-sandbox counter once (first one wins).
    pub(crate) fn set_local_use(&self, sa: Arc<crate::standalone::Standalone>) {
        let _ = self.local_use.set(sa);
    }

    pub(crate) fn local_use(&self) -> Option<&Arc<crate::standalone::Standalone>> {
        self.local_use.get()
    }

    /// Late probe PASS: from now on creates see the gvisor gate of `r` (shared by every clone).
    pub fn set_gvisor(&self, r: &NodeRecipe) {
        *self.gv.write().unwrap() = Some((
            r.gvisor_ready,
            r.probe_unsupported.clone(),
            r.gvisor_reason.clone(),
        ));
    }

    /// Late nft applier probe: updates `direct_egress_ready` for every clone.
    pub fn set_direct_egress(&self, ready: bool) {
        *self.direct_egress.write().unwrap() = Some(ready);
    }

    /// `base` with the current gvisor and direct-egress gates (unchanged until a late update).
    pub fn effective_recipe(&self, base: &NodeRecipe) -> NodeRecipe {
        let mut r = base.clone();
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::standalone::{Standalone, StandaloneCfg};

    fn guards() -> NodeGuards {
        NodeGuards::new(Arc::new(crate::monitor::WorkMeter::new(
            PathBuf::from("/nonexistent"),
            std::time::Duration::from_secs(10),
        )))
    }

    #[test]
    fn clones_share_late_gates() {
        let a = guards();
        let b = a.clone();
        let base = NodeRecipe::default();
        assert!(!base.gvisor_ready && !base.direct_egress_ready);
        let ready = NodeRecipe {
            gvisor_ready: true,
            gvisor_reason: "ok".into(),
            ..base.clone()
        };
        a.set_gvisor(&ready);
        a.set_direct_egress(true);
        let r = b.effective_recipe(&base);
        assert!(r.gvisor_ready && r.direct_egress_ready);
        assert_eq!(r.gvisor_reason, "ok");
    }

    #[test]
    fn local_use_is_set_once_and_shared() {
        let a = guards();
        let b = a.clone();
        let first = Standalone::new(StandaloneCfg::default());
        a.set_local_use(first.clone());
        b.set_local_use(Standalone::new(StandaloneCfg::default()));
        assert!(Arc::ptr_eq(a.local_use().unwrap(), &first));
        assert!(Arc::ptr_eq(b.local_use().unwrap(), &first));
    }

    #[test]
    fn staging_is_none_until_configured() {
        assert!(guards().staging().is_none());
        let d = tempfile::tempdir().unwrap();
        let g = guards().with_staging(d.path().join("xfer"));
        assert!(g.staging().is_some() && g.clone().staging().is_some());
    }
}
