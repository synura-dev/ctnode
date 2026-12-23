//! Edge-triggered health tick (stub; T4 implements).

#[async_trait::async_trait]
pub trait HealthProbe: Send + Sync {
    /// (ext id, Some(reason) if its child exited/failed to start)
    async fn ext_children(&self) -> Vec<(String, Option<String>)>;
    async fn runtime_ok(&self) -> Result<(), String>;
    /// (free_bytes, total_bytes) of state_dir
    fn host_disk(&self) -> Option<(u64, u64)>;
    /// (sandbox key, oom_kill counter, pids max counter); empty when cgroup paths are unknown
    async fn cgroup_counters(&self) -> Vec<(String, u64, u64)>;
}

pub struct HealthCfg {
    pub interval: std::time::Duration,
    pub runtime_timeout: std::time::Duration,
    pub disk_low_pct: u8,
    pub disk_low_bytes: u64,
}

impl HealthCfg {
    /// CTNODE_HEALTH_SECS 5..300, default 30; timeout 5s; 10%; 1 GiB
    pub fn from_env() -> HealthCfg {
        HealthCfg {
            interval: std::time::Duration::from_secs(30),
            runtime_timeout: std::time::Duration::from_secs(5),
            disk_low_pct: 10,
            disk_low_bytes: 1 << 30,
        }
    }
}

pub struct CoreProbe {/* T4 */}

impl CoreProbe {
    pub fn new(_core: std::sync::Arc<crate::core::NodeCore>) -> Self {
        CoreProbe {}
    }
}

#[async_trait::async_trait]
impl HealthProbe for CoreProbe {
    async fn ext_children(&self) -> Vec<(String, Option<String>)> {
        Vec::new()
    }
    async fn runtime_ok(&self) -> Result<(), String> {
        Ok(())
    }
    fn host_disk(&self) -> Option<(u64, u64)> {
        None
    }
    async fn cgroup_counters(&self) -> Vec<(String, u64, u64)> {
        Vec::new()
    }
}

pub fn spawn(
    _probe: std::sync::Arc<dyn HealthProbe>,
    _sink: std::sync::Arc<dyn super::EventSink>,
    _cfg: HealthCfg,
    stop: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { stop.cancelled().await })
}
