use crate::limits::SandboxSpec;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum RtError {
    NotFound,
    Unavailable(String),
    Rejected(String),
    Other(String),
}

impl std::fmt::Display for RtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RtError::NotFound => f.write_str("container not found"),
            RtError::Unavailable(m) => write!(f, "unavailable: {m}"),
            RtError::Rejected(m) => write!(f, "rejected: {m}"),
            RtError::Other(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for RtError {}

/// serde helper: `Vec<u8>` <-> standard base64 string (JSON frames are text).
/// serde helper: refuse to serialize NaN/inf (serde_json would silently emit null).
pub mod finite_f64 {
    use serde::{ser::Error, Serializer};
    pub fn serialize<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
        if v.is_finite() {
            s.serialize_f64(*v)
        } else {
            Err(S::Error::custom("non-finite f64"))
        }
    }
}

pub mod b64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s.as_bytes()).map_err(D::Error::custom)
    }
}

pub type RtResult<T> = Result<T, RtError>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecReq {
    pub argv: Vec<String>,
    pub workdir: Option<String>,
    pub env: Vec<(String, String)>,
    pub timeout_secs: u64,
    pub cap: usize,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecOut {
    #[serde(with = "b64_bytes")]
    pub stdout: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub stderr: Vec<u8>,
    pub exit_code: Option<i64>,
    pub truncated: bool,
    pub timed_out: bool,
}
/// `state` is the podman status.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxState {
    pub key: String,
    pub id: String,
    pub state: String,
}
/// Sanitized: never env/cmd/mounts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxInfo {
    pub key: String,
    pub image: String,
    pub state: String,
    pub started_at: Option<String>,
    pub limits: serde_json::Value,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCapacity {
    #[serde(serialize_with = "finite_f64::serialize")]
    pub cpus: f64,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_used_pct: Option<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset_cpus: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_weight: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
}

impl ResourceUpdate {
    pub fn is_empty(&self) -> bool {
        self.cpus.is_none()
            && self.cpuset_cpus.is_none()
            && self.cpu_weight.is_none()
            && self.io_weight.is_none()
            && self.memory_bytes.is_none()
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(c) = self.cpus {
            if !(c.is_finite() && c > 0.0) {
                return Err("cpus must be finite and > 0".into());
            }
        }
        if let Some(ref cs) = self.cpuset_cpus {
            crate::limits::validate_cpuset_cpus(cs)?;
        }
        if let Some(w) = self.cpu_weight {
            if !(1..=10000).contains(&w) {
                return Err("cpu_weight must be 1..=10000".into());
            }
        }
        if let Some(w) = self.io_weight {
            crate::limits::validate_io_weight(w)?;
        }
        if let Some(m) = self.memory_bytes {
            if m == 0 {
                return Err("memory_bytes must be > 0".into());
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
pub trait Runtime: Send + Sync {
    /// The node currently serves the isolated (gVisor) runtime. Default true (local/test runtimes);
    /// a remote node answers from the features it advertised.
    fn isolated_ready(&self) -> bool {
        true
    }
    /// The node offers `feature` (e.g. `xfer1`). Default false: no frame is sent to find out.
    fn supports(&self, _feature: &str) -> bool {
        false
    }
    /// Pull-if-missing, network, volume, create, start; returns podman id; rolls back itself.
    async fn create(&self, spec: &SandboxSpec) -> RtResult<String>;
    async fn start(&self, id: &str) -> RtResult<()>;
    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()>;
    /// Freeze the running sandbox (RAM stays; the host may compress it). Default: unsupported.
    async fn pause(&self, _id: &str) -> RtResult<()> {
        Err(RtError::Rejected("unsupported".into()))
    }
    async fn unpause(&self, _id: &str) -> RtResult<()> {
        Err(RtError::Rejected("unsupported".into()))
    }
    /// Live-update cgroup resource limits on a running sandbox. Default: unsupported.
    async fn update(&self, _id: &str, _patch: ResourceUpdate) -> RtResult<()> {
        Err(RtError::Rejected("unsupported".into()))
    }
    async fn restart(&self, id: &str) -> RtResult<()>;
    /// Container + network (+ /work volume when `purge_work`).
    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()>;
    /// Id of a managed container with this key (create-in-flight cleanup).
    async fn find(&self, key: &str) -> RtResult<Option<String>>;
    /// Managed only.
    async fn list(&self) -> RtResult<Vec<SandboxState>>;
    async fn inspect(&self, id: &str) -> RtResult<SandboxInfo>;
    async fn logs(&self, id: &str, tail: u32) -> RtResult<Vec<u8>>;
    async fn stats(&self, id: &str) -> RtResult<serde_json::Value>;
    async fn disk_used(&self, id: &str) -> RtResult<Option<u64>>;
    /// Host cgroup v2 directory of the sandbox, derived without a live pid. Default None: the driver
    /// cannot expose it (OOM / pids.max then go undetected).
    async fn cgroup_dir(&self, _id: &str) -> Option<std::path::PathBuf> {
        None
    }
    async fn exec(&self, id: &str, req: ExecReq) -> RtResult<ExecOut>;
    async fn archive_put(&self, id: &str, dir: &str, tar: Vec<u8>) -> RtResult<()>;
    async fn capacity(&self) -> RtResult<NodeCapacity>;
    async fn xfer_put_open(&self, _xfer: &str, _max: u64) -> RtResult<()> {
        Err(RtError::Rejected("xfer_unsupported".into()))
    }
    async fn xfer_put_chunk(&self, _xfer: &str, _seq: u32, _data: Vec<u8>) -> RtResult<()> {
        Err(RtError::Rejected("xfer_unsupported".into()))
    }
    async fn xfer_put_commit(
        &self,
        _id: &str,
        _xfer: &str,
        _path: &str,
        _archive: bool,
        _unpacked_max: u64,
    ) -> RtResult<(u64, u64)> {
        Err(RtError::Rejected("xfer_unsupported".into()))
    }
    async fn xfer_get_open(
        &self,
        _id: &str,
        _xfer: &str,
        _path: &str,
        _archive: bool,
        _max: u64,
    ) -> RtResult<u64> {
        Err(RtError::Rejected("xfer_unsupported".into()))
    }
    async fn xfer_get_read(&self, _xfer: &str, _offset: u64, _len: u32) -> RtResult<Vec<u8>> {
        Err(RtError::Rejected("xfer_unsupported".into()))
    }
    async fn xfer_close(&self, _xfer: &str) -> RtResult<()> {
        Err(RtError::Rejected("xfer_unsupported".into()))
    }
    async fn data_snapshot(
        &self,
        _id: &str,
        _vol: &str,
        _url: &str,
        _max: u64,
        _pause: bool,
    ) -> RtResult<(u64, String)> {
        Err(RtError::Rejected("data_unsupported".into()))
    }
    async fn data_restore(
        &self,
        _vol: &str,
        _url: &str,
        _unpacked_max: u64,
    ) -> RtResult<(u64, String)> {
        Err(RtError::Rejected("data_unsupported".into()))
    }
    async fn data_purge(&self, _vol: &str) -> RtResult<()> {
        Err(RtError::Rejected("data_unsupported".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rterror_notfound_display() {
        assert_eq!(RtError::NotFound.to_string(), "container not found");
    }

    #[test]
    fn resource_update_validate_cases() {
        assert!(ResourceUpdate::default().is_empty());
        let ok = ResourceUpdate {
            cpus: Some(1.0),
            cpuset_cpus: Some("0-1,3".into()),
            cpu_weight: Some(100),
            io_weight: Some(500),
            memory_bytes: Some(64 << 20),
        };
        assert!(!ok.is_empty());
        assert!(ok.validate().is_ok());
        for bad in [
            ResourceUpdate {
                cpus: Some(0.0),
                ..Default::default()
            },
            ResourceUpdate {
                cpus: Some(f64::NAN),
                ..Default::default()
            },
            ResourceUpdate {
                cpuset_cpus: Some("5-2".into()),
                ..Default::default()
            },
            ResourceUpdate {
                cpu_weight: Some(0),
                ..Default::default()
            },
            ResourceUpdate {
                cpu_weight: Some(10001),
                ..Default::default()
            },
            ResourceUpdate {
                io_weight: Some(0),
                ..Default::default()
            },
            ResourceUpdate {
                memory_bytes: Some(0),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
