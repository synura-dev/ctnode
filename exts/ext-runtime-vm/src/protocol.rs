use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Maximum NDJSON frame size (16 MiB), matching ctnode SocketDriver.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const PROTOCOL_VERSION: &str = "1";

#[derive(Debug, PartialEq, Eq)]
pub enum ReadLineStatus {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Read a single `\n`-delimited line without allocating more than `max_bytes + 1` bytes.
/// If a line exceeds `max_bytes`, drains until `\n` (or EOF) and returns `ReadLineStatus::TooLong`.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<ReadLineStatus> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader.take(limit).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(ReadLineStatus::Eof);
    }
    if buf.len() > max_bytes || (!buf.ends_with(b"\n") && n as u64 == limit) {
        // Drain remainder of oversized line so framing stays aligned
        let mut discard = Vec::new();
        while !buf.ends_with(b"\n") {
            discard.clear();
            let d = reader.take(64 * 1024).read_until(b'\n', &mut discard).await?;
            if d == 0 || discard.ends_with(b"\n") {
                break;
            }
        }
        return Ok(ReadLineStatus::TooLong);
    }
    Ok(ReadLineStatus::Line(buf))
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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<RpcErrorData>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcErrorData {
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound(String),
    Unavailable(String),
    Rejected(String),
    Other(String),
}

impl DriverError {
    pub fn kind(&self) -> &'static str {
        match self {
            DriverError::NotFound(_) => "not_found",
            DriverError::Unavailable(_) => "unavailable",
            DriverError::Rejected(_) => "rejected",
            DriverError::Other(_) => "other",
        }
    }

    pub fn code(&self) -> i64 {
        match self {
            DriverError::NotFound(_) => -32004,
            DriverError::Unavailable(_) => -32003,
            DriverError::Rejected(_) => -32001,
            DriverError::Other(_) => -32000,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            DriverError::NotFound(m)
            | DriverError::Unavailable(m)
            | DriverError::Rejected(m)
            | DriverError::Other(m) => m,
        }
    }
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for DriverError {}

impl RpcResponse {
    pub fn ok(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: serde_json::Value, err: &DriverError) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcError {
                code: err.code(),
                message: err.message().to_string(),
                data: Some(RpcErrorData {
                    kind: err.kind().to_string(),
                }),
            }),
        }
    }

    pub fn invalid_request(id: serde_json::Value, msg: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcError {
                code: -32600,
                message: msg.into(),
                data: Some(RpcErrorData {
                    kind: "rejected".into(),
                }),
            }),
        }
    }

    pub fn method_not_found(id: serde_json::Value, method: &str) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcError {
                code: -32601,
                message: format!("method not found: {method}"),
                data: Some(RpcErrorData {
                    kind: "rejected".into(),
                }),
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HelloOut {
    pub protocol_version: String,
    pub name: String,
    pub runtime_kind: String,
    pub features: Vec<String>,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HealthOut {
    pub ok: bool,
    pub kvm_rw: bool,
    pub qemu_ok: bool,
    pub ovmf_ok: bool,
    pub swtpm_ok: bool,
    pub active_sandboxes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeCanaryReq {
    pub mem_bytes: u64,
    pub cpus: f64,
    pub script: String,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeCanaryOut {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecReq {
    pub argv: Vec<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default = "default_exec_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_exec_cap")]
    pub cap: usize,
}

fn default_exec_timeout() -> u64 {
    30
}

fn default_exec_cap() -> usize {
    1024 * 1024
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecOut {
    #[serde(with = "b64_bytes")]
    pub stdout: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub stderr: Vec<u8>,
    pub exit_code: Option<i64>,
    pub truncated: bool,
    pub timed_out: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SandboxState {
    pub key: String,
    pub id: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub key: String,
    pub image: String,
    pub state: String,
    pub started_at: Option<String>,
    pub limits: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeCapacity {
    pub cpus: f64,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_used_pct: Option<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DisplayEndpointOut {
    pub transport: String,
    pub path: String,
}

/// Minimal subset of ctnode SandboxSpec needed by the VM driver.
/// Unknown fields are ignored so forward-compatible specs deserialize cleanly.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SandboxSpec {
    pub key: String,
    pub image: String,
    #[serde(default)]
    pub cpus: Option<f64>,
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    #[serde(default)]
    pub disk_bytes: Option<u64>,
    #[serde(default)]
    pub pids: Option<u32>,
    #[serde(default)]
    pub egress_proxy_sock: Option<String>,
    #[serde(default, alias = "egress_allow")]
    pub egress_allowlist: Vec<String>,
    #[serde(default)]
    pub kernel: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub gui_gl: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn read_bounded_line_rejects_oversized_and_resyncs() {
        let data = b"12345678901234567890\nok\n";
        let mut reader = BufReader::new(&data[..]);
        let r1 = read_bounded_line(&mut reader, 10).await.unwrap();
        assert_eq!(r1, ReadLineStatus::TooLong);
        let r2 = read_bounded_line(&mut reader, 10).await.unwrap();
        assert_eq!(r2, ReadLineStatus::Line(b"ok\n".to_vec()));
        let r3 = read_bounded_line(&mut reader, 10).await.unwrap();
        assert_eq!(r3, ReadLineStatus::Eof);
    }
}
