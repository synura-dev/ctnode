use crate::runtime::b64_bytes;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppRequest {
    pub id: String,
    pub route: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default, with = "b64_bytes")]
    pub body: Vec<u8>,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default, with = "b64_bytes")]
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppLimits {
    pub mem_mb: u64,
    pub cpu_secs: u64,
    pub max_body_bytes: usize,
    pub timeout_ms: u64,
}

impl Default for AppLimits {
    fn default() -> Self {
        Self {
            mem_mb: 128,
            cpu_secs: 30,
            max_body_bytes: 1_048_576,
            timeout_ms: 5_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppError {
    SignatureInvalid(String),
    ResourceLimit(String),
    Timeout,
    Unavailable(String),
    Protocol(String),
    Io(String),
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppError::SignatureInvalid(m) => write!(f, "signature invalid: {m}"),
            AppError::ResourceLimit(m) => write!(f, "resource limit: {m}"),
            AppError::Timeout => f.write_str("app invocation timed out"),
            AppError::Unavailable(m) => write!(f, "app unavailable: {m}"),
            AppError::Protocol(m) => write!(f, "protocol error: {m}"),
            AppError::Io(m) => write!(f, "io error: {m}"),
        }
    }
}

impl std::error::Error for AppError {}

/// Runner for stateless/Wasm/UI extensions, decoupled from OS/shell `Runtime` / `SandboxDriver`.
#[async_trait::async_trait]
pub trait AppRunner: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn invoke(&self, req: AppRequest) -> Result<AppResponse, AppError>;
    async fn health(&self) -> Result<(), AppError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_limits_default_is_safe() {
        let l = AppLimits::default();
        assert_eq!(l.mem_mb, 128);
        assert_eq!(l.cpu_secs, 30);
        assert_eq!(l.max_body_bytes, 1_048_576);
        assert_eq!(l.timeout_ms, 5_000);
    }

    #[test]
    fn app_request_response_roundtrip_json() {
        let req = AppRequest {
            id: "req-1".into(),
            route: "/hello".into(),
            headers: vec![("x-test".into(), "1".into())],
            body: b"ping".to_vec(),
            timeout_ms: 1000,
        };
        let raw = serde_json::to_string(&req).unwrap();
        let dec: AppRequest = serde_json::from_str(&raw).unwrap();
        assert_eq!(dec, req);

        let resp = AppResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: b"pong".to_vec(),
        };
        let raw = serde_json::to_string(&resp).unwrap();
        let dec: AppResponse = serde_json::from_str(&raw).unwrap();
        assert_eq!(dec, resp);
    }

    #[test]
    fn app_error_display() {
        assert_eq!(AppError::Timeout.to_string(), "app invocation timed out");
        assert!(AppError::SignatureInvalid("bad".into())
            .to_string()
            .contains("bad"));
    }
}
