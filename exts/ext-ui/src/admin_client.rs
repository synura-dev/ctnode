use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Debug, Clone)]
pub struct AdminClient {
    sock_path: PathBuf,
    timeout: Duration,
}

#[derive(Debug, Serialize)]
struct AdminRequest<'a> {
    id: &'a str,
    op: &'a str,
    params: Value,
}

#[derive(Debug, Deserialize)]
struct AdminResponse {
    #[allow(dead_code)]
    id: Option<String>,
    ok: bool,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug)]
pub enum AdminError {
    NotConnected(String),
    Timeout,
    Protocol(String),
    RpcError(String),
}

impl AdminError {
    pub fn is_disconnected(&self) -> bool {
        matches!(self, AdminError::NotConnected(_))
    }
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminError::NotConnected(msg) => write!(f, "admin socket unavailable: {msg}"),
            AdminError::Timeout => write!(f, "admin socket request timed out"),
            AdminError::Protocol(msg) => write!(f, "admin protocol error: {msg}"),
            AdminError::RpcError(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for AdminError {}

impl AdminClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            timeout: Duration::from_secs(5),
        }
    }

    pub fn sock_path(&self) -> &PathBuf {
        &self.sock_path
    }

    pub async fn call(&self, op: &str, params: Value) -> Result<Value, AdminError> {
        let connect_fut = UnixStream::connect(&self.sock_path);
        let stream = match tokio::time::timeout(self.timeout, connect_fut).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(AdminError::NotConnected(e.to_string())),
            Err(_) => return Err(AdminError::Timeout),
        };

        let (read_half, mut write_half) = stream.into_split();
        let req = AdminRequest {
            id: "1",
            op,
            params,
        };
        let mut line = serde_json::to_string(&req)
            .map_err(|e| AdminError::Protocol(format!("serialize failed: {e}")))?;
        line.push('\n');

        tokio::time::timeout(self.timeout, async {
            write_half.write_all(line.as_bytes()).await?;
            write_half.flush().await
        })
        .await
        .map_err(|_| AdminError::Timeout)?
        .map_err(|e| AdminError::Protocol(format!("write failed: {e}")))?;

        let mut reader = BufReader::new(read_half);
        let mut resp_line = String::new();
        let n = tokio::time::timeout(self.timeout, reader.read_line(&mut resp_line))
            .await
            .map_err(|_| AdminError::Timeout)?
            .map_err(|e| AdminError::Protocol(format!("read failed: {e}")))?;

        if n == 0 {
            return Err(AdminError::Protocol("empty response from admin socket".into()));
        }

        let resp: AdminResponse = serde_json::from_str(resp_line.trim())
            .map_err(|e| AdminError::Protocol(format!("invalid json response: {e}")))?;

        if resp.ok {
            Ok(resp.data.unwrap_or(Value::Null))
        } else {
            Err(AdminError::RpcError(
                resp.error.unwrap_or_else(|| "unknown admin error".into()),
            ))
        }
    }

    pub async fn node_info(&self) -> Result<Value, AdminError> {
        self.call("node_info", json!({})).await
    }

    pub async fn doctor(&self) -> Result<Value, AdminError> {
        self.call("doctor", json!({})).await
    }

    pub async fn egress_get(&self) -> Result<Value, AdminError> {
        self.call("egress_get", json!({})).await
    }

    pub async fn egress_set(&self, params: Value) -> Result<Value, AdminError> {
        self.call("egress_set", params).await
    }

    pub async fn sandbox_list(&self) -> Result<Value, AdminError> {
        self.call("sandbox_list", json!({})).await
    }

    pub async fn sandbox_delete(&self, id: &str) -> Result<Value, AdminError> {
        self.call("sandbox_delete", json!({ "id": id })).await
    }

    pub async fn sandbox_logs(&self, id: &str, tail: Option<usize>) -> Result<Value, AdminError> {
        let mut params = json!({ "id": id });
        if let Some(t) = tail {
            params["tail"] = json!(t);
        }
        self.call("sandbox_logs", params).await
    }

    pub async fn sandbox_display_endpoint(&self, id: &str) -> Result<Value, AdminError> {
        self.call("sandbox_display_endpoint", json!({ "id": id })).await
    }

    pub async fn ext_list(&self) -> Result<Value, AdminError> {
        self.call("ext_list", json!({})).await
    }

    pub async fn ext_get(&self, name: &str) -> Result<Value, AdminError> {
        self.call("ext_get", json!({ "id": name })).await
    }

    pub async fn ext_set_enabled(&self, name: &str, enabled: bool) -> Result<Value, AdminError> {
        self.call("ext_set_enabled", json!({ "id": name, "enabled": enabled }))
            .await
    }

    pub async fn ext_set_permissions(
        &self,
        name: &str,
        granted_permissions: Vec<String>,
    ) -> Result<Value, AdminError> {
        self.call(
            "ext_set_permissions",
            json!({ "id": name, "granted_permissions": granted_permissions }),
        )
        .await
    }

    pub async fn ext_set_config(&self, name: &str, config: Value) -> Result<Value, AdminError> {
        self.call("ext_set_config", json!({ "id": name, "config": config }))
            .await
    }

    pub async fn ext_restart(&self, name: &str) -> Result<Value, AdminError> {
        self.call("ext_restart", json!({ "id": name })).await
    }

    pub async fn ext_logs(&self, name: &str, tail: Option<usize>) -> Result<Value, AdminError> {
        let mut params = json!({ "id": name });
        if let Some(t) = tail {
            params["tail"] = json!(t);
        }
        self.call("ext_logs", params).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    fn temp_sock_path(tag: &str) -> PathBuf {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ctnode-ui-test-{tag}-{pid}-{nanos}.sock"))
    }

    #[tokio::test]
    async fn call_succeeds_and_returns_data() {
        let sock = temp_sock_path("ok");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["op"], "node_info");
            let resp = json!({"id": req["id"], "ok": true, "data": {"version": "0.1.0"}});
            write_half
                .write_all(format!("{resp}\n").as_bytes())
                .await
                .unwrap();
        });

        let client = AdminClient::new(sock.clone());
        let data = client.node_info().await.unwrap();
        assert_eq!(data["version"], "0.1.0");

        server.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[tokio::test]
    async fn call_returns_rpc_error_when_not_ok() {
        let sock = temp_sock_path("err");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let resp = json!({"id": "1", "ok": false, "error": "sandbox not found"});
            write_half
                .write_all(format!("{resp}\n").as_bytes())
                .await
                .unwrap();
        });

        let client = AdminClient::new(sock.clone());
        let err = client.sandbox_delete("sb-999").await.unwrap_err();
        assert!(!err.is_disconnected());
        assert_eq!(err.to_string(), "sandbox not found");

        server.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[tokio::test]
    async fn call_reports_disconnected_when_socket_missing() {
        let sock = temp_sock_path("missing");
        let client = AdminClient::new(sock);
        let err = client.doctor().await.unwrap_err();
        assert!(err.is_disconnected());
    }
}
