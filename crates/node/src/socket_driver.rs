//! External runtime driver speaking JSON-RPC 2.0 NDJSON over a `0600` Unix domain socket.
use crate::driver::{DriverKind, RuntimeKind, SandboxDriver};
use base64::{engine::general_purpose::STANDARD, Engine};
use ctcommon::limits::SandboxSpec;
use ctcommon::runtime::{
    ExecOut, ExecReq, NodeCapacity, ResourceUpdate, RtError, RtResult, Runtime, SandboxInfo,
    SandboxState,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Maximum NDJSON frame size (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Supported JSON-RPC driver protocol version.
pub const PROTOCOL_VERSION: &str = "1";
/// Default per-RPC timeout when a method does not specify its own deadline.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverHello {
    pub protocol_version: String,
    pub name: String,
    pub runtime_kind: String,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayEndpoint {
    pub transport: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCanaryOut {
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub exit_code: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RpcResponse {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[allow(dead_code)]
    id: Option<Value>,
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    #[allow(dead_code)]
    code: i64,
    message: String,
    #[serde(default)]
    data: Option<RpcErrorData>,
}

#[derive(Debug, Deserialize)]
struct RpcErrorData {
    #[serde(default)]
    kind: Option<String>,
}

impl RpcError {
    fn into_rt_error(self) -> RtError {
        let kind = self.data.and_then(|d| d.kind);
        match kind.as_deref() {
            Some("not_found") => RtError::NotFound,
            Some("unavailable") => RtError::Unavailable(self.message),
            Some("rejected") => RtError::Rejected(self.message),
            _ => RtError::Other(self.message),
        }
    }
}

fn kill_child_group(c: &mut Child) {
    let pgid = c.id() as libc::pid_t;
    if pgid > 0 {
        // SAFETY: child was spawned in its own process group (`process_group(0)`)
        // and has not been reaped yet.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = c.kill();
    let _ = c.wait();
}

fn verify_driver_peer_uid(stream: &UnixStream) -> RtResult<()> {
    let cred = stream
        .peer_cred()
        .map_err(|e| RtError::Unavailable(format!("driver peer_cred failed: {e}")))?;
    let expected_uid = unsafe { libc::geteuid() };
    if cred.uid() != expected_uid {
        return Err(RtError::Rejected(format!(
            "driver socket peer uid mismatch: got {}, expected {expected_uid}",
            cred.uid()
        )));
    }
    Ok(())
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(ref mut c) = self.0 {
            kill_child_group(c);
        }
    }
}

pub struct SocketDriver {
    static_name: &'static str,
    runtime_kind: RuntimeKind,
    features: Vec<String>,
    sock_path: PathBuf,
    default_timeout: Duration,
    next_id: AtomicU64,
    child: Mutex<Option<Child>>,
}

impl SocketDriver {
    /// Connect to an already-running driver socket and validate `driver.hello`.
    pub async fn connect(
        sock_path: PathBuf,
        expected_name: Option<&str>,
        default_timeout: Duration,
    ) -> RtResult<Self> {
        Self::connect_with_child(sock_path, expected_name, default_timeout, ChildGuard(None)).await
    }

    /// Spawn a verified driver binary with a clean environment and fixed flags:
    /// `<bin> --socket <sock_path> --state-dir <state_dir>`.
    /// Never passes unvetted `decl.args`. Child is terminated on `Drop`.
    pub async fn spawn(
        bin: &Path,
        sock_path: PathBuf,
        state_dir: &Path,
        expected_name: Option<&str>,
        startup_timeout: Duration,
    ) -> RtResult<Self> {
        if let Some(parent) = sock_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| RtError::Unavailable(format!("create socket dir: {e}")))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| RtError::Unavailable(format!("chmod socket dir 0700: {e}")))?;
        }
        std::fs::create_dir_all(state_dir)
            .map_err(|e| RtError::Unavailable(format!("create driver state dir: {e}")))?;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| RtError::Unavailable(format!("chmod driver state dir 0700: {e}")))?;
        match std::fs::symlink_metadata(&sock_path) {
            Ok(md) => {
                if !md.file_type().is_socket() {
                    return Err(RtError::Rejected(format!(
                        "refusing to unlink non-socket path {}",
                        sock_path.display()
                    )));
                }
                std::fs::remove_file(&sock_path)
                    .map_err(|e| RtError::Unavailable(format!("remove stale driver socket: {e}")))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(RtError::Unavailable(format!("stat stale driver socket: {e}")));
            }
        }

        let mut cmd = Command::new(bin);
        cmd.process_group(0);
        cmd.env_clear();
        for key in ["PATH", "HOME", "XDG_RUNTIME_DIR"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        for (k, v) in std::env::vars_os() {
            if k.to_str().is_some_and(|s| s.starts_with("CTNODE_VM_")) {
                cmd.env(k, v);
            }
        }
        cmd.arg("--socket")
            .arg(&sock_path)
            .arg("--state-dir")
            .arg(state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = ChildGuard(Some(cmd.spawn().map_err(|e| {
            RtError::Unavailable(format!("spawn driver {}: {e}", bin.display()))
        })?));

        let deadline = tokio::time::Instant::now() + startup_timeout;
        loop {
            if let Ok(stream) = UnixStream::connect(&sock_path).await {
                verify_driver_peer_uid(&stream)?;
                let md = std::fs::metadata(&sock_path)
                    .map_err(|e| RtError::Unavailable(format!("stat driver socket: {e}")))?;
                if md.permissions().mode() & 0o077 != 0 {
                    return Err(RtError::Rejected(format!(
                        "driver socket {} permissions too open (mode {:o})",
                        sock_path.display(),
                        md.permissions().mode() & 0o777
                    )));
                }
                break;
            }
            if let Some(ref mut c) = child.0 {
                if let Ok(Some(status)) = c.try_wait() {
                    child.0 = None;
                    return Err(RtError::Unavailable(format!(
                        "driver exited before socket ready: {status}"
                    )));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(RtError::Unavailable("driver startup timeout".into()));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        Self::connect_with_child(sock_path, expected_name, DEFAULT_RPC_TIMEOUT, child).await
    }

    async fn connect_with_child(
        sock_path: PathBuf,
        expected_name: Option<&str>,
        default_timeout: Duration,
        mut child: ChildGuard,
    ) -> RtResult<Self> {
        let hello: DriverHello =
            rpc_call(&sock_path, 1, "driver.hello", json!({}), default_timeout).await?;

        if hello.protocol_version != PROTOCOL_VERSION {
            return Err(RtError::Rejected(format!(
                "unsupported driver protocol_version: {}",
                hello.protocol_version
            )));
        }
        if let Some(exp) = expected_name {
            if hello.name != exp {
                return Err(RtError::Rejected(format!(
                    "driver name mismatch: expected {exp}, got {}",
                    hello.name
                )));
            }
        }
        let runtime_kind: RuntimeKind = hello.runtime_kind.parse().map_err(RtError::Rejected)?;

        let static_name: &'static str = Box::leak(hello.name.into_boxed_str());
        Ok(Self {
            static_name,
            runtime_kind,
            features: hello.features,
            sock_path,
            default_timeout,
            next_id: AtomicU64::new(2),
            child: Mutex::new(child.0.take()),
        })
    }

    pub fn features(&self) -> &[String] {
        &self.features
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> RtResult<T> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        rpc_call(&self.sock_path, id, method, params, timeout).await
    }

    pub async fn display_endpoint(&self, id: &str) -> RtResult<DisplayEndpoint> {
        self.call(
            "runtime.display_endpoint",
            json!({ "id": id }),
            self.default_timeout,
        )
        .await
    }

    pub async fn probe_canary(
        &self,
        mem_bytes: u64,
        cpus: f64,
        script: &str,
        timeout_secs: u64,
    ) -> RtResult<ProbeCanaryOut> {
        let deadline = Duration::from_secs(timeout_secs.saturating_add(5));
        self.call(
            "driver.probe_canary",
            json!({
                "mem_bytes": mem_bytes,
                "cpus": cpus,
                "script": script,
                "timeout_secs": timeout_secs,
            }),
            deadline,
        )
        .await
    }

    pub async fn shutdown(&self, grace_secs: u64) -> RtResult<()> {
        let _: Value = self
            .call(
                "driver.shutdown",
                json!({ "grace_secs": grace_secs }),
                Duration::from_secs(grace_secs.saturating_add(2)),
            )
            .await?;
        Ok(())
    }
}

impl Drop for SocketDriver {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(ref mut c) = *guard {
                kill_child_group(c);
            }
        }
    }
}

async fn rpc_call<T: DeserializeOwned>(
    sock_path: &Path,
    id: u64,
    method: &str,
    params: Value,
    timeout: Duration,
) -> RtResult<T> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let mut line = serde_json::to_vec(&req)
        .map_err(|e| RtError::Other(format!("encode rpc request: {e}")))?;
    line.push(b'\n');
    if line.len() > MAX_FRAME_BYTES {
        return Err(RtError::Rejected(format!(
            "rpc request exceeds max frame size ({MAX_FRAME_BYTES} bytes)"
        )));
    }

    let io_fut = async {
        let mut stream = UnixStream::connect(sock_path)
            .await
            .map_err(|e| RtError::Unavailable(format!("connect driver socket: {e}")))?;
        verify_driver_peer_uid(&stream)?;
        stream
            .write_all(&line)
            .await
            .map_err(|e| RtError::Unavailable(format!("write driver socket: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| RtError::Unavailable(format!("flush driver socket: {e}")))?;

        let mut reader = BufReader::new(stream).take((MAX_FRAME_BYTES + 1) as u64);
        let mut resp_buf = Vec::new();
        let n = reader
            .read_until(b'\n', &mut resp_buf)
            .await
            .map_err(|e| RtError::Unavailable(format!("read driver socket: {e}")))?;
        if n == 0 {
            return Err(RtError::Unavailable("driver closed connection".into()));
        }
        if resp_buf.len() > MAX_FRAME_BYTES {
            return Err(RtError::Unavailable(format!(
                "driver frame exceeds {MAX_FRAME_BYTES} bytes"
            )));
        }
        let resp: RpcResponse = serde_json::from_slice(&resp_buf)
            .map_err(|e| RtError::Unavailable(format!("invalid driver json-rpc: {e}")))?;
        if let Some(err) = resp.error {
            return Err(err.into_rt_error());
        }
        let result = resp.result.unwrap_or(Value::Null);
        serde_json::from_value(result)
            .map_err(|e| RtError::Other(format!("decode rpc result for {method}: {e}")))
    };

    tokio::time::timeout(timeout, io_fut)
        .await
        .map_err(|_| RtError::Unavailable("driver timeout".into()))?
}

#[derive(Deserialize)]
struct IdOut {
    id: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum LogsOut {
    Raw(String),
    Obj { logs_b64: String },
    Data { data: String },
}

#[async_trait::async_trait]
impl Runtime for SocketDriver {
    fn isolated_ready(&self) -> bool {
        true
    }

    fn supports(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    async fn create(&self, spec: &SandboxSpec) -> RtResult<String> {
        let out: IdOut = self
            .call("runtime.create", json!({ "spec": spec }), self.default_timeout)
            .await?;
        Ok(out.id)
    }

    async fn start(&self, id: &str) -> RtResult<()> {
        let _: Value = self
            .call("runtime.start", json!({ "id": id }), self.default_timeout)
            .await?;
        Ok(())
    }

    async fn stop(&self, id: &str, timeout_secs: u64) -> RtResult<()> {
        let deadline = Duration::from_secs(timeout_secs.saturating_add(10));
        let _: Value = self
            .call(
                "runtime.stop",
                json!({ "id": id, "timeout_secs": timeout_secs }),
                deadline,
            )
            .await?;
        Ok(())
    }

    async fn pause(&self, id: &str) -> RtResult<()> {
        if !self.supports("pause") {
            return Err(RtError::Rejected("unsupported".into()));
        }
        let _: Value = self
            .call("runtime.pause", json!({ "id": id }), self.default_timeout)
            .await?;
        Ok(())
    }

    async fn unpause(&self, id: &str) -> RtResult<()> {
        if !self.supports("pause") {
            return Err(RtError::Rejected("unsupported".into()));
        }
        let _: Value = self
            .call("runtime.unpause", json!({ "id": id }), self.default_timeout)
            .await?;
        Ok(())
    }

    async fn update(&self, id: &str, patch: ResourceUpdate) -> RtResult<()> {
        if !self.supports("update") {
            return Err(RtError::Rejected("unsupported".into()));
        }
        let _: Value = self
            .call(
                "runtime.update",
                json!({ "id": id, "patch": patch }),
                self.default_timeout,
            )
            .await?;
        Ok(())
    }

    async fn restart(&self, id: &str) -> RtResult<()> {
        let _: Value = self
            .call("runtime.restart", json!({ "id": id }), self.default_timeout)
            .await?;
        Ok(())
    }

    async fn remove(&self, id: &str, purge_work: bool) -> RtResult<()> {
        let _: Value = self
            .call(
                "runtime.remove",
                json!({ "id": id, "purge_work": purge_work }),
                self.default_timeout,
            )
            .await?;
        Ok(())
    }

    async fn find(&self, key: &str) -> RtResult<Option<String>> {
        self.call("runtime.find", json!({ "key": key }), self.default_timeout)
            .await
    }

    async fn list(&self) -> RtResult<Vec<SandboxState>> {
        self.call("runtime.list", json!({}), self.default_timeout)
            .await
    }

    async fn inspect(&self, id: &str) -> RtResult<SandboxInfo> {
        self.call("runtime.inspect", json!({ "id": id }), self.default_timeout)
            .await
    }

    async fn logs(&self, id: &str, tail: u32) -> RtResult<Vec<u8>> {
        let out: LogsOut = self
            .call(
                "runtime.logs",
                json!({ "id": id, "tail": tail }),
                self.default_timeout,
            )
            .await?;
        let b64 = match out {
            LogsOut::Raw(s) | LogsOut::Obj { logs_b64: s } | LogsOut::Data { data: s } => s,
        };
        STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| RtError::Other(format!("decode logs base64: {e}")))
    }

    async fn stats(&self, id: &str) -> RtResult<Value> {
        self.call("runtime.stats", json!({ "id": id }), self.default_timeout)
            .await
    }

    async fn disk_used(&self, id: &str) -> RtResult<Option<u64>> {
        self.call(
            "runtime.disk_used",
            json!({ "id": id }),
            self.default_timeout,
        )
        .await
    }

    async fn exec(&self, id: &str, req: ExecReq) -> RtResult<ExecOut> {
        let deadline = Duration::from_secs(req.timeout_secs.saturating_add(10));
        self.call("runtime.exec", json!({ "id": id, "req": req }), deadline)
            .await
    }

    async fn archive_put(&self, id: &str, dir: &str, tar: Vec<u8>) -> RtResult<()> {
        let tar_b64 = STANDARD.encode(&tar);
        let _: Value = self
            .call(
                "runtime.archive_put",
                json!({ "id": id, "dir": dir, "tar_b64": tar_b64 }),
                self.default_timeout,
            )
            .await?;
        Ok(())
    }

    async fn capacity(&self) -> RtResult<NodeCapacity> {
        self.call("runtime.capacity", json!({}), self.default_timeout)
            .await
    }
}

#[async_trait::async_trait]
impl SandboxDriver for SocketDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::External
    }

    fn runtime_kind(&self) -> RuntimeKind {
        self.runtime_kind
    }

    fn name(&self) -> &'static str {
        self.static_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    async fn spawn_mock_server<F, Fut>(sock_path: PathBuf, handler: F) -> tokio::task::JoinHandle<()>
    where
        F: Fn(String, Value) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Value> + Send,
    {
        let listener = UnixListener::bind(&sock_path).unwrap();
        let handler = std::sync::Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = handler.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    let method = req["method"].as_str().unwrap_or("").to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);
                    let mut resp = h(method, params).await;
                    if let Some(obj) = resp.as_object_mut() {
                        obj.entry("jsonrpc").or_insert(json!("2.0"));
                        obj.entry("id").or_insert(id);
                    }
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let _ = w.write_all(&out).await;
                });
            }
        })
    }

    fn sample_spec() -> SandboxSpec {
        serde_json::from_value(json!({
            "key": "u1-vm",
            "image": "vm-micro://alpine",
            "cpus": 1.0,
            "cpu_weight": 100,
            "memory_bytes": 536870912u64,
            "swap_bytes": 0u64,
            "pids": 256,
            "nofile": 1024,
            "disk_bytes": 1073741824u64,
            "egress": "proxy_allowlist",
            "labels": {}
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn hello_create_exec_stop_remove_and_display() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("driver.sock");
        let srv = spawn_mock_server(sock.clone(), |method, _params| async move {
            match method.as_str() {
                "driver.hello" => json!({
                    "result": {
                        "protocol_version": "1",
                        "name": "vm",
                        "runtime_kind": "vm",
                        "features": ["pause", "update", "gui_vsock"],
                        "pid": 1234
                    }
                }),
                "runtime.create" => json!({ "result": { "id": "sb-1" } }),
                "runtime.exec" => json!({
                    "result": {
                        "stdout": STANDARD.encode(b"hi\n"),
                        "stderr": "",
                        "exit_code": 0,
                        "truncated": false,
                        "timed_out": false
                    }
                }),
                "runtime.stop" | "runtime.remove" | "driver.shutdown" => json!({ "result": {} }),
                "runtime.display_endpoint" => json!({
                    "result": { "transport": "unix", "path": "/tmp/display.sock" }
                }),
                _ => json!({ "error": { "code": -32601, "message": "not found", "data": { "kind": "not_found" } } }),
            }
        })
        .await;

        let drv = SocketDriver::connect(sock, Some("vm"), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(drv.kind(), DriverKind::External);
        assert_eq!(drv.runtime_kind(), RuntimeKind::Vm);
        assert_eq!(drv.name(), "vm");
        assert!(drv.supports("pause"));
        assert!(drv.supports("gui_vsock"));
        assert!(!drv.supports("xfer1"));

        let id = drv.create(&sample_spec()).await.unwrap();
        assert_eq!(id, "sb-1");
        let out = drv
            .exec(
                &id,
                ExecReq {
                    argv: vec!["echo".into(), "hi".into()],
                    workdir: None,
                    env: vec![],
                    timeout_secs: 5,
                    cap: 4096,
                },
            )
            .await
            .unwrap();
        assert_eq!(out.stdout, b"hi\n");
        assert_eq!(out.exit_code, Some(0));

        let disp = drv.display_endpoint(&id).await.unwrap();
        assert_eq!(disp.transport, "unix");
        assert_eq!(disp.path, "/tmp/display.sock");

        drv.stop(&id, 5).await.unwrap();
        drv.remove(&id, true).await.unwrap();
        drv.shutdown(2).await.unwrap();
        srv.abort();
    }

    #[tokio::test]
    async fn error_mapping_and_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("driver.sock");
        let srv = spawn_mock_server(sock.clone(), |method, _params| async move {
            match method.as_str() {
                "driver.hello" => json!({
                    "result": {
                        "protocol_version": "1",
                        "name": "vm",
                        "runtime_kind": "vm",
                        "features": []
                    }
                }),
                "runtime.start" => json!({
                    "error": { "code": -32001, "message": "gone", "data": { "kind": "not_found" } }
                }),
                "runtime.restart" => json!({
                    "error": { "code": -32002, "message": "busy", "data": { "kind": "unavailable" } }
                }),
                "runtime.remove" => json!({
                    "error": { "code": -32003, "message": "denied", "data": { "kind": "rejected" } }
                }),
                "runtime.list" => {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    json!({ "result": [] })
                }
                _ => json!({ "result": {} }),
            }
        })
        .await;

        let drv = SocketDriver::connect(sock, Some("vm"), Duration::from_millis(120))
            .await
            .unwrap();
        assert_eq!(drv.start("x").await.unwrap_err(), RtError::NotFound);
        assert_eq!(
            drv.restart("x").await.unwrap_err(),
            RtError::Unavailable("busy".into())
        );
        assert_eq!(
            drv.remove("x", false).await.unwrap_err(),
            RtError::Rejected("denied".into())
        );
        assert_eq!(
            drv.list().await.unwrap_err(),
            RtError::Unavailable("driver timeout".into())
        );
        srv.abort();
    }

    #[tokio::test]
    async fn rejects_oversized_frame_over_16mib() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("big.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            // 1st conn: hello
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let _ = w
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocol_version\":\"1\",\"name\":\"vm\",\"runtime_kind\":\"vm\",\"features\":[]}}\n",
                )
                .await;

            // 2nd conn: oversized frame (> 16 MiB)
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            line.clear();
            let _ = reader.read_line(&mut line).await;
            let chunk = vec![b'a'; 1024 * 1024];
            for _ in 0..17 {
                if w.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = w.write_all(b"\n").await;
        });

        let drv = SocketDriver::connect(sock, Some("vm"), Duration::from_secs(5))
            .await
            .unwrap();
        let err = drv.list().await.unwrap_err();
        assert!(
            matches!(err, RtError::Unavailable(ref m) if m.contains("exceeds")),
            "{err:?}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn spawn_refuses_to_unlink_non_socket_file() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("driver.sock");
        std::fs::write(&sock, b"keep").unwrap();
        let err = SocketDriver::spawn(
            Path::new("/bin/true"),
            sock.clone(),
            &dir.path().join("state"),
            Some("vm"),
            Duration::from_secs(1),
        )
        .await
        .err()
        .unwrap();
        assert!(
            matches!(err, RtError::Rejected(ref m) if m.contains("non-socket")),
            "{err:?}"
        );
        assert_eq!(std::fs::read(&sock).unwrap(), b"keep");
    }
}
