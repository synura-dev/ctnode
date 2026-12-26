use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

const MAX_ADMIN_RESP_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxEntry {
    pub id: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub timed_out: bool,
}

pub trait AdminApi: Send + Sync {
    fn sandbox_list(&self) -> Result<Vec<SandboxEntry>, String>;
    fn sandbox_inspect(&self, name: &str) -> Result<Option<SandboxEntry>, String> {
        let list = self.sandbox_list()?;
        Ok(list.into_iter().find(|s| s.key == name || s.id == name))
    }
    fn sandbox_create(&self, spec: Value) -> Result<String, String>;
    fn sandbox_start(&self, id: &str) -> Result<(), String>;
    fn sandbox_stop(&self, id: &str, timeout_secs: u64) -> Result<(), String>;
    fn sandbox_exec(
        &self,
        id: &str,
        argv: &[String],
        timeout_secs: u64,
    ) -> Result<ExecResult, String>;
}

enum Transport {
    /// Pre-connected fd inherited via `CTNODE_ADMIN_FD` (ext v1 admin channel).
    Inherited(Mutex<UnixStream>),
    /// Fallback UDS path (`CTNODE_ADMIN_SOCK`) for standalone runs.
    Socket(PathBuf),
}

pub struct FdAdminClient {
    transport: Transport,
    timeout: Duration,
    next_id: AtomicU64,
}

#[derive(Deserialize)]
struct AdminResp {
    ok: bool,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    error: Option<String>,
}

impl FdAdminClient {
    pub fn from_env() -> Result<Self, String> {
        if let Ok(fd_str) = std::env::var("CTNODE_ADMIN_FD") {
            let fd: RawFd = fd_str
                .parse()
                .map_err(|_| format!("invalid CTNODE_ADMIN_FD: {fd_str:?}"))?;
            if fd < 0 {
                return Err(format!("invalid negative CTNODE_ADMIN_FD: {fd}"));
            }
            // SAFETY: CTNODE_ADMIN_FD is passed by ctnode ext_host as an open UnixStream fd.
            let stream = unsafe { UnixStream::from_raw_fd(fd) };
            let timeout = Duration::from_secs(15);
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            return Ok(Self {
                transport: Transport::Inherited(Mutex::new(stream)),
                timeout,
                next_id: AtomicU64::new(1),
            });
        }
        let sock = std::env::var("CTNODE_ADMIN_SOCK")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                PathBuf::from(home).join(".local/state/ctnode/admin/ctnode-admin.sock")
            });
        Ok(Self {
            transport: Transport::Socket(sock),
            timeout: Duration::from_secs(15),
            next_id: AtomicU64::new(1),
        })
    }

    fn call(&self, op: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let mut line = serde_json::to_string(&json!({
            "id": id,
            "op": op,
            "params": params,
        }))
        .map_err(|e| format!("serialize admin req: {e}"))?;
        line.push('\n');

        match &self.transport {
            Transport::Inherited(mtx) => {
                let mut stream = mtx.lock().map_err(|_| "admin stream lock poisoned".to_string())?;
                send_and_recv(&mut stream, &line)
            }
            Transport::Socket(path) => {
                let mut stream = UnixStream::connect(path)
                    .map_err(|e| format!("connect {}: {e}", path.display()))?;
                let _ = stream.set_read_timeout(Some(self.timeout));
                let _ = stream.set_write_timeout(Some(self.timeout));
                send_and_recv(&mut stream, &line)
            }
        }
    }
}

fn send_and_recv(stream: &mut UnixStream, req_line: &str) -> Result<Value, String> {
    stream
        .write_all(req_line.as_bytes())
        .map_err(|e| format!("admin write: {e}"))?;
    stream.flush().map_err(|e| format!("admin flush: {e}"))?;

    let reader = BufReader::new(stream);
    let mut buf = Vec::new();
    let n = reader
        .take((MAX_ADMIN_RESP_BYTES as u64) + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("admin read: {e}"))?;
    if n == 0 {
        return Err("admin channel closed".into());
    }
    if buf.len() > MAX_ADMIN_RESP_BYTES {
        return Err(format!(
            "admin response exceeds {} bytes limit",
            MAX_ADMIN_RESP_BYTES
        ));
    }
    let resp_line =
        std::str::from_utf8(&buf).map_err(|e| format!("admin non-utf8 response: {e}"))?;
    let resp: AdminResp =
        serde_json::from_str(resp_line.trim()).map_err(|e| format!("admin bad json: {e}"))?;
    if resp.ok {
        Ok(resp.data.unwrap_or(Value::Null))
    } else {
        Err(resp.error.unwrap_or_else(|| "unknown admin error".into()))
    }
}

impl AdminApi for FdAdminClient {
    fn sandbox_list(&self) -> Result<Vec<SandboxEntry>, String> {
        let v = self.call("sandbox_list", json!({}))?;
        let arr = v
            .as_array()
            .ok_or_else(|| "sandbox_list returned non-array".to_string())?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let key = item
                .get("key")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(&id)
                .to_string();
            let state = item
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !id.is_empty() {
                out.push(SandboxEntry { id, key, state });
            }
        }
        Ok(out)
    }

    fn sandbox_create(&self, spec: Value) -> Result<String, String> {
        let v = self.call("sandbox_create", json!({ "spec": spec }))?;
        v.get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "sandbox_create missing id".to_string())
    }

    fn sandbox_start(&self, id: &str) -> Result<(), String> {
        let _ = self.call("sandbox_start", json!({ "id": id }))?;
        Ok(())
    }

    fn sandbox_stop(&self, id: &str, timeout_secs: u64) -> Result<(), String> {
        let _ = self.call(
            "sandbox_stop",
            json!({ "id": id, "timeout_secs": timeout_secs }),
        )?;
        Ok(())
    }

    fn sandbox_exec(
        &self,
        id: &str,
        argv: &[String],
        timeout_secs: u64,
    ) -> Result<ExecResult, String> {
        let v = self.call(
            "sandbox_exec",
            json!({
                "id": id,
                "argv": argv,
                "timeout_secs": timeout_secs,
            }),
        )?;
        let exit_code = v
            .get("exit_code")
            .and_then(Value::as_i64)
            .unwrap_or(-1) as i32;
        let timed_out = v
            .get("timed_out")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(ExecResult {
            exit_code,
            timed_out,
        })
    }
}
