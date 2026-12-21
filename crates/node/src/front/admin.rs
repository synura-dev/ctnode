//! Admin UDS frontend (`<state_dir>/admin/ctnode-admin.sock`, mode 0600, NDJSON RPC).
//!
//! Protocol:
//! - Request:  `{"id":"1","op":"<op>","params":{...}}`
//! - Response: `{"id":"1","ok":true,"data":...}` or `{"id":"1","ok":false,"error":"..."}`

use super::{Frontend, Owner};
use crate::core::NodeCore;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const MAX_CONNS: usize = 16;
const MAX_LINE_BYTES: usize = 256 * 1024;
const IDLE: std::time::Duration = std::time::Duration::from_secs(60);

pub struct Admin {
    sock: PathBuf,
}

impl Admin {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            sock: state_dir.join("admin").join("ctnode-admin.sock"),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AdminReq {
    #[serde(default)]
    id: String,
    op: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct AdminResp {
    id: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl AdminResp {
    fn ok(id: String, data: Value) -> Self {
        Self {
            id,
            ok: true,
            data: Some(data),
            error: None,
        }
    }
    fn err(id: String, msg: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[async_trait::async_trait]
impl Frontend for Admin {
    fn name(&self) -> &'static str {
        "admin"
    }
    fn owner(&self) -> Owner {
        Owner::Local
    }
    async fn run(self: Box<Self>, core: Arc<NodeCore>, stop: CancellationToken) -> Result<()> {
        let daemon = unsafe { libc::geteuid() };
        serve(&self.sock, daemon, core, stop, IDLE).await
    }
}

fn prepare(sock: &Path) -> Result<()> {
    if let Some(dir) = sock.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("create {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    match std::fs::symlink_metadata(sock) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(sock).context("remove stale admin socket")?
        }
        Ok(_) => bail!(
            "{} exists and is not a socket; refusing to remove it",
            sock.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn bind(sock: &Path) -> Result<UnixListener> {
    prepare(sock)?;
    let l = UnixListener::bind(sock).with_context(|| format!("bind {}", sock.display()))?;
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

pub(crate) async fn serve(
    sock: &Path,
    daemon: u32,
    core: Arc<NodeCore>,
    stop: CancellationToken,
    idle: std::time::Duration,
) -> Result<()> {
    let l = bind(sock)?;
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    tracing::info!("admin socket {}", sock.display());
    loop {
        let (mut s, _) = tokio::select! {
            r = l.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("admin accept: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.cancelled() => break,
        };
        match s.peer_cred() {
            Ok(c) if c.uid() == daemon => {}
            Ok(c) => {
                tracing::warn!("admin: rejected peer uid {}", c.uid());
                continue;
            }
            Err(e) => {
                tracing::warn!("admin: no peer cred: {e}");
                continue;
            }
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            let _ = s
                .write_all(b"{\"id\":\"\",\"ok\":false,\"error\":\"too many connections\"}\n")
                .await;
            continue;
        };
        let (core, stop) = (core.clone(), stop.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = conn(s, core, idle) => {},
                _ = stop.cancelled() => {},
            }
            drop(permit);
        });
    }
    let _ = std::fs::remove_file(sock);
    Ok(())
}

async fn conn(stream: UnixStream, core: Arc<NodeCore>, idle: std::time::Duration) {
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    loop {
        let mut line = String::new();
        let read_res = tokio::time::timeout(
            idle,
            (&mut reader).take((MAX_LINE_BYTES + 1) as u64).read_line(&mut line),
        )
        .await;
        match read_res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(_)) => break,
            Ok(Ok(n)) if n > MAX_LINE_BYTES => {
                let resp = AdminResp::err(String::new(), "request exceeds max frame size");
                let _ = write_resp(&mut wr, &resp).await;
                break;
            }
            Ok(Ok(_)) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<AdminReq>(trimmed) {
            Ok(req) => handle(&core, req).await,
            Err(e) => AdminResp::err(String::new(), format!("invalid json: {e}")),
        };
        if write_resp(&mut wr, &resp).await.is_err() {
            break;
        }
    }
}

async fn write_resp(wr: &mut tokio::net::unix::OwnedWriteHalf, resp: &AdminResp) -> Result<()> {
    let mut buf = serde_json::to_vec(resp)?;
    buf.push(b'\n');
    wr.write_all(&buf).await?;
    Ok(())
}

fn egress_file(state_dir: &Path) -> PathBuf {
    state_dir.join("egress-allowlist.json")
}

fn read_egress_allowlist(state_dir: &Path) -> Result<Vec<String>, String> {
    let p = egress_file(state_dir);
    match std::fs::read_to_string(&p) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| format!("corrupt egress allowlist: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("read egress allowlist: {e}")),
    }
}

fn write_egress_allowlist(state_dir: &Path, list: &[String]) -> Result<(), String> {
    std::fs::create_dir_all(state_dir).map_err(|e| format!("create state_dir: {e}"))?;
    let p = egress_file(state_dir);
    let tmp = state_dir.join(format!(".egress-allowlist.json.tmp.{}", std::process::id()));
    let body = serde_json::to_vec_pretty(list).map_err(|e| format!("serialize: {e}"))?;
    std::fs::write(&tmp, body).map_err(|e| format!("write tmp: {e}"))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod tmp: {e}"))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("rename: {e}"))?;
    Ok(())
}

fn req_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing or invalid parameter: {key}"))
}

async fn podman_ps_containers() -> Vec<Value> {
    let fut = tokio::process::Command::new("podman")
        .args(["ps", "-a", "--format", "json"])
        .output();
    let Ok(Ok(out)) = tokio::time::timeout(std::time::Duration::from_secs(3), fut).await else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&out.stdout) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let id = obj
                .get("Id")
                .or_else(|| obj.get("ID"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = obj
                .get("Names")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .or_else(|| obj.get("Name").and_then(|v| v.as_str()))
                .map(|s| s.trim_start_matches('/').to_string())
                .unwrap_or_else(|| id.clone());
            if id.is_empty() && name.is_empty() {
                return None;
            }
            let image = obj
                .get("Image")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let state = obj
                .get("State")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let status = obj
                .get("Status")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&state)
                .to_string();
            Some(json!({
                "id": if !name.is_empty() { name.clone() } else { id.clone() },
                "container_id": id,
                "name": name,
                "image": image,
                "status": status,
                "state": state,
                "source": "podman",
            }))
        })
        .collect()
}

async fn podman_logs_fallback(sb_id: &str, tail: u32) -> Result<String, String> {
    let tail_s = tail.to_string();
    let fut = tokio::process::Command::new("podman")
        .args(["logs", "--tail", &tail_s, sb_id])
        .output();
    let out = tokio::time::timeout(std::time::Duration::from_secs(5), fut)
        .await
        .map_err(|_| "podman logs timed out".to_string())?
        .map_err(|e| format!("podman logs failed: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("podman logs exited with {}", out.status)
        } else {
            err
        });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    Ok(match (stdout.is_empty(), stderr.is_empty()) {
        (false, false) => format!("{stdout}{stderr}"),
        (false, true) => stdout.into_owned(),
        (true, false) => stderr.into_owned(),
        (true, true) => String::new(),
    })
}

async fn podman_rm_fallback(sb_id: &str) -> Result<(), String> {
    let fut = tokio::process::Command::new("podman")
        .args(["rm", "-f", sb_id])
        .output();
    let out = tokio::time::timeout(std::time::Duration::from_secs(5), fut)
        .await
        .map_err(|_| "podman rm timed out".to_string())?
        .map_err(|e| format!("podman rm failed: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("podman rm exited with {}", out.status)
        } else {
            err
        });
    }
    Ok(())
}

async fn handle(core: &NodeCore, req: AdminReq) -> AdminResp {
    let id = req.id;
    let params = req.params;
    let res: Result<Value, String> = match req.op.as_str() {
        "node_info" => Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "driver": format!("{:?}", core.cfg.driver),
            "topology": format!("{:?}", core.cfg.topology),
            "state_dir": core.cfg.state_dir.display().to_string(),
            "ext_features": core.ext_features,
            "extensions_count": core.ext_mgr.list().await.len(),
        })),
        "doctor" => {
            let rejected: Vec<Value> = core
                .ext_mgr
                .registry()
                .rejected()
                .iter()
                .map(|(name, code)| json!({ "name": name, "code": code }))
                .collect();
            Ok(json!({
                "ok": rejected.is_empty(),
                "driver": format!("{:?}", core.cfg.driver),
                "state_dir": core.cfg.state_dir.display().to_string(),
                "rejected_extensions": rejected,
            }))
        }
        "egress_get" => read_egress_allowlist(&core.cfg.state_dir)
            .map(|allowlist| json!({ "allowlist": allowlist })),
        "egress_set" => {
            let list_res: Result<Vec<String>, String> = params
                .get("allowlist")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "missing or invalid parameter: allowlist".to_string())
                .and_then(|arr| {
                    arr.iter()
                        .map(|v| {
                            v.as_str()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| "allowlist entries must be non-empty strings".into())
                        })
                        .collect()
                });
            list_res.and_then(|allowlist| {
                write_egress_allowlist(&core.cfg.state_dir, &allowlist)?;
                Ok(json!({ "allowlist": allowlist }))
            })
        }
        "sandbox_list" => {
            let rt = core.active_runtime_for(Owner::Local);
            let mut items: Vec<Value> = match rt.list().await {
                Ok(list) => match serde_json::to_value(list) {
                    Ok(Value::Array(arr)) => arr,
                    _ => Vec::new(),
                },
                Err(e) => {
                    tracing::debug!("admin sandbox_list core runtime err (falling back to podman): {e}");
                    Vec::new()
                }
            };
            let mut seen = std::collections::HashSet::new();
            for item in &items {
                if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                    seen.insert(id.to_string());
                }
                if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                    seen.insert(name.to_string());
                }
            }
            for pc in podman_ps_containers().await {
                let dup_id = pc
                    .get("id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| seen.contains(s));
                let dup_cid = pc
                    .get("container_id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| seen.contains(s));
                if !dup_id && !dup_cid {
                    items.push(pc);
                }
            }
            Ok(Value::Array(items))
        }
        "sandbox_delete" => match req_str(&params, "id") {
            Ok(sb_id) => {
                let purge_work = params
                    .get("purge_work")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rt = core.active_runtime_for(Owner::Local);
                match rt.remove(sb_id, purge_work).await {
                    Ok(_) => Ok(json!({ "deleted": sb_id })),
                    Err(_) => podman_rm_fallback(sb_id)
                        .await
                        .map(|_| json!({ "deleted": sb_id })),
                }
            }
            Err(e) => Err(e),
        },
        "sandbox_logs" => match req_str(&params, "id") {
            Ok(sb_id) => {
                let tail = params
                    .get("tail")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u32)
                    .unwrap_or(100);
                let rt = core.active_runtime_for(Owner::Local);
                match rt.logs(sb_id, tail).await {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        Ok(json!({ "id": sb_id, "logs": text }))
                    }
                    Err(_) => podman_logs_fallback(sb_id, tail)
                        .await
                        .map(|text| json!({ "id": sb_id, "logs": text })),
                }
            }
            Err(e) => Err(e),
        },
        "ext_list" => {
            let list = core.ext_mgr.list().await;
            Ok(serde_json::to_value(list).unwrap_or(json!([])))
        }
        "ext_get" => match req_str(&params, "id") {
            Ok(ext_id) => core
                .ext_mgr
                .get(ext_id)
                .await
                .map(|info| serde_json::to_value(info).unwrap_or(json!({}))),
            Err(e) => Err(e),
        },
        "ext_set_enabled" => match (
            req_str(&params, "id"),
            params.get("enabled").and_then(|v| v.as_bool()),
        ) {
            (Ok(ext_id), Some(enabled)) => core
                .ext_mgr
                .set_enabled(ext_id, enabled)
                .await
                .map(|info| serde_json::to_value(info).unwrap_or(json!({}))),
            (Err(e), _) => Err(e),
            (_, None) => Err("missing or invalid parameter: enabled".into()),
        },
        "ext_set_permissions" => match (
            req_str(&params, "id"),
            params.get("permissions").and_then(|v| v.as_array()),
        ) {
            (Ok(ext_id), Some(arr)) => {
                let perms: Result<Vec<String>, String> = arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.to_string())
                            .ok_or_else(|| "permissions must be strings".into())
                    })
                    .collect();
                match perms {
                    Ok(p) => core
                        .ext_mgr
                        .set_permissions(ext_id, p)
                        .await
                        .map(|info| serde_json::to_value(info).unwrap_or(json!({}))),
                    Err(e) => Err(e),
                }
            }
            (Err(e), _) => Err(e),
            (_, None) => Err("missing or invalid parameter: permissions".into()),
        },
        "ext_set_config" => match (
            req_str(&params, "id"),
            params.get("config").and_then(|v| v.as_object()),
        ) {
            (Ok(ext_id), Some(obj)) => {
                let map: Map<String, Value> = obj.clone();
                core.ext_mgr
                    .set_config(ext_id, map)
                    .await
                    .map(|info| serde_json::to_value(info).unwrap_or(json!({})))
            }
            (Err(e), _) => Err(e),
            (_, None) => Err("missing or invalid parameter: config".into()),
        },
        "ext_restart" => match req_str(&params, "id") {
            Ok(ext_id) => core
                .ext_mgr
                .restart(ext_id)
                .await
                .map(|info| serde_json::to_value(info).unwrap_or(json!({}))),
            Err(e) => Err(e),
        },
        "ext_logs" => match req_str(&params, "id") {
            Ok(ext_id) => {
                let tail = params
                    .get("tail")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(100);
                core.ext_mgr
                    .logs(ext_id, tail)
                    .map(|lines| json!({ "id": ext_id, "lines": lines }))
            }
            Err(e) => Err(e),
        },
        other => Err(format!("unknown op: {other}")),
    };
    match res {
        Ok(data) => AdminResp::ok(id, data),
        Err(e) => AdminResp::err(id, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentCfg;
    use crate::core::{Boot, GvState, NetState};
    use crate::local::LocalPodman;
    use crate::monitor::LimitStore;
    use ctcommon::app_runner::AppLimits;
    use std::collections::BTreeMap;

    struct NoopBoot;
    #[async_trait::async_trait]
    impl Boot for NoopBoot {
        async fn net(&self) -> Result<NetState> {
            Ok(NetState { pk: None })
        }
        async fn gvisor(&self) -> GvState {
            GvState {
                gv: Default::default(),
            }
        }
        fn monitor(&self) {}
        fn xfer(&self) {}
        async fn has_running(&self) -> Result<bool> {
            Ok(false)
        }
    }

    async fn rpc(stream: &mut UnixStream, req: Value) -> Value {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stream.write_all(line.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        serde_json::from_str(resp.trim()).unwrap()
    }

    #[tokio::test]
    async fn admin_uds_ndjson_roundtrip() {
        let td = tempfile::tempdir().unwrap();
        let cfg = AgentCfg {
            creds: crate::join::NodeCreds {
                server: "http://127.0.0.1:1".parse().unwrap(),
                node_id: "test-node".into(),
                node_token: "test-token".into(),
                server_secret: "test-secret".into(),
            },
            recipe: crate::recipe::NodeRecipe::default(),
            sock: td.path().join("podman.sock"),
            monitor: crate::monitor::MonitorCfg::default(),
            state_dir: td.path().to_path_buf(),
            dial: None,
            roles: vec![],
            tier: ctcommon::NodeTier::default(),
            driver: crate::driver::DriverKind::Podman,
            topology: crate::recipe::Topology::Nested,
            host_state_dir: None,
            ext_dir: None,
            ext_trusted_keys: vec![],
        };
        let lp = Arc::new(LocalPodman::new(cfg.sock.clone(), cfg.recipe.clone()));
        let limits = Arc::new(LimitStore::open(td.path().join("limits.json")));
        let mut core = Arc::try_unwrap(NodeCore::assemble(
            cfg,
            lp,
            limits,
            Default::default(),
            Default::default(),
            Arc::new(NoopBoot),
        ))
        .ok()
        .unwrap();
        core.ext_mgr = Arc::new(crate::ext_mgr::test_manager(
            td.path(),
            vec![crate::ext_host::LoadedExtension {
                name: "ui".into(),
                features: vec!["ext:ui".into()],
                ro_mounts: vec![],
                env: BTreeMap::new(),
                binary_path: None,
                sig_path: None,
                pubkey: None,
                limits: AppLimits::default(),
                startup_timeout_ms: 2000,
                runtime: None,
                gpu: None,
                permissions: vec!["admin".into(), "sandbox:read".into()],
                settings: vec![],
            }],
        ));
        let core = Arc::new(core);
        let sock = td.path().join("admin").join("ctnode-admin.sock");
        let stop = CancellationToken::new();
        let daemon = unsafe { libc::geteuid() };
        let srv = tokio::spawn({
            let (sock, core, stop) = (sock.clone(), core.clone(), stop.clone());
            async move { serve(&sock, daemon, core, stop, IDLE).await }
        });

        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let meta = std::fs::metadata(&sock).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let mut s = UnixStream::connect(&sock).await.unwrap();

        let r = rpc(&mut s, json!({"id":"1","op":"node_info","params":{}})).await;
        assert_eq!(r["id"], "1");
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["extensions_count"], 1);

        let r = rpc(&mut s, json!({"id":"2","op":"doctor"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["ok"], true);

        let r = rpc(
            &mut s,
            json!({"id":"3","op":"egress_set","params":{"allowlist":["example.com"]}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        let r = rpc(&mut s, json!({"id":"4","op":"egress_get"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["allowlist"], json!(["example.com"]));

        let r = rpc(&mut s, json!({"id":"5","op":"ext_list"})).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"][0]["id"], "ui");

        let r = rpc(
            &mut s,
            json!({"id":"6","op":"ext_set_permissions","params":{"id":"ui","permissions":["admin"]}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["granted_permissions"], json!(["admin"]));

        let r = rpc(
            &mut s,
            json!({"id":"7","op":"ext_set_enabled","params":{"id":"ui","enabled":true}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["enabled"], true);

        let r = rpc(
            &mut s,
            json!({"id":"8","op":"ext_logs","params":{"id":"ui","tail":10}}),
        )
        .await;
        assert_eq!(r["ok"], true);
        assert!(!r["data"]["lines"].as_array().unwrap().is_empty());

        let r = rpc(&mut s, json!({"id":"9","op":"unknown_op"})).await;
        assert_eq!(r["ok"], false);

        drop(s);
        stop.cancel();
        srv.await.unwrap().unwrap();
    }
}
