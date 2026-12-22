use crate::driver::VmDriver;
use crate::protocol::{
    read_bounded_line, DriverError, ExecReq, ProbeCanaryReq, ReadLineStatus, ResourceUpdate,
    RpcRequest, RpcResponse, SandboxSpec, MAX_FRAME_BYTES,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

pub async fn serve_unix(
    sock_path: &Path,
    driver: Arc<VmDriver>,
    shutdown: Arc<Notify>,
) -> Result<(), String> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create socket parent {}: {e}", parent.display()))?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }

    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("bind unix socket {}: {e}", sock_path.display()))?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 {}: {e}", sock_path.display()))?;

    loop {
        tokio::select! {
            _ = shutdown.notified() => {
                driver.shutdown().await;
                let _ = std::fs::remove_file(sock_path);
                return Ok(());
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let drv = Arc::clone(&driver);
                        let sd = Arc::clone(&shutdown);
                        tokio::spawn(async move {
                            handle_conn(stream, drv, sd).await;
                        });
                    }
                    Err(e) => return Err(format!("accept error: {e}")),
                }
            }
        }
    }
}

async fn handle_conn(stream: UnixStream, driver: Arc<VmDriver>, shutdown: Arc<Notify>) {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    loop {
        let buf = match read_bounded_line(&mut reader, MAX_FRAME_BYTES).await {
            Ok(ReadLineStatus::Eof) | Err(_) => break,
            Ok(ReadLineStatus::TooLong) => {
                let resp = RpcResponse::invalid_request(Value::Null, "frame exceeds 16 MiB limit");
                if write_response(&mut w, &resp).await.is_err() {
                    break;
                }
                continue;
            }
            Ok(ReadLineStatus::Line(b)) => b,
        };
        let resp = match serde_json::from_slice::<RpcRequest>(&buf) {
            Ok(req) => dispatch(req, &driver, &shutdown).await,
            Err(e) => RpcResponse::invalid_request(Value::Null, format!("invalid json-rpc: {e}")),
        };
        if write_response(&mut w, &resp).await.is_err() {
            break;
        }
    }
}

async fn write_response<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    resp: &RpcResponse,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(resp).unwrap_or_default();
    bytes.push(b'\n');
    w.write_all(&bytes).await?;
    w.flush().await
}

pub async fn dispatch(
    req: RpcRequest,
    driver: &VmDriver,
    shutdown: &Notify,
) -> RpcResponse {
    if req.jsonrpc != "2.0" {
        return RpcResponse::invalid_request(req.id, "jsonrpc must be \"2.0\"");
    }
    let id = req.id.clone();
    let res: Result<Value, DriverError> = match req.method.as_str() {
        "driver.hello" => Ok(serde_json::to_value(driver.hello()).unwrap()),
        "driver.health" => Ok(serde_json::to_value(driver.health().await).unwrap()),
        "driver.shutdown" => {
            driver.shutdown().await;
            shutdown.notify_waiters();
            Ok(json!({}))
        }
        "driver.probe_canary" => match serde_json::from_value::<ProbeCanaryReq>(req.params) {
            Ok(p) => driver
                .probe_canary(p)
                .await
                .map(|o| serde_json::to_value(o).unwrap()),
            Err(e) => Err(DriverError::Rejected(format!("bad params: {e}"))),
        },
        "runtime.create" => {
            let spec_val = req.params.get("spec").cloned().unwrap_or(req.params);
            match serde_json::from_value::<SandboxSpec>(spec_val) {
                Ok(spec) => driver.create(spec).await.map(|sid| json!({ "id": sid })),
                Err(e) => Err(DriverError::Rejected(format!("bad spec: {e}"))),
            }
        }
        "runtime.start" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => driver.start(sid).await.map(|_| json!({})),
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.stop" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => {
                let t = req
                    .params
                    .get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(10);
                driver.stop(sid, t).await.map(|_| json!({}))
            }
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.restart" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => driver.restart(sid).await.map(|_| json!({})),
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.pause" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => driver.pause(sid).await.map(|_| json!({})),
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.unpause" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => driver.unpause(sid).await.map(|_| json!({})),
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.update" => match (
            req.params.get("id").and_then(|v| v.as_str()),
            req.params.get("patch").cloned(),
        ) {
            (Some(sid), Some(pv)) => match serde_json::from_value::<ResourceUpdate>(pv) {
                Ok(patch) => driver.update(sid, patch).await.map(|_| json!({})),
                Err(e) => Err(DriverError::Rejected(format!("bad patch: {e}"))),
            },
            _ => Err(DriverError::Rejected("missing id or patch".into())),
        },
        "runtime.remove" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => {
                let purge = req
                    .params
                    .get("purge_work")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                driver.remove(sid, purge).await.map(|_| json!({}))
            }
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.find" => match req.params.get("key").and_then(|v| v.as_str()) {
            Some(key) => Ok(serde_json::to_value(driver.find(key).await).unwrap()),
            None => Err(DriverError::Rejected("missing key".into())),
        },
        "runtime.list" => Ok(serde_json::to_value(driver.list().await).unwrap()),
        "runtime.inspect" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => driver
                .inspect(sid)
                .await
                .map(|i| serde_json::to_value(i).unwrap()),
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.logs" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => {
                let tail = req
                    .params
                    .get("tail")
                    .and_then(|v| v.as_u64())
                    .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
                    .unwrap_or(100);
                driver
                    .logs(sid, tail)
                    .await
                    .map(|bytes| json!({ "logs_b64": STANDARD.encode(bytes) }))
            }
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.stats" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => driver.stats(sid).await,
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.disk_used" => match req.params.get("id").and_then(|v| v.as_str()) {
            Some(sid) => driver
                .disk_used(sid)
                .await
                .map(|d| serde_json::to_value(d).unwrap()),
            None => Err(DriverError::Rejected("missing id".into())),
        },
        "runtime.capacity" => Ok(serde_json::to_value(driver.capacity().await).unwrap()),
        "runtime.exec" => match (
            req.params.get("id").and_then(|v| v.as_str()),
            req.params.get("req").cloned(),
        ) {
            (Some(sid), Some(rv)) => match serde_json::from_value::<ExecReq>(rv) {
                Ok(er) => driver
                    .exec(sid, er)
                    .await
                    .map(|o| serde_json::to_value(o).unwrap()),
                Err(e) => Err(DriverError::Rejected(format!("bad exec req: {e}"))),
            },
            _ => Err(DriverError::Rejected("missing id or req".into())),
        },
        "runtime.archive_put" => match (
            req.params.get("id").and_then(|v| v.as_str()),
            req.params.get("dir").and_then(|v| v.as_str()),
            req.params.get("tar_b64").and_then(|v| v.as_str()),
        ) {
            (Some(sid), Some(dir), Some(b64)) => match STANDARD.decode(b64.as_bytes()) {
                Ok(tar) => driver.archive_put(sid, dir, tar).await.map(|_| json!({})),
                Err(e) => Err(DriverError::Rejected(format!("bad tar_b64: {e}"))),
            },
            _ => Err(DriverError::Rejected("missing id, dir, or tar_b64".into())),
        },
        "sandbox.display_endpoint" | "runtime.display_endpoint" => {
            match req.params.get("id").and_then(|v| v.as_str()) {
                Some(sid) => driver
                    .display_endpoint(sid)
                    .await
                    .map(|ep| serde_json::to_value(ep).unwrap()),
                None => Err(DriverError::Rejected("missing id".into())),
            }
        }
        other => return RpcResponse::method_not_found(id, other),
    };

    match res {
        Ok(v) => RpcResponse::ok(id, v),
        Err(e) => RpcResponse::err(id, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn rpc_unix_socket_lifecycle_and_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("driver/rpc.sock");
        let state = tmp.path().join("state");
        let drv = VmDriver::new(state);
        let shutdown = Arc::new(Notify::new());

        let srv_sock = sock.clone();
        let srv_drv = Arc::clone(&drv);
        let srv_sd = Arc::clone(&shutdown);
        let handle = tokio::spawn(async move {
            let _ = serve_unix(&srv_sock, srv_drv, srv_sd).await;
        });

        // Wait for socket to appear
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(sock.exists());
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let stream = UnixStream::connect(&sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);

        async fn call(
            w: &mut tokio::net::unix::OwnedWriteHalf,
            reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
            req: Value,
        ) -> RpcResponse {
            let mut b = serde_json::to_vec(&req).unwrap();
            b.push(b'\n');
            w.write_all(&b).await.unwrap();
            w.flush().await.unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str(&line).unwrap()
        }

        // 1. driver.hello
        let r1 = call(
            &mut w,
            &mut reader,
            json!({"jsonrpc":"2.0","id":1,"method":"driver.hello","params":{}}),
        )
        .await;
        assert!(r1.error.is_none());
        assert_eq!(r1.result.as_ref().unwrap()["protocol_version"], "1");
        assert_eq!(r1.result.as_ref().unwrap()["name"], "vm");

        // 2. runtime.create -> find -> inspect -> remove
        let r2 = call(
            &mut w,
            &mut reader,
            json!({"jsonrpc":"2.0","id":2,"method":"runtime.create","params":{"spec":{"key":"sb-key","image":"vm-micro://nonexistent"}}}),
        )
        .await;
        let sid = r2.result.as_ref().unwrap()["id"].as_str().unwrap().to_string();

        let r3 = call(
            &mut w,
            &mut reader,
            json!({"jsonrpc":"2.0","id":3,"method":"runtime.find","params":{"key":"sb-key"}}),
        )
        .await;
        assert_eq!(r3.result.unwrap(), json!(sid));

        let r4 = call(
            &mut w,
            &mut reader,
            json!({"jsonrpc":"2.0","id":4,"method":"runtime.remove","params":{"id":sid,"purge_work":true}}),
        )
        .await;
        assert!(r4.error.is_none());

        // 3. inspect missing -> not_found
        let r5 = call(
            &mut w,
            &mut reader,
            json!({"jsonrpc":"2.0","id":5,"method":"runtime.inspect","params":{"id":"missing"}}),
        )
        .await;
        assert_eq!(r5.error.unwrap().data.unwrap().kind, "not_found");

        // 4. driver.shutdown
        let r6 = call(
            &mut w,
            &mut reader,
            json!({"jsonrpc":"2.0","id":6,"method":"driver.shutdown","params":{"grace_secs":1}}),
        )
        .await;
        assert!(r6.error.is_none());
        let _ = handle.await;
    }

    #[tokio::test]
    async fn rpc_display_endpoint_returns_unix_sock_for_gui_only() {
        let tmp = tempfile::tempdir().unwrap();
        let drv = VmDriver::new(tmp.path().join("state"));
        let sd = Notify::new();

        // Create a microvm (non-GUI) sandbox
        let r_micro = dispatch(
            RpcRequest {
                jsonrpc: "2.0".into(),
                id: json!(1),
                method: "runtime.create".into(),
                params: json!({"spec": {"key": "micro-k", "image": "vm-micro://none"}}),
            },
            &drv,
            &sd,
        )
        .await;
        let micro_id = r_micro.result.unwrap()["id"].as_str().unwrap().to_string();

        // display_endpoint on non-GUI -> rejected
        let r_err = dispatch(
            RpcRequest {
                jsonrpc: "2.0".into(),
                id: json!(2),
                method: "sandbox.display_endpoint".into(),
                params: json!({"id": micro_id}),
            },
            &drv,
            &sd,
        )
        .await;
        assert_eq!(r_err.error.unwrap().data.unwrap().kind, "rejected");

        // Create a linux-gui sandbox
        let r_gui = dispatch(
            RpcRequest {
                jsonrpc: "2.0".into(),
                id: json!(3),
                method: "runtime.create".into(),
                params: json!({"spec": {"key": "gui-k", "image": "vm-gui://none", "gui_gl": false}}),
            },
            &drv,
            &sd,
        )
        .await;
        let gui_id = r_gui.result.unwrap()["id"].as_str().unwrap().to_string();

        // display_endpoint on GUI -> returns unix transport + display.sock path
        let r_ok = dispatch(
            RpcRequest {
                jsonrpc: "2.0".into(),
                id: json!(4),
                method: "sandbox.display_endpoint".into(),
                params: json!({"id": gui_id}),
            },
            &drv,
            &sd,
        )
        .await;
        assert!(r_ok.error.is_none());
        let res = r_ok.result.unwrap();
        assert_eq!(res["transport"], "unix");
        assert!(res["path"].as_str().unwrap().ends_with("display.sock"));
    }
}
