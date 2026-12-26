mod admin;
mod manifest;
mod reconcile;

use admin::{AdminApi, FdAdminClient};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use manifest::load_manifests;
use reconcile::ServiceManager;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{env, fs, process, thread};

const MAX_FRAME_BYTES: usize = 2 * 1_048_576 + 65_536;
const RECONCILE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AppRequest {
    id: String,
    route: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    timeout_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct AppResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn json_resp(status: u16, val: Value) -> AppResponse {
    AppResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: B64.encode(val.to_string().as_bytes()),
    }
}

fn decode_body_json(body_b64: &str) -> Result<Value, String> {
    if body_b64.is_empty() {
        return Ok(json!({}));
    }
    let raw = B64
        .decode(body_b64.as_bytes())
        .map_err(|e| format!("invalid base64 body: {e}"))?;
    if raw.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&raw).map_err(|e| format!("invalid json body: {e}"))
}

fn extract_name(body: &Value) -> Result<String, String> {
    body.get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "missing `name` in request body".to_string())
}

fn normalize_route(route: &str) -> &str {
    let r = route.trim();
    if let Some((_, rest)) = r.split_once(' ') {
        rest.trim().trim_start_matches('/')
    } else {
        r.trim_start_matches('/')
    }
}

fn dispatch<A: AdminApi>(mgr: &Mutex<ServiceManager<A>>, req: AppRequest) -> AppResponse {
    let op = normalize_route(&req.route);
    if op == "health" {
        return json_resp(200, json!({ "status": "ok", "ext": "service" }));
    }

    let body = match decode_body_json(&req.body) {
        Ok(v) => v,
        Err(e) => return json_resp(400, json!({ "ok": false, "error": e })),
    };

    let Ok(mut guard) = mgr.lock() else {
        return json_resp(500, json!({ "ok": false, "error": "service manager lock poisoned" }));
    };

    match op {
        "service.list" => json_resp(200, json!({ "ok": true, "services": guard.list() })),
        "service.status" => match extract_name(&body).and_then(|n| guard.status(&n)) {
            Ok(st) => json_resp(200, json!({ "ok": true, "service": st })),
            Err(e) => json_resp(404, json!({ "ok": false, "error": e })),
        },
        "service.up" => match extract_name(&body).and_then(|n| guard.up(&n, Instant::now())) {
            Ok(st) => json_resp(200, json!({ "ok": true, "service": st })),
            Err(e) => json_resp(400, json!({ "ok": false, "error": e })),
        },
        "service.down" => match extract_name(&body).and_then(|n| guard.down(&n)) {
            Ok(st) => json_resp(200, json!({ "ok": true, "service": st })),
            Err(e) => json_resp(400, json!({ "ok": false, "error": e })),
        },
        "service.restart" => {
            match extract_name(&body).and_then(|n| guard.restart(&n, Instant::now())) {
                Ok(st) => json_resp(200, json!({ "ok": true, "service": st })),
                Err(e) => json_resp(400, json!({ "ok": false, "error": e })),
            }
        }
        _ => json_resp(
            404,
            json!({ "ok": false, "error": format!("unknown route: {}", req.route) }),
        ),
    }
}

fn handle<A: AdminApi>(mgr: &Mutex<ServiceManager<A>>, mut stream: UnixStream) -> io::Result<()> {
    let reader = BufReader::new(stream.try_clone()?);
    let mut line = Vec::new();
    let n = reader
        .take((MAX_FRAME_BYTES as u64) + 1)
        .read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(()); // Empty health probe
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    let resp = match std::str::from_utf8(&line)
        .ok()
        .and_then(|s| serde_json::from_str::<AppRequest>(s).ok())
    {
        Some(req) => dispatch(mgr, req),
        None => json_resp(400, json!({ "ok": false, "error": "invalid AppRequest" })),
    };
    let mut out = serde_json::to_string(&resp).unwrap();
    out.push('\n');
    stream.write_all(out.as_bytes())
}

fn resolve_home_dir() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    // Fallback when launched under `ext_host` (`env_clear()`): resolve UID home from /etc/passwd.
    if let Some(uid) = current_uid() {
        if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
            let uid_str = uid.to_string();
            for line in passwd.lines() {
                let mut fields = line.split(':');
                let _user = fields.next();
                let _pw = fields.next();
                let f_uid = fields.next();
                let _gid = fields.next();
                let _gecos = fields.next();
                let f_home = fields.next();
                if f_uid == Some(uid_str.as_str()) {
                    if let Some(h) = f_home.filter(|s| !s.is_empty()) {
                        return PathBuf::from(h);
                    }
                }
            }
        }
    }
    PathBuf::from("/tmp")
}

fn current_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn parse_services_dir_arg() -> Option<PathBuf> {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--services-dir" {
            if let Some(val) = args.next() {
                return Some(PathBuf::from(val));
            }
        } else if let Some(val) = arg.strip_prefix("--services-dir=") {
            return Some(PathBuf::from(val));
        }
    }
    None
}

fn default_services_dir() -> PathBuf {
    if let Some(dir) = parse_services_dir_arg() {
        return dir;
    }
    if let Ok(dir) = env::var("CTNODE_SERVICES_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    resolve_home_dir().join(".config/ctnode/services")
}

fn main() {
    let sock = env::var("CTNODE_EXT_SOCK").unwrap_or_else(|_| {
        eprintln!("missing CTNODE_EXT_SOCK");
        process::exit(2);
    });
    let services_dir = default_services_dir();
    let manifests = load_manifests(&services_dir).unwrap_or_else(|e| {
        eprintln!("failed to load service manifests from {}: {e}", services_dir.display());
        process::exit(2);
    });
    let admin = FdAdminClient::from_env().unwrap_or_else(|e| {
        eprintln!("failed to initialize admin client: {e}");
        process::exit(2);
    });

    let mgr = Arc::new(Mutex::new(ServiceManager::new(admin, manifests)));

    // Background reconcile & healthcheck loop
    let bg_mgr = Arc::clone(&mgr);
    thread::spawn(move || loop {
        if let Ok(mut g) = bg_mgr.lock() {
            if let Err(e) = g.reconcile_once(Instant::now()) {
                eprintln!("ext-service reconcile error: {e}");
            }
        }
        thread::sleep(RECONCILE_INTERVAL);
    });

    let path = Path::new(&sock);
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path).expect("bind CTNODE_EXT_SOCK");
    for stream in listener.incoming().flatten() {
        let mgr_ref = Arc::clone(&mgr);
        thread::spawn(move || {
            let _ = handle(&mgr_ref, stream);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::{ExecResult, SandboxEntry};
    use crate::manifest::ServiceManifest;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct DummyAdmin {
        sbs: Mutex<BTreeMap<String, SandboxEntry>>,
    }

    impl AdminApi for DummyAdmin {
        fn sandbox_list(&self) -> Result<Vec<SandboxEntry>, String> {
            Ok(self.sbs.lock().unwrap().values().cloned().collect())
        }
        fn sandbox_create(&self, spec: Value) -> Result<String, String> {
            let raw_key = spec["key"].as_str().unwrap();
            let key = if raw_key.starts_with("l-") {
                raw_key.to_string()
            } else {
                format!("l-{raw_key}")
            };
            let id = format!("id-{key}");
            self.sbs.lock().unwrap().insert(
                key.clone(),
                SandboxEntry {
                    id: id.clone(),
                    key,
                    state: "created".into(),
                },
            );
            Ok(id)
        }
        fn sandbox_start(&self, id: &str) -> Result<(), String> {
            for e in self.sbs.lock().unwrap().values_mut() {
                if e.id == id {
                    e.state = "running".into();
                }
            }
            Ok(())
        }
        fn sandbox_stop(&self, id: &str, _timeout_secs: u64) -> Result<(), String> {
            for e in self.sbs.lock().unwrap().values_mut() {
                if e.id == id {
                    e.state = "stopped".into();
                }
            }
            Ok(())
        }
        fn sandbox_exec(&self, _id: &str, _argv: &[String], _t: u64) -> Result<ExecResult, String> {
            Ok(ExecResult {
                exit_code: 0,
                timed_out: false,
            })
        }
    }

    #[test]
    fn rpc_routes_up_status_list_down_restart() {
        let m = ServiceManifest::parse_toml("name = \"demo\"\nimage = \"alpine:3.20\"\n").unwrap();
        let mgr = Mutex::new(ServiceManager::new(DummyAdmin::default(), vec![m]));

        let body = B64.encode(r#"{"name":"demo"}"#.as_bytes());
        let up = dispatch(
            &mgr,
            AppRequest {
                id: "1".into(),
                route: "service.up".into(),
                headers: vec![],
                body: body.clone(),
                timeout_ms: 5000,
            },
        );
        assert_eq!(up.status, 200);

        let list = dispatch(
            &mgr,
            AppRequest {
                id: "2".into(),
                route: "POST /service.list".into(),
                headers: vec![],
                body: String::new(),
                timeout_ms: 5000,
            },
        );
        assert_eq!(list.status, 200);
        let decoded: Value = serde_json::from_slice(&B64.decode(list.body).unwrap()).unwrap();
        assert_eq!(decoded["services"][0]["phase"], "running");

        let down = dispatch(
            &mgr,
            AppRequest {
                id: "3".into(),
                route: "service.down".into(),
                headers: vec![],
                body: body.clone(),
                timeout_ms: 5000,
            },
        );
        assert_eq!(down.status, 200);
        let decoded: Value = serde_json::from_slice(&B64.decode(down.body).unwrap()).unwrap();
        assert_eq!(decoded["service"]["phase"], "stopped");

        let restart = dispatch(
            &mgr,
            AppRequest {
                id: "4".into(),
                route: "service.restart".into(),
                headers: vec![],
                body,
                timeout_ms: 5000,
            },
        );
        assert_eq!(restart.status, 200);
        let decoded: Value = serde_json::from_slice(&B64.decode(restart.body).unwrap()).unwrap();
        assert_eq!(decoded["service"]["phase"], "running");
    }
}
