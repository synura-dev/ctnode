use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::{env, fs, process, thread};

const MAX_FRAME_BYTES: usize = 2 * 1_048_576 + 65_536;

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

fn json_resp(status: u16, val: serde_json::Value) -> AppResponse {
    AppResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: B64.encode(val.to_string().as_bytes()),
    }
}

fn dispatch(req: AppRequest) -> AppResponse {
    match req.route.as_str() {
        "GET /health" => json_resp(200, serde_json::json!({ "status": "ok", "ext": "example" })),
        "POST /echo" => match B64.decode(req.body.as_bytes()) {
            Ok(raw) => json_resp(
                200,
                serde_json::json!({
                    "echo": String::from_utf8_lossy(&raw),
                    "bytes": raw.len()
                }),
            ),
            Err(e) => json_resp(400, serde_json::json!({ "error": format!("bad base64: {e}") })),
        },
        _ => json_resp(404, serde_json::json!({ "error": format!("unknown route: {}", req.route) })),
    }
}

fn handle(mut stream: UnixStream) -> io::Result<()> {
    let reader = BufReader::new(stream.try_clone()?);
    let mut line = Vec::new();
    let n = reader.take((MAX_FRAME_BYTES as u64) + 1).read_until(b'\n', &mut line)?;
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
        Some(req) => dispatch(req),
        None => json_resp(400, serde_json::json!({ "error": "invalid AppRequest" })),
    };
    let mut out = serde_json::to_string(&resp).unwrap();
    out.push('\n');
    stream.write_all(out.as_bytes())
}

fn main() {
    let sock = env::var("CTNODE_EXT_SOCK").unwrap_or_else(|_| {
        eprintln!("missing CTNODE_EXT_SOCK");
        process::exit(2);
    });
    let path = Path::new(&sock);
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path).expect("bind UDS");
    for stream in listener.incoming().flatten() {
        thread::spawn(move || {
            let _ = handle(stream);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_and_echo_routes() {
        let h = dispatch(AppRequest {
            id: "1".into(),
            route: "GET /health".into(),
            headers: vec![("x-probe".into(), "1".into())],
            body: String::new(),
            timeout_ms: 5000,
        });
        assert_eq!(h.status, 200);

        let e = dispatch(AppRequest {
            id: "2".into(),
            route: "POST /echo".into(),
            headers: Vec::new(),
            body: B64.encode(b"hello ctnode"),
            timeout_ms: 5000,
        });
        assert_eq!(e.status, 200);
        let decoded: serde_json::Value =
            serde_json::from_slice(&B64.decode(e.body).unwrap()).unwrap();
        assert_eq!(decoded["echo"], "hello ctnode");
        assert_eq!(decoded["bytes"], 12);
    }
}
