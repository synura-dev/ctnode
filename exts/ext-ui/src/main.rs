mod admin_client;

use admin_client::{AdminClient, AdminError};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use clap::Parser;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Component, Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

const MAX_WS_CONNS: usize = 16;
const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLE_CSS: &str = include_str!("../ui/style.css");

#[derive(Debug, Parser)]
#[command(name = "ctnode-ui", about = "Embedded Web UI for ctnode")]
struct Args {
    /// Address to listen on
    #[arg(long, env = "CTNODE_UI_LISTEN", default_value = "127.0.0.1:7810")]
    listen: String,

    /// Path to ctnode admin Unix domain socket
    #[arg(long, env = "CTNODE_ADMIN_SOCK")]
    admin_sock: Option<PathBuf>,

    /// Path to ctnode state directory (used to validate display.sock paths)
    #[arg(long, env = "CTNODE_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Auth token (auto-generated if empty)
    #[arg(long, env = "CTNODE_UI_TOKEN")]
    token: Option<String>,
}

#[derive(Clone)]
struct AppState {
    admin: AdminClient,
    state_dir: PathBuf,
    token: String,
    ws_permits: Arc<Semaphore>,
}

fn default_state_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/state/ctnode")
}

fn default_admin_sock() -> PathBuf {
    default_state_dir().join("admin/ctnode-admin.sock")
}

fn generate_token() -> String {
    let mut buf = [0u8; 24];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:032x}{:08x}", nanos, std::process::id())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_cookie_token(cookie_header: &str) -> Option<&str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("ctnode_ui_token=") {
            return Some(val);
        }
    }
    None
}

fn extract_query_token(query: Option<&str>) -> Option<&str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some(val) = pair.strip_prefix("token=") {
            return Some(val);
        }
    }
    None
}

async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(auth) = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            if constant_time_eq(bearer, &state.token) {
                return next.run(req).await;
            }
        }
    }

    if let Some(cookie) = req.headers().get(COOKIE).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = extract_cookie_token(cookie) {
            if constant_time_eq(tok, &state.token) {
                return next.run(req).await;
            }
        }
    }

    if let Some(qtok) = extract_query_token(req.uri().query()) {
        if constant_time_eq(qtok, &state.token) {
            let cookie_val = format!(
                "ctnode_ui_token={}; HttpOnly; SameSite=Strict; Path=/",
                state.token
            );
            let mut resp = StatusCode::FOUND.into_response();
            if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
                resp.headers_mut().insert(SET_COOKIE, hv);
            }
            let target = HeaderValue::from_str(req.uri().path())
                .unwrap_or_else(|_| HeaderValue::from_static("/"));
            resp.headers_mut().insert(LOCATION, target);
            return resp;
        }
    }

    if req.uri().path().starts_with("/api/") {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "unauthorized" })),
        )
            .into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Html("<h1>401 Unauthorized</h1><p>Open with <code>?token=&lt;token&gt;</code> or send <code>Authorization: Bearer &lt;token&gt;</code>.</p>"),
        )
            .into_response()
    }
}

fn map_admin_result(res: Result<Value, AdminError>) -> Response {
    match res {
        Ok(data) => Json(json!({ "ok": true, "data": data, "daemon_offline": false })).into_response(),
        Err(e) if e.is_disconnected() => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "daemon_offline": true,
                "error": "ctnode daemon chưa chạy / không kết nối được Admin UDS",
                "detail": e.to_string()
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "daemon_offline": false,
                "error": e.to_string()
            })),
        )
            .into_response(),
    }
}

fn scan_gui_apps(state_dir: &FsPath) -> Vec<String> {
    let mut apps = Vec::new();
    let sandboxes_dir = state_dir.join("sandboxes");
    if let Ok(entries) = std::fs::read_dir(&sandboxes_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str() else { continue };
            if !is_valid_sandbox_id(id) {
                continue;
            }
            let display_sock = entry.path().join("display.sock");
            if let Ok(meta) = std::fs::symlink_metadata(&display_sock) {
                if !meta.file_type().is_symlink() {
                    apps.push(id.to_string());
                }
            }
        }
    }
    apps.sort();
    apps
}

async fn index_handler(State(state): State<Arc<AppState>>) -> Html<String> {
    let apps = scan_gui_apps(&state.state_dir);
    let gui_html = if apps.is_empty() {
        r#"<span class="muted">Chưa có GUI app nào đang chạy.</span>"#.to_string()
    } else {
        apps.iter()
            .map(|id| {
                format!(
                    r#"<a class="btn btn-primary" href="/app/{id}" style="text-decoration:none;">Mở {id}</a>"#
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Html(INDEX_HTML.replace("<!-- GUI_APPS_LIST -->", &gui_html))
}

async fn style_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE_CSS,
    )
}

async fn dashboard_handler(State(state): State<Arc<AppState>>) -> Response {
    let node_info = state.admin.node_info().await;
    if let Err(ref e) = node_info {
        if e.is_disconnected() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ok": false,
                    "daemon_offline": true,
                    "sock_path": state.admin.sock_path().display().to_string(),
                    "error": "ctnode daemon chưa chạy / không kết nối được Admin UDS",
                    "detail": e.to_string()
                })),
            )
                .into_response();
        }
    }

    let (doctor, sandboxes, exts) = tokio::join!(
        state.admin.doctor(),
        state.admin.sandbox_list(),
        state.admin.ext_list()
    );

    let sb_val = sandboxes.unwrap_or_else(|_| json!([]));
    let ext_val = exts.unwrap_or_else(|_| json!([]));
    let sb_count = sb_val.as_array().map(|a| a.len()).unwrap_or(0);
    let ext_count = ext_val.as_array().map(|a| a.len()).unwrap_or(0);

    Json(json!({
        "ok": true,
        "daemon_offline": false,
        "sock_path": state.admin.sock_path().display().to_string(),
        "data": {
            "node_info": node_info.unwrap_or(Value::Null),
            "doctor": doctor.unwrap_or(Value::Null),
            "sandbox_count": sb_count,
            "ext_count": ext_count
        }
    }))
    .into_response()
}

async fn sandbox_list_handler(State(state): State<Arc<AppState>>) -> Response {
    map_admin_result(state.admin.sandbox_list().await)
}

async fn sandbox_delete_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    map_admin_result(state.admin.sandbox_delete(&id).await)
}

async fn sandbox_logs_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let tail = q.get("tail").and_then(|v| v.parse::<usize>().ok());
    map_admin_result(state.admin.sandbox_logs(&id, tail).await)
}

async fn egress_get_handler(State(state): State<Arc<AppState>>) -> Response {
    map_admin_result(state.admin.egress_get().await)
}

async fn egress_set_handler(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Response {
    map_admin_result(state.admin.egress_set(body).await)
}

async fn ext_list_handler(State(state): State<Arc<AppState>>) -> Response {
    map_admin_result(state.admin.ext_list().await)
}

async fn ext_get_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    map_admin_result(state.admin.ext_get(&name).await)
}

#[derive(Deserialize)]
struct SetEnabledBody {
    enabled: bool,
}

async fn ext_set_enabled_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<SetEnabledBody>,
) -> Response {
    map_admin_result(state.admin.ext_set_enabled(&name, body.enabled).await)
}

#[derive(Deserialize)]
struct SetPermissionsBody {
    granted_permissions: Vec<String>,
}

async fn ext_set_permissions_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<SetPermissionsBody>,
) -> Response {
    map_admin_result(
        state
            .admin
            .ext_set_permissions(&name, body.granted_permissions)
            .await,
    )
}

async fn ext_set_config_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    map_admin_result(state.admin.ext_set_config(&name, body).await)
}

async fn ext_restart_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    map_admin_result(state.admin.ext_restart(&name).await)
}

async fn ext_logs_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let tail = q.get("tail").and_then(|v| v.parse::<usize>().ok());
    map_admin_result(state.admin.ext_logs(&name, tail).await)
}

fn is_valid_sandbox_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validate that `sock_path` is an absolute, non-symlink path matching exactly
/// `<canon_state>/sandboxes/<id>/display.sock` (no traversal, no symlink escape,
/// and never pointing to `admin.sock`, `qmp.sock`, `agent.sock`, or another sandbox).
fn validate_display_socket_path(
    state_dir: &FsPath,
    id: &str,
    sock_path: &FsPath,
) -> Result<PathBuf, &'static str> {
    if !is_valid_sandbox_id(id) {
        return Err("invalid sandbox id");
    }
    if !sock_path.is_absolute() {
        return Err("display socket path must be absolute");
    }
    if sock_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("path traversal not allowed");
    }
    let meta =
        std::fs::symlink_metadata(sock_path).map_err(|_| "display socket does not exist")?;
    if meta.file_type().is_symlink() {
        return Err("display socket must not be a symlink");
    }
    let canon_state =
        std::fs::canonicalize(state_dir).map_err(|_| "state_dir does not exist")?;
    let canon_sock =
        std::fs::canonicalize(sock_path).map_err(|_| "display socket does not exist")?;
    let expected = canon_state.join("sandboxes").join(id).join("display.sock");
    if canon_sock != expected {
        return Err("display socket path does not match sandbox display.sock");
    }
    Ok(canon_sock)
}

fn should_fallback_display_endpoint(err: &AdminError) -> bool {
    if err.is_disconnected() {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("-32601")
        || msg.contains("method not found")
        || msg.contains("unknown op")
        || msg.contains("unknown method")
}

async fn resolve_display_socket(state: &AppState, id: &str) -> Result<PathBuf, (StatusCode, String)> {
    if !is_valid_sandbox_id(id) {
        return Err((StatusCode::BAD_REQUEST, "invalid sandbox id".into()));
    }

    match state.admin.sandbox_display_endpoint(id).await {
        Ok(val) => {
            let p = val
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_GATEWAY,
                        "admin response missing display socket path".into(),
                    )
                })?;
            return validate_display_socket_path(&state.state_dir, id, FsPath::new(p))
                .map_err(|e| (StatusCode::FORBIDDEN, e.into()));
        }
        Err(ref e) if should_fallback_display_endpoint(e) => {
            // Only fallback in standalone/dev mode or when daemon does not implement the op yet.
        }
        Err(e) => {
            // Fail closed on explicit daemon rejections (permission, not-gui, not-found).
            return Err((StatusCode::FORBIDDEN, e.to_string()));
        }
    }

    let fallback = state
        .state_dir
        .join("sandboxes")
        .join(id)
        .join("display.sock");
    if fallback.exists() {
        return validate_display_socket_path(&state.state_dir, id, &fallback)
            .map_err(|e| (StatusCode::FORBIDDEN, e.into()));
    }

    Err((
        StatusCode::NOT_FOUND,
        format!("display socket not available for sandbox {id}"),
    ))
}

fn render_app_viewer(id: &str) -> String {
    let escaped = id
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ctnode app — {escaped}</title>
<style>
html,body{{margin:0;height:100%;background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;flex-direction:column}}
header{{display:flex;align-items:center;justify-content:space-between;padding:8px 14px;background:#1c1c1c;border-bottom:1px solid #333;font-size:13px}}
#status{{color:#9ca3af}}
main{{flex:1;display:flex;align-items:center;justify-content:center;overflow:hidden}}
canvas{{background:#000;max-width:100%;max-height:100%;outline:none;cursor:crosshair}}
button{{background:#2d2d2d;color:#eee;border:1px solid #444;padding:4px 10px;border-radius:4px;cursor:pointer}}
</style>
</head>
<body>
<header>
  <span>Sandbox: <strong>{escaped}</strong></span>
  <span id="status">Connecting...</span>
  <button id="reconnect" type="button">Reconnect</button>
</header>
<main><canvas id="screen" width="1280" height="720" tabindex="0"></canvas></main>
<script>
(() => {{
  const statusEl = document.getElementById('status');
  const canvas = document.getElementById('screen');
  const ctx = canvas.getContext('2d');
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = proto + '//' + location.host + '/app/{escaped}/ws';

  let ws = null;
  let state = 'version'; // version -> sec_types -> sec_result -> server_init -> running
  let buf = new Uint8Array(0);
  let fbW = 1280, fbH = 720, bpp = 4;
  let btnMask = 0;

  function appendBuf(chunk) {{
    const next = new Uint8Array(buf.length + chunk.length);
    next.set(buf, 0);
    next.set(chunk, buf.length);
    buf = next;
  }}
  function consume(n) {{
    const out = buf.slice(0, n);
    buf = buf.slice(n);
    return out;
  }}
  function u16(b, o) {{ return (b[o] << 8) | b[o + 1]; }}
  function u32(b, o) {{ return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]; }}
  function i32(b, o) {{ return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]; }}

  function sendRaw(arr) {{
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(new Uint8Array(arr));
  }}

  function requestFrame(incremental) {{
    sendRaw([
      3, incremental ? 1 : 0,
      0, 0, 0, 0,
      (fbW >> 8) & 0xff, fbW & 0xff,
      (fbH >> 8) & 0xff, fbH & 0xff
    ]);
  }}

  function sendPixelFormatAndEncodings() {{
    // SetPixelFormat: 32bpp, depth 24, little-endian, true-color, R=16, G=8, B=0
    sendRaw([
      0, 0, 0, 0,
      32, 24, 0, 1,
      0, 255, 0, 255, 0, 255,
      16, 8, 0, 0, 0, 0
    ]);
    // SetEncodings: Raw (0), CopyRect (1)
    sendRaw([2, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
  }}

  function processBuffer() {{
    while (true) {{
      if (state === 'version') {{
        if (buf.length < 12) return;
        const ver = consume(12);
        // Echo RFB 3.8 (or server version)
        sendRaw(ver);
        statusEl.textContent = 'RFB Handshake OK';
        state = 'sec_types';
      }} else if (state === 'sec_types') {{
        if (buf.length < 1) return;
        const count = buf[0];
        if (count === 0) {{ statusEl.textContent = 'RFB Auth Failed'; return; }}
        if (buf.length < 1 + count) return;
        const types = consume(1 + count).slice(1);
        if (!types.includes(1)) {{ statusEl.textContent = 'RFB: No-Auth (type 1) unsupported'; return; }}
        sendRaw([1]); // SecurityType: None
        state = 'sec_result';
      }} else if (state === 'sec_result') {{
        if (buf.length < 4) return;
        const res = u32(consume(4), 0);
        if (res !== 0) {{ statusEl.textContent = 'RFB Security Rejected'; return; }}
        sendRaw([1]); // ClientInit: shared = 1
        state = 'server_init';
      }} else if (state === 'server_init') {{
        if (buf.length < 24) return;
        const nameLen = u32(buf, 20);
        if (buf.length < 24 + nameLen) return;
        const init = consume(24 + nameLen);
        fbW = u16(init, 0);
        fbH = u16(init, 2);
        canvas.width = fbW;
        canvas.height = fbH;
        const name = new TextDecoder().decode(init.slice(24));
        statusEl.textContent = 'Connected: ' + name + ' (' + fbW + 'x' + fbH + ')';
        sendPixelFormatAndEncodings();
        requestFrame(false);
        state = 'running';
      }} else if (state === 'running') {{
        if (buf.length < 1) return;
        const msgType = buf[0];
        if (msgType === 0) {{
          // FramebufferUpdate
          if (buf.length < 4) return;
          const numRects = u16(buf, 2);
          let off = 4;
          const rects = [];
          for (let i = 0; i < numRects; i++) {{
            if (buf.length < off + 12) return;
            const x = u16(buf, off), y = u16(buf, off + 2);
            const w = u16(buf, off + 4), h = u16(buf, off + 6);
            const enc = i32(buf, off + 8);
            off += 12;
            if (enc === 0) {{
              const bytes = w * h * bpp;
              if (buf.length < off + bytes) return;
              rects.push({{ enc, x, y, w, h, off, bytes }});
              off += bytes;
            }} else if (enc === 1) {{
              if (buf.length < off + 4) return;
              const sx = u16(buf, off), sy = u16(buf, off + 2);
              rects.push({{ enc, x, y, w, h, sx, sy }});
              off += 4;
            }} else {{
              statusEl.textContent = 'Unsupported RFB encoding: ' + enc;
              return;
            }}
          }}
          const frame = consume(off);
          for (const r of rects) {{
            if (r.enc === 0 && r.w > 0 && r.h > 0) {{
              const img = ctx.createImageData(r.w, r.h);
              const d = img.data;
              for (let p = 0, s = r.off; p < d.length; p += 4, s += 4) {{
                d[p]     = frame[s + 2]; // R
                d[p + 1] = frame[s + 1]; // G
                d[p + 2] = frame[s];     // B
                d[p + 3] = 255;          // A
              }}
              ctx.putImageData(img, r.x, r.y);
            }} else if (r.enc === 1 && r.w > 0 && r.h > 0) {{
              ctx.drawImage(canvas, r.sx, r.sy, r.w, r.h, r.x, r.y, r.w, r.h);
            }}
          }}
          requestFrame(true);
        }} else if (msgType === 2) {{
          consume(1); // Bell
        }} else if (msgType === 3) {{
          if (buf.length < 8) return;
          const len = u32(buf, 4);
          if (buf.length < 8 + len) return;
          consume(8 + len); // ServerCutText
        }} else {{
          return;
        }}
      }}
    }}
  }}

  function sendPointer(ev) {{
    if (state !== 'running') return;
    const rect = canvas.getBoundingClientRect();
    const x = Math.max(0, Math.min(fbW - 1, Math.round((ev.clientX - rect.left) * fbW / rect.width)));
    const y = Math.max(0, Math.min(fbH - 1, Math.round((ev.clientY - rect.top) * fbH / rect.height)));
    sendRaw([5, btnMask, (x >> 8) & 0xff, x & 0xff, (y >> 8) & 0xff, y & 0xff]);
  }}
  canvas.addEventListener('mousemove', sendPointer);
  canvas.addEventListener('mousedown', (ev) => {{
    canvas.focus();
    btnMask |= (1 << (ev.button === 2 ? 2 : ev.button === 1 ? 1 : 0));
    sendPointer(ev);
  }});
  canvas.addEventListener('mouseup', (ev) => {{
    btnMask &= ~(1 << (ev.button === 2 ? 2 : ev.button === 1 ? 1 : 0));
    sendPointer(ev);
  }});
  canvas.addEventListener('contextmenu', (ev) => ev.preventDefault());

  function keyToSym(ev) {{
    const map = {{
      Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Escape: 0xff1b,
      Delete: 0xffff, Home: 0xff50, Left: 0xff51, ArrowLeft: 0xff51,
      Up: 0xff52, ArrowUp: 0xff52, Right: 0xff53, ArrowRight: 0xff53,
      Down: 0xff54, ArrowDown: 0xff54, PageUp: 0xff55, PageDown: 0xff56,
      End: 0xff57, Shift: 0xffe1, Control: 0xffe3, Alt: 0xffe9
    }};
    if (map[ev.key]) return map[ev.key];
    if (ev.key.length === 1) return ev.key.charCodeAt(0);
    return 0;
  }}
  function sendKey(down, ev) {{
    if (state !== 'running') return;
    const sym = keyToSym(ev);
    if (!sym) return;
    ev.preventDefault();
    sendRaw([4, down ? 1 : 0, 0, 0, (sym >> 24) & 0xff, (sym >> 16) & 0xff, (sym >> 8) & 0xff, sym & 0xff]);
  }}
  canvas.addEventListener('keydown', (ev) => sendKey(true, ev));
  canvas.addEventListener('keyup', (ev) => sendKey(false, ev));

  function connect() {{
    if (ws) try {{ ws.close(); }} catch (_) {{}}
    buf = new Uint8Array(0);
    state = 'version';
    statusEl.textContent = 'Connecting...';
    ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {{ statusEl.textContent = 'Connected (RFB stream)'; }};
    ws.onmessage = (ev) => {{
      appendBuf(new Uint8Array(ev.data));
      processBuffer();
    }};
    ws.onclose = () => {{ statusEl.textContent = 'Disconnected'; }};
    ws.onerror = () => {{ statusEl.textContent = 'Connection error'; }};
  }}
  document.getElementById('reconnect').addEventListener('click', connect);
  connect();
}})();
</script>
</body>
</html>"#
    )
}

async fn app_viewer_handler(Path(id): Path<String>) -> Response {
    if !is_valid_sandbox_id(&id) {
        return (StatusCode::BAD_REQUEST, "invalid sandbox id").into_response();
    }
    Html(render_app_viewer(&id)).into_response()
}

async fn app_ws_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let permit = match state.ws_permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent display sessions",
            )
                .into_response()
        }
    };

    let sock_path = match resolve_display_socket(&state, &id).await {
        Ok(p) => p,
        Err((code, msg)) => return (code, msg).into_response(),
    };

    let unix = match UnixStream::connect(&sock_path).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("failed to connect display socket: {e}"),
            )
                .into_response()
        }
    };

    ws.max_frame_size(MAX_WS_FRAME_BYTES)
        .max_message_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            bridge_ws_unix(socket, unix).await;
        })
}

async fn bridge_ws_unix(mut ws: WebSocket, unix: UnixStream) {
    let (mut u_read, mut u_write) = unix.into_split();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(WS_IDLE_TIMEOUT) => break,
            ws_msg = ws.recv() => {
                match ws_msg {
                    Some(Ok(Message::Binary(data))) => {
                        match tokio::time::timeout(WS_WRITE_TIMEOUT, u_write.write_all(&data)).await {
                            Ok(Ok(())) => {}
                            _ => break,
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = tokio::time::timeout(WS_WRITE_TIMEOUT, ws.send(Message::Pong(p))).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            n = u_read.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        match tokio::time::timeout(
                            WS_WRITE_TIMEOUT,
                            ws.send(Message::Binary(buf[..n].to_vec().into())),
                        ).await {
                            Ok(Ok(())) => {}
                            _ => break,
                        }
                    }
                }
            }
        }
    }
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/style.css", get(style_handler))
        .route("/app/{id}", get(app_viewer_handler))
        .route("/app/{id}/ws", get(app_ws_handler))
        .route("/api/dashboard", get(dashboard_handler))
        .route("/api/sandboxes", get(sandbox_list_handler))
        .route("/api/sandboxes/{id}", delete(sandbox_delete_handler))
        .route("/api/sandboxes/{id}/logs", get(sandbox_logs_handler))
        .route("/api/egress", get(egress_get_handler))
        .route("/api/egress", put(egress_set_handler))
        .route("/api/exts", get(ext_list_handler))
        .route("/api/exts/{name}", get(ext_get_handler))
        .route("/api/exts/{name}/enabled", post(ext_set_enabled_handler))
        .route(
            "/api/exts/{name}/permissions",
            post(ext_set_permissions_handler),
        )
        .route("/api/exts/{name}/config", post(ext_set_config_handler))
        .route("/api/exts/{name}/restart", post(ext_restart_handler))
        .route("/api/exts/{name}/logs", get(ext_logs_handler))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let state_dir = args.state_dir.unwrap_or_else(default_state_dir);
    let sock_path = args.admin_sock.unwrap_or_else(default_admin_sock);
    let token = match args.token {
        Some(t) if !t.trim().is_empty() => t,
        _ => generate_token(),
    };

    eprintln!(
        "ctnode-ui listening on http://{}/?token={}",
        args.listen, token
    );
    eprintln!("ctnode-ui admin socket: {}", sock_path.display());

    let state = Arc::new(AppState {
        admin: AdminClient::new(sock_path),
        state_dir,
        token,
        ws_permits: Arc::new(Semaphore::new(MAX_WS_CONNS)),
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&args.listen)
        .await
        .expect("failed to bind listen address");
    axum::serve(listener, app).await.expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream, UnixListener};

    async fn spawn_test_server(sock: PathBuf, token: &str) -> std::net::SocketAddr {
        spawn_test_server_with_state(sock, std::env::temp_dir(), token).await
    }

    async fn spawn_test_server_with_state(
        sock: PathBuf,
        state_dir: PathBuf,
        token: &str,
    ) -> std::net::SocketAddr {
        let state = Arc::new(AppState {
            admin: AdminClient::new(sock),
            state_dir,
            token: token.to_string(),
            ws_permits: Arc::new(Semaphore::new(MAX_WS_CONNS)),
        });
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        addr
    }

    async fn http_raw(addr: std::net::SocketAddr, raw_req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw_req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    }

    fn temp_sock(tag: &str) -> PathBuf {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ctnode-ui-http-{tag}-{pid}-{nanos}.sock"))
    }

    #[tokio::test]
    async fn auth_rejects_missing_token_and_accepts_query_cookie_bearer() {
        let sock = temp_sock("auth");
        let addr = spawn_test_server(sock, "secret123").await;

        // 1. No token -> 401
        let r1 = http_raw(addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
        assert!(r1.starts_with("HTTP/1.1 401"), "expected 401, got: {r1}");

        // 2. Query token -> 302 + Set-Cookie
        let r2 = http_raw(
            addr,
            "GET /?token=secret123 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 302"), "expected 302, got: {r2}");
        assert!(r2.contains("ctnode_ui_token=secret123"));
        assert!(r2.contains("HttpOnly"));

        // 3. Bearer token -> 200
        let r3 = http_raw(
            addr,
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 200"), "expected 200, got: {r3}");
        assert!(r3.contains("ctnode"));

        // 4. Cookie token -> 200
        let r4 = http_raw(
            addr,
            "GET /style.css HTTP/1.1\r\nHost: localhost\r\nCookie: ctnode_ui_token=secret123\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r4.starts_with("HTTP/1.1 200"), "expected 200, got: {r4}");
    }

    #[tokio::test]
    async fn dashboard_reports_offline_when_daemon_not_running() {
        let sock = temp_sock("offline");
        let addr = spawn_test_server(sock, "tok").await;

        let resp = http_raw(
            addr,
            "GET /api/dashboard HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 503"), "expected 503, got: {resp}");
        assert!(resp.contains("\"daemon_offline\":true"));
    }

    #[tokio::test]
    async fn api_routes_proxy_to_admin_uds() {
        let sock = temp_sock("proxy");
        let listener = UnixListener::bind(&sock).unwrap();

        let mock = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req["op"].as_str().unwrap_or("") {
                    "ext_set_permissions" => json!({
                        "id": "1",
                        "ok": true,
                        "data": {
                            "id": req["params"]["id"],
                            "granted_permissions": req["params"]["granted_permissions"]
                        }
                    }),
                    "ext_list" => json!({
                        "id": "1",
                        "ok": true,
                        "data": [{"name": "demo", "enabled": true}]
                    }),
                    _ => json!({"id": "1", "ok": false, "error": "unexpected op"}),
                };
                write_half
                    .write_all(format!("{resp}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });

        let addr = spawn_test_server(sock.clone(), "tok").await;

        let r1 = http_raw(
            addr,
            "GET /api/exts HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 200"), "expected 200, got: {r1}");
        assert!(r1.contains("\"demo\""));

        let body = r#"{"granted_permissions":["fs_read","net"]}"#;
        let req2 = format!(
            "POST /api/exts/demo/permissions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let r2 = http_raw(addr, &req2).await;
        assert!(r2.starts_with("HTTP/1.1 200"), "expected 200, got: {r2}");
        assert!(r2.contains("\"fs_read\""));

        mock.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn display_socket_path_validation_blocks_traversal_symlinks_and_other_sockets() {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("ctnode-ui-val-{pid}-{nanos}"));
        let sb_dir = base.join("sandboxes/sb1");
        let sb2_dir = base.join("sandboxes/sb2");
        let admin_dir = base.join("admin");
        std::fs::create_dir_all(&sb_dir).unwrap();
        std::fs::create_dir_all(&sb2_dir).unwrap();
        std::fs::create_dir_all(&admin_dir).unwrap();

        let good = sb_dir.join("display.sock");
        let qmp = sb_dir.join("qmp.sock");
        let admin_sock = admin_dir.join("ctnode-admin.sock");
        let other_sb = sb2_dir.join("display.sock");
        std::fs::write(&good, b"").unwrap();
        std::fs::write(&qmp, b"").unwrap();
        std::fs::write(&admin_sock, b"").unwrap();
        std::fs::write(&other_sb, b"").unwrap();

        // Symlink inside sb_dir pointing to admin_sock
        let symlink_path = sb_dir.join("link.sock");
        std::os::unix::fs::symlink(&admin_sock, &symlink_path).unwrap();

        assert!(validate_display_socket_path(&base, "sb1", &good).is_ok());
        assert!(validate_display_socket_path(&base, "sb1", FsPath::new("relative/display.sock")).is_err());
        assert!(validate_display_socket_path(&base, "sb1", &base.join("sandboxes/../etc/passwd")).is_err());
        assert!(validate_display_socket_path(&base, "sb1", FsPath::new("/etc/hosts")).is_err());
        // Must reject qmp.sock, admin.sock, another sandbox's display.sock, and symlinks
        assert!(validate_display_socket_path(&base, "sb1", &qmp).is_err());
        assert!(validate_display_socket_path(&base, "sb1", &admin_sock).is_err());
        assert!(validate_display_socket_path(&base, "sb1", &other_sb).is_err());
        assert!(validate_display_socket_path(&base, "sb1", &symlink_path).is_err());

        // Strict sandbox id allowlist [A-Za-z0-9_-]{1,64}
        assert!(!is_valid_sandbox_id(""));
        assert!(!is_valid_sandbox_id("../escape"));
        assert!(!is_valid_sandbox_id("a/b"));
        assert!(!is_valid_sandbox_id("sb.1"));
        assert!(!is_valid_sandbox_id("sb'1"));
        assert!(!is_valid_sandbox_id("sb\n1"));
        assert!(!is_valid_sandbox_id(&"a".repeat(65)));
        assert!(is_valid_sandbox_id("vm-123_abc"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn app_viewer_and_ws_bridge_proxies_rfb_over_unix_socket() {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let state_dir = std::env::temp_dir().join(format!("ctnode-ui-ws-{pid}-{nanos}"));
        let sb_dir = state_dir.join("sandboxes/test-gui");
        std::fs::create_dir_all(&sb_dir).unwrap();
        let display_sock = sb_dir.join("display.sock");

        let unix_listener = UnixListener::bind(&display_sock).unwrap();
        let mock_vnc = tokio::spawn(async move {
            let (mut stream, _) = unix_listener.accept().await.unwrap();
            // Send RFB server greeting
            stream.write_all(b"RFB 003.008\n").await.unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            // Echo back client RFB bytes
            stream.write_all(&buf[..n]).await.unwrap();
        });

        let admin_sock = temp_sock("ws-admin");
        let addr = spawn_test_server_with_state(admin_sock, state_dir.clone(), "tok").await;

        // 1. Viewer page without token -> 401
        let r_unauth = http_raw(
            addr,
            "GET /app/test-gui HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_unauth.starts_with("HTTP/1.1 401"));

        // 2. Viewer page with token -> 200 HTML
        let r_html = http_raw(
            addr,
            "GET /app/test-gui HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_html.starts_with("HTTP/1.1 200"));
        assert!(r_html.contains("/app/test-gui/ws"));

        // 3. WS without token -> 401
        let r_ws_unauth = http_raw(
            addr,
            "GET /app/test-gui/ws HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_ws_unauth.starts_with("HTTP/1.1 401"));

        // 4. WS with token -> 101 Switching Protocols + bidirectional binary RFB bridge
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let upgrade_req = concat!(
            "GET /app/test-gui/ws HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Authorization: Bearer tok\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n\r\n"
        );
        tcp.write_all(upgrade_req.as_bytes()).await.unwrap();

        // Read HTTP 101 response headers
        let mut resp_buf = Vec::new();
        let mut tmp = [0u8; 1];
        while !resp_buf.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut tmp).await.unwrap();
            resp_buf.push(tmp[0]);
        }
        let headers = String::from_utf8_lossy(&resp_buf);
        assert!(
            headers.starts_with("HTTP/1.1 101"),
            "expected 101, got: {headers}"
        );

        // Read first server binary frame: "RFB 003.008\n" (12 bytes)
        let mut hdr = [0u8; 2];
        tcp.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0] & 0x0f, 0x02, "expected binary frame opcode");
        let len = (hdr[1] & 0x7f) as usize;
        let mut payload = vec![0u8; len];
        tcp.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"RFB 003.008\n");

        // Send masked client binary frame: "PING"
        let msg = b"PING";
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut frame = vec![0x82u8, 0x80 | (msg.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, b) in msg.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        tcp.write_all(&frame).await.unwrap();

        // Read echoed server binary frame: "PING"
        tcp.read_exact(&mut hdr).await.unwrap();
        let echo_len = (hdr[1] & 0x7f) as usize;
        let mut echo_payload = vec![0u8; echo_len];
        tcp.read_exact(&mut echo_payload).await.unwrap();
        assert_eq!(&echo_payload, b"PING");

        drop(tcp);
        mock_vnc.await.unwrap();
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn index_lists_gui_apps_with_links() {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let state_dir = std::env::temp_dir().join(format!("ctnode-ui-gui-list-{pid}-{nanos}"));
        let sb_dir = state_dir.join("sandboxes/steam");
        std::fs::create_dir_all(&sb_dir).unwrap();
        std::fs::write(sb_dir.join("display.sock"), b"").unwrap();

        let admin_sock = temp_sock("gui-list-admin");
        let addr = spawn_test_server_with_state(admin_sock, state_dir.clone(), "tok").await;

        let resp = http_raw(
            addr,
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "expected 200, got: {resp}");
        assert!(resp.contains("/app/steam"), "expected /app/steam link in index");

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
