mod admin_client;

use admin_client::{AdminClient, AdminError};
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
use std::path::PathBuf;
use std::sync::Arc;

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

    /// Auth token (auto-generated if empty)
    #[arg(long, env = "CTNODE_UI_TOKEN")]
    token: Option<String>,
}

#[derive(Clone)]
struct AppState {
    admin: AdminClient,
    token: String,
}

fn default_admin_sock() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/state/ctnode/admin/ctnode-admin.sock")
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
            resp.headers_mut()
                .insert(LOCATION, HeaderValue::from_static("/"));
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

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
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

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/style.css", get(style_handler))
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
        token,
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
        let state = Arc::new(AppState {
            admin: AdminClient::new(sock),
            token: token.to_string(),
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
                            "name": req["params"]["name"],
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
}
