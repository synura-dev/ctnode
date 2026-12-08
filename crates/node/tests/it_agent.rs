//! Agent vs a fake server (axum WS on loopback) and a fake Runtime. No podman.
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::{routing::get, Router};
use ctcommon::proto::*;
use ctcommon::*;
use ctnode::agent::{self, Backoff, NoHooks, Outbox};
use ctnode::join::NodeCreds;
use ctnode::monitor::{self, MonitorCfg};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SECRET: &str = "sekret";

#[derive(Default)]
struct Fake {
    stopped: Mutex<Vec<String>>,
    disk: u64,
    unknown: bool,
}
#[async_trait::async_trait]
impl Runtime for Fake {
    async fn create(&self, _: &SandboxSpec) -> RtResult<String> {
        Ok("c".into())
    }
    async fn start(&self, _: &str) -> RtResult<()> {
        Ok(())
    }
    async fn stop(&self, id: &str, _: u64) -> RtResult<()> {
        self.stopped.lock().unwrap().push(id.into());
        Ok(())
    }
    async fn restart(&self, _: &str) -> RtResult<()> {
        Ok(())
    }
    async fn remove(&self, _: &str, _: bool) -> RtResult<()> {
        Ok(())
    }
    async fn find(&self, _: &str) -> RtResult<Option<String>> {
        Ok(None)
    }
    async fn list(&self) -> RtResult<Vec<SandboxState>> {
        Ok(vec![SandboxState {
            key: "k1".into(),
            id: "id1".into(),
            state: "running".into(),
        }])
    }
    async fn inspect(&self, _: &str) -> RtResult<SandboxInfo> {
        Err(RtError::NotFound)
    }
    async fn logs(&self, _: &str, _: u32) -> RtResult<Vec<u8>> {
        Ok(vec![])
    }
    async fn stats(&self, _: &str) -> RtResult<serde_json::Value> {
        Ok(serde_json::json!({}))
    }
    async fn disk_used(&self, _: &str) -> RtResult<Option<u64>> {
        Ok(if self.unknown { None } else { Some(self.disk) })
    }
    async fn exec(&self, _: &str, _: ExecReq) -> RtResult<ExecOut> {
        Err(RtError::NotFound)
    }
    async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> RtResult<()> {
        Ok(())
    }
    async fn capacity(&self) -> RtResult<NodeCapacity> {
        Ok(NodeCapacity {
            cpus: 1.0,
            memory_bytes: 1,
            disk_bytes: 1,
            ram_used_pct: None,
        })
    }
}

fn proof(dialed: &str, nonce: &str) -> String {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(SECRET.as_bytes()).unwrap();
    m.update(node_proof_msg(&normalize_server_url(dialed).unwrap(), "n1", nonce).as_bytes());
    m.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn recv<T: serde::de::DeserializeOwned>(ws: &mut WebSocket) -> T {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => return decode(t.as_str()).unwrap(),
            Message::Ping(_) | Message::Pong(_) => {}
            m => panic!("unexpected {m:?}"),
        }
    }
}
async fn send(ws: &mut WebSocket, m: &ServerMsg) {
    ws.send(Message::Text(encode(m).unwrap().into()))
        .await
        .unwrap();
}

/// Serves `/node/ws`; `h` runs once per connection.
async fn serve<F, Fut>(h: F) -> url::Url
where
    F: Fn(WebSocket, String) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let dialed = format!("ws://127.0.0.1:{port}/node/ws");
    let app = Router::new().route(
        "/node/ws",
        get(move |u: WebSocketUpgrade| async move { u.on_upgrade(move |w| h(w, dialed)) }),
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://127.0.0.1:{port}/node").parse().unwrap()
}

fn creds(server: url::Url) -> NodeCreds {
    NodeCreds {
        server,
        node_id: "n1".into(),
        node_token: "tok".into(),
        server_secret: SECRET.into(),
    }
}

/// Hello -> Proof (good unless `bad`) -> returns Auth.ok
async fn handshake(ws: &mut WebSocket, bad: bool, dialed: &str) -> bool {
    let NodeMsg::Hello { nonce, node_id, .. } = recv(ws).await else {
        panic!("hello")
    };
    assert_eq!(node_id, "n1");
    let hmac = if bad {
        proof(dialed, "wrong-nonce")
    } else {
        proof(dialed, &nonce)
    };
    send(ws, &ServerMsg::Proof { hmac }).await;
    let NodeMsg::Auth { ok } = recv(ws).await else {
        panic!("auth")
    };
    ok
}

#[tokio::test]
async fn agent_rejects_bad_server_proof() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let url = serve(move |mut ws, d| {
        let tx = tx.clone();
        async move {
            let ok = handshake(&mut ws, true, &d).await;
            let _ = tx.send(ok);
            // a rejected agent must not serve requests
            send(
                &mut ws,
                &ServerMsg::Req {
                    id: 1,
                    op: RpcOp::List {},
                },
            )
            .await;
            let got = tokio::time::timeout(Duration::from_millis(500), ws.recv()).await;
            let _ = tx.send(matches!(got, Ok(Some(Ok(Message::Text(_))))));
        }
    })
    .await;
    let outbox: Outbox = Default::default();
    let r = agent::session(
        &creds(url),
        Arc::new(Fake::default()),
        Arc::new(NoHooks),
        &outbox,
    )
    .await;
    assert!(r.unwrap_err().to_string().contains("proof"));
    assert!(
        !rx.recv().await.unwrap(),
        "agent must answer Auth{{ok:false}}"
    );
    assert!(!rx.recv().await.unwrap(), "no Resp after rejected proof");
}

#[tokio::test]
async fn agent_runs_rpc_against_fake_runtime() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let url = serve(move |mut ws, d| {
        let tx = tx.clone();
        async move {
            assert!(handshake(&mut ws, false, &d).await);
            send(
                &mut ws,
                &ServerMsg::Req {
                    id: 42,
                    op: RpcOp::List {},
                },
            )
            .await;
            let NodeMsg::Resp { id, result } = recv(&mut ws).await else {
                panic!("resp")
            };
            let _ = tx.send((id, result));
        }
    })
    .await;
    let outbox: Outbox = Default::default();
    let _ = agent::session(
        &creds(url),
        Arc::new(Fake::default()),
        Arc::new(NoHooks),
        &outbox,
    )
    .await;
    let (id, res) = rx.recv().await.unwrap();
    assert_eq!(id, 42);
    assert_eq!(
        res,
        Ok(RpcOk::List {
            items: vec![SandboxState {
                key: "k1".into(),
                id: "id1".into(),
                state: "running".into()
            }]
        })
    );
}

#[tokio::test]
async fn agent_reconnects_after_drop() {
    let n = Arc::new(Mutex::new(0u32));
    let n2 = n.clone();
    let url = serve(move |mut ws, d| {
        let n = n2.clone();
        async move {
            if handshake(&mut ws, false, &d).await {
                *n.lock().unwrap() += 1;
            }
            // drop the socket right away
        }
    })
    .await;
    let h = tokio::spawn(agent::run_loop(
        creds(url),
        Arc::new(Fake::default()),
        Arc::new(NoHooks),
        Default::default(),
        Backoff {
            min: Duration::from_millis(50),
            max: Duration::from_millis(200),
        },
    ));
    for _ in 0..100 {
        if *n.lock().unwrap() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    h.abort();
    assert!(
        *n.lock().unwrap() >= 2,
        "reconnected {} times",
        *n.lock().unwrap()
    );
}

/// list() never returns: in-flight requests pile up unless the agent applies back-pressure.
struct Stuck;
#[async_trait::async_trait]
impl Runtime for Stuck {
    async fn create(&self, _: &SandboxSpec) -> RtResult<String> {
        Ok("c".into())
    }
    async fn start(&self, _: &str) -> RtResult<()> {
        Ok(())
    }
    async fn stop(&self, _: &str, _: u64) -> RtResult<()> {
        Ok(())
    }
    async fn restart(&self, _: &str) -> RtResult<()> {
        Ok(())
    }
    async fn remove(&self, _: &str, _: bool) -> RtResult<()> {
        Ok(())
    }
    async fn find(&self, _: &str) -> RtResult<Option<String>> {
        Ok(None)
    }
    async fn list(&self) -> RtResult<Vec<SandboxState>> {
        std::future::pending::<()>().await;
        Ok(vec![])
    }
    async fn inspect(&self, _: &str) -> RtResult<SandboxInfo> {
        Err(RtError::NotFound)
    }
    async fn logs(&self, _: &str, _: u32) -> RtResult<Vec<u8>> {
        Ok(vec![])
    }
    async fn stats(&self, _: &str) -> RtResult<serde_json::Value> {
        Ok(serde_json::json!({}))
    }
    async fn disk_used(&self, _: &str) -> RtResult<Option<u64>> {
        Ok(None)
    }
    async fn exec(&self, _: &str, _: ExecReq) -> RtResult<ExecOut> {
        Err(RtError::NotFound)
    }
    async fn archive_put(&self, _: &str, _: &str, _: Vec<u8>) -> RtResult<()> {
        Ok(())
    }
    async fn capacity(&self) -> RtResult<NodeCapacity> {
        Ok(NodeCapacity {
            cpus: 1.0,
            memory_bytes: 1,
            disk_bytes: 1,
            ram_used_pct: None,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backpressure_bounds_spawned_tasks() {
    let url = serve(move |mut ws, d| async move {
        assert!(handshake(&mut ws, false, &d).await);
        for id in 0..400u64 {
            send(
                &mut ws,
                &ServerMsg::Req {
                    id,
                    op: RpcOp::List {},
                },
            )
            .await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    })
    .await;
    let outbox: Outbox = Default::default();
    let h = tokio::spawn(async move {
        agent::session(&creds(url), Arc::new(Stuck), Arc::new(NoHooks), &outbox).await
    });
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let alive = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    h.abort();
    assert!(
        alive < 80,
        "{alive} tasks alive: requests are spawned without back-pressure"
    );
}

#[tokio::test]
async fn monitor_disk_over_event() {
    let rt = Fake {
        disk: 1100,
        ..Default::default()
    };
    let limits: HashMap<String, (u64, bool)> = [("k1".to_string(), (1000u64, true))].into();
    let cfg = MonitorCfg {
        disk_fails_stop: 2,
        ..Default::default()
    };
    let mut fails = HashMap::new();
    // disk_used (layer + work) = 1100 > 1000: first strike only
    assert!(monitor::tick(&rt, &limits, &mut fails, &cfg)
        .await
        .is_empty());
    assert!(rt.stopped.lock().unwrap().is_empty());
    let ev = monitor::tick(&rt, &limits, &mut fails, &cfg).await;
    assert_eq!(
        ev,
        vec![
            NodeEvent::DiskOver { key: "k1".into() },
            NodeEvent::Stopped { key: "k1".into() }
        ]
    );
    assert_eq!(*rt.stopped.lock().unwrap(), vec!["id1".to_string()]);
    // under the limit resets the counter and stops nothing
    let rt2 = Fake {
        disk: 100,
        ..Default::default()
    };
    assert!(monitor::tick(&rt2, &limits, &mut fails, &cfg)
        .await
        .is_empty());
    assert!(rt2.stopped.lock().unwrap().is_empty());
}

#[tokio::test]
async fn monitor_stops_at_once_when_far_over_limit() {
    // 1300 > 1.25 x 1000: first tick stops
    let rt = Fake {
        disk: 1300,
        ..Default::default()
    };
    let limits: HashMap<String, (u64, bool)> = [("k1".to_string(), (1000u64, true))].into();
    let cfg = MonitorCfg::default();
    let ev = monitor::tick(&rt, &limits, &mut HashMap::new(), &cfg).await;
    assert_eq!(
        ev,
        vec![
            NodeEvent::DiskOver { key: "k1".into() },
            NodeEvent::Stopped { key: "k1".into() }
        ]
    );
}

#[tokio::test]
async fn monitor_needs_two_ticks_when_slightly_over_limit() {
    // 1200 <= 1.25 x 1000: second consecutive tick stops
    let rt = Fake {
        disk: 1200,
        ..Default::default()
    };
    let limits: HashMap<String, (u64, bool)> = [("k1".to_string(), (1000u64, true))].into();
    let cfg = MonitorCfg::default();
    let mut fails = HashMap::new();
    assert!(monitor::tick(&rt, &limits, &mut fails, &cfg)
        .await
        .is_empty());
    let ev = monitor::tick(&rt, &limits, &mut fails, &cfg).await;
    assert_eq!(ev.len(), 2);
}

#[tokio::test]
async fn monitor_measurement_failure_keeps_strike_counter() {
    let limits: HashMap<String, (u64, bool)> = [("k1".to_string(), (1000u64, true))].into();
    let cfg = MonitorCfg::default();
    let mut fails = HashMap::new();
    let over = Fake {
        disk: 1200,
        ..Default::default()
    };
    assert!(monitor::tick(&over, &limits, &mut fails, &cfg)
        .await
        .is_empty());
    // du fails/times out: unknown size must not reset the counter (cannot dodge the cap by breaking du)
    let blind = Fake {
        unknown: true,
        ..Default::default()
    };
    assert!(monitor::tick(&blind, &limits, &mut fails, &cfg)
        .await
        .is_empty());
    assert_eq!(fails.get("k1"), Some(&1));
    assert_eq!(
        monitor::tick(&over, &limits, &mut fails, &cfg).await.len(),
        2,
        "second over-limit check still stops"
    );
}

#[tokio::test]
async fn persistent_unmeasurable_disk_stops_sandbox() {
    let rt = Fake::default();
    let limits: HashMap<String, (u64, bool)> = [("k1".to_string(), (1000u64, true))].into();
    // du can never succeed (volume path does not exist): after 2 failed passes the sandbox is stopped
    let meter = monitor::WorkMeter::with(
        "/nonexistent".into(),
        Duration::ZERO,
        Duration::from_secs(5),
    );
    assert!(monitor::refresh(&rt, &meter, &limits, 3, 2)
        .await
        .is_empty());
    assert!(rt.stopped.lock().unwrap().is_empty());
    let ev = monitor::refresh(&rt, &meter, &limits, 3, 2).await;
    assert_eq!(
        ev,
        vec![
            NodeEvent::DiskUnmeasurable { key: "k1".into() },
            NodeEvent::Stopped { key: "k1".into() }
        ]
    );
    assert_eq!(*rt.stopped.lock().unwrap(), vec!["id1".to_string()]);
}

#[tokio::test]
async fn unknown_server_message_does_not_drop_the_session() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let url = serve(move |mut ws, d| {
        let tx = tx.clone();
        async move {
            assert!(handshake(&mut ws, false, &d).await);
            // unknown op with a readable id -> error for that id; unreadable frame -> skipped
            ws.send(Message::Text(
                r#"{"t":"req","id":7,"op":{"op":"pkg_cache_future"}}"#.into(),
            ))
            .await
            .unwrap();
            ws.send(Message::Text(r#"{"t":"from_the_future"}"#.into()))
                .await
                .unwrap();
            send(
                &mut ws,
                &ServerMsg::Req {
                    id: 8,
                    op: RpcOp::List {},
                },
            )
            .await;
            for _ in 0..2 {
                let NodeMsg::Resp { id, result } = recv(&mut ws).await else {
                    panic!("resp")
                };
                let _ = tx.send((id, result));
            }
        }
    })
    .await;
    let outbox: Outbox = Default::default();
    let _ = agent::session(
        &creds(url),
        Arc::new(Fake::default()),
        Arc::new(NoHooks),
        &outbox,
    )
    .await;
    let (id, res) = rx.recv().await.unwrap();
    assert_eq!(
        (id, res),
        (7, Err(RtError::Rejected("unsupported_op".into())))
    );
    let (id, res) = rx.recv().await.unwrap();
    assert_eq!(id, 8);
    assert!(
        res.is_ok(),
        "session keeps serving after the unknown frames"
    );
}

/// creds.server is the public URL (unreachable here); dial points at the loopback fake. The server proves over creds.server.
#[tokio::test]
async fn dial_connects_to_loopback_but_proof_binds_to_creds_server() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let dial = serve(move |mut ws, _local| {
        let tx = tx.clone();
        async move {
            let ok = handshake(&mut ws, false, "wss://sandbox.example/node/ws").await;
            let _ = tx.send(ok);
        }
    })
    .await;
    let server: url::Url = "https://sandbox.example/node".parse().unwrap();
    let outbox: Outbox = Default::default();
    let _ = agent::session_with(
        &creds(server),
        Arc::new(Fake::default()),
        Arc::new(NoHooks),
        &outbox,
        None,
        Some(&dial),
    )
    .await;
    assert!(
        rx.recv().await.unwrap(),
        "proof over creds.server must be accepted when dialing loopback"
    );
}

#[tokio::test]
async fn dial_non_loopback_is_refused_before_connecting() {
    let server: url::Url = "https://sandbox.example/node".parse().unwrap();
    let dial: url::Url = "http://10.1.2.3/node".parse().unwrap();
    let outbox: Outbox = Default::default();
    let r = agent::session_with(
        &creds(server),
        Arc::new(Fake::default()),
        Arc::new(NoHooks),
        &outbox,
        None,
        Some(&dial),
    )
    .await;
    assert!(r.unwrap_err().to_string().contains("loopback"));
}
