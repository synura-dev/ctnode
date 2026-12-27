//! Smoke test of the three runtimes: create -> exec -> isolation checks -> stop -> remove.
//! Gate: `CTNODE_IT_RUNTIMES=crun,podman,gvisor`. A listed runtime with a missing binary/socket/image PANICS.
//! Nothing is downloaded: `IMG` must already be cached (ctnode image store for crun/gvisor, podman storage for podman).
//! Run with `--test-threads=1`.
mod common;

use ctcommon::{ExecOut, ExecReq, Runtime, SandboxSpec};
use ctnode::crun_direct::{self, image_store::ImageStore, CrunDirectCfg, CrunDirectDriver};
use ctnode::layout::HomeLayout;
use ctnode::runsc_direct::{RunscDirectCfg, RunscDirectDriver};
use serde_json::json;
#[cfg(feature = "runtime-podman")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const IMG: &str = "docker.io/library/alpine:3.22.8";
const MARKER: &str = "HOST-ONLY-MARKER-9a41";
/// Outside address for the egress check (numeric: no DNS involved).
const OUTSIDE: &str = "1.1.1.1";

/// Is `name` listed in `CTNODE_IT_RUNTIMES`? Unknown names panic so a typo cannot turn into a skip.
fn wanted(name: &str) -> bool {
    let list = common::it_env("CTNODE_IT_RUNTIMES").unwrap_or_default();
    let list: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for n in &list {
        assert!(
            ["crun", "podman", "gvisor"].contains(n),
            "CTNODE_IT_RUNTIMES: unknown runtime {n:?}"
        );
        assert!(
            *n != "podman" || cfg!(feature = "runtime-podman"),
            "CTNODE_IT_RUNTIMES lists podman but this build has no feature runtime-podman"
        );
    }
    let yes = list.contains(&name);
    if !yes {
        eprintln!("{name}: skipped: set CTNODE_IT_RUNTIMES");
    }
    yes
}

fn key(t: &str) -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("l-t9-{t}-{:x}{n:x}", std::process::id())
}

fn spec(key: &str) -> SandboxSpec {
    serde_json::from_value(json!({"key": key, "image": IMG, "cpus": 0.5, "cpu_weight": 50,
        "memory_bytes": 256u64 << 20, "swap_bytes": 0, "pids": 128, "nofile": 1024,
        "disk_bytes": 1u64 << 30, "egress": "proxy_allowlist", "labels": {"ct.test.run": "t9a"}}))
    .unwrap()
}

/// Force-removes the sandbox (container + cgroup) on drop, also after a panic or a failed create.
/// Needs a multi-thread test runtime: the driver's forwarder tasks must keep running while this blocks.
struct Guard {
    rt: Arc<dyn Runtime>,
    id: String,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let (rt, id) = (self.rt.clone(), self.id.clone());
        let _ = std::thread::spawn(move || {
            let r = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            r.block_on(async {
                let t = Duration::from_secs(60);
                match tokio::time::timeout(t, rt.remove(&id, true)).await {
                    Ok(Ok(())) | Ok(Err(ctcommon::RtError::NotFound)) => {}
                    other => eprintln!("cleanup of {id} failed: {other:?}"),
                }
            });
        })
        .join();
    }
}

async fn sh(rt: &dyn Runtime, id: &str, script: &str) -> ExecOut {
    rt.exec(
        id,
        ExecReq {
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
            workdir: None,
            env: vec![],
            timeout_secs: 40,
            cap: 65536,
        },
    )
    .await
    .expect("exec")
}

fn text(o: &ExecOut) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

async fn smoke(rt: Arc<dyn Runtime>, name: &str) {
    // without host connectivity "egress blocked" would pass for the wrong reason
    std::net::TcpStream::connect_timeout(
        &format!("{OUTSIDE}:80").parse().unwrap(),
        Duration::from_secs(5),
    )
    .expect("host cannot reach the outside address, egress check would be meaningless");
    let host = tempfile::tempdir().unwrap();
    let secret = host.path().join("host-only");
    std::fs::write(&secret, MARKER).unwrap();

    let k = key(name);
    let mut guard = Guard {
        rt: rt.clone(),
        id: k.clone(),
    };
    let t = std::time::Instant::now();
    let id = rt.create(&spec(&k)).await.expect("create");
    eprintln!("{name}: create took {} ms", t.elapsed().as_millis());
    guard.id = id.clone();

    let o = sh(rt.as_ref(), &id, "echo ok").await;
    assert_eq!(o.exit_code, Some(0), "{}", text(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "ok");

    // with the proxy env, without it, and a raw TCP request that does not depend on wget/TLS
    let egress = format!(
        "command -v wget >/dev/null && command -v nc >/dev/null || exit 9
         wget -T 5 -qO /dev/null http://{OUTSIDE}/ && echo REACHED
         unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY
         wget -T 5 -qO /dev/null http://{OUTSIDE}/ && echo REACHED
         printf 'GET / HTTP/1.0\\r\\n\\r\\n' | nc -w 5 {OUTSIDE} 80 | grep -q HTTP/ && echo REACHED
         echo checked"
    );
    let o = sh(rt.as_ref(), &id, &egress).await;
    let out = text(&o);
    assert!(
        out.contains("checked"),
        "egress probe did not run: {:?} {out}",
        o.exit_code
    );
    assert!(!out.contains("REACHED"), "egress not blocked: {out}");

    let p = secret.display();
    let o = sh(
        rt.as_ref(),
        &id,
        &format!("cat '{p}'; cat '/proc/1/root{p}'; echo checked"),
    )
    .await;
    let out = text(&o);
    assert!(out.contains("checked"), "host file probe did not run: {out}");
    assert!(!out.contains(MARKER), "host file readable from the sandbox");

    rt.stop(&id, 5).await.expect("stop");
    rt.remove(&id, true).await.expect("remove");
    assert_eq!(rt.find(&k).await.expect("find"), None, "still listed");
}

/// Layer directories of the cached `IMG`; panics instead of pulling.
fn cached_layers(layout: &HomeLayout) -> Vec<PathBuf> {
    let store = ImageStore::new(layout.clone());
    let meta = store
        .get_cached(IMG)
        .expect("read ctnode image store")
        .unwrap_or_else(|| {
            panic!(
                "image {IMG} is not in the ctnode image store under {} (this test never pulls)",
                layout.home_dir().display()
            )
        });
    meta.layers
        .iter()
        .map(|h| store.layer_dir(h).expect("layer dir"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn crun_direct_smoke() {
    if !wanted("crun") {
        return;
    }
    let crun = crun_direct::detect_crun_bin()
        .expect("crun binary missing (install crun or set CTNODE_CRUN_BIN)");
    assert!(
        crun_direct::detect_pasta_bin().is_some(),
        "pasta binary missing (install passt or set CTNODE_PASTA_BIN)"
    );
    let layout = HomeLayout::from_env();
    cached_layers(&layout);
    let tmp = tempfile::tempdir().unwrap();

    let table = Arc::new(ctnode::wire::SandboxTable::default());
    let pc = ctnode::egress::proxy::ProxyCfg::new(([127, 0, 0, 1], 0).into());
    let (addr, _proxy) = ctnode::egress::proxy::serve_bound(pc, table.clone())
        .await
        .expect("egress proxy");

    let mut cfg = CrunDirectCfg::new(tmp.path().join("crun"), tmp.path().join("rootfs"));
    cfg.crun_bin = crun;
    cfg.layout = Some(layout);
    cfg.secrets_dir = Some(tmp.path().join("secrets"));
    cfg.egress_table = Some(table);
    cfg.proxy_port = addr.port();
    smoke(Arc::new(CrunDirectDriver::new(cfg)), "crun").await;
}

#[cfg(feature = "runtime-podman")]
#[tokio::test(flavor = "multi_thread")]
async fn podman_smoke() {
    use ctnode::local::LocalPodman;
    use ctnode::podman::Podman;
    use ctnode::recipe::NodeRecipe;

    if !wanted("podman") {
        return;
    }
    let sock = common::it_env("CTNODE_IT_SOCKET")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("XDG_RUNTIME_DIR")
                .map(|d| Path::new(&d).join("podman/podman.sock"))
        })
        .expect("podman socket unknown (set CTNODE_IT_SOCKET)");
    assert!(sock.exists(), "podman socket missing: {}", sock.display());
    // LocalPodman::create pulls a missing image, so check first
    assert!(
        Podman::new(sock.clone())
            .image_exists(IMG)
            .await
            .expect("podman API"),
        "image {IMG} is not in podman storage (this test never pulls)"
    );

    // host rootless podman, same relaxations as it_local.rs; the internal network is what blocks egress
    let mut r = NodeRecipe {
        userns: String::new(),
        allow_shared_userns_for_tests: true,
        allow_crun_for_tests: true,
        oci_runtime: Some("crun".into()),
        ..NodeRecipe::default()
    };
    r.pkg_cache.enabled = false;
    r.pkg_cache.dir = common::it_cache_dir();
    smoke(Arc::new(LocalPodman::new(sock, r)), "podman").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn gvisor_ext_smoke() {
    if !wanted("gvisor") {
        return;
    }
    let runsc = std::env::var_os("CTNODE_RUNSC_BIN")
        .map(PathBuf::from)
        .or_else(crun_direct::portable_runsc_bin)
        .filter(|p| p.is_file())
        .expect("runsc binary missing (`ctnode ext install gvisor` or set CTNODE_RUNSC_BIN)");
    let layers = cached_layers(&HomeLayout::from_env());
    // shortcut: runsc-direct takes one plain rootfs dir, so only a single-layer image (alpine) works
    assert_eq!(layers.len(), 1, "{IMG} must be a single-layer image");

    let tmp = tempfile::tempdir().unwrap();
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    std::os::unix::fs::symlink(&layers[0], rootfs.join("alpine-3.22.8")).unwrap();

    let mut cfg = RunscDirectCfg::new(tmp.path().join("runsc"), rootfs);
    cfg.runsc_bin = runsc;
    // same opt-in as the node core (core.rs build_driver_registry)
    cfg.ignore_cgroups = std::env::var("CTNODE_RUNSC_IGNORE_CGROUPS").as_deref() == Ok("1");
    smoke(Arc::new(RunscDirectDriver::new(cfg)), "gvisor").await;
}

mod multi_driver_ext_app {
    use super::*;
    use ctcommon::proto::{RpcOk, RpcOp};
    use ctcommon::runtime::{
        NodeCapacity, ResourceUpdate, RtError, RtResult, SandboxInfo, SandboxState,
    };
    use ctnode::driver::{DriverKind, DriverRegistry, RuntimeKind, SandboxDriver};
    use ctnode::socket_driver::SocketDriver;
    use ctnode::MultiDriverRuntime;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    struct MockOciDriver {
        items: Vec<SandboxState>,
    }

    #[async_trait::async_trait]
    impl Runtime for MockOciDriver {
        fn isolated_ready(&self) -> bool {
            true
        }
        fn supports(&self, feature: &str) -> bool {
            matches!(feature, "pause" | "stats")
        }
        fn driver_name(&self) -> &str {
            "crun-direct"
        }
        async fn create(&self, _spec: &SandboxSpec) -> RtResult<String> {
            Err(RtError::Rejected("mock".into()))
        }
        async fn start(&self, _id: &str) -> RtResult<()> {
            Ok(())
        }
        async fn stop(&self, _id: &str, _t: u64) -> RtResult<()> {
            Ok(())
        }
        async fn pause(&self, _id: &str) -> RtResult<()> {
            Ok(())
        }
        async fn unpause(&self, _id: &str) -> RtResult<()> {
            Ok(())
        }
        async fn update(&self, _id: &str, _p: ResourceUpdate) -> RtResult<()> {
            Ok(())
        }
        async fn restart(&self, _id: &str) -> RtResult<()> {
            Ok(())
        }
        async fn remove(&self, _id: &str, _p: bool) -> RtResult<()> {
            Ok(())
        }
        async fn find(&self, key: &str) -> RtResult<Option<String>> {
            Ok(self
                .items
                .iter()
                .find(|s| s.key == key || s.id == key)
                .map(|s| s.id.clone()))
        }
        async fn list(&self) -> RtResult<Vec<SandboxState>> {
            Ok(self.items.clone())
        }
        async fn inspect(&self, id: &str) -> RtResult<SandboxInfo> {
            let s = self
                .items
                .iter()
                .find(|s| s.id == id)
                .ok_or(RtError::NotFound)?;
            Ok(SandboxInfo {
                key: s.key.clone(),
                image: "alpine:3.22.8".into(),
                state: s.state.clone(),
                started_at: None,
                limits: json!({}),
            })
        }
        async fn logs(&self, _id: &str, _tail: u32) -> RtResult<Vec<u8>> {
            Ok(vec![])
        }
        async fn stats(&self, _id: &str) -> RtResult<serde_json::Value> {
            Ok(json!({ "driver": "crun-direct" }))
        }
        async fn disk_used(&self, _id: &str) -> RtResult<Option<u64>> {
            Ok(None)
        }
        async fn cgroup_dir(&self, _id: &str) -> Option<PathBuf> {
            None
        }
        async fn exec(&self, _id: &str, _req: ExecReq) -> RtResult<ExecOut> {
            Err(RtError::Rejected("mock".into()))
        }
        async fn archive_put(&self, _id: &str, _dst: &str, _tar: Vec<u8>) -> RtResult<()> {
            Err(RtError::Rejected("mock".into()))
        }
        async fn capacity(&self) -> RtResult<NodeCapacity> {
            Ok(NodeCapacity {
                cpus: 4.0,
                memory_bytes: 8 << 30,
                disk_bytes: 100 << 30,
                ram_used_pct: Some(10),
            })
        }
    }

    #[async_trait::async_trait]
    impl SandboxDriver for MockOciDriver {
        fn name(&self) -> &'static str {
            "crun-direct"
        }
        fn kind(&self) -> DriverKind {
            DriverKind::CrunDirect
        }
        fn runtime_kind(&self) -> RuntimeKind {
            RuntimeKind::Oci
        }
    }

    /// End-to-end integration test: MultiDriverRuntime combining default OCI driver
    /// with a real SocketDriver over a 0600 Unix socket for `ext:app:*`.
    #[tokio::test(flavor = "multi_thread")]
    async fn multi_driver_socket_ext_app_list_and_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("rt-app.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let paused = Arc::new(AtomicBool::new(false));
        let paused_srv = paused.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let paused_c = paused_srv.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut lines = BufReader::new(r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let req: serde_json::Value = match serde_json::from_str(&line) {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        let id = req.get("id").cloned().unwrap_or(json!(1));
                        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
                        let status = if paused_c.load(Ordering::SeqCst) {
                            "paused"
                        } else {
                            "running"
                        };
                        let resp = match method {
                            "driver.hello" => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocol_version": "1",
                                    "name": "app",
                                    "runtime_kind": "oci",
                                    "features": ["pause", "app-bwrap"],
                                    "pid": std::process::id()
                                }
                            }),
                            "runtime.list" => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": [{
                                    "id": "ext:app:firefox",
                                    "key": "ext:app:firefox",
                                    "state": status,
                                    "ports": []
                                }]
                            }),
                            "runtime.find" => {
                                let k = req
                                    .pointer("/params/key")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let found = if k == "ext:app:firefox" {
                                    json!("ext:app:firefox")
                                } else {
                                    serde_json::Value::Null
                                };
                                json!({ "jsonrpc": "2.0", "id": id, "result": found })
                            }
                            "runtime.inspect" => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "key": "ext:app:firefox",
                                    "image": "ext-app:bwrap",
                                    "state": status,
                                    "started_at": null,
                                    "limits": null
                                }
                            }),
                            "runtime.pause" => {
                                paused_c.store(true, Ordering::SeqCst);
                                json!({ "jsonrpc": "2.0", "id": id, "result": null })
                            }
                            "runtime.unpause" => {
                                paused_c.store(false, Ordering::SeqCst);
                                json!({ "jsonrpc": "2.0", "id": id, "result": null })
                            }
                            _ => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32601,
                                    "message": "unsupported",
                                    "data": { "kind": "rejected" }
                                }
                            }),
                        };
                        let mut out = serde_json::to_string(&resp).unwrap();
                        out.push('\n');
                        if w.write_all(out.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let sock_drv = SocketDriver::connect(sock_path, Some("app"), Duration::from_secs(5))
            .await
            .expect("SocketDriver::connect");

        let oci_drv: Arc<dyn SandboxDriver> = Arc::new(MockOciDriver {
            items: vec![SandboxState {
                id: "oci-sb-1".into(),
                key: "l-dev".into(),
                state: "running".into(),
                ports: vec![],
            }],
        });

        let mut reg = DriverRegistry::new(oci_drv.clone());
        reg.register_extension("app", Arc::new(sock_drv)).unwrap();
        let rt = MultiDriverRuntime::new(oci_drv, Arc::new(reg));

        // 1. RpcOp::List (used by MCP sandbox_list) returns both OCI and ext:app:* sandboxes
        let listed = ctnode::agent::dispatch(&rt, RpcOp::List {})
            .await
            .expect("RpcOp::List");
        let RpcOk::List { items } = listed else {
            panic!("expected RpcOk::List");
        };
        let ids: Vec<&str> = items.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"oci-sb-1"), "missing OCI sandbox: {ids:?}");
        assert!(
            ids.contains(&"ext:app:firefox"),
            "missing ext:app sandbox: {ids:?}"
        );

        // 2. RpcOp::Find + Inspect + Pause + Unpause route to ext:app SocketDriver
        let found = ctnode::agent::dispatch(
            &rt,
            RpcOp::Find {
                key: "ext:app:firefox".into(),
            },
        )
        .await
        .expect("RpcOp::Find");
        assert!(matches!(found, RpcOk::MaybeId { id: Some(ref s) } if s == "ext:app:firefox"));

        ctnode::agent::dispatch(
            &rt,
            RpcOp::Pause {
                id: "ext:app:firefox".into(),
            },
        )
        .await
        .expect("RpcOp::Pause");
        assert!(paused.load(Ordering::SeqCst));

        let info = ctnode::agent::dispatch(
            &rt,
            RpcOp::Inspect {
                id: "ext:app:firefox".into(),
            },
        )
        .await
        .expect("RpcOp::Inspect");
        let RpcOk::Info { info } = info else {
            panic!("expected RpcOk::Info");
        };
        assert_eq!(info.state, "paused");

        ctnode::agent::dispatch(
            &rt,
            RpcOp::Unpause {
                id: "ext:app:firefox".into(),
            },
        )
        .await
        .expect("RpcOp::Unpause");
        assert!(!paused.load(Ordering::SeqCst));

        server.abort();
    }
}
