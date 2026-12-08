//! ctmgr-0026 end to end: self-host (gateway_guard) sandbox create goes core/local -> wire::Egress -> REAL `nft` applier.
//! Needs CTMGR_IT_SOCKET and `nft` with CAP_NET_ADMIN in THIS netns (run inside the it-node: the bridge gateway is local there);
//! otherwise it skips like the other integration tests.
use ctcommon::*;
use ctnode::local::LocalPodman;
use ctnode::net::names;
use ctnode::podman::Podman;
use ctnode::recipe::NodeRecipe;
use ctnode::wire::{probe_nft_apply_cmd_with, CmdApplier, Egress};
use serde_json::json;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const IMG: &str = "docker.io/library/alpine:3.22.8";

fn sock() -> Option<PathBuf> {
    match std::env::var("CTMGR_IT_SOCKET") {
        Ok(s) if !s.is_empty() => Some(PathBuf::from(s)),
        _ => {
            println!("skip: CTMGR_IT_SOCKET not set");
            None
        }
    }
}

fn rnd() -> String {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    format!("{:x}{:x}", std::process::id(), n)
}

fn spec(key: &str) -> SandboxSpec {
    serde_json::from_value(json!({"key": key, "image": IMG, "cpus": 0.5, "cpu_weight": 50,
        "memory_bytes": 256u64 << 20, "swap_bytes": 0, "pids": 100, "nofile": 1024,
        "disk_bytes": 1u64 << 30, "egress": "proxy_allowlist", "labels": {"ct.test.run": format!("guard{}", rnd())}}))
    .unwrap()
}

fn recipe(proxy: u16, pkg: u16, cfgdir: &std::path::Path) -> NodeRecipe {
    let mut r = NodeRecipe { userns: String::new(), allow_shared_userns_for_tests: true, allow_crun_for_tests: true, direct_egress_ready: true, ..NodeRecipe::default() };
    r.gateway_guard = true;
    r.proxy_port = proxy;
    r.pkg_cache.enabled = true;
    r.pkg_cache.port = pkg;
    r.pkg_cache.dir = cfgdir.join("pkgcache").to_string_lossy().into();
    // the agent normally writes the shared cfg files the sandbox bind-mounts; populate them like it would
    let shared = ctnode::spec::pkgcache_cfg_dir(&r);
    std::fs::create_dir_all(&shared).unwrap();
    for (n, c) in ctnode::spec::pkgcache_cfg_files(pkg) {
        std::fs::write(shared.join(n), c).unwrap();
    }
    r
}

fn sh(c: &str) -> ExecReq {
    ExecReq { argv: vec!["/bin/sh".into(), "-c".into(), c.into()], workdir: None, env: vec![], timeout_secs: 20, cap: 65536 }
}

/// Removes by key-derived names on drop (even on panic) and drops the ruleset table this test installed.
struct Cleanup {
    sock: PathBuf,
    key: String,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        let (s, key) = (self.sock.clone(), self.key.clone());
        let _ = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let p = Podman::new(s);
                let _ = p.remove(&key, true).await;
                let (n, v) = names(&key);
                let _ = p.network_remove(&n).await;
                let _ = p.volume_remove(&v).await;
            });
        })
        .join();
        let _ = std::process::Command::new("nft").args(["delete", "table", "inet", "ctnode"]).output();
    }
}

#[tokio::test]
async fn guard_applied_blocks_other_gateway_listeners_but_not_proxy_or_pkgcache() {
    let Some(s) = sock() else { return };
    let Some(cmd) = probe_nft_apply_cmd_with("nft", Duration::from_secs(5)) else {
        println!("skip: nft not usable in this netns");
        return;
    };
    let (proxy, pkg, other) = (TcpListener::bind("0.0.0.0:0").unwrap(), TcpListener::bind("0.0.0.0:0").unwrap(), TcpListener::bind("0.0.0.0:0").unwrap());
    let (pp, kp, op) = (proxy.local_addr().unwrap().port(), pkg.local_addr().unwrap().port(), other.local_addr().unwrap().port());
    let td = tempfile::tempdir().unwrap();
    let r = recipe(pp, kp, td.path());
    let egress = Arc::new(Egress::new(r.clone(), Default::default(), Some(Arc::new(CmdApplier(cmd)))));
    let lp = LocalPodman::new(s.clone(), r).with_gate(egress);
    let k = format!("t02-on-{}", rnd());
    let _c = Cleanup { sock: s.clone(), key: k.clone() };
    let id = lp.create(&spec(&k)).await.expect("create with applier");
    let gw = Podman::new(s).inspect(&id).await.unwrap()["NetworkSettings"]["Networks"][names(&k).0.as_str()]["Gateway"].as_str().unwrap().to_string();
    assert!(!gw.is_empty());
    // control 1: the "other" listener is up (loopback; a connect from the gateway IP itself would hit the guard: it is inside the sandbox subnet)
    assert!(std::net::TcpStream::connect_timeout(&format!("127.0.0.1:{op}").parse().unwrap(), Duration::from_secs(2)).is_ok(), "control: other listener not up");
    let probe = |port: u16| {
        let lp = &lp;
        let id = id.clone();
        let c = format!("nc -z -w 3 {gw} {port}; echo rc=$?");
        async move { String::from_utf8_lossy(&lp.exec(&id, sh(&c)).await.unwrap().stdout).trim().to_string() }
    };
    let (o, p, c) = (probe(op).await, probe(pp).await, probe(kp).await);
    println!("gw={gw} other:{op} -> {o} | proxy:{pp} -> {p} | pkgcache:{kp} -> {c}");
    let nft = String::from_utf8_lossy(&std::process::Command::new("nft").args(["list", "table", "inet", "ctnode"]).output().unwrap().stdout).to_string();
    println!("{nft}");
    assert_ne!(o, "rc=0", "sandbox reached an unrelated gateway listener");
    assert_eq!(p, "rc=0", "proxy port must stay reachable");
    assert_eq!(c, "rc=0", "pkgcache port must stay reachable");
    // control 2: with the guard table removed the same listener IS reachable, so the block above came from the applied guard
    assert!(std::process::Command::new("nft").args(["delete", "table", "inet", "ctnode"]).status().unwrap().success());
    let c2 = probe(op).await;
    println!("control (guard table deleted): other:{op} -> {c2}");
    assert_eq!(c2, "rc=0", "without the guard the listener must be reachable (control)");
    lp.remove(&id, true).await.unwrap();
}

#[tokio::test]
async fn no_applier_networked_sandbox_is_refused_with_nothing_left() {
    let Some(s) = sock() else { return };
    let td = tempfile::tempdir().unwrap();
    let r = recipe(3128, 3129, td.path());
    let egress = Arc::new(Egress::new(r.clone(), Default::default(), None));
    let lp = LocalPodman::new(s.clone(), r).with_gate(egress);
    let k = format!("t02-off-{}", rnd());
    let _c = Cleanup { sock: s.clone(), key: k.clone() };
    let res = lp.create(&spec(&k)).await;
    println!("create without applier -> {res:?}");
    assert!(matches!(&res, Err(RtError::Rejected(m)) if m == "gateway-guard"), "{res:?}");
    let p = Podman::new(s);
    let (n, v) = names(&k);
    assert!(p.list(&[("ct.key", k.as_str())], true).await.unwrap().is_empty(), "container left behind");
    assert!(!p.network_exists(&n).await.unwrap() && !p.volume_exists(&v).await.unwrap(), "network/volume left behind");
}
