//! ctmgr-0026 end to end: self-host (gateway_guard) sandbox create goes core/local -> wire::Egress -> REAL `nft` applier.
//! Needs CTNODE_IT_SOCKET and `nft` with CAP_NET_ADMIN in THIS netns (run inside the it-node: the bridge gateway is local there);
//! otherwise it prints SKIPPED and passes, unless CTNODE_IT_REQUIRE=1 (the gate to use for the real run): then it FAILS.
#![cfg(feature = "runtime-podman")]
mod common;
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

/// Cannot run here: FAIL when CTNODE_IT_REQUIRE=1, else say SKIPPED loudly.
fn skip(why: &str) {
    if common::it_env("CTNODE_IT_REQUIRE").as_deref() == Ok("1") {
        panic!("CTNODE_IT_REQUIRE=1 but the guard e2e cannot run: {why}");
    }
    println!("SKIPPED: {why}");
}

fn sock() -> Option<PathBuf> {
    match common::it_env("CTNODE_IT_SOCKET") {
        Ok(s) if !s.is_empty() => Some(PathBuf::from(s)),
        _ => {
            skip("CTNODE_IT_SOCKET not set");
            None
        }
    }
}

/// Link-local address of interface `ifname` in THIS netns (/proc/net/if_inet6: addr idx plen scope flags name; scope 0x20 = link).
fn link_local(ifname: &str) -> Option<String> {
    std::fs::read_to_string("/proc/net/if_inet6")
        .ok()?
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 6 && f[5] == ifname && f[3] == "20").then(|| {
                let h = f[0];
                (0..8)
                    .map(|i| h[i * 4..i * 4 + 4].trim_start_matches('0').to_string())
                    .map(|g| if g.is_empty() { "0".into() } else { g })
                    .collect::<Vec<_>>()
                    .join(":")
            })
        })
}

/// UDP echo on 0.0.0.0: replies "pong" to anything until dropped.
struct UdpEcho(std::sync::Arc<std::sync::atomic::AtomicBool>, u16);
impl UdpEcho {
    fn start() -> Self {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        s.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let port = s.local_addr().unwrap().port();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let st = stop.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 64];
            while !st.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok((_, from)) = s.recv_from(&mut b) {
                    let _ = s.send_to(b"pong", from);
                }
            }
        });
        Self(stop, port)
    }
}
impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn rnd() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("{:x}{:x}", std::process::id(), n)
}

fn spec(key: &str) -> SandboxSpec {
    serde_json::from_value(json!({"key": key, "image": IMG, "cpus": 0.5, "cpu_weight": 50,
        "memory_bytes": 256u64 << 20, "swap_bytes": 0, "pids": 100, "nofile": 1024,
        "disk_bytes": 1u64 << 30, "egress": "proxy_allowlist", "labels": {"ct.test.run": format!("guard{}", rnd())}}))
    .unwrap()
}

fn recipe(proxy: u16, pkg: u16, cfgdir: &std::path::Path) -> NodeRecipe {
    let mut r = NodeRecipe {
        userns: String::new(),
        allow_shared_userns_for_tests: true,
        allow_crun_for_tests: true,
        direct_egress_ready: true,
        ..NodeRecipe::default()
    };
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
    ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), c.into()],
        workdir: None,
        env: vec![],
        timeout_secs: 20,
        cap: 65536,
    }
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
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let p = Podman::new(s);
                    let _ = p.remove(&key, true).await;
                    let (n, v) = names(&key);
                    let _ = p.network_remove(&n).await;
                    let _ = p.volume_remove(&v).await;
                });
        })
        .join();
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", "ctnode"])
            .output();
    }
}

#[tokio::test]
async fn guard_applied_blocks_other_gateway_listeners_but_not_proxy_or_pkgcache() {
    let Some(s) = sock() else { return };
    let Some(cmd) = probe_nft_apply_cmd_with("nft", Duration::from_secs(5)) else {
        skip("nft not usable in this netns");
        return;
    };
    let (proxy, pkg, other) = (
        TcpListener::bind("0.0.0.0:0").unwrap(),
        TcpListener::bind("0.0.0.0:0").unwrap(),
        TcpListener::bind("0.0.0.0:0").unwrap(),
    );
    let (pp, kp, op) = (
        proxy.local_addr().unwrap().port(),
        pkg.local_addr().unwrap().port(),
        other.local_addr().unwrap().port(),
    );
    let td = tempfile::tempdir().unwrap();
    let r = recipe(pp, kp, td.path());
    let egress = Arc::new(Egress::new(
        r.clone(),
        Default::default(),
        Some(Arc::new(CmdApplier(cmd))),
    ));
    let lp = LocalPodman::new(s.clone(), r).with_gate(egress);
    let k = format!("l-t02-on-{}", rnd());
    let _c = Cleanup {
        sock: s.clone(),
        key: k.clone(),
    };
    let id = lp.create(&spec(&k)).await.expect("create with applier");
    let gw = Podman::new(s).inspect(&id).await.unwrap()["NetworkSettings"]["Networks"]
        [names(&k).0.as_str()]["Gateway"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!gw.is_empty());
    // control 1: the "other" listener is up (loopback; a connect from the gateway IP itself would hit the guard: it is inside the sandbox subnet)
    assert!(
        std::net::TcpStream::connect_timeout(
            &format!("127.0.0.1:{op}").parse().unwrap(),
            Duration::from_secs(2)
        )
        .is_ok(),
        "control: other listener not up"
    );
    let probe = |port: u16| {
        let lp = &lp;
        let id = id.clone();
        let c = format!("nc -z -w 3 {gw} {port}; echo rc=$?");
        async move {
            String::from_utf8_lossy(&lp.exec(&id, sh(&c)).await.unwrap().stdout)
                .trim()
                .to_string()
        }
    };
    let (o, p, c) = (probe(op).await, probe(pp).await, probe(kp).await);
    println!("gw={gw} other:{op} -> {o} | proxy:{pp} -> {p} | pkgcache:{kp} -> {c}");
    // UDP v4 to the gateway, and TCP over IPv6 link-local ([::] listener): both must be blocked too (TB-1)
    let udp = UdpEcho::start();
    let up = udp.1;
    let udp_probe = || {
        let lp = &lp;
        let id = id.clone();
        let c = format!("echo ping | nc -u -w 2 {gw} {up}; echo rc=$?");
        async move {
            String::from_utf8_lossy(&lp.exec(&id, sh(&c)).await.unwrap().stdout)
                .trim()
                .to_string()
        }
    };
    let bridge = Podman::new(PathBuf::from(common::it_env("CTNODE_IT_SOCKET").unwrap()))
        .inspect(&id)
        .await
        .unwrap()["Config"]["Labels"]["ct.bridge"]
        .as_str()
        .map(str::to_string);
    let bridge = bridge.expect("container carries the ct.bridge label");
    let v6l = TcpListener::bind("[::]:0").unwrap();
    let v6p = v6l.local_addr().unwrap().port();
    let gw6 = link_local(&bridge);
    let sb6 = String::from_utf8_lossy(
        &lp.exec(
            &id,
            sh("grep -o 'fe80[0-9a-f]*' /proc/net/if_inet6 | head -1"),
        )
        .await
        .unwrap()
        .stdout,
    )
    .trim()
    .to_string();
    let v6_probe = |a: String| {
        let lp = &lp;
        let id = id.clone();
        let c = format!("nc -z -w 3 {a}%eth0 {v6p}; echo rc=$?");
        async move {
            String::from_utf8_lossy(&lp.exec(&id, sh(&c)).await.unwrap().stdout)
                .trim()
                .to_string()
        }
    };
    let u = udp_probe().await;
    println!("bridge={bridge} gw6={gw6:?} sandbox_fe80={sb6:?}");
    println!(
        "PROBE udp4 other:{up} -> {}",
        if u.contains("pong") {
            "REACHABLE"
        } else {
            "blocked"
        }
    );
    assert!(
        !u.contains("pong"),
        "sandbox reached a gateway UDP listener: {u}"
    );
    let v6_live = !sb6.is_empty() && gw6.is_some();
    if v6_live {
        let r = v6_probe(gw6.clone().unwrap()).await;
        println!(
            "PROBE tcp6-linklocal [{}%eth0]:{v6p} -> {r}",
            gw6.clone().unwrap()
        );
        assert_ne!(
            r, "rc=0",
            "sandbox reached a gateway [::] listener over fe80"
        );
    } else if common::it_env("CTNODE_IT_REQUIRE").as_deref() == Ok("1") {
        panic!("CTNODE_IT_REQUIRE=1 (or CTMGR_IT_REQUIRE=1) requires IPv6 link-local probe (sandbox fe80={sb6:?}, gateway fe80={gw6:?})");
    } else {
        // no IPv6 on one side: assert exactly that, so a silent v6 path cannot hide behind this branch
        println!("no ipv6 in sandbox (sandbox fe80={sb6:?}, gateway fe80={gw6:?})");
        assert!(sb6.is_empty() || gw6.is_none());
    }
    let nft = String::from_utf8_lossy(
        &std::process::Command::new("nft")
            .args(["list", "table", "inet", "ctnode"])
            .output()
            .unwrap()
            .stdout,
    )
    .to_string();
    println!("{nft}");
    assert_ne!(o, "rc=0", "sandbox reached an unrelated gateway listener");
    assert_eq!(p, "rc=0", "proxy port must stay reachable");
    assert_eq!(c, "rc=0", "pkgcache port must stay reachable");
    // control 2: with the guard table removed the same listener IS reachable, so the block above came from the applied guard
    assert!(std::process::Command::new("nft")
        .args(["delete", "table", "inet", "ctnode"])
        .status()
        .unwrap()
        .success());
    let c2 = probe(op).await;
    println!("control (guard table deleted): other:{op} -> {c2}");
    assert_eq!(
        c2, "rc=0",
        "without the guard the listener must be reachable (control)"
    );
    let u2 = udp_probe().await;
    println!(
        "control (guard table deleted): udp4 -> {}",
        if u2.contains("pong") {
            "REACHABLE"
        } else {
            "blocked"
        }
    );
    assert!(
        u2.contains("pong"),
        "without the guard the UDP listener must answer (control): {u2}"
    );
    if v6_live {
        let r2 = v6_probe(gw6.unwrap()).await;
        println!("control (guard table deleted): tcp6-linklocal -> {r2}");
        assert_eq!(
            r2, "rc=0",
            "without the guard the [::] listener must be reachable over fe80 (control)"
        );
    }
    lp.remove(&id, true).await.unwrap();
}

#[tokio::test]
async fn no_applier_networked_sandbox_is_refused_with_nothing_left() {
    let Some(s) = sock() else { return };
    let td = tempfile::tempdir().unwrap();
    let r = recipe(3128, 3129, td.path());
    let egress = Arc::new(Egress::new(r.clone(), Default::default(), None));
    let lp = LocalPodman::new(s.clone(), r).with_gate(egress);
    let k = format!("l-t02-off-{}", rnd());
    let _c = Cleanup {
        sock: s.clone(),
        key: k.clone(),
    };
    let res = lp.create(&spec(&k)).await;
    println!("create without applier -> {res:?}");
    assert!(
        matches!(&res, Err(RtError::Rejected(m)) if m == "gateway-guard"),
        "{res:?}"
    );
    let p = Podman::new(s);
    let (n, v) = names(&k);
    assert!(
        p.list(&[("ct.key", k.as_str())], true)
            .await
            .unwrap()
            .is_empty(),
        "container left behind"
    );
    assert!(
        !p.network_exists(&n).await.unwrap() && !p.volume_exists(&v).await.unwrap(),
        "network/volume left behind"
    );
}
