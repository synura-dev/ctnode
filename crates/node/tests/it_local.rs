#![cfg(feature = "runtime-podman")]
mod common;
use ctcommon::proto::{NodeEvent, MAX_BLOB, MAX_PAYLOAD};
use ctcommon::*;
use ctnode::local::LocalPodman;
use ctnode::net::names;
use ctnode::recipe::NodeRecipe;
use serde_json::json;
use std::path::PathBuf;

const IMG: &str = "docker.io/library/alpine:3.22.8";

fn sock() -> Option<PathBuf> {
    match common::it_env("CTNODE_IT_SOCKET") {
        Ok(s) if !s.is_empty() => Some(PathBuf::from(s)),
        _ => {
            assert!(
                common::it_env("CTNODE_IT_REQUIRE").as_deref() != Ok("1"),
                "CTNODE_IT_REQUIRE=1 but CTNODE_IT_SOCKET not set"
            );
            println!("skip: CTNODE_IT_SOCKET not set");
            None
        }
    }
}

fn rnd() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("{:x}{:x}", std::process::id(), n)
}

/// Run tag `t4<rnd>`: every container/network/volume of this process carries `ct.test.run=<tag>`.
fn tag() -> String {
    static T: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    T.get_or_init(|| format!("t4{}", rnd())).clone()
}

fn spec(key: &str, egress: &str) -> SandboxSpec {
    serde_json::from_value(
        json!({"key": key, "image": IMG, "cpus": 0.5, "cpu_weight": 50,
        "memory_bytes": 256u64 << 20, "swap_bytes": 0, "pids": 100, "nofile": 1024,
        "disk_bytes": 1u64 << 30, "egress": egress, "labels": {"ct.test.run": tag()}}),
    )
    .unwrap()
}

fn test_recipe() -> NodeRecipe {
    // host rootless IT: no userns=auto; Direct allowed (egress enforcement is T5/T8)
    // these ITs are not about the pkg cache: with it on, create fails closed until the agent has written its cfg (spec::write_cfgs)
    let mut r = NodeRecipe {
        userns: String::new(),
        allow_shared_userns_for_tests: true,
        allow_crun_for_tests: true,
        direct_egress_ready: true,
        ..NodeRecipe::default()
    };
    // native kernel => crun explicitly ; gVisor => explicit runsc runtime (no runtime gets memory.high, see docs/superpowers/specs/2026-12-08-gvisor-memory-high-results.md)
    r.oci_runtime = Some(
        if common::it_env("CTNODE_IT_GVISOR").as_deref() == Ok("1") {
            ctnode::recipe::GVISOR_RUNTIME
        } else {
            "crun"
        }
        .into(),
    );
    r.pkg_cache.enabled = false;
    r.pkg_cache.dir = common::it_cache_dir();
    r
}

fn rt(s: PathBuf) -> LocalPodman {
    let mut r = test_recipe();
    r.extra_labels.insert("ct.test.run".into(), tag());
    LocalPodman::new(s, r)
}

/// Removes by exact key-derived names on drop (even on panic): container, network, volume.
struct Guard {
    sock: PathBuf,
    key: String,
}
impl Drop for Guard {
    fn drop(&mut self) {
        let (s, key) = (self.sock.clone(), self.key.clone());
        let _ = std::thread::spawn(move || {
            let r = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            r.block_on(async {
                let p = ctnode::podman::Podman::new(s);
                let _ = p.remove(&key, true).await;
                let (n, v) = names(&key);
                let _ = p.network_remove(&n).await;
                let _ = p.volume_remove(&v).await;
            });
        })
        .join();
    }
}

fn key(t: &str) -> String {
    format!("t4-{t}-{}", rnd())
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

fn out(o: &ExecOut) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

#[tokio::test]
async fn create_exec_remove_roundtrip() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let k = key("rt");
    let _g = Guard {
        sock: s,
        key: k.clone(),
    };
    let id = r
        .create(&spec(&k, "proxy_allowlist"))
        .await
        .expect("create");
    assert_eq!(r.find(&k).await.unwrap().as_deref(), Some(id.as_str()));
    assert!(r
        .list()
        .await
        .unwrap()
        .iter()
        .any(|x| x.id == id && x.key == k && x.state == "running"));
    let o = r
        .exec(&id, sh("echo hi > /work/f && cat /work/f && id -u"))
        .await
        .unwrap();
    assert_eq!(out(&o), "hi\n0", "{o:?}");
    let t = tar_file("up.txt", b"data");
    r.archive_put(&id, "/work", t).await.unwrap();
    assert_eq!(
        out(&r.exec(&id, sh("cat /work/up.txt")).await.unwrap()),
        "data"
    );
    r.stop(&id, 2).await.unwrap();
    r.start(&id).await.unwrap();
    assert_eq!(
        out(&r.exec(&id, sh("cat /work/f")).await.unwrap()),
        "hi",
        "volume survives restart"
    );
    assert!(r.capacity().await.unwrap().memory_bytes > 0);
    r.remove(&id, true).await.unwrap();
    assert_eq!(r.find(&k).await.unwrap(), None);
}

fn tar_file(name: &str, data: &[u8]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    b.append_data(&mut h, name, data).unwrap();
    b.into_inner().unwrap()
}

#[tokio::test]
async fn inspect_is_sanitized() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let k = key("san");
    let _g = Guard {
        sock: s.clone(),
        key: k.clone(),
    };
    let id = r.create(&spec(&k, "proxy_allowlist")).await.unwrap();
    // plant a secret env through podman directly is not possible on a managed ct, so use exec env (not persisted)
    let info = r.inspect(&id).await.unwrap();
    let j = serde_json::to_string(&info).unwrap();
    assert_eq!(info.key, k);
    assert!(info.limits["memory"].as_u64().unwrap() > 0);
    for bad in ["Env", "Cmd", "Mounts", "HTTPS_PROXY", "ctv-", "sleep"] {
        assert!(!j.contains(bad), "{bad} leaked: {j}");
    }
    r.remove(&id, true).await.unwrap();
}

#[tokio::test]
async fn foreign_container_is_notfound() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let p = ctnode::podman::Podman::new(s);
    let name = format!("t4-foreign-{}", rnd());
    let lbl = json!({"ct.test.run": tag()}); // test label only: NOT ct.managed
    let id = p
        .create(
            &json!({"image": IMG, "name": name, "command": ["sleep", "infinity"], "labels": lbl}),
        )
        .await
        .unwrap();
    let _g = Guard {
        sock: PathBuf::from(common::it_env("CTNODE_IT_SOCKET").unwrap()),
        key: name,
    };
    p.start(&id).await.unwrap();
    assert_eq!(r.inspect(&id).await.unwrap_err(), RtError::NotFound);
    assert_eq!(r.start(&id).await.unwrap_err(), RtError::NotFound);
    assert_eq!(r.stop(&id, 1).await.unwrap_err(), RtError::NotFound);
    assert_eq!(r.remove(&id, true).await.unwrap_err(), RtError::NotFound);
    assert_eq!(
        r.exec(&id, sh("true")).await.unwrap_err(),
        RtError::NotFound
    );
    assert_eq!(r.logs(&id, 5).await.unwrap_err(), RtError::NotFound);
    assert_eq!(r.restart(&id).await.unwrap_err(), RtError::NotFound);
    assert_eq!(r.stats(&id).await.unwrap_err(), RtError::NotFound);
    assert_eq!(r.disk_used(&id).await.unwrap_err(), RtError::NotFound);
    assert_eq!(
        r.archive_put(&id, "/", vec![]).await.unwrap_err(),
        RtError::NotFound
    );
    assert_eq!(
        r.inspect("does-not-exist-zzz").await.unwrap_err(),
        RtError::NotFound
    );
    assert!(!r.list().await.unwrap().iter().any(|x| x.id == id));
    assert!(p.inspect(&id).await.is_ok(), "foreign container untouched");
}

#[tokio::test]
async fn remove_purge_drops_volume_and_network() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let p = ctnode::podman::Podman::new(s.clone());
    let k = key("purge");
    let _g = Guard {
        sock: s,
        key: k.clone(),
    };
    let (n, v) = names(&k);
    let id = r.create(&spec(&k, "proxy_allowlist")).await.unwrap();
    assert!(p.network_exists(&n).await.unwrap() && p.volume_exists(&v).await.unwrap());
    r.remove(&id, false).await.unwrap();
    assert!(!p.network_exists(&n).await.unwrap(), "network dropped");
    assert!(
        p.volume_exists(&v).await.unwrap(),
        "work volume kept without purge"
    );
    let id = r.create(&spec(&k, "proxy_allowlist")).await.unwrap();
    r.remove(&id, true).await.unwrap();
    assert!(!p.network_exists(&n).await.unwrap() && !p.volume_exists(&v).await.unwrap());
}

#[tokio::test]
async fn etc_files_are_readonly_and_hide_key() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let k = key("etcro");
    let _g = Guard {
        sock: s,
        key: k.clone(),
    };
    let id = r.create(&spec(&k, "proxy_allowlist")).await.unwrap();
    for f in [
        "/etc/hosts",
        "/etc/hostname",
        "/etc/resolv.conf",
        "/run/.containerenv",
    ] {
        let o = r
            .exec(
                &id,
                sh(&format!(
                    "echo x >> {f} 2>/dev/null && echo WRITABLE || echo ro"
                )),
            )
            .await
            .unwrap();
        assert_eq!(out(&o), "ro", "{f} must not be writable");
    }
    let o = r
        .exec(
            &id,
            sh("mount -o remount,rw /etc/hosts 2>/dev/null && echo REMOUNTED || echo denied"),
        )
        .await
        .unwrap();
    assert_eq!(out(&o), "denied", "remount rw must fail");
    assert_eq!(
        out(&r
            .exec(&id, sh("grep -c 'u[0-9]*-' /etc/hosts || true"))
            .await
            .unwrap()),
        "0",
        "no u<id>- alias in /etc/hosts"
    );
    r.remove(&id, true).await.unwrap();
}

#[tokio::test]
async fn reserved_label_rejected_and_nothing_created() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let k = key("lbl");
    let _g = Guard {
        sock: s.clone(),
        key: k.clone(),
    };
    let mut sp = spec(&k, "proxy_allowlist");
    sp.labels.insert("ct.managed".into(), "true".into());
    assert!(matches!(r.create(&sp).await, Err(RtError::Rejected(_))));
    assert!(!ctnode::podman::Podman::new(s)
        .volume_exists(&names(&k).1)
        .await
        .unwrap());
}

#[tokio::test]
async fn sandboxes_cannot_reach_each_other() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let (ka, kb) = (key("a"), key("b"));
    let _ga = Guard {
        sock: s.clone(),
        key: ka.clone(),
    };
    let _gb = Guard {
        sock: s.clone(),
        key: kb.clone(),
    };
    let a = r.create(&spec(&ka, "direct")).await.unwrap();
    let b = r.create(&spec(&kb, "direct")).await.unwrap();
    let ip = ctnode::podman::Podman::new(s).inspect(&a).await.unwrap()["NetworkSettings"]
        ["Networks"][names(&ka).0.as_str()]["IPAddress"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!ip.is_empty());
    r.exec(&a, sh("(nc -lk -p 9000 >/dev/null 2>&1 &) ; sleep 1"))
        .await
        .unwrap();
    let own = r
        .exec(&a, sh(&format!("nc -z -w 2 {ip} 9000; echo $?")))
        .await
        .unwrap();
    assert_eq!(
        out(&own),
        "0",
        "control: listener reachable from its own sandbox: {own:?}"
    );
    let other = r
        .exec(&b, sh(&format!("nc -z -w 2 {ip} 9000; echo $?")))
        .await
        .unwrap();
    assert_ne!(out(&other), "0", "sandbox B reached A: {other:?}");
}

#[tokio::test]
async fn cgroup_limits_applied() {
    let Some(s) = sock() else { return };
    let r_sock = s.clone();
    let r = rt(s.clone());
    let k = key("cg");
    let _g = Guard {
        sock: s,
        key: k.clone(),
    };
    let id = r.create(&spec(&k, "proxy_allowlist")).await.unwrap();
    // Behavioural: in nested podman /sys/fs/cgroup inside the sandbox shows the node's cgroup (`max`).
    // cpu: configured on the container
    let hc = ctnode::podman::Podman::new(r_sock.clone())
        .inspect(&id)
        .await
        .unwrap();
    assert_eq!(hc["HostConfig"]["CpuQuota"], json!(50000), "{hc}");
    assert_eq!(hc["HostConfig"]["CpuPeriod"], json!(100000));
    // memory (256m, no swap): the hog is killed. gVisor: the sentry dies and exec is Rejected(sandbox_stopped);
    // that only counts when the cause is the OOM kill (State.OOMKilled, measured true under gVisor)
    let gv = common::it_env("CTNODE_IT_GVISOR").as_deref() == Ok("1");
    let podman = ctnode::podman::Podman::new(r_sock.clone());
    match r.exec(&id, sh("tail /dev/zero; echo rc=$?")).await {
        Err(RtError::Rejected(m)) if gv && m == "sandbox_stopped" => {
            let st = podman.inspect(&id).await.unwrap();
            assert_eq!(
                st["State"]["OOMKilled"],
                json!(true),
                "sandbox stopped but not by OOM: {}",
                st["State"]
            );
        }
        o => {
            let o = o.unwrap();
            let t = out(&o);
            assert!(!t.contains("rc=0"), "memory hog survived: {o:?}");
            assert!(
                o.exit_code != Some(0) || t.contains("rc=137") || t.contains("rc=9"),
                "memory hog not killed: {o:?}"
            );
        }
    }
    r.remove(&id, true).await.unwrap();
    // pids (100, floor MIN_PIDS): a NEW sandbox (the OOM above may have stopped the first); 300 sleepers cannot all start
    let k2 = key("cgp");
    let _g2 = Guard {
        sock: r_sock.clone(),
        key: k2.clone(),
    };
    let id = r.create(&spec(&k2, "proxy_allowlist")).await.unwrap();
    let o = match r.exec(&id, sh("n=0; for i in $(seq 1 300); do if (sleep 3 &) 2>/dev/null; then n=$((n+1)); else echo FAIL; fi; done; echo started=$n; true")).await {
        Err(RtError::Rejected(m)) if gv && m == "sandbox_stopped" => {
            // gVisor: hitting pids.max kills the sentry (measured: pids.events `max 1`, exit 2, not OOM). The cgroup is gone
            // once stopped, so the observable evidence is: stopped by a non-zero exit, and not by the OOM killer.
            let st = podman.inspect(&id).await.unwrap();
            assert_eq!(st["State"]["OOMKilled"], json!(false), "pids exhaustion misreported as OOM: {}", st["State"]);
            assert_ne!(st["State"]["ExitCode"], json!(0), "sandbox stopped cleanly, not by pids exhaustion: {}", st["State"]);
            r.remove(&id, true).await.unwrap();
            return;
        }
        o => o.unwrap(),
    };
    let t = out(&o);
    assert!(t.contains("FAIL"), "pids limit not enforced: {t} / {o:?}");
    r.remove(&id, true).await.unwrap();
}

#[tokio::test]
async fn create_rollback_leaves_nothing() {
    let Some(s) = sock() else { return };
    let k = key("rb");
    let _g = Guard {
        sock: s.clone(),
        key: k.clone(),
    };
    // container create succeeds, start fails (bind source missing) -> everything rolled back
    let mut rc = test_recipe();
    rc.extra_labels.insert("ct.test.run".into(), tag());
    rc.toolchain_dir = Some(PathBuf::from("/nonexistent-t4-toolchain"));
    let r = LocalPodman::new(s.clone(), rc);
    assert!(r.create(&spec(&k, "proxy_allowlist")).await.is_err());
    let p = ctnode::podman::Podman::new(s);
    assert!(
        p.list(&[("ct.key", k.as_str())], true)
            .await
            .unwrap()
            .is_empty(),
        "container left behind"
    );
    let (n, v) = names(&k);
    assert!(!p.network_exists(&n).await.unwrap() && !p.volume_exists(&v).await.unwrap());
}

#[tokio::test]
async fn direct_and_userns_fail_closed() {
    let Some(s) = sock() else { return };
    let k = key("fc");
    let _g = Guard {
        sock: s.clone(),
        key: k.clone(),
    };
    let p = ctnode::podman::Podman::new(s.clone());
    // production default: direct egress not ready -> Rejected before anything is made
    let r = LocalPodman::new(
        s.clone(),
        NodeRecipe {
            allow_crun_for_tests: true,
            ..NodeRecipe::default()
        },
    );
    assert!(matches!(
        r.create(&spec(&k, "direct")).await,
        Err(RtError::Rejected(_))
    ));
    let r2 = LocalPodman::new(
        s,
        NodeRecipe {
            userns: String::new(),
            allow_crun_for_tests: true,
            direct_egress_ready: true,
            ..NodeRecipe::default()
        },
    );
    assert!(
        matches!(
            r2.create(&spec(&k, "proxy_allowlist")).await,
            Err(RtError::Rejected(_))
        ),
        "empty userns without test flag"
    );
    assert!(!p.volume_exists(&names(&k).1).await.unwrap());
}

#[tokio::test]
async fn huge_exec_cap_and_logs_are_clamped() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let k = key("cap");
    let _g = Guard {
        sock: s,
        key: k.clone(),
    };
    let id = r.create(&spec(&k, "proxy_allowlist")).await.unwrap();
    let mut q = sh("head -c 20000000 /dev/zero | tr '\\0' a");
    q.cap = usize::MAX;
    q.timeout_secs = 60;
    let o = r.exec(&id, q).await.unwrap();
    assert!(
        o.truncated && o.stdout.len() <= MAX_PAYLOAD,
        "{}",
        o.stdout.len()
    );
    // PID 1's stdout is what `logs` returns
    r.exec(
        &id,
        sh("head -c 8000000 /dev/zero | tr '\\0' b > /proc/1/fd/1"),
    )
    .await
    .unwrap();
    let l = r.logs(&id, 1_000_000).await.unwrap();
    assert!(l.len() <= MAX_BLOB, "{}", l.len());
    r.remove(&id, true).await.unwrap();
}

/// netavark gives an internal network with an auto subnet no gateway; the proxy lives at the gateway.
#[tokio::test]
async fn proxy_sandbox_network_has_gateway_and_proxy_env() {
    let Some(s) = sock() else { return };
    let r = rt(s.clone());
    let k = key("gw");
    let _g = Guard {
        sock: s.clone(),
        key: k.clone(),
    };
    let id = r
        .create(&spec(&k, "proxy_allowlist"))
        .await
        .expect("create");
    let ip = ctnode::podman::Podman::new(s).inspect(&id).await.unwrap()["NetworkSettings"]
        ["Networks"][names(&k).0.as_str()]["IPAddress"]
        .as_str()
        .unwrap()
        .to_string();
    let (net, host) = ip.rsplit_once('.').unwrap();
    assert_ne!(
        host, "1",
        "the sandbox must not take the gateway address: {ip}"
    );
    let o = r
        .exec(&id, sh("echo $HTTPS_PROXY $HTTP_PROXY"))
        .await
        .unwrap();
    let want = format!("http://{net}.1:3128");
    assert_eq!(
        out(&o),
        format!("{want} {want}"),
        "proxy env must point at the gateway: {o:?}"
    );
}

/// Real gVisor: needs CTNODE_IT_GVISOR=1 and CTNODE_IT_SOCKET pointing at a podman service inside the IT node started with
/// `--runtime <runsc wrapper adding --overlay2=none --network=sandbox --directfs=false>` (default runtime = runsc; the
/// test asserts it via uname). A sandbox (server-style key `t4-..`, not the Owner::Local path) writing past its disk cap is stopped by the soft monitor tick, one within
/// the cap keeps running. Measures the writable layer (podman size_rw); /work is seeded as empty because the node's
/// volume dir is not visible to the test process.
#[tokio::test]
async fn gvisor_keyed_sandbox_over_disk_cap_is_stopped_by_monitor() {
    let Some(s) = sock() else { return };
    if common::it_env("CTNODE_IT_GVISOR").as_deref() != Ok("1") {
        println!("skip: CTNODE_IT_GVISOR not set");
        return;
    }
    // node-side bind sources (sandbox-etc) must be visible to the node: the target dir is mounted at the same path
    let base = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "/tmp".into());
    let vols = tempfile::tempdir_in(base).unwrap();
    let mut recipe = test_recipe();
    recipe.volumes_dir = vols.path().join("volumes");
    recipe.pkg_cache.enabled = false;
    recipe.pkg_cache.dir = vols.path().join("pkgcache").to_string_lossy().into_owned();
    recipe.extra_labels.insert("ct.test.run".into(), tag());
    let r = LocalPodman::new(s.clone(), recipe);
    let cap = 64u64 << 20;
    let mk = |t: &str| {
        let k = key(t);
        std::fs::create_dir_all(vols.path().join("volumes").join(names(&k).1).join("_data"))
            .unwrap();
        let mut sp = spec(&k, "proxy_allowlist");
        sp.disk_bytes = cap;
        (k, sp)
    };
    let ((k1, s1), (k2, s2)) = (mk("dskok"), mk("dskov"));
    let (_g1, _g2) = (
        Guard {
            sock: s.clone(),
            key: k1.clone(),
        },
        Guard {
            sock: s.clone(),
            key: k2.clone(),
        },
    );
    let (id1, id2) = (
        r.create(&s1).await.expect("create ok"),
        r.create(&s2).await.expect("create over"),
    );
    let o = r.exec(&id1, sh("uname -r")).await.unwrap();
    println!("runtime check: {}", out(&o));
    assert!(out(&o).contains("gvisor"), "must be gVisor: {o:?}");
    r.exec(
        &id1,
        sh("dd if=/dev/zero of=/root/fill bs=1M count=16 && sync"),
    )
    .await
    .unwrap();
    r.exec(
        &id2,
        sh("dd if=/dev/zero of=/root/fill bs=1M count=160 && sync"),
    )
    .await
    .unwrap();
    println!(
        "used ok={:?} over={:?}",
        r.disk_used(&id1).await,
        r.disk_used(&id2).await
    );
    let limits: std::collections::HashMap<String, (u64, bool)> =
        [(k1.clone(), (cap, true)), (k2.clone(), (cap, true))].into();
    let (mut fails, cfg) = (
        std::collections::HashMap::new(),
        ctnode::monitor::MonitorCfg::default(),
    );
    let ev = ctnode::monitor::tick(&r, &limits, &mut fails, &cfg).await;
    println!("events: {ev:?}");
    let state = |k: &str| {
        let k = k.to_string();
        let r = &r;
        async move {
            r.list()
                .await
                .unwrap()
                .into_iter()
                .find(|x| x.key == k)
                .map(|x| x.state)
        }
    };
    assert_eq!(
        state(&k2).await.as_deref(),
        Some("exited"),
        "over-cap sandbox must be stopped: {ev:?}"
    );
    assert_eq!(
        state(&k1).await.as_deref(),
        Some("running"),
        "in-cap sandbox must keep running"
    );
    assert!(ev
        .iter()
        .any(|e| matches!(e, NodeEvent::DiskOver { key } if *key == k2)));
    assert!(!ev
        .iter()
        .any(|e| matches!(e, NodeEvent::DiskOver { key } if *key == k1)));
    r.remove(&id1, true).await.unwrap();
    r.remove(&id2, true).await.unwrap();
}

/// Real gVisor, /work volume (not the rootfs): like the disk-cap test above but the writes go to /work, which `du` measures on the
/// node's volumes dir. Needs CTNODE_IT_VOLDIR = host-visible path of the IT node's `storage/volumes` (inside the `ctnode-it-store`
/// podman volume that backs the node's /var/lib/containers), readable by the test user. Over-cap /work -> stopped; within cap -> keeps running.
#[tokio::test]
async fn gvisor_work_volume_over_disk_cap_is_stopped_by_monitor() {
    let Some(s) = sock() else { return };
    let require = common::it_env("CTNODE_IT_REQUIRE").as_deref() == Ok("1");
    if common::it_env("CTNODE_IT_GVISOR").as_deref() != Ok("1") {
        assert!(
            !require,
            "CTNODE_IT_REQUIRE=1 but CTNODE_IT_GVISOR is not set"
        );
        println!("skip: CTNODE_IT_GVISOR not set");
        return;
    }
    let Ok(voldir) = common::it_env("CTNODE_IT_VOLDIR") else {
        assert!(
            !require,
            "CTNODE_IT_REQUIRE=1 but CTNODE_IT_VOLDIR is not set"
        );
        println!("skip: CTNODE_IT_VOLDIR not set");
        return;
    };
    let mut recipe = test_recipe();
    recipe.volumes_dir = PathBuf::from(voldir);
    recipe.extra_labels.insert("ct.test.run".into(), tag());
    let r = LocalPodman::new(s.clone(), recipe);
    let cap = 64u64 << 20;
    let mk = |t: &str| {
        let k = key(t);
        let mut sp = spec(&k, "proxy_allowlist");
        sp.disk_bytes = cap;
        (k, sp)
    };
    let ((k1, s1), (k2, s2)) = (mk("wkok"), mk("wkov"));
    let (_g1, _g2) = (
        Guard {
            sock: s.clone(),
            key: k1.clone(),
        },
        Guard {
            sock: s.clone(),
            key: k2.clone(),
        },
    );
    let (id1, id2) = (
        r.create(&s1).await.expect("create ok"),
        r.create(&s2).await.expect("create over"),
    );
    let o = r.exec(&id1, sh("uname -r")).await.unwrap();
    assert!(out(&o).contains("gvisor"), "must be gVisor: {o:?}");
    for (id, mb) in [(&id1, 16), (&id2, 160)] {
        let o = r
            .exec(
                id,
                sh(&format!(
                    "dd if=/dev/zero of=/work/fill bs=1M count={mb} && sync"
                )),
            )
            .await
            .unwrap();
        assert_eq!(o.exit_code, Some(0), "{o:?}");
    }
    let (ok, over) = (
        r.disk_used(&id1).await.unwrap(),
        r.disk_used(&id2).await.unwrap(),
    );
    println!("/work used ok={ok:?} over={over:?} (cap {cap})");
    assert!(
        ok.is_some_and(|u| u >= 16 << 20 && u < cap),
        "in-cap /work must be measured: {ok:?}"
    );
    assert!(
        over.is_some_and(|u| u >= 160 << 20),
        "over-cap /work must be measured (du of the node volume): {over:?}"
    );
    let limits: std::collections::HashMap<String, (u64, bool)> =
        [(k1.clone(), (cap, true)), (k2.clone(), (cap, true))].into();
    let (mut fails, cfg) = (
        std::collections::HashMap::new(),
        ctnode::monitor::MonitorCfg::default(),
    );
    let ev = ctnode::monitor::tick(&r, &limits, &mut fails, &cfg).await;
    println!("events: {ev:?}");
    let state = |k: &str| {
        let k = k.to_string();
        let r = &r;
        async move {
            r.list()
                .await
                .unwrap()
                .into_iter()
                .find(|x| x.key == k)
                .map(|x| x.state)
        }
    };
    assert_eq!(
        state(&k2).await.as_deref(),
        Some("exited"),
        "over-cap /work sandbox must be stopped: {ev:?}"
    );
    assert_eq!(
        state(&k1).await.as_deref(),
        Some("running"),
        "in-cap sandbox must keep running"
    );
    assert!(ev
        .iter()
        .any(|e| matches!(e, NodeEvent::DiskOver { key } if *key == k2)));
    assert!(!ev
        .iter()
        .any(|e| matches!(e, NodeEvent::DiskOver { key } if *key == k1)));
    r.remove(&id1, true).await.unwrap();
    r.remove(&id2, true).await.unwrap();
}

/// Real gVisor, Owner::Local path (key `l-..`): even when the spec asks for swap, the container's cgroup memory.swap.max
/// must be 0 (ctmgr-0011). Same IT-node setup as the disk-cap test above; the cgroup file is read while the sandbox runs,
/// through `podman exec` into the IT node (CTNODE_IT_NODE_CT, default ctnode-it-node; rootful cgroupfs layout).
#[tokio::test]
async fn gvisor_local_key_sandbox_has_swap_max_zero() {
    let Some(s) = sock() else { return };
    if common::it_env("CTNODE_IT_GVISOR").as_deref() != Ok("1") {
        println!("skip: CTNODE_IT_GVISOR not set");
        return;
    }
    let base = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "/tmp".into());
    let vols = tempfile::tempdir_in(base).unwrap();
    let mut recipe = test_recipe();
    recipe.volumes_dir = vols.path().join("volumes");
    recipe.pkg_cache.enabled = false;
    recipe.pkg_cache.dir = vols.path().join("pkgcache").to_string_lossy().into_owned();
    recipe.extra_labels.insert("ct.test.run".into(), tag());
    let r = LocalPodman::new(s.clone(), recipe);
    let k = format!("l-swp-{}", rnd());
    std::fs::create_dir_all(vols.path().join("volumes").join(names(&k).1).join("_data")).unwrap();
    let mut sp = spec(&k, "proxy_allowlist");
    sp.swap_bytes = 256 << 20;
    let _g = Guard {
        sock: s.clone(),
        key: k.clone(),
    };
    let id = r.create(&sp).await.expect("create local-key sandbox");
    let o = r.exec(&id, sh("uname -r")).await.unwrap();
    assert!(out(&o).contains("gvisor"), "must be gVisor: {o:?}");
    let node = common::it_env("CTNODE_IT_NODE_CT").unwrap_or_else(|_| "ctnode-it-node".into());
    let path = format!("/sys/fs/cgroup/libpod_parent/libpod-{id}/memory.swap.max");
    // always: libpod memory_swap (= memory + swap) equals memory, i.e. no swap requested from the kernel
    let info = r.inspect(&id).await.unwrap();
    assert_eq!(
        info.limits["memory_swap"], info.limits["memory"],
        "no swap in libpod limits: {:?}",
        info.limits
    );
    match std::process::Command::new("podman")
        .args(["exec", &node, "cat", &path])
        .output()
    {
        Ok(c) => {
            let v = String::from_utf8_lossy(&c.stdout).trim().to_string();
            println!(
                "memory.swap.max={v} ({path}) status={:?} err={}",
                c.status,
                String::from_utf8_lossy(&c.stderr)
            );
            assert_eq!(v, "0", "local sandbox must have no swap");
        }
        // inside the devbox (scripts/cargo.sh) there is no podman CLI: only the libpod check above applies
        Err(e) => println!("skip cgroup read: podman CLI unavailable: {e}"),
    }
    r.remove(&id, true).await.unwrap();
}
