//! Egress gate ordering against real podman (CTMGR_IT_SOCKET / CTMGR_IT_NODE=1): rules BEFORE start.
use ctcommon::*;
use ctnode::local::{Gate, LocalPodman};
use ctnode::net::names;
use ctnode::podman::Podman;
use ctnode::recipe::NodeRecipe;
use serde_json::json;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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
fn tag() -> String {
    static T: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    T.get_or_init(|| format!("t8{}", rnd())).clone()
}

fn spec(key: &str) -> SandboxSpec {
    serde_json::from_value(json!({"key": key, "image": IMG, "cpus": 0.5, "cpu_weight": 50,
        "memory_bytes": 256u64 << 20, "swap_bytes": 0, "pids": 100, "nofile": 1024,
        "disk_bytes": 1u64 << 30, "egress": "direct", "labels": {"ct.test.run": tag()}}))
    .unwrap()
}

/// Records, at every call, whether the sandbox container is running.
struct Probe {
    podman: Podman,
    key: String,
    log: Mutex<Vec<String>>,
    fail_add: bool,
    fail_ready: Mutex<bool>,
}
impl Probe {
    async fn running(&self) -> bool {
        self.podman.list(&[("ct.key", self.key.as_str())], false).await.map(|l| !l.is_empty()).unwrap_or(true)
    }
}
#[async_trait::async_trait]
impl Gate for Probe {
    async fn add(&self, _: &str, _: ctnode::local::NetRef, _: EgressPolicy, _: &[String]) -> Result<(), String> {
        let r = self.running().await;
        self.log.lock().unwrap().push(format!("add running={r}"));
        if self.fail_add {
            return Err("applier down".into());
        }
        Ok(())
    }
    async fn ready(&self, _: &str) -> Result<(), String> {
        let r = self.running().await;
        self.log.lock().unwrap().push(format!("ready running={r}"));
        if *self.fail_ready.lock().unwrap() {
            return Err("applier down".into());
        }
        Ok(())
    }
    async fn bind(&self, _: &str, _: IpAddr) {}
    async fn remove(&self, _: &str) -> Result<(), String> {
        let any = self.podman.list(&[("ct.key", self.key.as_str())], true).await.map(|l| !l.is_empty()).unwrap_or(true);
        self.log.lock().unwrap().push(format!("remove container_exists={any}"));
        Ok(())
    }
}

/// Writable per-process dir for the node's per-sandbox files (`sandbox-etc/<key>` lives next to `pkg_cache.dir`; the default is a
/// system path the test user cannot write). Under CARGO_TARGET_DIR so a nested podman node that mounts it at the same path can bind it.
fn it_cache_dir() -> String {
    static D: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let d = D.get_or_init(|| tempfile::tempdir_in(std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "/tmp".into())).unwrap());
    d.path().join("pkgcache").to_string_lossy().into_owned()
}

fn setup(s: PathBuf, key: &str, fail_add: bool) -> (LocalPodman, Arc<Probe>) {
    let mut r = NodeRecipe { userns: String::new(), allow_shared_userns_for_tests: true, allow_crun_for_tests: true, direct_egress_ready: true, ..NodeRecipe::default() };
    r.pkg_cache.enabled = false; // not a pkg-cache IT (see it_local::test_recipe)
    r.pkg_cache.dir = it_cache_dir();
    r.extra_labels.insert("ct.test.run".into(), tag());
    let probe = Arc::new(Probe { podman: Podman::new(s.clone()), key: key.into(), log: Default::default(), fail_add, fail_ready: Mutex::new(false) });
    (LocalPodman::new(s, r).with_gate(probe.clone()), probe)
}

async fn cleanup(s: PathBuf, key: &str) {
    let p = Podman::new(s);
    let _ = p.remove(key, true).await;
    let (n, v) = names(key);
    let _ = p.network_remove(&n).await;
    let _ = p.volume_remove(&v).await;
}

#[tokio::test]
async fn direct_never_runs_before_rules() {
    let Some(s) = sock() else { return };
    let key = format!("t8-ok-{}", rnd());
    let (rt, probe) = setup(s.clone(), &key, false);
    let id = rt.create(&spec(&key)).await.unwrap();
    assert_eq!(probe.log.lock().unwrap().clone(), vec!["add running=false".to_string()], "rules applied before the container exists/starts");
    assert!(probe.running().await, "started after the rules");
    // stopped Direct sandbox: restart/start must pass the gate first; a failing gate means no start
    rt.stop(&id, 1).await.unwrap();
    *probe.fail_ready.lock().unwrap() = true;
    assert!(rt.start(&id).await.is_err());
    assert!(rt.restart(&id).await.is_err());
    assert!(!probe.running().await, "gate failure must not start the sandbox");
    *probe.fail_ready.lock().unwrap() = false;
    rt.start(&id).await.unwrap();
    assert!(probe.log.lock().unwrap().iter().any(|l| l == "ready running=false"));
    cleanup(s, &key).await;
}

#[tokio::test]
async fn gate_failure_on_create_leaves_nothing() {
    let Some(s) = sock() else { return };
    let key = format!("t8-bad-{}", rnd());
    let (rt, probe) = setup(s.clone(), &key, true);
    assert!(rt.create(&spec(&key)).await.is_err());
    let p = Podman::new(s.clone());
    let (n, v) = names(&key);
    assert!(!probe.running().await);
    assert!(p.list(&[("ct.key", key.as_str())], true).await.unwrap().is_empty(), "no container left");
    assert!(!p.network_exists(&n).await.unwrap(), "no network left");
    assert!(!p.volume_exists(&v).await.unwrap(), "no volume left");
    cleanup(s, &key).await;
}

#[tokio::test]
async fn rollback_keeps_rules_until_container_gone() {
    let Some(s) = sock() else { return };
    let key = format!("t8-rb-{}", rnd());
    let mut r = NodeRecipe { userns: String::new(), allow_shared_userns_for_tests: true, allow_crun_for_tests: true, direct_egress_ready: true, ..NodeRecipe::default() };
    r.pkg_cache.enabled = false; // not a pkg-cache IT (see it_local::test_recipe)
    r.pkg_cache.dir = it_cache_dir();
    r.extra_labels.insert("ct.test.run".into(), tag());
    let probe = Arc::new(Probe { podman: Podman::new(s.clone()), key: key.clone(), log: Default::default(), fail_add: false, fail_ready: Mutex::new(false) });
    let rt = LocalPodman::new(s.clone(), r).with_gate(probe.clone());
    let mut sp = spec(&key);
    sp.nofile = 4_000_000_000; // above the hard limit: container is created, start fails
    assert!(rt.create(&sp).await.is_err());
    assert!(Podman::new(s.clone()).list(&[("ct.key", key.as_str())], true).await.unwrap().is_empty(), "rolled back");
    let log = probe.log.lock().unwrap().clone();
    assert!(log.contains(&"remove container_exists=false".to_string()), "gate removed only after the container: {log:?}");
    cleanup(s, &key).await;
}
