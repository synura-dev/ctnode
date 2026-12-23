#![cfg(feature = "runtime-podman")]
mod common;
use ctnode::podman::{is_not_found, Podman};
use serde_json::json;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const IMG: &str = "docker.io/library/alpine:3.22.8";

fn sock() -> Option<PathBuf> {
    match common::it_env("CTNODE_IT_SOCKET") {
        Ok(s) if !s.is_empty() => Some(PathBuf::from(s)),
        _ => {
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

/// Removes the container on drop, even on panic.
struct Guard {
    sock: PathBuf,
    id: String,
}
impl Drop for Guard {
    fn drop(&mut self) {
        let (s, id) = (self.sock.clone(), self.id.clone());
        let _ = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _ = rt.block_on(Podman::new(s).remove(&id, true));
        })
        .join();
    }
}

async fn mk(test: &str, cmd: serde_json::Value) -> Option<(Podman, Guard)> {
    let s = sock()?;
    let p = Podman::new(s.clone());
    let name = format!("ct-it-{test}-{}", rnd());
    let id = p
        .create(&json!({"image": IMG, "name": name, "command": cmd,
            "labels": {"ct.test.run": run_tag()}, "remove": false}))
        .await
        .expect("create");
    let g = Guard {
        sock: s,
        id: id.clone(),
    };
    p.start(&id).await.expect("start");
    Some((p, g))
}

fn sleeper() -> serde_json::Value {
    json!(["sleep", "infinity"])
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

#[tokio::test]
async fn t3_list_filters_by_label() {
    let Some((p, g)) = mk("list", sleeper()).await else {
        return;
    };
    let l = p
        .list(&[("ct.test.run", run_tag().as_str())], false)
        .await
        .unwrap();
    assert!(l.iter().any(|c| c.id == g.id
        && c.labels.get("ct.test.run").map(|s| s.as_str()) == Some(run_tag().as_str())));
    let l = p.list(&[("ct.nope", "x")], true).await.unwrap();
    assert!(l.is_empty());
    let e = p.inspect("ct-does-not-exist-zzz").await.unwrap_err();
    assert!(is_not_found(&e), "{e:#}");
}

#[tokio::test]
async fn t3_exec_echo() {
    let Some((p, g)) = mk("echo", sleeper()).await else {
        return;
    };
    let id = &g.id;
    let o = p
        .exec(
            id,
            &argv(&["echo", "hi"]),
            None,
            &[],
            Duration::from_secs(10),
            65536,
        )
        .await
        .unwrap();
    assert_eq!(o.stdout, b"hi\n");
    assert_eq!(o.exit_code, Some(0));
    assert!(!o.timed_out && !o.truncated);
    let o = p
        .exec(
            id,
            &argv(&["sh", "-c", "echo $FOO; pwd; echo err >&2; exit 3"]),
            Some("/tmp"),
            &[("FOO".into(), "bar".into())],
            Duration::from_secs(10),
            65536,
        )
        .await
        .unwrap();
    assert_eq!(o.stdout, b"bar\n/tmp\n");
    assert_eq!(o.stderr, b"err\n");
    assert_eq!(o.exit_code, Some(3));
}

#[tokio::test]
async fn t3_exec_timeout_kills() {
    let Some((p, g)) = mk("timeout", sleeper()).await else {
        return;
    };
    let t = Instant::now();
    let o = p
        .exec(
            &g.id,
            &argv(&["sleep", "30"]),
            None,
            &[],
            Duration::from_secs(2),
            65536,
        )
        .await
        .unwrap();
    assert!(o.timed_out);
    assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ps = p
        .exec(
            &g.id,
            &argv(&["ps"]),
            None,
            &[],
            Duration::from_secs(10),
            65536,
        )
        .await
        .unwrap();
    let s = String::from_utf8_lossy(&ps.stdout);
    assert!(!s.contains("sleep 30"), "{s}");
    let pf = p
        .exec(
            &g.id,
            // this very exec owns one pid file; the killed one must be gone
            &argv(&["sh", "-c", "ls -A /tmp | grep -c ctmgr"]),
            None,
            &[],
            Duration::from_secs(10),
            65536,
        )
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&pf.stdout).trim(),
        "1",
        "pid file left"
    );
}

#[tokio::test]
async fn t3_exec_binary_output_capped() {
    let Some((p, g)) = mk("bin", sleeper()).await else {
        return;
    };
    let o = p
        .exec(
            &g.id,
            &argv(&["head", "-c", "200000", "/dev/urandom"]),
            None,
            &[],
            Duration::from_secs(10),
            65536,
        )
        .await
        .unwrap();
    assert!(o.stdout.len() <= 65536);
    assert!(o.truncated);
}

#[tokio::test]
async fn t3_archive_roundtrip() {
    let Some((p, g)) = mk("arch", sleeper()).await else {
        return;
    };
    let data = b"hello archive\n\x00\xff".to_vec();
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    b.append_data(&mut h, "x.txt", &data[..]).unwrap();
    let t = b.into_inner().unwrap();
    p.archive_put(&g.id, "/tmp", t).await.unwrap();
    let got = p.archive_get(&g.id, "/tmp/x.txt", 1 << 20).await.unwrap();
    let mut a = tar::Archive::new(&got[..]);
    let mut e = a.entries().unwrap().next().unwrap().unwrap();
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut e, &mut out).unwrap();
    assert_eq!(out, data);
    assert!(p.archive_get(&g.id, "/tmp/x.txt", 100).await.is_err());
    assert!(p.archive_get(&g.id, "/tmp/missing", 1 << 20).await.is_err());
}

#[tokio::test]
async fn t3_logs_tail_demux() {
    let Some((p, g)) = mk(
        "logs",
        json!([
            "sh",
            "-c",
            "for i in 1 2 3; do echo l$i; done; sleep infinity"
        ]),
    )
    .await
    else {
        return;
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(p.logs(&g.id, 2).await.unwrap(), "l2\nl3\n");
    let st = p.stats(&g.id).await.unwrap();
    assert!(st.is_object());
    let sz = p.sizes().await.unwrap();
    assert!(sz.contains_key(&g.id));
    p.update(&g.id, &json!({"memory": {"limit": 268435456}}))
        .await
        .unwrap();
}

#[tokio::test]
async fn t3_stop_start_restart() {
    let Some((p, g)) = mk("life", sleeper()).await else {
        return;
    };
    let st = |v: serde_json::Value| v["State"]["Running"].as_bool().unwrap();
    assert!(st(p.inspect(&g.id).await.unwrap()));
    p.stop(&g.id, 1).await.unwrap();
    assert!(!st(p.inspect(&g.id).await.unwrap()));
    p.start(&g.id).await.unwrap();
    assert!(st(p.inspect(&g.id).await.unwrap()));
    p.restart(&g.id).await.unwrap();
    assert!(st(p.inspect(&g.id).await.unwrap()));
    p.pull(IMG).await.unwrap();
}

async fn pidfiles(p: &Podman, id: &str) -> String {
    // the checking exec owns exactly one pid file itself
    let o = p
        .exec(
            id,
            &argv(&["sh", "-c", "ls -A /tmp | grep -c ctmgr"]),
            None,
            &[],
            Duration::from_secs(10),
            4096,
        )
        .await
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

async fn ps(p: &Podman, id: &str) -> String {
    let o = p
        .exec(
            id,
            &argv(&["ps"]),
            None,
            &[],
            Duration::from_secs(10),
            65536,
        )
        .await
        .unwrap();
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[tokio::test]
async fn t3_exec_timeout_kills_tree() {
    let Some((p, g)) = mk("tree", sleeper()).await else {
        return;
    };
    let o = p
        .exec(
            &g.id,
            &argv(&["sh", "-c", "yes >/dev/null & sleep 30"]),
            None,
            &[],
            Duration::from_secs(2),
            65536,
        )
        .await
        .unwrap();
    assert!(o.timed_out);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // PID 1 here is `sleep infinity`, which never reaps: killed orphans stay as "[yes]" zombies.
    let s: String = ps(&p, &g.id)
        .await
        .lines()
        .filter(|l| !l.contains('['))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!s.contains("yes") && !s.contains("sleep 30"), "{s}");
    assert_eq!(pidfiles(&p, &g.id).await, "1");
}

#[tokio::test]
async fn t3_exec_timeout_kills_orphans() {
    let Some((p, g)) = mk("orph", sleeper()).await else {
        return;
    };
    let o = p
        .exec(
            &g.id,
            &argv(&["sh", "-c", "(yes >/dev/null &) ; sleep 30"]),
            None,
            &[],
            Duration::from_secs(2),
            65536,
        )
        .await
        .unwrap();
    assert!(o.timed_out);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s: String = ps(&p, &g.id)
        .await
        .lines()
        .filter(|l| !l.contains('['))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!s.contains("yes") && !s.contains("sleep 30"), "{s}");
}

#[tokio::test]
async fn t3_exec_timeout_immediate() {
    let Some((p, g)) = mk("imm", sleeper()).await else {
        return;
    };
    let o = p
        .exec(
            &g.id,
            &argv(&["sleep", "30"]),
            None,
            &[],
            Duration::from_millis(1),
            65536,
        )
        .await
        .unwrap();
    assert!(o.timed_out);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let s = ps(&p, &g.id).await;
    assert!(!s.contains("sleep 30"), "{s}");
    assert_eq!(pidfiles(&p, &g.id).await, "1");
}

#[tokio::test]
async fn t3_exec_user_sh_not_found_is_not_nosh() {
    let Some((p, g)) = mk("nf", sleeper()).await else {
        return;
    };
    let o = p
        .exec(
            &g.id,
            &argv(&["/bin/sh", "-c", "nonexistentcmd"]),
            None,
            &[],
            Duration::from_secs(10),
            65536,
        )
        .await
        .unwrap();
    assert_eq!(o.exit_code, Some(127));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not found"));
}

#[tokio::test]
async fn t3_logs_overflow_keeps_tail() {
    let Some((p, g)) = mk(
        "logcap",
        json!(["sh", "-c", "for i in $(seq 1 100); do echo line-$i-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done; sleep infinity"]),
    )
    .await
    else {
        return;
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let p = p.with_logs_cap(1000);
    let l = p.logs(&g.id, 100).await.unwrap();
    assert!(l.starts_with("[truncated]\n"), "{l}");
    assert!(l
        .trim_end()
        .ends_with("line-100-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"));
    assert!(!l.contains("line-1-"));
}

#[tokio::test]
async fn t3_pull_missing_image_errors() {
    let Some(s) = sock() else { return };
    let p = Podman::new(s);
    assert!(p.pull("localhost/ct-nonexistent-zzz:1").await.is_err());
}

#[tokio::test]
async fn t3_rejects_dot_and_empty_ids() {
    let Some(s) = sock() else { return };
    let p = Podman::new(s);
    for bad in ["", ".", ".."] {
        let e = p.inspect(bad).await.unwrap_err();
        assert!(format!("{e:#}").contains("invalid"), "{bad:?}: {e:#}");
        assert!(p.remove(bad, true).await.is_err());
    }
}

/// Per-process label value; every container made here carries `ct.test.run=<this>`.
fn run_tag() -> String {
    static TAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TAG.get_or_init(|| format!("t4p{}", rnd())).clone()
}

async fn read_until(r: &mut (impl tokio::io::AsyncRead + Unpin), needle: &str) -> String {
    use tokio::io::AsyncReadExt;
    let (mut s, t) = (String::new(), Instant::now());
    while t.elapsed() < Duration::from_secs(10) && !s.contains(needle) {
        let mut b = [0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(2), r.read(&mut b)).await {
            Ok(Ok(n)) if n > 0 => s.push_str(&String::from_utf8_lossy(&b[..n])),
            _ => break,
        }
    }
    s
}

#[tokio::test]
async fn pty_echo_resize_kill() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some((p, g)) = mk("pty", sleeper()).await else {
        return;
    };
    let mut h = p.exec_pty(&g.id, 100, 30, &[]).await.expect("exec_pty");
    h.writer
        .write_all(b"echo PTY_$((20+22)); id -u; stty size\n")
        .await
        .unwrap();
    let s = read_until(&mut h.reader, "30 100").await;
    println!("PTY OUTPUT: {s:?}");
    assert!(s.contains("PTY_42"), "{s}");
    assert!(s.contains("\r\n0\r\n"), "root: {s}");
    assert!(s.contains("30 100"), "initial size: {s}");
    p.pty_resize(&h.eid, 120, 40).await.unwrap();
    h.writer.write_all(b"stty size\n").await.unwrap();
    let s2 = read_until(&mut h.reader, "40 120").await;
    assert!(s2.contains("40 120"), "resized: {s2}");
    p.pty_kill(&g.id, &h).await;
    let mut b = [0u8; 4096];
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        while matches!(h.reader.read(&mut b).await, Ok(n) if n > 0) {}
    })
    .await;
    assert!(end.is_ok(), "stream should end after kill");
}
