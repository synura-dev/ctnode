//! The `serve` daemon must print warn/error on stderr without any flag (fail-closed notices).
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// stderr of `serve --mode cli` up to the first line holding `needle` (or 30 s / EOF).
fn stderr_until(needle: &str, rust_log: Option<&str>) -> String {
    let home = tempfile::tempdir().unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_ctnode"));
    c.args(["serve", "--mode", "cli"])
        .env("HOME", home.path())
        .env("CTNODE_HOME", home.path())
        .env("XDG_RUNTIME_DIR", home.path())
        .env_remove("CTNODE_STATE")
        .env_remove("RUST_LOG")
        .env("CT_MONITOR_INTERVAL_SECS", "bogus") // a real startup warn, no runtime needed
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(v) = rust_log {
        c.env("RUST_LOG", v);
    }
    let mut child = c.spawn().unwrap();
    let pipe = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(pipe).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let (mut out, end) = (String::new(), Instant::now() + Duration::from_secs(30));
    while let Ok(l) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
        out.push_str(&l);
        out.push('\n');
        if l.contains(needle) {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    out
}

#[test]
fn serve_cli_prints_warnings_by_default() {
    let out = stderr_until("CT_MONITOR_INTERVAL_SECS", None);
    assert!(
        out.contains("WARN") && out.contains("CT_MONITOR_INTERVAL_SECS"),
        "no warning on stderr: {out:?}"
    );
    assert!(!out.contains(" INFO "), "info must be opt-in: {out}");
}

#[test]
fn rust_log_enables_info_and_keeps_warnings() {
    // the policy summary (info) precedes the warn
    let out = stderr_until("CT_MONITOR_INTERVAL_SECS", Some("info"));
    assert!(out.contains(" INFO ") && out.contains("WARN"), "{out:?}");
}
