use clap::Parser;
use ext_runtime_vm::guest_proto::{decode_frame, encode_frame, GuestReq, GuestResp};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{timeout, Duration};

#[derive(Parser, Debug)]
#[command(
    name = "ctnode-vm-guest-agent",
    about = "Minimal guest agent for ctnode microVM over virtio-serial"
)]
struct Args {
    /// Virtio-serial device path (default: /dev/virtio-ports/org.ctnode.agent).
    #[arg(long, default_value = "/dev/virtio-ports/org.ctnode.agent")]
    port: PathBuf,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let file = match tokio::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&args.port)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("open {}: {e}", args.port.display());
            std::process::exit(1);
        }
    };

    let mut reader = BufReader::new(file);
    let mut line = Vec::new();

    loop {
        line.clear();
        let n = match reader.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if n == 0 {
            break;
        }
        let resp = match decode_frame::<GuestReq>(&line) {
            Ok(req) => handle_req(req).await,
            Err(e) => GuestResp::Error { message: e },
        };
        if let Ok(frame) = encode_frame(&resp) {
            let w = reader.get_mut();
            if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                break;
            }
        }
    }
}

async fn handle_req(req: GuestReq) -> GuestResp {
    match req {
        GuestReq::Ping => GuestResp::Pong {
            pid: std::process::id(),
        },
        GuestReq::Exec {
            argv,
            workdir,
            env,
            timeout_secs,
            cap,
        } => {
            if argv.is_empty() {
                return GuestResp::Error {
                    message: "empty argv".into(),
                };
            }
            let mut cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(dir) = workdir {
                cmd.current_dir(dir);
            }
            for (k, v) in env {
                cmd.env(k, v);
            }
            let dur = Duration::from_secs(timeout_secs.max(1));
            match timeout(dur, cmd.output()).await {
                Ok(Ok(out)) => {
                    let mut stdout = out.stdout;
                    let mut stderr = out.stderr;
                    let mut truncated = false;
                    if stdout.len() > cap {
                        stdout.truncate(cap);
                        truncated = true;
                    }
                    if stderr.len() > cap {
                        stderr.truncate(cap);
                        truncated = true;
                    }
                    GuestResp::ExecResult {
                        stdout,
                        stderr,
                        exit_code: out.status.code().map(i64::from),
                        truncated,
                        timed_out: false,
                    }
                }
                Ok(Err(e)) => GuestResp::Error {
                    message: format!("exec failed: {e}"),
                },
                Err(_) => GuestResp::ExecResult {
                    stdout: Vec::new(),
                    stderr: b"timed out".to_vec(),
                    exit_code: None,
                    truncated: false,
                    timed_out: true,
                },
            }
        }
        GuestReq::ArchivePut { dir, tar } => {
            let mut cmd = Command::new("tar");
            cmd.args(["-xf", "-", "-C", &dir])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(&tar).await;
                    }
                    match child.wait_with_output().await {
                        Ok(o) if o.status.success() => GuestResp::Ok,
                        Ok(o) => GuestResp::Error {
                            message: String::from_utf8_lossy(&o.stderr).trim().to_string(),
                        },
                        Err(e) => GuestResp::Error {
                            message: format!("tar wait failed: {e}"),
                        },
                    }
                }
                Err(e) => GuestResp::Error {
                    message: format!("spawn tar failed: {e}"),
                },
            }
        }
        GuestReq::Stats => GuestResp::Stats {
            mem_total_bytes: read_proc_mem("MemTotal:").unwrap_or(0),
            mem_avail_bytes: read_proc_mem("MemAvailable:").unwrap_or(0),
            uptime_secs: read_uptime().unwrap_or(0.0),
        },
        GuestReq::Shutdown => {
            let _ = Command::new("poweroff").spawn();
            GuestResp::Ok
        }
    }
}

fn read_proc_mem(prefix: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

fn read_uptime() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    text.split_whitespace().next()?.parse().ok()
}
