use clap::Parser;
use ext_runtime_vm::guest_proto::{decode_frame, encode_frame, GuestEnvelope, GuestReq, GuestResp};
use ext_runtime_vm::protocol::{read_bounded_line, ReadLineStatus, MAX_FRAME_BYTES};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{sleep, timeout, Duration};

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
    loop {
        let file = match tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&args.port)
            .await
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!("open {}: {e} (retrying)", args.port.display());
                sleep(Duration::from_millis(250)).await;
                continue;
            }
        };

        let mut reader = BufReader::new(file);
        loop {
            let line = match read_bounded_line(&mut reader, MAX_FRAME_BYTES).await {
                Ok(ReadLineStatus::Eof) => {
                    // Host may disconnect/reconnect on virtio-serial; reopen cleanly.
                    sleep(Duration::from_millis(100)).await;
                    break;
                }
                Ok(ReadLineStatus::TooLong) => {
                    let _ = send_resp(
                        reader.get_mut(),
                        0,
                        &GuestResp::Error {
                            message: "request exceeds max frame size".into(),
                        },
                    )
                    .await;
                    continue;
                }
                Ok(ReadLineStatus::Line(b)) => b,
                Err(_) => {
                    sleep(Duration::from_millis(100)).await;
                    break;
                }
            };
            let (req_id, resp) = match decode_frame::<GuestEnvelope<GuestReq>>(&line) {
                Ok(env) => (env.id, handle_req(env.payload).await),
                Err(e) => (0, GuestResp::Error { message: e }),
            };
            if send_resp(reader.get_mut(), req_id, &resp).await.is_err() {
                break;
            }
        }
    }
}

async fn send_resp<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    id: u64,
    resp: &GuestResp,
) -> std::io::Result<()> {
    let env = GuestEnvelope {
        id,
        payload: resp.clone(),
    };
    let frame = match encode_frame(&env) {
        Ok(f) => f,
        Err(e) => encode_frame(&GuestEnvelope {
            id,
            payload: GuestResp::Error {
                message: format!("response encoding failed: {e}"),
            },
        })
        .unwrap_or_else(|_| {
            format!("{{\"id\":{id},\"payload\":{{\"op\":\"error\",\"message\":\"frame too large\"}}}}\n")
                .into_bytes()
        }),
    };
    w.write_all(&frame).await?;
    w.flush().await
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    r: R,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let limit = (cap as u64).saturating_add(1);
    r.take(limit).read_to_end(&mut buf).await?;
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
    }
    Ok((buf, truncated))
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
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if let Some(dir) = workdir {
                cmd.current_dir(dir);
            }
            for (k, v) in env {
                cmd.env(k, v);
            }
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    return GuestResp::Error {
                        message: format!("exec failed: {e}"),
                    }
                }
            };
            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();
            let dur = Duration::from_secs(timeout_secs.max(1));

            let run = async {
                let out_fut = async {
                    match stdout_pipe {
                        Some(p) => read_capped(p, cap).await.unwrap_or_default(),
                        None => (Vec::new(), false),
                    }
                };
                let err_fut = async {
                    match stderr_pipe {
                        Some(p) => read_capped(p, cap).await.unwrap_or_default(),
                        None => (Vec::new(), false),
                    }
                };
                let ((stdout, out_trunc), (stderr, err_trunc), status) =
                    tokio::join!(out_fut, err_fut, child.wait());
                (stdout, out_trunc, stderr, err_trunc, status)
            };

            match timeout(dur, run).await {
                Ok((stdout, out_trunc, stderr, err_trunc, Ok(status))) => GuestResp::ExecResult {
                    stdout,
                    stderr,
                    exit_code: status.code().map(i64::from),
                    truncated: out_trunc || err_trunc,
                    timed_out: false,
                },
                Ok((_, _, _, _, Err(e))) => GuestResp::Error {
                    message: format!("exec wait failed: {e}"),
                },
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    GuestResp::ExecResult {
                        stdout: Vec::new(),
                        stderr: b"timed out".to_vec(),
                        exit_code: None,
                        truncated: false,
                        timed_out: true,
                    }
                }
            }
        }
        GuestReq::ArchivePut { dir, tar } => {
            let mut cmd = Command::new("tar");
            cmd.args(["-xf", "-", "-C", &dir])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            match cmd.spawn() {
                Ok(mut child) => {
                    let work = async {
                        if let Some(mut stdin) = child.stdin.take() {
                            let _ = stdin.write_all(&tar).await;
                        }
                        child.wait_with_output().await
                    };
                    match timeout(Duration::from_secs(30), work).await {
                        Ok(Ok(o)) if o.status.success() => GuestResp::Ok,
                        Ok(Ok(o)) => GuestResp::Error {
                            message: String::from_utf8_lossy(&o.stderr).trim().to_string(),
                        },
                        Ok(Err(e)) => GuestResp::Error {
                            message: format!("tar wait failed: {e}"),
                        },
                        Err(_) => GuestResp::Error {
                            message: "tar archive_put timed out".into(),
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
