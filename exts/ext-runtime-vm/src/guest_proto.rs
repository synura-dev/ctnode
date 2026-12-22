use crate::protocol::{b64_bytes, MAX_FRAME_BYTES};
use serde::{Deserialize, Serialize};

/// Envelope carrying a monotonic request id so host can discard stale/late replies
/// on a shared virtio-serial stream.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GuestEnvelope<T> {
    pub id: u64,
    pub payload: T,
}

/// NDJSON protocol between host (`ctnode-driver-vm`) and guest (`ctnode-vm-guest-agent`)
/// over virtio-serial (`/dev/virtio-ports/org.ctnode.agent`) or virtio-vsock.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestReq {
    Ping,
    Exec {
        argv: Vec<String>,
        #[serde(default)]
        workdir: Option<String>,
        #[serde(default)]
        env: Vec<(String, String)>,
        #[serde(default = "default_timeout")]
        timeout_secs: u64,
        #[serde(default = "default_cap")]
        cap: usize,
    },
    ArchivePut {
        dir: String,
        #[serde(with = "b64_bytes")]
        tar: Vec<u8>,
    },
    Stats,
    Shutdown,
}

fn default_timeout() -> u64 {
    30
}

fn default_cap() -> usize {
    1024 * 1024
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestResp {
    Pong {
        pid: u32,
    },
    ExecResult {
        #[serde(with = "b64_bytes")]
        stdout: Vec<u8>,
        #[serde(with = "b64_bytes")]
        stderr: Vec<u8>,
        exit_code: Option<i64>,
        truncated: bool,
        timed_out: bool,
    },
    Ok,
    Stats {
        mem_total_bytes: u64,
        mem_avail_bytes: u64,
        uptime_secs: f64,
    },
    Error {
        message: String,
    },
}

pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let mut buf = serde_json::to_vec(msg).map_err(|e| format!("encode error: {e}"))?;
    buf.push(b'\n');
    if buf.len() > MAX_FRAME_BYTES {
        return Err(format!("frame exceeds max size ({} bytes)", MAX_FRAME_BYTES));
    }
    Ok(buf)
}

pub fn decode_frame<T: for<'de> Deserialize<'de>>(line: &[u8]) -> Result<T, String> {
    if line.len() > MAX_FRAME_BYTES {
        return Err(format!("frame exceeds max size ({} bytes)", MAX_FRAME_BYTES));
    }
    serde_json::from_slice(line).map_err(|e| format!("decode error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_req_resp_roundtrip() {
        let req = GuestEnvelope {
            id: 42,
            payload: GuestReq::Exec {
                argv: vec!["/bin/echo".into(), "hello".into()],
                workdir: Some("/work".into()),
                env: vec![("K".into(), "V".into())],
                timeout_secs: 10,
                cap: 4096,
            },
        };
        let frame = encode_frame(&req).unwrap();
        assert!(frame.ends_with(b"\n"));
        let decoded: GuestEnvelope<GuestReq> = decode_frame(&frame).unwrap();
        assert_eq!(req, decoded);

        let resp = GuestEnvelope {
            id: 42,
            payload: GuestResp::ExecResult {
                stdout: b"hello\n".to_vec(),
                stderr: Vec::new(),
                exit_code: Some(0),
                truncated: false,
                timed_out: false,
            },
        };
        let frame = encode_frame(&resp).unwrap();
        let decoded: GuestEnvelope<GuestResp> = decode_frame(&frame).unwrap();
        assert_eq!(resp, decoded);
    }

    #[test]
    fn guest_frame_rejects_oversized() {
        let big = vec![b'a'; MAX_FRAME_BYTES + 1];
        assert!(decode_frame::<GuestReq>(&big).is_err());
    }
}
