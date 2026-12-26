use crate::limits::SandboxSpec;
use crate::runtime::{
    ExecOut, ExecReq, NodeCapacity, ResourceUpdate, SandboxInfo, SandboxState,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// One JSON message per frame; max frame 4 MiB.
/// Byte payloads (exec output, logs, file reads) travel as base64 (x4/3) inside the frame.
pub const MAX_FRAME: usize = 4 << 20;
/// Headroom reserved for JSON envelope, keys and escapes.
const FRAME_OVERHEAD: usize = 64 << 10;
/// Max raw bytes for ONE blob (logs, file read) so its base64 fits MAX_FRAME.
pub const MAX_BLOB: usize = (MAX_FRAME - FRAME_OVERHEAD) / 4 * 3;
/// Max raw bytes for EACH of exec stdout and stderr (they share one frame).
pub const MAX_PAYLOAD: usize = MAX_BLOB / 2;
/// Raw bytes per file-transfer chunk (base64 x4/3 = ~340 KiB per frame, fits MAX_FRAME).
pub const XFER_CHUNK: usize = 256 << 10;

/// Transfer id: exactly 32 lowercase hex chars (used as a staging file name; no path chars).
pub fn xfer_id_ok(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcOp {
    Create {
        spec: SandboxSpec,
    },
    Start {
        id: String,
    },
    Stop {
        id: String,
        timeout_secs: u64,
    },
    /// Freeze / thaw the sandbox processes (cgroup freezer); `Rejected` when the runtime cannot.
    Pause {
        id: String,
    },
    Unpause {
        id: String,
    },
    Update {
        id: String,
        patch: ResourceUpdate,
    },
    Restart {
        id: String,
    },
    Remove {
        id: String,
        purge_work: bool,
    },
    Find {
        key: String,
    },
    List {},
    Inspect {
        id: String,
    },
    Logs {
        id: String,
        tail: u32,
    },
    Stats {
        id: String,
    },
    DiskUsed {
        id: String,
    },
    Exec {
        id: String,
        req: ExecReq,
    },
    /// Interactive shell on a PTY (local cli socket only): one reply line carrying the PTY master
    /// fd (`SCM_RIGHTS`), then `{"exit":code}`. Empty `argv` = the login shell of the image.
    Shell {
        id: String,
        #[serde(default)]
        argv: Vec<String>,
        #[serde(default)]
        rows: u16,
        #[serde(default)]
        cols: u16,
        #[serde(default)]
        term: String,
    },
    ArchivePut {
        id: String,
        dir: String,
        tar_b64: String,
    },
    Capacity {},
    /// Aggregate package-cache counters (node with "pkgcache1" only).
    PkgCacheStats {},
    /// false = pass-through without the store (in-memory on the node).
    PkgCacheSet {
        enabled: bool,
    },
    /// File transfer (node with "xfer1" only).
    XferPutOpen {
        xfer: String,
        max: u64,
    },
    XferPutChunk {
        xfer: String,
        seq: u32,
        data_b64: String,
    },
    XferPutCommit {
        id: String,
        xfer: String,
        path: String,
        archive: bool,
        unpacked_max: u64,
    },
    XferGetOpen {
        id: String,
        xfer: String,
        path: String,
        archive: bool,
        max: u64,
    },
    XferGetRead {
        xfer: String,
        offset: u64,
        len: u32,
    },
    XferClose {
        xfer: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "r", rename_all = "snake_case")]
pub enum RpcOk {
    Unit {},
    Id {
        id: String,
    },
    MaybeId {
        id: Option<String>,
    },
    List {
        items: Vec<SandboxState>,
    },
    Info {
        info: SandboxInfo,
    },
    Bytes {
        #[serde(with = "crate::runtime::b64_bytes")]
        data: Vec<u8>,
    },
    Json {
        v: serde_json::Value,
    },
    Disk {
        bytes: Option<u64>,
    },
    Exec {
        out: ExecOut,
    },
    Capacity {
        cap: NodeCapacity,
    },
    XferDone {
        bytes: u64,
        unpacked: u64,
    },
    XferSize {
        bytes: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "e", rename_all = "snake_case")]
pub enum NodeEvent {
    DiskOver {
        key: String,
    },
    CpuHot {
        key: String,
    },
    Stopped {
        key: String,
    },
    /// the node could not measure the sandbox's /work size 3 times in a row (reported once)
    MeasureFailed {
        key: String,
    },
    /// /work size unmeasurable for too long: the node stopped the sandbox 
    DiskUnmeasurable {
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProtoError {
    Serialize(String),
    TooLarge { len: usize },
}
impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::Serialize(e) => write!(f, "serialize: {e}"),
            ProtoError::TooLarge { len } => write!(f, "frame too large: {len} > {MAX_FRAME}"),
        }
    }
}
impl std::error::Error for ProtoError {}

/// Errors on serialize failure (incl. non-finite f64 in typed fields) and output > MAX_FRAME.
pub fn encode<T: Serialize>(m: &T) -> Result<String, ProtoError> {
    let s = serde_json::to_string(m).map_err(|e| ProtoError::Serialize(e.to_string()))?;
    if s.len() > MAX_FRAME {
        return Err(ProtoError::TooLarge { len: s.len() });
    }
    Ok(s)
}

/// Rejects frames > MAX_FRAME and unknown tags.
pub fn decode<T: DeserializeOwned>(s: &str) -> Result<T, String> {
    if s.len() > MAX_FRAME {
        return Err(format!("frame too large: {} > {MAX_FRAME}", s.len()));
    }
    serde_json::from_str(s).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::EgressPolicy;

    fn rt<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(m: T) {
        let s = encode(&m).unwrap();
        assert_eq!(decode::<T>(&s).unwrap(), m, "{s}");
    }

    fn cap() -> NodeCapacity {
        NodeCapacity {
            cpus: 4.0,
            memory_bytes: 1 << 30,
            disk_bytes: 1 << 40,
            ram_used_pct: None,
        }
    }
    fn info() -> SandboxInfo {
        SandboxInfo {
            key: "k".into(),
            image: "i".into(),
            state: "running".into(),
            started_at: Some("t".into()),
            limits: serde_json::json!({"a":1}),
        }
    }
    fn spec() -> SandboxSpec {
        SandboxSpec {
            ports: vec![],
            key: "u1-a".into(),
            image: "alpine".into(),
            cpus: 0.5,
            cpu_weight: 50,
            memory_bytes: 1,
            swap_bytes: 2,
            pids: 3,
            nofile: 4,
            disk_bytes: 5,
            egress: EgressPolicy::ProxyAllowlist,
            egress_allow: vec![],
            labels: Default::default(),
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
            volumes: vec![],
            entrypoint: None,
        }
    }

    #[test]
    fn proto_roundtrip_all_variants() {
        let exec_out = ExecOut {
            stdout: vec![1],
            stderr: vec![2],
            exit_code: Some(0),
            truncated: false,
            timed_out: true,
        };
        let st = SandboxState {
            key: "k".into(),
            id: "i".into(),
            state: "running".into(),
            ports: vec![],
        };
        for ev in [
            NodeEvent::DiskOver { key: "k".into() },
            NodeEvent::CpuHot { key: "k".into() },
            NodeEvent::Stopped { key: "k".into() },
            NodeEvent::MeasureFailed { key: "k".into() },
            NodeEvent::DiskUnmeasurable { key: "k".into() },
        ] {
            rt(ev);
        }
        let ereq = ExecReq {
            argv: vec!["ls".into()],
            workdir: None,
            env: vec![("A".into(), "b".into())],
            timeout_secs: 5,
            cap: 10,
        };
        for op in [
            RpcOp::Create { spec: spec() },
            RpcOp::Start { id: "i".into() },
            RpcOp::Stop {
                id: "i".into(),
                timeout_secs: 3,
            },
            RpcOp::Restart { id: "i".into() },
            RpcOp::Update {
                id: "i".into(),
                patch: ResourceUpdate {
                    cpus: Some(1.5),
                    cpuset_cpus: Some("0-1".into()),
                    cpu_weight: Some(200),
                    io_weight: Some(500),
                    memory_bytes: Some(512 << 20),
                },
            },
            RpcOp::Remove {
                id: "i".into(),
                purge_work: true,
            },
            RpcOp::Find { key: "k".into() },
            RpcOp::List {},
            RpcOp::Inspect { id: "i".into() },
            RpcOp::Logs {
                id: "i".into(),
                tail: 10,
            },
            RpcOp::Stats { id: "i".into() },
            RpcOp::DiskUsed { id: "i".into() },
            RpcOp::Exec {
                id: "i".into(),
                req: ereq,
            },
            RpcOp::ArchivePut {
                id: "i".into(),
                dir: "/work".into(),
                tar_b64: "AA==".into(),
            },
            RpcOp::Capacity {},
            RpcOp::PkgCacheStats {},
            RpcOp::PkgCacheSet { enabled: false },
            RpcOp::PkgCacheSet { enabled: true },
        ] {
            rt(op);
        }
        for ok in [
            RpcOk::Unit {},
            RpcOk::Id { id: "i".into() },
            RpcOk::MaybeId { id: None },
            RpcOk::MaybeId {
                id: Some("i".into()),
            },
            RpcOk::List { items: vec![st] },
            RpcOk::Info { info: info() },
            RpcOk::Bytes { data: vec![0, 1] },
            RpcOk::Json {
                v: serde_json::json!([1, "a"]),
            },
            RpcOk::Disk { bytes: Some(5) },
            RpcOk::Exec { out: exec_out },
            RpcOk::Capacity { cap: cap() },
        ] {
            rt(ok);
        }
    }

    #[test]
    fn decode_rejects_oversize_and_unknown_tag() {
        assert!(decode::<RpcOp>(r#"{"op":"rm_rf"}"#).is_err());
        assert!(decode::<RpcOp>(r#"{"op":"list"}"#).is_ok());
        let big = format!(r#"{{"op":"find","key":"{}"}}"#, "a".repeat(MAX_FRAME));
        assert!(decode::<RpcOp>(&big).unwrap_err().contains("too large"));
    }

    #[test]
    fn binary_exec_out_is_base64_and_fits_frame() {
        let bin: Vec<u8> = (0..(1 << 20)).map(|i| (i * 7 % 256) as u8).collect();
        let out = ExecOut {
            stdout: bin.clone(),
            stderr: vec![0xff; 16],
            exit_code: Some(0),
            truncated: false,
            timed_out: false,
        };
        let m = RpcOk::Exec { out };
        let s = encode(&m).unwrap();
        assert!(s.len() < MAX_FRAME);
        assert!(s.contains(r#""stderr":"/////"#));
        assert_eq!(decode::<RpcOk>(&s).unwrap(), m);
        let b = RpcOk::Bytes { data: bin };
        assert!(encode(&b).unwrap().contains(r#""data":""#));
        rt(b);
        // caps fit the frame after base64
        let full = ExecOut {
            stdout: vec![0xff; MAX_PAYLOAD],
            stderr: vec![0xff; MAX_PAYLOAD],
            exit_code: None,
            truncated: true,
            timed_out: false,
        };
        assert!(encode(&RpcOk::Exec { out: full }).unwrap().len() <= MAX_FRAME);
        assert!(
            encode(&RpcOk::Bytes {
                data: vec![0xff; MAX_BLOB]
            })
            .unwrap()
            .len()
                <= MAX_FRAME
        );
    }

    #[test]
    fn encode_errors_on_oversize_and_nan() {
        let big = RpcOk::Bytes {
            data: vec![0; MAX_FRAME],
        };
        assert!(encode(&big).unwrap_err().to_string().contains("too large"));
        let mut c = cap();
        c.cpus = f64::NAN;
        assert!(encode(&c).is_err());
        c.cpus = f64::INFINITY;
        assert!(encode(&c).is_err());
    }

    #[test]
    fn inbound_types_deny_unknown_fields() {
        assert!(decode::<RpcOp>(r#"{"op":"list","x":1}"#).is_err());
        assert!(decode::<RpcOp>(r#"{"op":"capacity","x":1}"#).is_err());
        assert!(decode::<RpcOk>(r#"{"r":"unit","x":1}"#).is_err());
        assert!(decode::<RpcOp>(r#"{"op":"list"}"#).is_ok());
        assert!(decode::<RpcOp>(r#"{"op":"capacity"}"#).is_ok());
        assert!(decode::<RpcOk>(r#"{"r":"unit"}"#).is_ok());
        assert!(decode::<RpcOp>(r#"{"op":"start","id":"i","x":1}"#).is_err());
        assert!(decode::<NodeEvent>(r#"{"e":"stopped","key":"k","x":1}"#).is_err());
        assert!(decode::<RpcOk>(r#"{"r":"id","id":"i","x":1}"#).is_err());
        assert!(decode::<ExecOut>(
            r#"{"stdout":"","stderr":"","exit_code":0,"truncated":false,"timed_out":false,"x":1}"#
        )
        .is_err());
        assert!(decode::<ExecReq>(
            r#"{"argv":[],"workdir":null,"env":[],"timeout_secs":1,"cap":1,"x":1}"#
        )
        .is_err());
        assert!(
            decode::<NodeCapacity>(r#"{"cpus":1.0,"memory_bytes":1,"disk_bytes":1,"x":1}"#)
                .is_err()
        );
        assert!(decode::<SandboxState>(r#"{"key":"k","id":"i","state":"s","x":1}"#).is_err());
        assert!(decode::<SandboxInfo>(
            r#"{"key":"k","image":"i","state":"s","started_at":null,"limits":1,"x":1}"#
        )
        .is_err());
    }

    #[test]
    fn pkgcache_ops_wire() {
        assert_eq!(
            encode(&RpcOp::PkgCacheStats {}).unwrap(),
            r#"{"op":"pkg_cache_stats"}"#
        );
        assert_eq!(
            encode(&RpcOp::PkgCacheSet { enabled: false }).unwrap(),
            r#"{"op":"pkg_cache_set","enabled":false}"#
        );
    }
}

#[cfg(test)]
mod xfer_tests {
    use super::*;

    fn rt<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(m: T) {
        let s = encode(&m).unwrap();
        assert_eq!(decode::<T>(&s).unwrap(), m, "{s}");
    }

    #[test]
    fn xfer_ops_roundtrip() {
        let x = "0123456789abcdef0123456789abcdef".to_string();
        for op in [
            RpcOp::XferPutOpen {
                xfer: x.clone(),
                max: 10,
            },
            RpcOp::XferPutChunk {
                xfer: x.clone(),
                seq: 1,
                data_b64: "AA==".into(),
            },
            RpcOp::XferPutCommit {
                id: "i".into(),
                xfer: x.clone(),
                path: "/work/a".into(),
                archive: true,
                unpacked_max: 9,
            },
            RpcOp::XferGetOpen {
                id: "i".into(),
                xfer: x.clone(),
                path: "/work/a".into(),
                archive: false,
                max: 5,
            },
            RpcOp::XferGetRead {
                xfer: x.clone(),
                offset: 3,
                len: 4,
            },
            RpcOp::XferClose { xfer: x.clone() },
        ] {
            rt(op);
        }
        for ok in [
            RpcOk::XferDone {
                bytes: 1,
                unpacked: 2,
            },
            RpcOk::XferSize { bytes: 3 },
        ] {
            rt(ok);
        }
        assert!(decode::<RpcOp>(r#"{"op":"xfer_close","xfer":"a","x":1}"#).is_err());
    }

    #[test]
    fn xfer_chunk_fits_frame() {
        // base64 of XFER_CHUNK bytes = ceil(n/3)*4 chars
        let b64 = "A".repeat(XFER_CHUNK.div_ceil(3) * 4);
        let m = RpcOp::XferPutChunk {
            xfer: "a".repeat(32),
            seq: u32::MAX,
            data_b64: b64,
        };
        assert!(encode(&m).unwrap().len() < MAX_FRAME);
        let r = RpcOk::Bytes {
            data: vec![0xff; XFER_CHUNK],
        };
        assert!(encode(&r).unwrap().len() < MAX_FRAME);
    }

    #[test]
    fn xfer_id_valid() {
        assert!(xfer_id_ok("0123456789abcdef0123456789abcdef"));
        for bad in [
            "",
            "../x",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
        ] {
            assert!(!xfer_id_ok(bad), "{bad}");
        }
    }
}
