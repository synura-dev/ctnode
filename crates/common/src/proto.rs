use crate::limits::SandboxSpec;
use crate::runtime::{
    ExecOut, ExecReq, NodeCapacity, ResourceUpdate, RtError, SandboxInfo, SandboxState,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// One JSON text frame per message; max frame 4 MiB.
/// Byte payloads (exec output, logs, file reads) travel as base64 (x4/3) inside the frame.
pub const PROTO_VERSION: u32 = 1;
pub const MAX_FRAME: usize = 4 << 20;
/// Headroom reserved for JSON envelope, keys and escapes.
const FRAME_OVERHEAD: usize = 64 << 10;
/// Max raw bytes for ONE blob (logs, file read) so its base64 fits MAX_FRAME.
pub const MAX_BLOB: usize = (MAX_FRAME - FRAME_OVERHEAD) / 4 * 3;
/// Max raw bytes for EACH of exec stdout and stderr (they share one frame).
pub const MAX_PAYLOAD: usize = MAX_BLOB / 2;
/// Raw bytes per file-transfer chunk (base64 x4/3 = ~340 KiB per frame, fits MAX_FRAME). Small so one chunk
/// finishes inside the RPC timeout on a slow link (a node behind a CDN); peers cap at their own value.
pub const XFER_CHUNK: usize = 256 << 10;

/// Transfer id: exactly 32 lowercase hex chars (used as a staging file name; no path chars).
pub fn xfer_id_ok(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The only string the server HMACs to prove itself to a node (hex HMAC-SHA256(server_secret, this)).
/// Binds the server endpoint so a fake server cannot relay the nonce to the real one.
/// `server_url` must come from `normalize_server_url`.
/// The `ctmgr-v2|` prefix is a wire-protocol constant shared with deployed servers/nodes: do NOT rename it with the product.
pub fn node_proof_msg(server_url: &str, node_id: &str, nonce: &str) -> String {
    format!("ctmgr-v2|{server_url}|{node_id}|{nonce}")
}

/// Canonical `scheme://host[:port][/path]`: lowercases scheme+host, strips the default port
/// (80 http/ws, 443 https/wss) and trailing slashes; rejects userinfo, query, fragment, bad port/host.
pub fn normalize_server_url(u: &str) -> Result<String, String> {
    let bad = |m: &str| Err(format!("server url: {m}"));
    let Some((scheme, rest)) = u.split_once("://") else {
        return bad("missing scheme");
    };
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" | "ws" => 80u16,
        "https" | "wss" => 443,
        _ => return bad("scheme must be http/https/ws/wss"),
    };
    if rest.contains(['@', '?', '#'])
        || rest
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\')
    {
        return bad("userinfo/query/fragment/whitespace not allowed");
    }
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = if let Some(r) = auth.strip_prefix('[') {
        let Some((h, after)) = r.split_once(']') else {
            return bad("bad ipv6 host");
        };
        (format!("[{h}]"), after.strip_prefix(':'))
    } else {
        match auth.split_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (auth.to_string(), None),
        }
    };
    if host.is_empty()
        || host == "[]"
        || (!host.starts_with('[')
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return bad("bad host");
    }
    let port = match port {
        None => None,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => match p.parse::<u16>()
        {
            Ok(n) => Some(n),
            Err(_) => return bad("bad port"),
        },
        Some(_) => return bad("bad port"),
    };
    let mut out = format!("{scheme}://{}", host.to_ascii_lowercase());
    if let Some(p) = port.filter(|p| *p != default) {
        out.push_str(&format!(":{p}"));
    }
    out.push_str(path.trim_end_matches('/'));
    Ok(out)
}

/// node -> server
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum NodeMsg {
    /// `features`: capability tags ("pty1"); absent from old nodes. Server (old) rejects a Hello carrying it, so deploy server first.
    Hello {
        node_id: String,
        version: u32,
        nonce: String,
        capacity: NodeCapacity,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    /// After verifying server proof.
    Auth {
        ok: bool,
    },
    Resp {
        id: u64,
        result: Result<RpcOk, RtError>,
    },
    Event {
        ev: NodeEvent,
    },
    Pong {
        n: u64,
    },
    /// PTY session event, routed by `sid` (server-allocated).
    Pty {
        sid: u64,
        ev: PtyEv,
    },
}

/// server -> node
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "t", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ServerMsg {
    /// Hex HMAC-SHA256(server_secret, nonce).
    Proof {
        hmac: String,
    },
    Req {
        id: u64,
        op: RpcOp,
    },
    Ping {
        n: u64,
    },
    /// PTY session operation; only sent to nodes that advertised "pty1".
    Pty {
        sid: u64,
        op: PtyOp,
    },
}

/// Output bytes per PTY frame.
pub const PTY_CHUNK: usize = 16 << 10;
/// Max unacked output bytes per session; the node stops reading the PTY when full (backpressure).
pub const PTY_WINDOW: usize = 256 << 10;
/// Max input bytes per frame.
pub const PTY_INPUT_MAX: usize = 64 << 10;
/// Terminal size bounds (min 1 each); the node clamps `open`/`resize` to these.
pub const PTY_COLS_MAX: u16 = 500;
pub const PTY_ROWS_MAX: u16 = 200;

/// server -> node PTY operation (bytes are base64 on the wire).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "p", rename_all = "snake_case")]
pub enum PtyOp {
    Open {
        id: String,
        cols: u16,
        rows: u16,
        max_secs: u64,
    },
    Input {
        #[serde(with = "crate::runtime::b64_bytes")]
        data: Vec<u8>,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
    Ack {
        bytes: u32,
    },
    Close {},
}

/// node -> server PTY event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "p", rename_all = "snake_case")]
pub enum PtyEv {
    Opened {},
    Output {
        #[serde(with = "crate::runtime::b64_bytes")]
        data: Vec<u8>,
    },
    Exit {
        code: Option<i64>,
    },
    Error {
        e: RtError,
    },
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
    ArchivePut {
        id: String,
        dir: String,
        tar_b64: String,
    },
    Capacity {},
    /// Aggregate package-cache counters (node with "pkgcache1" only).
    PkgCacheStats {},
    /// Server override: false = pass-through without the store (in-memory on the node; server re-sends after each Hello).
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
    DataSnapshot {
        id: String,
        vol: String,
        url: String,
        max: u64,
        pause: bool,
    },
    DataRestore {
        vol: String,
        url: String,
        unpacked_max: u64,
    },
    DataPurge {
        vol: String,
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
    SnapDone {
        bytes: u64,
        sha256: String,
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
    /// /work size unmeasurable for too long: the node stopped the sandbox (server: audit, mark sleeping)
    DiskUnmeasurable {
        key: String,
    },
}

/// Join (HTTPS, not WS): POST {public_url}{node_ws_path}/join.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinReq {
    pub join_token: String,
    pub node_name: String,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinResp {
    pub node_id: String,
    pub node_token: String,
    pub server_secret: String,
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
            data: None,
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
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
        };
        for m in [
            NodeMsg::Hello {
                node_id: "n".into(),
                version: PROTO_VERSION,
                nonce: "x".into(),
                capacity: cap(),
                features: vec![],
            },
            NodeMsg::Auth { ok: true },
            NodeMsg::Resp {
                id: 1,
                result: Ok(RpcOk::Unit {}),
            },
            NodeMsg::Resp {
                id: 2,
                result: Err(RtError::NotFound),
            },
            NodeMsg::Resp {
                id: 3,
                result: Err(RtError::Rejected("r".into())),
            },
            NodeMsg::Event {
                ev: NodeEvent::DiskOver { key: "k".into() },
            },
            NodeMsg::Event {
                ev: NodeEvent::CpuHot { key: "k".into() },
            },
            NodeMsg::Event {
                ev: NodeEvent::Stopped { key: "k".into() },
            },
            NodeMsg::Event {
                ev: NodeEvent::MeasureFailed { key: "k".into() },
            },
            NodeMsg::Event {
                ev: NodeEvent::DiskUnmeasurable { key: "k".into() },
            },
            NodeMsg::Pong { n: 9 },
        ] {
            rt(m);
        }
        for m in [
            ServerMsg::Proof { hmac: "ab".into() },
            ServerMsg::Ping { n: 1 },
            ServerMsg::Req {
                id: 1,
                op: RpcOp::List {},
            },
        ] {
            rt(m);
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
            rt(ServerMsg::Req {
                id: 7,
                op: op.clone(),
            });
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
            rt(NodeMsg::Resp {
                id: 1,
                result: Ok(ok.clone()),
            });
            rt(ok);
        }
        rt(JoinReq {
            join_token: "j".into(),
            node_name: "n".into(),
        });
        rt(JoinResp {
            node_id: "n".into(),
            node_token: "t".into(),
            server_secret: "s".into(),
        });
    }

    #[test]
    fn decode_rejects_oversize_and_unknown_tag() {
        assert!(decode::<ServerMsg>(r#"{"t":"nope"}"#).is_err());
        assert!(decode::<ServerMsg>(r#"{"t":"ping","n":1}"#).is_ok());
        assert!(decode::<RpcOp>(r#"{"op":"rm_rf"}"#).is_err());
        let big = format!(r#"{{"t":"proof","hmac":"{}"}}"#, "a".repeat(MAX_FRAME));
        assert!(decode::<ServerMsg>(&big).unwrap_err().contains("too large"));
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
        let m = NodeMsg::Resp {
            id: 1,
            result: Ok(RpcOk::Exec { out }),
        };
        let s = encode(&m).unwrap();
        assert!(s.len() < MAX_FRAME);
        assert!(s.contains(r#""stderr":"/////"#));
        assert_eq!(decode::<NodeMsg>(&s).unwrap(), m);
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
        assert!(
            encode(&NodeMsg::Resp {
                id: u64::MAX,
                result: Ok(RpcOk::Exec { out: full })
            })
            .unwrap()
            .len()
                <= MAX_FRAME
        );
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
        assert!(decode::<ServerMsg>(r#"{"t":"ping","n":1,"x":1}"#).is_err());
        assert!(decode::<RpcOp>(r#"{"op":"list","x":1}"#).is_err());
        assert!(decode::<RpcOp>(r#"{"op":"capacity","x":1}"#).is_err());
        assert!(decode::<RpcOk>(r#"{"r":"unit","x":1}"#).is_err());
        assert!(decode::<RpcOp>(r#"{"op":"list"}"#).is_ok());
        assert!(decode::<RpcOp>(r#"{"op":"capacity"}"#).is_ok());
        assert!(decode::<RpcOk>(r#"{"r":"unit"}"#).is_ok());
        assert!(
            decode::<ServerMsg>(r#"{"t":"req","id":1,"op":{"op":"start","id":"i","x":1}}"#)
                .is_err()
        );
        assert!(decode::<NodeMsg>(r#"{"t":"pong","n":1,"x":1}"#).is_err());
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
    fn node_proof_msg_format() {
        assert_eq!(
            node_proof_msg("wss://h.io", "n1", "abc"),
            "ctmgr-v2|wss://h.io|n1|abc"
        );
        assert_ne!(
            node_proof_msg("wss://a.io", "n1", "abc"),
            node_proof_msg("wss://b.io", "n1", "abc")
        );
    }

    #[test]
    fn normalize_server_url_cases() {
        let n = normalize_server_url;
        assert_eq!(n("WSS://Ex.COM:443/").unwrap(), "wss://ex.com");
        assert_eq!(n("http://ex.com:80/a/b//").unwrap(), "http://ex.com/a/b");
        assert_eq!(n("https://ex.com:8443/x").unwrap(), "https://ex.com:8443/x");
        assert_eq!(n("ws://[::1]:80").unwrap(), "ws://[::1]");
        assert_eq!(n("http://127.0.0.1:3000").unwrap(), "http://127.0.0.1:3000");
        for bad in [
            "ex.com",
            "ftp://ex.com",
            "https://u:p@ex.com",
            "https://ex.com?a=1",
            "https://ex.com/#f",
            "https://",
            "https://ex.com:",
            "https://ex.com:99999",
            "https://ex .com",
            "https://ex_c.com",
        ] {
            assert!(n(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pty_roundtrip_all_variants() {
        for op in [
            PtyOp::Open {
                id: "i".into(),
                cols: 80,
                rows: 24,
                max_secs: 14400,
            },
            PtyOp::Input {
                data: vec![0, 1, 255],
            },
            PtyOp::Resize {
                cols: 120,
                rows: 40,
            },
            PtyOp::Ack { bytes: 16384 },
            PtyOp::Close {},
        ] {
            rt(ServerMsg::Pty {
                sid: 7,
                op: op.clone(),
            });
            rt(op);
        }
        for ev in [
            PtyEv::Opened {},
            PtyEv::Output {
                data: vec![0xff; 10],
            },
            PtyEv::Exit { code: Some(0) },
            PtyEv::Exit { code: None },
            PtyEv::Error {
                e: RtError::Rejected("limit_session".into()),
            },
        ] {
            rt(NodeMsg::Pty {
                sid: u64::MAX,
                ev: ev.clone(),
            });
            rt(ev);
        }
        let s = encode(&ServerMsg::Pty {
            sid: 1,
            op: PtyOp::Close {},
        })
        .unwrap();
        assert_eq!(s, r#"{"t":"pty","sid":1,"op":{"p":"close"}}"#);
    }

    #[test]
    fn hello_features_optional_and_skipped_when_empty() {
        let old = r#"{"t":"hello","node_id":"n","version":1,"nonce":"x","capacity":{"cpus":1.0,"memory_bytes":1,"disk_bytes":1}}"#;
        let NodeMsg::Hello { features, .. } = decode::<NodeMsg>(old).unwrap() else {
            panic!()
        };
        assert!(features.is_empty());
        let h = NodeMsg::Hello {
            node_id: "n".into(),
            version: PROTO_VERSION,
            nonce: "x".into(),
            capacity: cap(),
            features: vec![],
        };
        assert!(!encode(&h).unwrap().contains("features"));
        let h = NodeMsg::Hello {
            node_id: "n".into(),
            version: PROTO_VERSION,
            nonce: "x".into(),
            capacity: cap(),
            features: vec!["pty1".into()],
        };
        assert!(encode(&h).unwrap().contains(r#""features":["pty1"]"#));
        rt(h);
    }

    #[test]
    fn pkgcache_feature_and_ops_wire() {
        let h = NodeMsg::Hello {
            node_id: "n".into(),
            version: PROTO_VERSION,
            nonce: "x".into(),
            capacity: cap(),
            features: vec!["pty1".into(), "pkgcache1".into()],
        };
        assert!(encode(&h).unwrap().contains("pkgcache1"));
        rt(h);
        assert_eq!(
            encode(&ServerMsg::Req {
                id: 1,
                op: RpcOp::PkgCacheStats {}
            })
            .unwrap(),
            r#"{"t":"req","id":1,"op":{"op":"pkg_cache_stats"}}"#
        );
        assert_eq!(
            encode(&ServerMsg::Req {
                id: 1,
                op: RpcOp::PkgCacheSet { enabled: false }
            })
            .unwrap(),
            r#"{"t":"req","id":1,"op":{"op":"pkg_cache_set","enabled":false}}"#
        );
    }

    #[test]
    fn pty_types_deny_unknown_fields() {
        assert!(decode::<PtyOp>(r#"{"p":"close"}"#).is_ok());
        assert!(decode::<PtyOp>(r#"{"p":"close","x":1}"#).is_err());
        assert!(decode::<PtyOp>(r#"{"p":"resize","cols":1,"rows":1,"x":1}"#).is_err());
        assert!(decode::<PtyOp>(
            r#"{"p":"open","id":"i","cols":1,"rows":1,"max_secs":1,"env":[]}"#
        )
        .is_err());
        assert!(decode::<PtyOp>(r#"{"p":"nope"}"#).is_err());
        assert!(decode::<PtyEv>(r#"{"p":"opened","x":1}"#).is_err());
        assert!(decode::<ServerMsg>(r#"{"t":"pty","sid":1,"op":{"p":"close"},"x":1}"#).is_err());
        assert!(decode::<NodeMsg>(r#"{"t":"pty","sid":1,"ev":{"p":"opened"},"x":1}"#).is_err());
    }

    #[test]
    fn pty_output_chunk_fits_frame() {
        assert_eq!(
            (PTY_CHUNK, PTY_WINDOW, PTY_INPUT_MAX),
            (16 << 10, 256 << 10, 64 << 10)
        );
        let m = NodeMsg::Pty {
            sid: u64::MAX,
            ev: PtyEv::Output {
                data: vec![0xff; PTY_CHUNK],
            },
        };
        let s = encode(&m).unwrap();
        assert!(s.len() < MAX_FRAME && s.len() > PTY_CHUNK * 4 / 3);
        let i = ServerMsg::Pty {
            sid: u64::MAX,
            op: PtyOp::Input {
                data: vec![0xff; PTY_INPUT_MAX],
            },
        };
        assert!(encode(&i).unwrap().len() < MAX_FRAME);
    }

    #[test]
    fn join_rejects_unknown_field() {
        assert!(decode::<JoinReq>(r#"{"join_token":"j","node_name":"n","x":1}"#).is_err());
        assert!(decode::<JoinResp>(
            r#"{"node_id":"n","node_token":"t","server_secret":"s","x":1}"#
        )
        .is_err());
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
            rt(ServerMsg::Req {
                id: 1,
                op: op.clone(),
            });
            rt(op);
        }
        for ok in [
            RpcOk::XferDone {
                bytes: 1,
                unpacked: 2,
            },
            RpcOk::XferSize { bytes: 3 },
        ] {
            rt(NodeMsg::Resp {
                id: 1,
                result: Ok(ok.clone()),
            });
            rt(ok);
        }
        assert!(decode::<RpcOp>(r#"{"op":"xfer_close","xfer":"a","x":1}"#).is_err());
    }

    #[test]
    fn data_ops_and_spec_roundtrip() {
        for op in [
            RpcOp::DataSnapshot {
                id: "i".into(),
                vol: "v".into(),
                url: "http://x/y".into(),
                max: 9,
                pause: true,
            },
            RpcOp::DataRestore {
                vol: "v".into(),
                url: "http://x/y".into(),
                unpacked_max: 8,
            },
            RpcOp::DataPurge { vol: "v".into() },
        ] {
            rt(ServerMsg::Req {
                id: 1,
                op: op.clone(),
            });
            rt(op);
        }
        let ok = RpcOk::SnapDone {
            bytes: 1,
            sha256: "ab".into(),
        };
        rt(NodeMsg::Resp {
            id: 1,
            result: Ok(ok.clone()),
        });
        rt(ok);
        // spec with and without data; old JSON (no `data`) still parses despite deny_unknown_fields
        let mut s = SandboxSpec {
            key: "u1-a".into(),
            image: "alpine".into(),
            cpus: 0.5,
            cpu_weight: 50,
            memory_bytes: 1,
            swap_bytes: 2,
            pids: 3,
            nofile: 4,
            disk_bytes: 5,
            egress: crate::EgressPolicy::ProxyAllowlist,
            egress_allow: vec![],
            labels: Default::default(),
            data: None,
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
        };
        let old = serde_json::to_string(&s).unwrap();
        assert!(!old.contains("\"data\""));
        assert_eq!(
            serde_json::from_str::<SandboxSpec>(&old).unwrap().data,
            None
        );
        s.data = Some(crate::storage::DataMount {
            vol_id: "a".repeat(32),
            quota_bytes: 7,
        });
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<SandboxSpec>(&j).unwrap(), s);
    }

    #[test]
    fn xfer_chunk_fits_frame() {
        // base64 of XFER_CHUNK bytes = ceil(n/3)*4 chars
        let b64 = "A".repeat(XFER_CHUNK.div_ceil(3) * 4);
        let m = ServerMsg::Req {
            id: u64::MAX,
            op: RpcOp::XferPutChunk {
                xfer: "a".repeat(32),
                seq: u32::MAX,
                data_b64: b64,
            },
        };
        assert!(encode(&m).unwrap().len() < MAX_FRAME);
        let r = NodeMsg::Resp {
            id: u64::MAX,
            result: Ok(RpcOk::Bytes {
                data: vec![0xff; XFER_CHUNK],
            }),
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
