//! Durable jsonl sink with size rotation (stub; T1 implements).

pub struct LogCfg {
    pub max_bytes: u64,
    pub keep: u32,
    pub chan_cap: usize,
    pub flush_ms: u64,
}

impl LogCfg {
    pub const DEFAULT: LogCfg = LogCfg {
        max_bytes: 4 << 20,
        keep: 3,
        chan_cap: 4096,
        flush_ms: 200,
    };
    /// CTNODE_EVENTS_MAX_BYTES (256KiB..64MiB), CTNODE_EVENTS_KEEP (1..10); invalid => clamp + warn.
    pub fn from_env() -> LogCfg {
        LogCfg::DEFAULT
    }
    pub fn clamped(self) -> LogCfg {
        self
    }
}

/// `<dir>` = `<state_dir>/events` (0700), file `events.jsonl` (0600). Needs a tokio runtime (spawns the writer).
/// CTNODE_EVENTS=off => NoopSink.
pub fn open_sink(
    _dir: &std::path::Path,
    _cfg: LogCfg,
) -> std::io::Result<std::sync::Arc<dyn super::EventSink>> {
    Ok(std::sync::Arc::new(super::NoopSink))
}

pub struct Tail {
    pub events: Vec<super::UsageEvent>,
    pub next_seq: u64,
    pub truncated: bool,
}

/// Events with seq > after_seq from `events.jsonl.1` + `events.jsonl`, at most `limit` (<=500), read cap 2 MiB.
pub fn tail(
    _dir: &std::path::Path,
    after_seq: u64,
    _limit: usize,
    _kinds: &[super::EventKind],
) -> std::io::Result<Tail> {
    Ok(Tail {
        events: Vec::new(),
        next_seq: after_seq,
        truncated: false,
    })
}
