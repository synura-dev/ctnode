//! Usage events: durable jsonl log. Core collects; exts read via admin `events_tail`. Never log argv/env/output/secrets.
// shortcut: the contract lands before its callers (T1-T6 wire it); drop this allow once they are merged.
#![allow(dead_code)]
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) mod health;
pub(crate) mod log;
#[cfg(test)]
mod stats_tests;

pub const SCHEMA_V: u32 = 1;
pub const MAX_DATA_BYTES: usize = 512;
pub const MAX_NOTE_CHARS: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    SbCreate, SbRemove, SbStart, SbStop, SbPause, SbUnpause, SbUpdate,
    Exec, OpError,
    DiskOver, DiskUnmeasurable, MeasureFailed, CpuHot, SbStoppedByNode,
    EgressBlocked,
    ExtRejected, ExtUnhealthy, ExtRecovered,
    RuntimeUnresponsive, RuntimeRecovered, HostDiskLow, OomKill, PidsMax,
    Audit, Outcome, EventsDropped, HealthTick,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEvent {
    pub v: u32,
    /// 0 until the sink assigns it; monotonic across restarts.
    pub seq: u64,
    pub ts_ms: u64,
    pub kind: EventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sb: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dur_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub data: Value,
}

impl UsageEvent {
    /// v=SCHEMA_V, seq=0, ts_ms=now
    pub fn new(kind: EventKind) -> Self {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        UsageEvent {
            v: SCHEMA_V,
            seq: 0,
            ts_ms,
            kind,
            sb: None,
            actor: None,
            ok: None,
            dur_ms: None,
            data: Value::Null,
        }
    }
    pub fn sb(mut self, key: impl Into<String>) -> Self {
        self.sb = Some(clean_text(&key.into(), 128));
        self
    }
    pub fn actor(mut self, a: impl Into<String>) -> Self {
        self.actor = Some(clean_text(&a.into(), 64));
        self
    }
    pub fn ok(mut self, ok: bool) -> Self {
        self.ok = Some(ok);
        self
    }
    pub fn dur_ms(mut self, ms: u64) -> Self {
        self.dur_ms = Some(ms);
        self
    }
    pub fn data(mut self, d: Value) -> Self {
        self.data = bound_data(d);
        self
    }
}

/// Serialized > MAX_DATA_BYTES => Value::String(truncated serialization + "...").
pub fn bound_data(v: Value) -> Value {
    let s = v.to_string();
    if s.len() <= MAX_DATA_BYTES {
        return v;
    }
    // budget counts the escaped size: the string is serialized again (2 quotes + "...")
    let mut left = MAX_DATA_BYTES - 5;
    let mut out = String::new();
    for c in s.chars() {
        // serialized JSON has no raw control chars, so only quote and backslash grow
        let cost = if matches!(c, '"' | '\\') { 2 } else { c.len_utf8() };
        if cost > left {
            break;
        }
        left -= cost;
        out.push(c);
    }
    out.push_str("...");
    Value::String(out)
}

/// Drop control chars (incl. \n \r \t), keep at most `max_chars` chars.
pub fn clean_text(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

pub trait EventSink: Send + Sync {
    fn emit(&self, ev: UsageEvent);
    fn dropped(&self) -> u64 {
        0
    }
}
pub struct NoopSink;
impl EventSink for NoopSink {
    fn emit(&self, _: UsageEvent) {}
}

// shortcut: process-global sink for call sites without a core handle (egress stats, record_audit). Tests filter by unique sb/actor.
static GLOBAL: RwLock<Option<Arc<dyn EventSink>>> = RwLock::new(None);

pub fn set_global(sink: Arc<dyn EventSink>) {
    *GLOBAL.write().unwrap_or_else(|e| e.into_inner()) = Some(sink);
}

/// Tests that replace the global sink hold this so they do not steal each other's sink.
#[cfg(test)]
pub(crate) fn test_global_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// no-op when unset
pub fn emit_global(ev: UsageEvent) {
    // clone out so the sink runs without the lock held
    let sink = GLOBAL.read().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(sink) = sink {
        sink.emit(ev);
    }
}

/// RpcOp -> lifecycle kind (Exec => Exec); read-only ops (List/Find/Logs/Stats...) => None (not logged).
pub fn kind_of_op(op: &ctcommon::proto::RpcOp) -> Option<EventKind> {
    use ctcommon::proto::RpcOp;
    Some(match op {
        RpcOp::Create { .. } => EventKind::SbCreate,
        RpcOp::Remove { .. } => EventKind::SbRemove,
        // the contract has no restart kind: a restart is a start
        RpcOp::Start { .. } | RpcOp::Restart { .. } => EventKind::SbStart,
        RpcOp::Stop { .. } => EventKind::SbStop,
        RpcOp::Pause { .. } => EventKind::SbPause,
        RpcOp::Unpause { .. } => EventKind::SbUnpause,
        RpcOp::Update { .. } => EventKind::SbUpdate,
        RpcOp::Exec { .. } | RpcOp::Shell { .. } => EventKind::Exec,
        _ => return None,
    })
}

/// Monitor NodeEvent -> UsageEvent (DiskOver, CpuHot, Stopped=>SbStoppedByNode, MeasureFailed, DiskUnmeasurable), sb = key.
pub fn from_node_event(ev: &ctcommon::proto::NodeEvent) -> UsageEvent {
    use ctcommon::proto::NodeEvent;
    let (kind, key) = match ev {
        NodeEvent::DiskOver { key } => (EventKind::DiskOver, key),
        NodeEvent::CpuHot { key } => (EventKind::CpuHot, key),
        NodeEvent::Stopped { key } => (EventKind::SbStoppedByNode, key),
        NodeEvent::MeasureFailed { key } => (EventKind::MeasureFailed, key),
        NodeEvent::DiskUnmeasurable { key } => (EventKind::DiskUnmeasurable, key),
    };
    UsageEvent::new(kind).sb(key.as_str())
}

/// Test sink: collects in memory.
#[cfg(test)]
#[derive(Default)]
pub struct VecSink(pub std::sync::Mutex<Vec<UsageEvent>>);

#[cfg(test)]
impl EventSink for VecSink {
    fn emit(&self, ev: UsageEvent) {
        self.0.lock().unwrap().push(ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::proto::{NodeEvent, RpcOp};
    use serde_json::json;

    #[test]
    fn roundtrip_one_line() {
        let ev = UsageEvent::new(EventKind::SbStoppedByNode)
            .sb("l-a\n")
            .actor("cli")
            .ok(true)
            .dur_ms(7)
            .data(json!({"n": 1}));
        let line = serde_json::to_string(&ev).unwrap();
        assert!(!line.contains('\n'));
        assert!(line.contains(r#""kind":"sb_stopped_by_node""#));
        assert_eq!((ev.v, ev.seq), (SCHEMA_V, 0));
        assert!(ev.ts_ms > 0);
        assert_eq!(ev.sb.as_deref(), Some("l-a"));
        assert_eq!(serde_json::from_str::<UsageEvent>(&line).unwrap(), ev);
        // empty optionals are omitted
        let bare = serde_json::to_string(&UsageEvent::new(EventKind::Exec)).unwrap();
        assert!(!bare.contains("\"sb\"") && !bare.contains("\"data\""));
    }

    #[test]
    fn unknown_field_is_rejected() {
        let line = r#"{"v":1,"seq":1,"ts_ms":1,"kind":"exec","argv":["x"]}"#;
        assert!(serde_json::from_str::<UsageEvent>(line).is_err());
    }

    #[test]
    fn sb_and_actor_are_capped() {
        let long = "é".repeat(300);
        let ev = UsageEvent::new(EventKind::Exec).sb(long.clone()).actor(long);
        assert_eq!(ev.sb.unwrap().chars().count(), 128);
        assert_eq!(ev.actor.unwrap().chars().count(), 64);
    }

    #[test]
    fn data_is_bounded() {
        let small = json!({"a": "b"});
        assert_eq!(bound_data(small.clone()), small);
        for big in [json!({"a": "x".repeat(600)}), json!({"a": "\"é\\".repeat(300)})] {
            let out = UsageEvent::new(EventKind::Exec).data(big).data;
            let s = out.as_str().expect("truncated to a string");
            assert!(s.ends_with("..."));
            assert!(serde_json::to_string(&out).unwrap().len() <= MAX_DATA_BYTES);
        }
    }

    #[test]
    fn text_is_cleaned() {
        assert_eq!(clean_text("a\nb\r\tc\u{1b}d\u{7f}", 100), "abcd");
        assert_eq!(clean_text("a\néé", 2), "aé");
    }

    #[test]
    fn op_kinds() {
        let id = || "x".to_string();
        assert_eq!(kind_of_op(&RpcOp::List {}), None);
        assert_eq!(kind_of_op(&RpcOp::Find { key: id() }), None);
        assert_eq!(kind_of_op(&RpcOp::Logs { id: id(), tail: 1 }), None);
        assert_eq!(kind_of_op(&RpcOp::Stats { id: id() }), None);
        let req = ctcommon::ExecReq {
            argv: vec!["true".into()],
            workdir: None,
            env: Vec::new(),
            timeout_secs: 1,
            cap: 0,
        };
        assert_eq!(kind_of_op(&RpcOp::Exec { id: id(), req }), Some(EventKind::Exec));
        assert_eq!(kind_of_op(&RpcOp::Pause { id: id() }), Some(EventKind::SbPause));
        assert_eq!(kind_of_op(&RpcOp::Unpause { id: id() }), Some(EventKind::SbUnpause));
        assert_eq!(kind_of_op(&RpcOp::Start { id: id() }), Some(EventKind::SbStart));
        assert_eq!(kind_of_op(&RpcOp::Restart { id: id() }), Some(EventKind::SbStart));
        let stop = RpcOp::Stop { id: id(), timeout_secs: 1 };
        assert_eq!(kind_of_op(&stop), Some(EventKind::SbStop));
        let remove = RpcOp::Remove { id: id(), purge_work: false };
        assert_eq!(kind_of_op(&remove), Some(EventKind::SbRemove));
    }

    #[test]
    fn node_events_map_all_variants() {
        let k = || "l-a".to_string();
        for (ne, kind) in [
            (NodeEvent::DiskOver { key: k() }, EventKind::DiskOver),
            (NodeEvent::CpuHot { key: k() }, EventKind::CpuHot),
            (NodeEvent::Stopped { key: k() }, EventKind::SbStoppedByNode),
            (NodeEvent::MeasureFailed { key: k() }, EventKind::MeasureFailed),
            (NodeEvent::DiskUnmeasurable { key: k() }, EventKind::DiskUnmeasurable),
        ] {
            let ev = from_node_event(&ne);
            assert_eq!((ev.kind, ev.sb.as_deref()), (kind, Some("l-a")));
        }
    }

    #[test]
    fn global_sink_receives() {
        let _guard = super::test_global_lock();
        let sink = Arc::new(VecSink::default());
        set_global(sink.clone());
        emit_global(UsageEvent::new(EventKind::Audit).actor("t0-global-test"));
        let got = sink.0.lock().unwrap();
        assert!(got.iter().any(|e| e.actor.as_deref() == Some("t0-global-test")));
    }
}
