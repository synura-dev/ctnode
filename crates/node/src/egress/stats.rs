//! Lightweight atomic counters and recent-blocked ring buffer for egress proxy observability.
use serde::Serialize;
use serde_json::{json, Value};
use crate::events::{clean_text, emit_global, EventKind, UsageEvent};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RECENT_BLOCKED: usize = 50;
const MAX_DEDUP: usize = 1024;
const DEDUP_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct BlockedEvent {
    pub ts_ms: u64,
    pub key: String,
    pub host: String,
    pub port: u16,
    pub reason: String,
}

#[derive(Default)]
pub struct EgressMetrics {
    pub allowed: AtomicU64,
    pub blocked: AtomicU64,
    recent_blocked: Mutex<VecDeque<BlockedEvent>>,
    /// (sandbox key, host) -> (last reported, suppressed since)
    dedup: Mutex<HashMap<(String, String), (Instant, u64)>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl EgressMetrics {
    pub fn record_allow(&self) {
        self.allowed.fetch_add(1, Relaxed);
    }

    pub fn record_block(&self, key: &str, host: &str, port: u16, reason: &str) {
        self.blocked.fetch_add(1, Relaxed);
        if let Some(ev) = self.block_event(key, host, port, reason, Instant::now()) {
            emit_global(ev);
        }
        if let Ok(mut q) = self.recent_blocked.lock() {
            if q.len() >= MAX_RECENT_BLOCKED {
                q.pop_front();
            }
            q.push_back(BlockedEvent {
                ts_ms: now_ms(),
                key: key.to_string(),
                host: host.to_string(),
                port,
                reason: reason.to_string(),
            });
        }
    }

    /// At most one usage event per (sandbox, host) per window; `suppressed` = blocks swallowed since the last one.
    fn block_event(
        &self,
        key: &str,
        host: &str,
        port: u16,
        reason: &str,
        now: Instant,
    ) -> Option<UsageEvent> {
        let host = clean_text(host, 253);
        let id = (key.to_string(), host.clone());
        let mut map = self.dedup.lock().unwrap_or_else(|e| e.into_inner());
        let suppressed = match map.get_mut(&id) {
            Some((at, n)) if now.saturating_duration_since(*at) < DEDUP_WINDOW => {
                *n += 1;
                return None;
            }
            Some((_, n)) => *n,
            None => 0,
        };
        if map.len() >= MAX_DEDUP && !map.contains_key(&id) {
            // shortcut: O(n) eviction of the oldest entry, n <= MAX_DEDUP and only when full
            if let Some(old) = map.iter().min_by_key(|(_, v)| v.0).map(|(k, _)| k.clone()) {
                map.remove(&old);
            }
        }
        map.insert(id, (now, 0));
        Some(
            UsageEvent::new(EventKind::EgressBlocked)
                .sb(key)
                .data(json!({"host": host, "port": port, "reason": reason, "suppressed": suppressed})),
        )
    }

    pub fn snapshot(&self) -> Value {
        let recent: Vec<BlockedEvent> = self
            .recent_blocked
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        json!({
            "allowed": self.allowed.load(Relaxed),
            "blocked": self.blocked.load(Relaxed),
            "recent_blocked": recent,
        })
    }
}

static GLOBAL_METRICS: OnceLock<EgressMetrics> = OnceLock::new();

pub fn global_metrics() -> &'static EgressMetrics {
    GLOBAL_METRICS.get_or_init(EgressMetrics::default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_events_are_deduped_per_key_host_for_60s() {
        let m = EgressMetrics::default();
        let t = Instant::now();
        let ev = |k: &str, h: &str, at: u64| {
            m.block_event(k, h, 443, "deny:allowlist", t + Duration::from_secs(at))
        };
        let first = ev("l-a", "x.example", 0).expect("first is reported");
        assert_eq!(first.kind, EventKind::EgressBlocked);
        assert_eq!(first.sb.as_deref(), Some("l-a"));
        assert_eq!(
            first.data,
            json!({"host": "x.example", "port": 443, "reason": "deny:allowlist", "suppressed": 0})
        );
        assert!(ev("l-a", "x.example", 1).is_none());
        assert!(ev("l-a", "x.example", 59).is_none());
        assert!(ev("l-b", "x.example", 1).is_some(), "other sandbox");
        assert!(ev("l-a", "y.example", 1).is_some(), "other host");
        let again = ev("l-a", "x.example", 60).expect("window over");
        assert_eq!(again.data["suppressed"], 2);
        // bounded map: flooding with new hosts never grows past the cap
        for i in 0..(MAX_DEDUP + 10) {
            assert!(ev("l-a", &format!("h{i}.example"), 61).is_some());
        }
        assert_eq!(m.dedup.lock().unwrap().len(), MAX_DEDUP);
    }

    #[test]
    fn counters_and_ring_buffer_cap() {
        let m = EgressMetrics::default();
        m.record_allow();
        m.record_allow();
        for i in 0..(MAX_RECENT_BLOCKED + 5) {
            m.record_block("sb1", &format!("bad{i}.example"), 443, "deny:allowlist");
        }
        let snap = m.snapshot();
        assert_eq!(snap["allowed"], 2);
        assert_eq!(snap["blocked"], (MAX_RECENT_BLOCKED + 5) as u64);
        let recent = snap["recent_blocked"].as_array().unwrap();
        assert_eq!(recent.len(), MAX_RECENT_BLOCKED);
        assert_eq!(recent[0]["host"], "bad5.example");
        assert_eq!(
            recent[MAX_RECENT_BLOCKED - 1]["host"],
            format!("bad{}.example", MAX_RECENT_BLOCKED + 4)
        );
    }
}
