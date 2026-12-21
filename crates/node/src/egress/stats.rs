//! Lightweight atomic counters and recent-blocked ring buffer for egress proxy observability.
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RECENT_BLOCKED: usize = 50;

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
