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
/// New (sandbox, host) events one sandbox may emit per window; hostnames are guest-controlled.
const MAX_NEW_HOSTS_PER_SB: usize = 20;
const DEDUP_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct BlockedEvent {
    pub ts_ms: u64,
    pub key: String,
    pub host: String,
    pub port: u16,
    pub reason: String,
}

struct SbWindow {
    start: Instant,
    reported: usize,
    suppressed: u64,
}

#[derive(Default)]
pub struct EgressMetrics {
    pub allowed: AtomicU64,
    pub blocked: AtomicU64,
    recent_blocked: Mutex<VecDeque<BlockedEvent>>,
    /// (sandbox key, host) -> (last reported, suppressed since)
    dedup: Mutex<HashMap<(String, String), (Instant, u64)>>,
    /// sandbox key -> event budget of its current window
    windows: Mutex<HashMap<String, SbWindow>>,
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
        for ev in self.block_events(key, host, port, reason, Instant::now()) {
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

    fn block_events(&self, key: &str, host: &str, port: u16, reason: &str, now: Instant) -> Vec<UsageEvent> {
        let mut events = self.flush_summaries(now);
        events.extend(self.block_event(key, host, port, reason, now));
        events
    }

    /// Closes expired windows: one `{suppressed: n}` event per sandbox that went over budget.
    // shortcut: no timer, a summary waits for the next block from any sandbox
    fn flush_summaries(&self, now: Instant) -> Vec<UsageEvent> {
        let mut events = Vec::new();
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows.retain(|sb, w| {
            if now.saturating_duration_since(w.start) < DEDUP_WINDOW {
                return true;
            }
            if w.suppressed > 0 {
                events.push(
                    UsageEvent::new(EventKind::EgressBlocked)
                        .sb(sb.as_str())
                        .data(json!({"suppressed": w.suppressed})),
                );
            }
            false
        });
        events
    }

    /// False = the sandbox used up this window's budget (the block is only counted).
    fn take_budget(&self, key: &str, now: Instant) -> bool {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let w = windows.entry(key.to_string()).or_insert(SbWindow {
            start: now,
            reported: 0,
            suppressed: 0,
        });
        if now.saturating_duration_since(w.start) >= DEDUP_WINDOW {
            w.start = now;
            w.reported = 0;
        }
        if w.reported >= MAX_NEW_HOSTS_PER_SB {
            w.suppressed += 1;
            return false;
        }
        w.reported += 1;
        true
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
        if !self.take_budget(key, now) {
            return None;
        }
        if map.len() >= MAX_DEDUP && !map.contains_key(&id) {
            // Evict from the sandbox holding the most entries, so a flood cannot push others out.
            // shortcut: O(n) scan, n <= MAX_DEDUP and only when full
            let mut held: HashMap<&str, usize> = HashMap::new();
            for (sb, _) in map.keys() {
                *held.entry(sb).or_default() += 1;
            }
            let old = map
                .iter()
                .max_by_key(|((sb, _), v)| (held[sb.as_str()], std::cmp::Reverse(v.0)))
                .map(|(k, _)| k.clone());
            if let Some(old) = old {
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
        // bounded map: new hosts from many sandboxes never grow past the cap
        for i in 0..(MAX_DEDUP + 10) {
            assert!(ev(&format!("l-{i}"), "h.example", 61).is_some());
        }
        assert_eq!(m.dedup.lock().unwrap().len(), MAX_DEDUP);
    }

    #[test]
    fn random_host_flood_is_capped_per_sandbox_with_one_summary_per_window() {
        let m = EgressMetrics::default();
        let t = Instant::now();
        let ev = |k: &str, h: &str, at: u64| {
            m.block_events(k, h, 443, "deny:allowlist", t + Duration::from_secs(at))
        };
        for window in [0u64, 60] {
            let mut hosts = 0;
            let mut summaries = 0;
            for i in 0..10_000 {
                for e in ev("l-a", &format!("w{window}-{i}.example"), window + 1) {
                    match e.data.get("host") {
                        Some(_) => hosts += 1,
                        None => summaries += 1,
                    }
                }
            }
            assert_eq!(hosts, MAX_NEW_HOSTS_PER_SB);
            // only the previous window's summary shows up here
            assert_eq!(summaries, usize::from(window > 0));
            let other = ev("l-b", &format!("own{window}.example"), window + 2);
            assert_eq!(other.len(), 1, "other sandbox is unaffected");
            assert_eq!(other[0].sb.as_deref(), Some("l-b"));
        }
        let end = ev("l-b", "later.example", 121);
        assert_eq!(end.len(), 2);
        assert_eq!(end[0].kind, EventKind::EgressBlocked);
        assert_eq!(end[0].sb.as_deref(), Some("l-a"));
        assert_eq!(
            end[0].data,
            json!({"suppressed": 10_000 - MAX_NEW_HOSTS_PER_SB})
        );
        assert_eq!(ev("l-b", "again.example", 122).len(), 1, "summary only once");
    }

    #[test]
    fn full_map_evicts_the_heaviest_sandbox_not_a_quiet_one() {
        let m = EgressMetrics::default();
        let t = Instant::now();
        let ev = |k: &str, h: &str, at: u64| {
            m.block_events(k, h, 443, "deny:allowlist", t + Duration::from_secs(at))
        };
        assert_eq!(ev("l-quiet", "x.example", 0).len(), 1);
        for sb in 0..(MAX_DEDUP / MAX_NEW_HOSTS_PER_SB + 5) {
            for i in 0..MAX_NEW_HOSTS_PER_SB {
                ev(&format!("l-{sb}"), &format!("h{i}.example"), 1);
            }
        }
        assert!(ev("l-quiet", "x.example", 2).is_empty(), "still deduped");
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
