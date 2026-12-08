//! Bộ đếm tổng (spec §7): không theo sandbox/gói/key.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! counters {
    ($($f:ident),*) => {
        #[derive(Default)]
        pub struct Metrics { $(pub $f: AtomicU64,)* }
        impl Metrics {
            pub fn snapshot(&self) -> serde_json::Value {
                let (h, m) = (self.hits.load(Relaxed), self.misses.load(Relaxed));
                let mut v = serde_json::json!({ $(stringify!($f): self.$f.load(Relaxed),)* });
                v["hit_rate"] = if h + m == 0 { 0.0 } else { h as f64 / (h + m) as f64 }.into();
                v
            }
        }
    };
}

counters!(
    hits,
    misses,
    stale_served,
    revalidated,
    passthrough,
    verify_fail,
    upstream_err,
    denied,
    bytes_served,
    bytes_upstream,
    stored_bytes,
    objects,
    evictions,
    store_skipped_low_disk
);

impl Metrics {
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Relaxed);
    }
    pub fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Relaxed);
    }
    pub fn set(c: &AtomicU64, n: u64) {
        c.store(n, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_has_all_counters_and_hit_rate() {
        let m = Metrics::default();
        Metrics::inc(&m.hits);
        Metrics::inc(&m.hits);
        Metrics::inc(&m.misses);
        let v = m.snapshot();
        for k in [
            "hits",
            "misses",
            "stale_served",
            "revalidated",
            "passthrough",
            "verify_fail",
            "upstream_err",
            "denied",
            "bytes_served",
            "bytes_upstream",
            "stored_bytes",
            "objects",
            "evictions",
            "store_skipped_low_disk",
        ] {
            assert!(v.get(k).is_some(), "{k}");
        }
        assert_eq!(v["hits"], 2);
        assert!((v["hit_rate"].as_f64().unwrap() - 2.0 / 3.0).abs() < 1e-9);
        assert_eq!(Metrics::default().snapshot()["hit_rate"], 0.0);
    }
}
