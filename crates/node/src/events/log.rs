//! Durable jsonl sink with size rotation.
use super::{EventKind, EventSink, UsageEvent};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const FILE: &str = "events.jsonl";
const FLUSH_LINES: u32 = 64;
const MAX_TAIL_EVENTS: usize = 500;
const TAIL_READ_CAP: u64 = 2 << 20;
const MAX_QUERY_EVENTS: usize = 10_000;
const MAX_QUERY_BYTES: u64 = 64 << 20;
const QUERY_CHUNK_BYTES: u64 = 4 << 20;
/// How much of a file's end is read to find the last seq.
const SEQ_SCAN_BYTES: u64 = 64 << 10;
/// Longer than any line the bounded fields can produce, twice over.
const PROBE_BYTES: u64 = 8 << 10;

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
        let var = |k| std::env::var(k).ok();
        LogCfg::from_vars(
            var("CTNODE_EVENTS_MAX_BYTES").as_deref(),
            var("CTNODE_EVENTS_KEEP").as_deref(),
        )
    }
    fn from_vars(max_bytes: Option<&str>, keep: Option<&str>) -> LogCfg {
        fn parse<T: std::str::FromStr + Copy>(name: &str, v: Option<&str>, default: T) -> T {
            let Some(v) = v else { return default };
            v.trim().parse().unwrap_or_else(|_| {
                tracing::warn!("{name}: not a number, using the default");
                default
            })
        }
        let d = LogCfg::DEFAULT;
        LogCfg {
            max_bytes: parse("CTNODE_EVENTS_MAX_BYTES", max_bytes, d.max_bytes),
            keep: parse("CTNODE_EVENTS_KEEP", keep, d.keep),
            ..d
        }
        .clamped()
    }
    pub fn clamped(self) -> LogCfg {
        let c = LogCfg {
            max_bytes: self.max_bytes.clamp(256 << 10, 64 << 20),
            keep: self.keep.clamp(1, 10),
            chan_cap: self.chan_cap.max(1),
            flush_ms: self.flush_ms.max(1),
        };
        if (c.max_bytes, c.keep) != (self.max_bytes, self.keep) {
            tracing::warn!(
                max_bytes = c.max_bytes,
                keep = c.keep,
                "event log settings out of range, clamped"
            );
        }
        c
    }
}

struct LogSink {
    tx: mpsc::Sender<UsageEvent>,
    dropped: Arc<AtomicU64>,
    /// marker file and the count of events refused after the writer closed
    closed: (PathBuf, Mutex<u64>),
}

impl EventSink for LogSink {
    fn emit(&self, ev: UsageEvent) {
        if let Err(e) = self.tx.try_send(ev) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                self.note_closed();
            }
        }
    }
    fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Holds the number of events dropped after shutdown until the next open logs it.
const DROPPED_FILE: &str = "dropped_on_shutdown";

impl LogSink {
    /// No writer is left to report these: persist the count. Best effort.
    fn note_closed(&self) {
        let mut n = self.closed.1.lock().unwrap_or_else(|e| e.into_inner());
        *n += 1;
        let _ = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.closed.0)
            .and_then(|mut f| write!(f, "{n}"));
    }
}

/// `<dir>` = `<state_dir>/events` (0700), file `events.jsonl` (0600). Needs a tokio runtime (spawns the writer).
/// CTNODE_EVENTS=off => NoopSink. The daemon uses `open_sink_with_shutdown`.
#[cfg(test)]
pub fn open_sink(dir: &Path, cfg: LogCfg) -> io::Result<Arc<dyn EventSink>> {
    open_with(dir, cfg, std::env::var("CTNODE_EVENTS").ok().as_deref())
}

/// Same as `open_sink`, plus a handle that drains the writer at exit.
pub fn open_sink_with_shutdown(
    dir: &Path,
    cfg: LogCfg,
) -> io::Result<(Arc<dyn EventSink>, LogHandle)> {
    open_parts(dir, cfg, std::env::var("CTNODE_EVENTS").ok().as_deref())
}

/// Stops the writer. Dropping it without `shutdown` leaves the writer running.
pub struct LogHandle {
    writer: Option<(oneshot::Sender<()>, JoinHandle<()>)>,
}

impl LogHandle {
    /// Refuses new events (they count as dropped), then waits for the queued ones to be flushed.
    pub async fn shutdown(self, timeout: Duration) -> io::Result<()> {
        let Some((stop, task)) = self.writer else {
            return Ok(());
        };
        let _ = stop.send(());
        match tokio::time::timeout(timeout, task).await {
            Ok(joined) => joined.map_err(io::Error::other),
            Err(_) => Err(ErrorKind::TimedOut.into()),
        }
    }
}

#[cfg(test)]
fn open_with(dir: &Path, cfg: LogCfg, switch: Option<&str>) -> io::Result<Arc<dyn EventSink>> {
    open_parts(dir, cfg, switch).map(|(sink, _)| sink)
}

fn open_parts(
    dir: &Path,
    cfg: LogCfg,
    switch: Option<&str>,
) -> io::Result<(Arc<dyn EventSink>, LogHandle)> {
    if switch == Some("off") {
        return Ok((Arc::new(super::NoopSink), LogHandle { writer: None }));
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    prune(dir, cfg.keep.max(1))?;
    let mut writer = Writer {
        dir: dir.to_path_buf(),
        max_bytes: cfg.max_bytes,
        keep: cfg.keep.max(1),
        seq: last_seq(&dir.join(FILE))?
            .or(last_seq(&rotated(dir, 1))?)
            .unwrap_or(0),
        out: None,
        size: 0,
        unflushed: 0,
        warned: None,
    };
    writer.reopen()?;
    let marker = dir.join(DROPPED_FILE);
    if let Ok(body) = fs::read_to_string(&marker) {
        if let Ok(n) = body.trim().parse::<u64>() {
            writer.write(
                UsageEvent::new(EventKind::EventsDropped)
                    .data(serde_json::json!({"n": n, "reason": "shutdown"})),
            );
            writer.flush();
        }
        let _ = fs::remove_file(&marker);
    }
    let (tx, rx) = mpsc::channel(cfg.chan_cap.max(1));
    let dropped = Arc::new(AtomicU64::new(0));
    let (stop, stopped) = oneshot::channel();
    let every = Duration::from_millis(cfg.flush_ms.max(1));
    let task = tokio::spawn(writer.run(rx, stopped, dropped.clone(), every));
    let handle = LogHandle {
        writer: Some((stop, task)),
    };
    let closed = (marker, Mutex::new(0));
    Ok((Arc::new(LogSink { tx, dropped, closed }), handle))
}

fn rotated(dir: &Path, n: u32) -> PathBuf {
    dir.join(format!("{FILE}.{n}"))
}

/// Removes rotated files left over from a larger `keep`.
fn prune(dir: &Path, keep: u32) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let n = name
            .to_str()
            .and_then(|s| s.strip_prefix(FILE)?.strip_prefix('.')?.parse::<u32>().ok());
        if let Some(n) = n.filter(|&n| n > keep) {
            fs::remove_file(rotated(dir, n))?;
        }
    }
    Ok(())
}

/// Owns the file and assigns `seq`, so seq order is always file order.
// shortcut: blocking std IO on a runtime worker; the file is local and writes are buffered.
struct Writer {
    dir: PathBuf,
    max_bytes: u64,
    keep: u32,
    seq: u64,
    out: Option<BufWriter<File>>,
    size: u64,
    unflushed: u32,
    warned: Option<Instant>,
}

impl Writer {
    async fn run(
        mut self,
        mut rx: mpsc::Receiver<UsageEvent>,
        mut stopped: oneshot::Receiver<()>,
        dropped: Arc<AtomicU64>,
        every: Duration,
    ) {
        let mut tick = tokio::time::interval(every);
        let mut reported = 0;
        let mut listening = true;
        loop {
            let ev = tokio::select! {
                ev = rx.recv() => ev,
                asked = &mut stopped, if listening => {
                    listening = false;
                    // Err = the handle was dropped: keep running
                    if asked.is_ok() {
                        rx.close();
                    }
                    continue;
                }
                _ = tick.tick() => {
                    self.report_dropped(&dropped, &mut reported);
                    self.flush();
                    continue;
                }
            };
            let Some(ev) = ev else { break };
            self.write(ev);
            // once the backlog is gone there is room again
            if rx.is_empty() {
                self.report_dropped(&dropped, &mut reported);
            }
        }
        self.report_dropped(&dropped, &mut reported);
        self.flush();
    }

    fn report_dropped(&mut self, dropped: &AtomicU64, reported: &mut u64) {
        let total = dropped.load(Ordering::Relaxed);
        if total > *reported {
            let n = total - *reported;
            *reported = total;
            self.write(
                UsageEvent::new(EventKind::EventsDropped).data(serde_json::json!({ "n": n })),
            );
        }
    }

    /// Opens the current file and closes off a line cut short by a crash.
    fn reopen(&mut self) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .open(self.dir.join(FILE))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        self.size = file.metadata()?.len();
        if self.size > 0 {
            let mut last = [0u8];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.write_all(b"\n")?;
                self.size += 1;
            }
        }
        self.out = Some(BufWriter::new(file));
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut out) = self.out.take() {
            out.flush()?;
        }
        let missing_ok = |r: io::Result<()>| match r {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        missing_ok(fs::remove_file(rotated(&self.dir, self.keep)))?;
        for n in (1..self.keep).rev() {
            missing_ok(fs::rename(rotated(&self.dir, n), rotated(&self.dir, n + 1)))?;
        }
        missing_ok(fs::rename(self.dir.join(FILE), rotated(&self.dir, 1)))?;
        self.reopen()
    }

    fn append(&mut self, line: &[u8]) -> io::Result<()> {
        if self.out.is_none() {
            self.reopen()?;
        }
        if self.size > 0 && self.size + line.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        if let Some(out) = self.out.as_mut() {
            out.write_all(line)?;
        }
        self.size += line.len() as u64;
        self.unflushed += 1;
        Ok(())
    }

    fn write(&mut self, mut ev: UsageEvent) {
        self.seq += 1;
        ev.seq = self.seq;
        let Ok(mut line) = serde_json::to_vec(&ev) else {
            return;
        };
        line.push(b'\n');
        if let Err(e) = self.append(&line) {
            self.fail(e);
        }
        if self.unflushed >= FLUSH_LINES {
            self.flush();
        }
    }

    fn flush(&mut self) {
        self.unflushed = 0;
        if let Some(Err(e)) = self.out.as_mut().map(|o| o.flush()) {
            self.fail(e);
        }
    }

    /// Drop the handle (the next event reopens) and warn at most once a minute.
    fn fail(&mut self, e: io::Error) {
        self.out = None;
        if self
            .warned
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
        {
            self.warned = Some(Instant::now());
            tracing::warn!("event log write failed: {e}");
        }
    }
}

fn open_existing(path: &Path) -> io::Result<Option<File>> {
    match File::open(path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_at(file: &mut File, pos: u64, max: u64) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(pos))?;
    let mut buf = Vec::new();
    file.take(max).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Newline-terminated lines only: a line cut short by a crash (or still being written) is skipped.
fn full_lines(buf: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    let end = buf.iter().rposition(|&b| b == b'\n').unwrap_or(0);
    buf[..end].split(|&b| b == b'\n')
}

fn parse(line: &[u8]) -> Option<UsageEvent> {
    serde_json::from_slice(line).ok()
}

fn last_seq(path: &Path) -> io::Result<Option<u64>> {
    let Some(mut file) = open_existing(path)? else {
        return Ok(None);
    };
    let start = file.metadata()?.len().saturating_sub(SEQ_SCAN_BYTES);
    let buf = read_at(&mut file, start, SEQ_SCAN_BYTES)?;
    let last = full_lines(&buf).rev().find_map(parse);
    Ok(last.map(|e| e.seq))
}

/// Binary search (seq rises along the file) for a line start at most SEQ_SCAN_BYTES
/// before the first event with seq > after.
fn seek_after(file: &mut File, len: u64, after: u64) -> io::Result<u64> {
    let (mut lo, mut hi) = (0, len);
    while hi - lo > SEQ_SCAN_BYTES {
        let mid = lo + (hi - lo) / 2;
        let buf = read_at(file, mid, PROBE_BYTES)?;
        let mut pieces = buf.split_inclusive(|&b| b == b'\n');
        // the first piece is the rest of the line `mid` landed in
        let mut at = pieces.next().map_or(0, <[u8]>::len);
        // first readable line in the window, stepping over broken ones
        let next = pieces.filter(|l| l.ends_with(b"\n")).find_map(|l| {
            let start = at;
            at += l.len();
            parse(l).map(|ev| (start, ev.seq))
        });
        match next {
            Some((start, seq)) if seq <= after => lo = mid + start as u64,
            _ => hi = mid,
        }
    }
    Ok(lo)
}

pub struct Tail {
    pub events: Vec<UsageEvent>,
    pub next_seq: u64,
    pub truncated: bool,
}

/// Events with seq > after_seq from `events.jsonl.1` + `events.jsonl`, at most `limit` (<=500), read cap 2 MiB.
/// `next_seq` also passes over events `kinds` filtered out; empty `kinds` = all.
/// `truncated` implies `next_seq > after_seq`: the cap is exceeded until something new is read.
// shortcut: a rotation between the two opens can hide the older file for one call.
pub fn tail(dir: &Path, after_seq: u64, limit: usize, kinds: &[EventKind]) -> io::Result<Tail> {
    let limit = limit.clamp(1, MAX_TAIL_EVENTS);
    // current first: if it rotates in between, we see it twice (skipped by seq), never zero times
    let current = open_existing(&dir.join(FILE))?;
    let older = open_existing(&rotated(dir, 1))?;
    let mut t = Tail {
        events: Vec::new(),
        next_seq: after_seq,
        truncated: false,
    };
    let mut budget = TAIL_READ_CAP;
    for mut file in [older, current].into_iter().flatten() {
        let len = file.metadata()?.len();
        let mut pos = seek_after(&mut file, len, t.next_seq)?;
        while pos < len {
            // too little left to be sure of holding one whole line
            if budget < PROBE_BYTES {
                if t.next_seq > after_seq {
                    t.truncated = true;
                    return Ok(t);
                }
                // nothing new yet: a cursor that cannot move would be polled forever
                budget = TAIL_READ_CAP;
            }
            let buf = read_at(&mut file, pos, budget)?;
            if buf.is_empty() {
                break;
            }
            budget = budget.saturating_sub(buf.len() as u64);
            for ev in full_lines(&buf).filter_map(parse) {
                if ev.seq <= t.next_seq {
                    continue;
                }
                let wanted = kinds.is_empty() || kinds.contains(&ev.kind);
                if wanted && t.events.len() == limit {
                    t.truncated = true;
                    return Ok(t);
                }
                t.next_seq = ev.seq;
                if wanted {
                    t.events.push(ev);
                }
            }
            match buf.iter().rposition(|&b| b == b'\n') {
                Some(end) => pos += end as u64 + 1,
                // no line end in the whole chunk: junk, or the unfinished last line
                None => pos += buf.len() as u64,
            }
        }
    }
    Ok(t)
}

const DEFAULT_QUERY_LIMIT: usize = 50;

#[derive(Clone, Debug)]
pub struct EventFilter {
    pub sb: Option<String>,
    pub kinds: Vec<EventKind>,
    /// Inclusive lower bound on `ts_ms`.
    pub since_ms: Option<u64>,
    /// Keep only events with `ok == Some(false)`.
    pub errors_only: bool,
    /// Maximum number of most recent matching events returned (0 returns none; default 50).
    pub limit: usize,
}

impl Default for EventFilter {
    fn default() -> Self {
        Self {
            sb: None,
            kinds: Vec::new(),
            since_ms: None,
            errors_only: false,
            limit: DEFAULT_QUERY_LIMIT,
        }
    }
}

impl EventFilter {
    fn matches(&self, ev: &UsageEvent) -> bool {
        if let Some(ref sb) = self.sb {
            if ev.sb.as_deref() != Some(sb.as_str()) {
                return false;
            }
        }
        if !self.kinds.is_empty() && !self.kinds.contains(&ev.kind) {
            return false;
        }
        if let Some(since) = self.since_ms {
            if ev.ts_ms < since {
                return false;
            }
        }
        if self.errors_only && ev.ok != Some(false) {
            return false;
        }
        true
    }
}

pub struct QueryOut {
    pub events: Vec<UsageEvent>,
    pub truncated: bool,
}

pub fn parse_event_kind(raw: &str) -> Result<EventKind, String> {
    serde_json::from_value(serde_json::Value::String(raw.trim().to_string()))
        .map_err(|_| format!("unknown event kind: {raw:?}"))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn days_in_month(y: i64, m: u32) -> u32 {
    let leap = (y.rem_euclid(4) == 0 && y.rem_euclid(100) != 0) || y.rem_euclid(400) == 0;
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_iso_ms(s: &str) -> Option<u64> {
    let (date, rest) = match s.split_once('T').or_else(|| s.split_once(' ')) {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    let days = days_from_civil(y, m, d);
    let (h, min, sec, ms, offset_secs): (i64, i64, i64, i64, i64) = match rest {
        None => (0, 0, 0, 0, 0),
        Some(t) => {
            let (time_part, offset_secs) = if let Some(bare) = t.strip_suffix('Z').or_else(|| t.strip_suffix('z')) {
                (bare, 0)
            } else if let Some(pos) = t.rfind(['+', '-']).filter(|&i| i > 0) {
                let sign = if &t[pos..pos + 1] == "+" { 1i64 } else { -1i64 };
                let off = &t[pos + 1..];
                let (oh_s, om_s) = if let Some(pair) = off.split_once(':') {
                    pair
                } else if off.len() == 4 && off.bytes().all(|b| b.is_ascii_digit()) {
                    off.split_at(2)
                } else {
                    return None;
                };
                if oh_s.is_empty()
                    || om_s.len() != 2
                    || !oh_s.bytes().all(|b| b.is_ascii_digit())
                    || !om_s.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let oh: i64 = oh_s.parse().ok()?;
                let om: i64 = om_s.parse().ok()?;
                if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
                    return None;
                }
                (&t[..pos], sign * (oh * 3600 + om * 60))
            } else {
                (t, 0)
            };
            let (hms, frac) = match time_part.split_once('.') {
                Some((a, b)) => (a, Some(b)),
                None => (time_part, None),
            };
            let mut tp = hms.split(':');
            let h: i64 = tp.next()?.parse().ok()?;
            let min: i64 = tp.next()?.parse().ok()?;
            let sec: i64 = tp.next()?.parse().ok()?;
            if tp.next().is_some() || !(0..=23).contains(&h) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
                return None;
            }
            let ms = match frac {
                None => 0,
                Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
                    let mut digits = f.chars().take(3).collect::<String>();
                    while digits.len() < 3 {
                        digits.push('0');
                    }
                    digits.parse::<i64>().ok()?
                }
                Some(_) => return None,
            };
            (h, min, sec, ms, offset_secs)
        }
    };
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(h * 3600 + min * 60 + sec)?
        .checked_sub(offset_secs)?;
    if total_secs < 0 {
        return None;
    }
    (total_secs as u64).checked_mul(1000)?.checked_add(ms as u64)
}

/// Parse `--since` as relative duration (`30s`, `15m`, `2h`, `1d`, `500ms`),
/// unix timestamp (seconds if `< 1e12`, milliseconds otherwise), or ISO-8601.
pub fn parse_since_ms(raw: &str, now_ms: u64) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty --since value".into());
    }
    let lower = s.to_ascii_lowercase();
    for (suffix, mult_ms) in [
        ("ms", 1u64),
        ("s", 1_000),
        ("m", 60_000),
        ("h", 3_600_000),
        ("d", 86_400_000),
    ] {
        if let Some(num) = lower.strip_suffix(suffix) {
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                let n: u64 = num
                    .parse()
                    .map_err(|_| format!("invalid --since duration: {raw:?}"))?;
                return Ok(now_ms.saturating_sub(n.saturating_mul(mult_ms)));
            }
        }
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let n: u64 = s
            .parse()
            .map_err(|_| format!("invalid --since timestamp: {raw:?}"))?;
        return if n >= 1_000_000_000_000 {
            Ok(n)
        } else {
            n.checked_mul(1000)
                .ok_or_else(|| format!("--since timestamp overflow: {raw:?}"))
        };
    }
    parse_iso_ms(s).ok_or_else(|| {
        format!("invalid --since {raw:?}: expected relative (e.g. 15m, 30s, 2h), unix s/ms, or ISO-8601")
    })
}

/// Return matching events across `events.jsonl` and rotated files (`events.jsonl.1`, ...),
/// scanning newest-to-oldest within `MAX_QUERY_BYTES` and returning matches in chronological order.
pub fn query(dir: &Path, filter: &EventFilter) -> io::Result<QueryOut> {
    if filter.limit == 0 {
        return Ok(QueryOut {
            events: Vec::new(),
            truncated: false,
        });
    }
    let limit = filter.limit.min(MAX_QUERY_EVENTS);
    let mut rotated_nums: Vec<u32> = match fs::read_dir(dir) {
        Ok(rd) => rd
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_str()
                    .and_then(|s| s.strip_prefix(FILE)?.strip_prefix('.')?.parse::<u32>().ok())
            })
            .collect(),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(QueryOut {
                events: Vec::new(),
                truncated: false,
            });
        }
        Err(e) => return Err(e),
    };
    rotated_nums.sort_unstable();
    let mut paths = Vec::with_capacity(rotated_nums.len() + 1);
    paths.push(dir.join(FILE));
    for n in rotated_nums {
        paths.push(rotated(dir, n));
    }

    let mut out = QueryOut {
        events: Vec::new(),
        truncated: false,
    };
    let mut budget = MAX_QUERY_BYTES;
    for path in paths {
        let Some(mut file) = open_existing(&path)? else {
            continue;
        };
        let mut end = file.metadata()?.len();
        let mut carry: Vec<u8> = Vec::new();
        while end > 0 {
            if budget == 0 {
                out.truncated = true;
                out.events.reverse();
                return Ok(out);
            }
            let take = end.min(QUERY_CHUNK_BYTES).min(budget);
            let start = end - take;
            let mut buf = read_at(&mut file, start, take)?;
            budget = budget.saturating_sub(buf.len() as u64);
            if !carry.is_empty() {
                buf.extend_from_slice(&carry);
                carry.clear();
            }
            let slice_start = if start > 0 {
                match buf.iter().position(|&b| b == b'\n') {
                    Some(i) => {
                        carry.extend_from_slice(&buf[..i]);
                        i + 1
                    }
                    None => {
                        carry = buf;
                        end = start;
                        continue;
                    }
                }
            } else {
                0
            };
            for raw_line in buf[slice_start..].split(|&b| b == b'\n').rev() {
                if raw_line.is_empty() {
                    continue;
                }
                let Some(ev) = parse(raw_line) else {
                    continue;
                };
                if filter.matches(&ev) {
                    out.events.push(ev);
                    if out.events.len() == limit {
                        out.events.reverse();
                        return Ok(out);
                    }
                }
            }
            end = start;
        }
        if !carry.is_empty() {
            if let Some(ev) = parse(&carry) {
                if filter.matches(&ev) {
                    out.events.push(ev);
                    if out.events.len() == limit {
                        out.events.reverse();
                        return Ok(out);
                    }
                }
            }
        }
    }
    out.events.reverse();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EventKind, UsageEvent};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::time::Duration;

    fn cfg(max_bytes: u64, chan_cap: usize) -> LogCfg {
        LogCfg {
            max_bytes,
            keep: 3,
            chan_cap,
            flush_ms: 5,
        }
    }

    fn lines(path: &Path) -> Vec<UsageEvent> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Wait until the writer put an event matching `pred` in the current file.
    async fn wait_for(dir: &Path, pred: impl Fn(&UsageEvent) -> bool) {
        for _ in 0..1000 {
            if lines(&dir.join("events.jsonl")).iter().any(&pred) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("writer did not produce the expected event");
    }

    fn line(seq: u64, kind: EventKind, pad: usize) -> String {
        let mut ev = UsageEvent::new(kind).data(json!("x".repeat(pad)));
        ev.seq = seq;
        serde_json::to_string(&ev).unwrap() + "\n"
    }

    #[tokio::test]
    async fn rotation_bounds_files_and_size() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("events");
        let sink = open_sink(&dir, cfg(64 << 10, 20_000)).unwrap();
        for _ in 0..10_000 {
            sink.emit(UsageEvent::new(EventKind::Exec).sb("l-a"));
        }
        wait_for(&dir, |e| e.seq == 10_000).await;
        let (mut files, mut total, mut seqs) = (0, 0, Vec::new());
        for name in [".3", ".2", ".1", ""] {
            let p = dir.join(format!("events.jsonl{name}"));
            let text = std::fs::read_to_string(&p).unwrap();
            files += 1;
            total += text.len();
            assert!(text.len() <= 64 << 10);
            for l in text.lines() {
                seqs.push(serde_json::from_str::<UsageEvent>(l).unwrap().seq);
            }
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), files);
        assert!(total <= 4 * (64 << 10));
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1));
        assert_eq!(seqs.last(), Some(&10_000));
    }

    #[tokio::test]
    async fn seq_continues_after_reopen_and_cut_line() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("events");
        let sink = open_sink(&dir, cfg(1 << 20, 16)).unwrap();
        for _ in 0..3 {
            sink.emit(UsageEvent::new(EventKind::Exec));
        }
        wait_for(&dir, |e| e.seq == 3).await;
        drop(sink);
        // a crash left half a line behind
        let path = dir.join("events.jsonl");
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(r#"{"v":1,"seq":9"#);
        std::fs::write(&path, text).unwrap();
        assert_eq!(tail(&dir, 0, 10, &[]).unwrap().next_seq, 3);

        let sink = open_sink(&dir, cfg(1 << 20, 16)).unwrap();
        sink.emit(UsageEvent::new(EventKind::Audit));
        wait_for(&dir, |e| e.kind == EventKind::Audit).await;
        let seqs: Vec<u64> = lines(&path).iter().map(|e| e.seq).collect();
        assert_eq!(seqs, [1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn seq_comes_from_rotated_file_when_current_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("events.jsonl.1"), line(41, EventKind::Exec, 0)).unwrap();
        let sink = open_sink(&dir, cfg(1 << 20, 16)).unwrap();
        sink.emit(UsageEvent::new(EventKind::Exec));
        wait_for(&dir, |e| e.seq == 42).await;
    }

    #[tokio::test]
    async fn full_channel_counts_and_reports_drops() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("events");
        let sink = open_sink(&dir, cfg(1 << 20, 4)).unwrap();
        // current_thread runtime: the writer cannot run until this task yields
        for _ in 0..10 {
            sink.emit(UsageEvent::new(EventKind::Exec));
        }
        assert_eq!(sink.dropped(), 6);
        wait_for(&dir, |e| e.kind == EventKind::EventsDropped).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let all = lines(&dir.join("events.jsonl"));
        let drops: Vec<_> = all
            .iter()
            .filter(|e| e.kind == EventKind::EventsDropped)
            .collect();
        assert_eq!(drops.len(), 1);
        assert_eq!(drops[0].data, json!({"n": 6}));
        assert!(all.windows(2).all(|w| w[1].seq == w[0].seq + 1));
    }

    #[tokio::test]
    async fn permissions_are_private() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("events");
        let sink = open_sink(&dir, cfg(300, 16)).unwrap();
        for _ in 0..10 {
            sink.emit(UsageEvent::new(EventKind::Exec));
        }
        wait_for(&dir, |e| e.seq == 10).await;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("events.jsonl")), 0o600);
        assert_eq!(mode(&dir.join("events.jsonl.1")), 0o600);
    }

    #[test]
    fn tail_crosses_rotation_filters_and_clamps() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let old: String = (1..=300).map(|s| line(s, EventKind::Exec, 0)).collect();
        let mut cur: String = (301..=700).map(|s| line(s, EventKind::Exec, 0)).collect();
        cur.push_str(&line(701, EventKind::Audit, 0));
        cur.push_str(r#"{"v":1,"seq":702"#);
        std::fs::write(dir.join("events.jsonl.1"), old).unwrap();
        std::fs::write(dir.join("events.jsonl"), cur).unwrap();

        let t = tail(dir, 298, 4, &[]).unwrap();
        let seqs: Vec<u64> = t.events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, [299, 300, 301, 302]);
        assert_eq!((t.next_seq, t.truncated), (302, true));

        let t = tail(dir, 0, 10_000, &[]).unwrap();
        assert_eq!((t.events.len(), t.next_seq, t.truncated), (500, 500, true));

        let t = tail(dir, 0, 500, &[EventKind::Audit]).unwrap();
        assert_eq!(t.events.len(), 1);
        assert_eq!((t.events[0].seq, t.next_seq, t.truncated), (701, 701, false));

        let t = tail(dir, 701, 500, &[]).unwrap();
        assert_eq!((t.events.len(), t.next_seq, t.truncated), (0, 701, false));
    }

    #[test]
    fn tail_read_cap_truncates_and_cursor_still_advances() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut cur: String = (1..=8000).map(|s| line(s, EventKind::Exec, 400)).collect();
        cur.push_str(&line(8001, EventKind::Audit, 0));
        assert!(cur.len() > 3 << 20);
        std::fs::write(dir.join("events.jsonl"), cur).unwrap();

        let first = tail(dir, 0, 500, &[EventKind::Audit]).unwrap();
        assert!(first.events.is_empty() && first.truncated);
        assert!(first.next_seq > 0 && first.next_seq < 8000);
        let second = tail(dir, first.next_seq, 500, &[EventKind::Audit]).unwrap();
        assert_eq!(second.events.len(), 1);
        assert_eq!((second.next_seq, second.truncated), (8001, false));
    }

    /// Junk right after the middle of the file (where the first probe looks), then poll to the end.
    fn poll_past_junk(junk: &str) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let (mut cur, mut seq) = (String::new(), 0);
        while cur.len() < 9 << 19 {
            seq += 1;
            cur.push_str(&line(seq, EventKind::Exec, 400));
        }
        let head = cur.len();
        let one = line(seq, EventKind::Exec, 400).len();
        cur.push_str(junk);
        while cur.len() + one <= 2 * head - one {
            seq += 1;
            cur.push_str(&line(seq, EventKind::Exec, 400));
        }
        std::fs::write(dir.join("events.jsonl"), cur).unwrap();

        let mut after = 0;
        for _ in 0..50 {
            let t = tail(dir, after, 500, &[EventKind::Audit]).unwrap();
            if !t.truncated {
                assert_eq!(t.next_seq, seq);
                return;
            }
            assert!(t.next_seq > after, "cursor stuck at {after}");
            after = t.next_seq;
        }
        panic!("tail did not reach the end of the file");
    }

    #[test]
    fn tail_passes_a_broken_line_in_the_middle() {
        poll_past_junk("{\"v\":1,\"seq\":9\n");
    }

    #[test]
    fn tail_passes_junk_longer_than_a_probe() {
        poll_past_junk(&format!("{}\n", "x".repeat(1000)).repeat(20));
    }

    #[tokio::test]
    async fn shutdown_writes_everything_queued() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("events");
        let (sink, handle) = open_sink_with_shutdown(&dir, cfg(1 << 20, 2000)).unwrap();
        for _ in 0..1000 {
            sink.emit(UsageEvent::new(EventKind::Exec));
        }
        handle.shutdown(Duration::from_secs(5)).await.unwrap();
        assert_eq!(lines(&dir.join("events.jsonl")).len(), 1000);
        // callers still hold the sink: later events are counted, not queued
        sink.emit(UsageEvent::new(EventKind::Exec));
        assert_eq!(sink.dropped(), 1);
    }

    #[tokio::test]
    async fn drops_after_shutdown_are_logged_by_the_next_open() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("events");
        let (sink, handle) = open_sink_with_shutdown(&dir, cfg(1 << 20, 16)).unwrap();
        handle.shutdown(Duration::from_secs(5)).await.unwrap();
        sink.emit(UsageEvent::new(EventKind::Exec));
        sink.emit(UsageEvent::new(EventKind::Exec));
        for _ in 0..2 {
            let (_, handle) = open_sink_with_shutdown(&dir, cfg(1 << 20, 16)).unwrap();
            handle.shutdown(Duration::from_secs(5)).await.unwrap();
        }
        let all = lines(&dir.join("events.jsonl"));
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].kind, EventKind::EventsDropped);
        assert_eq!(all[0].data, json!({"n": 2, "reason": "shutdown"}));
        assert!(!dir.join("dropped_on_shutdown").exists());
    }

    #[tokio::test]
    async fn open_removes_files_beyond_keep() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        for n in 1..=5 {
            std::fs::write(dir.join(format!("events.jsonl.{n}")), "").unwrap();
        }
        let mut c = cfg(1 << 20, 16);
        c.keep = 2;
        let _sink = open_sink(dir, c).unwrap();
        let left: Vec<u32> = (1..=5)
            .filter(|n| dir.join(format!("events.jsonl.{n}")).exists())
            .collect();
        assert_eq!(left, [1, 2]);
    }

    #[tokio::test]
    async fn switch_off_is_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("events");
        let sink = open_with(&dir, cfg(1 << 20, 16), Some("off")).unwrap();
        sink.emit(UsageEvent::new(EventKind::Exec));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!dir.exists());
    }

    #[test]
    fn env_values_are_clamped() {
        let got = |m, k| {
            let c = LogCfg::from_vars(m, k);
            (c.max_bytes, c.keep)
        };
        assert_eq!(got(None, None), (4 << 20, 3));
        assert_eq!(got(Some("1048576"), Some("5")), (1 << 20, 5));
        assert_eq!(got(Some("1"), Some("0")), (256 << 10, 1));
        assert_eq!(got(Some("999999999999"), Some("99")), (64 << 20, 10));
        assert_eq!(got(Some("abc"), Some("-1")), (4 << 20, 3));
    }

    fn ev_line(seq: u64, ts_ms: u64, kind: EventKind, sb: &str, ok: bool) -> String {
        let mut ev = UsageEvent::new(kind).sb(sb).ok(ok);
        ev.seq = seq;
        ev.ts_ms = ts_ms;
        serde_json::to_string(&ev).unwrap() + "\n"
    }

    #[test]
    fn parse_since_handles_relative_epoch_and_iso() {
        let now = 1_700_000_000_000u64;
        assert_eq!(parse_since_ms("30s", now).unwrap(), now - 30_000);
        assert_eq!(parse_since_ms("5m", now).unwrap(), now - 300_000);
        assert_eq!(parse_since_ms("2h", now).unwrap(), now - 7_200_000);
        assert_eq!(parse_since_ms("1d", now).unwrap(), now - 86_400_000);
        assert_eq!(parse_since_ms("250ms", now).unwrap(), now - 250);
        assert_eq!(parse_since_ms("1700000000", now).unwrap(), 1_700_000_000_000);
        assert_eq!(parse_since_ms("1700000000123", now).unwrap(), 1_700_000_000_123);
        assert_eq!(parse_since_ms("1970-01-01T00:00:01Z", now).unwrap(), 1_000);
        assert_eq!(parse_since_ms("1970-01-01T01:00:01.25+01:00", now).unwrap(), 1_250);
        assert_eq!(parse_since_ms("1970-01-01T01:00:01.25+0100", now).unwrap(), 1_250);
        assert_eq!(parse_since_ms("1970-01-01T00:00:01.25-0100", now).unwrap(), 3_601_250);
        assert_eq!(parse_since_ms("1970-01-02", now).unwrap(), 86_400_000);
        assert_eq!(parse_since_ms("2024-02-29T00:00:00Z", now).unwrap(), 1_709_164_800_000);
        assert_eq!(parse_since_ms("2000-02-29T00:00:00Z", now).unwrap(), 951_782_400_000);
        for bad in [
            "bad",
            "2025-13-01T00:00:00Z",
            "2025-02-31T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2025-04-31T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "1970-01-01T00:00:00+010",
            "1970-01-01T00:00:00+2400",
            "1970-01-01T00:00:00+0160",
            "1970-01-01T00:00:00+01:+0",
        ] {
            assert!(parse_since_ms(bad, now).is_err(), "expected err for {bad:?}");
        }
    }

    #[test]
    fn query_filters_across_rotation_and_returns_recent_in_order() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(query(&dir.join("missing"), &EventFilter::default())
            .unwrap()
            .events
            .is_empty());

        let old = format!(
            "{}{}",
            ev_line(1, 1_000, EventKind::Exec, "sb-a", false),
            ev_line(2, 2_000, EventKind::SbCreate, "sb-b", true),
        );
        let cur = format!(
            "{}{}{}{}",
            ev_line(3, 3_000, EventKind::Exec, "sb-a", true),
            ev_line(4, 4_000, EventKind::Exec, "sb-a", false),
            ev_line(5, 5_000, EventKind::OpError, "sb-b", false),
            r#"{"v":1,"seq":6"#,
        );
        std::fs::write(dir.join("events.jsonl.1"), old).unwrap();
        std::fs::write(dir.join("events.jsonl"), cur).unwrap();

        let all = query(dir, &EventFilter::default()).unwrap();
        assert_eq!(
            all.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );
        assert!(!all.truncated);

        let sb_err = query(
            dir,
            &EventFilter {
                sb: Some("sb-a".into()),
                kinds: vec![EventKind::Exec],
                since_ms: Some(1_000),
                errors_only: true,
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(
            sb_err.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 4]
        );

        let limited = query(
            dir,
            &EventFilter {
                errors_only: true,
                limit: 2,
                ..EventFilter::default()
            },
        )
        .unwrap();
        assert_eq!(
            limited.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![4, 5]
        );

        let since = query(
            dir,
            &EventFilter {
                since_ms: Some(4_000),
                kinds: vec![parse_event_kind("op_error").unwrap()],
                ..EventFilter::default()
            },
        )
        .unwrap();
        assert_eq!(
            since.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![5]
        );

        let zero = query(
            dir,
            &EventFilter {
                limit: 0,
                ..EventFilter::default()
            },
        )
        .unwrap();
        assert!(zero.events.is_empty());
        assert!(!zero.truncated);
    }
}
