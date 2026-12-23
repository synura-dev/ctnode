# Usage telemetry (ctnode-0021) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Mỗi Task = 1 builder, worktree riêng trong repo ctnode, commit local, không push, không co-author.

**Goal:** core ctnode ghi sự kiện sử dụng bền (jsonl xoay vòng), health tick, MCP `task_report`, admin `events_tail`; chứng minh hiệu quả bằng bộ test thống kê có ngưỡng go/no-go.

**Spec:** `docs/superpowers/specs/2026-12-23-usage-telemetry-design.md` (đọc mục 4 và 5.3 trước khi làm).

**Tech:** Rust, tokio, serde_json, rmcp (`#[tool]`). Crate `ctnode` (`crates/node/Cargo.toml:2`).

## Môi trường (mọi Task)

- Bước 0 của main TRƯỚC khi dispatch: commit spec + plan này (builder worktree không thấy file chưa commit).
- Worktree: `git -C "/media/networld/11. Agents/projects/ctnode" worktree add ".worktrees/ut-<n>" -b ut-<n>`.
- cargo chạy trong devbox: `devbox env CARGO_TARGET_DIR=$SLOT CARGO_BUILD_JOBS=4 cargo ...`; `$SLOT` = slot chung tc-p1-a|b|c (lấy đường dẫn từ `mem_read project:ctnode`; mỗi builder song song một slot khác nhau). Chạy `df -h / "$SLOT"` trước build; đĩa gốc > 85% thì dừng báo main.
- Mọi lệnh bọc `timeout` (build/test hẹp 900 s); env cho test truyền qua `devbox env K=V`, không export ngoài.
- Lệnh test hẹp mẫu (gọi là `T(<filter>)`):
  `timeout 900 devbox env CARGO_TARGET_DIR=$SLOT CARGO_BUILD_JOBS=4 cargo test -p ctnode --lib <filter> -- --test-threads=2 2>&1 | tail -40`
- Full suite: đúng MỘT lần ở Task 7.
- TDD: viết test đỏ trước cho mọi logic (xoay vòng, khử lặp, edge-trigger, bound/sanitize, cursor).

## Phụ thuộc và song song

```
T0 (hợp đồng) -> {T1, T2, T3, T4} song song -> T5 (cần T1) -> T6 (cần T1..T5) -> T7
```

| Task | File (độc quyền) | Phụ thuộc | Song song với |
| --- | --- | --- | --- |
| T0 Hợp đồng | `src/events/mod.rs`, `src/events/log.rs`(stub), `src/events/health.rs`(stub), `src/events/stats_tests.rs`(rỗng), `src/lib.rs`, `src/front/cli.rs` (chỉ trait `Backend`) | — | — |
| T1 Writer jsonl + xoay vòng + tail | `src/events/log.rs` | T0 | T2,T3,T4 |
| T2 Điểm phát + nối | `src/front/cli.rs` (`run_local`, `impl Backend for NodeCore`), `src/core.rs`, `src/egress/stats.rs` | T0 | T1,T3,T4 |
| T3 MCP `task_report` | `src/front/mcp.rs`, `README.md` | T0 | T1,T2,T4 |
| T4 Health tick | `src/events/health.rs`, `src/ext_mgr.rs` | T0 | T1,T2,T3 |
| T5 Admin `events_tail` + tee audit | `src/front/admin.rs` | T0,T1 | — |
| T6 Bộ thống kê | `src/events/stats_tests.rs`, `tests/it_usage_faults.rs` | T1..T5 | — |
| T7 Full suite + báo cáo | (không sửa code) | T6 | — |

(Đường dẫn tương đối `crates/node/`.) Nếu T2 phát hiện vị trí nối health tick nằm ngoài `core.rs`/`cli.rs` (vd `front/mod.rs::supervise`, `front/mod.rs:59`), T2 sở hữu thêm file đó; không Task nào khác đụng nó.

---

## Task 0: Hợp đồng sự kiện (ghi nguyên văn)

**Files:** tạo `crates/node/src/events/{mod.rs,log.rs,health.rs,stats_tests.rs}`; sửa `crates/node/src/lib.rs` (thêm `pub(crate) mod events;`), `crates/node/src/front/cli.rs` (trait `Backend`, quanh `cli.rs:40-58`).

- [ ] Đọc `lib.rs` để đặt `mod events;` đúng chỗ (kiểm main.rs có khai báo module riêng không).
- [ ] Ghi `events/mod.rs` NGUYÊN VĂN phần công khai sau (thân hàm builder tự viết, giữ chữ ký):

```rust
//! Usage events: durable jsonl log. Core collects; exts read via admin `events_tail`. Never log argv/env/output/secrets.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, RwLock};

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
    pub fn new(kind: EventKind) -> Self;            // v=SCHEMA_V, seq=0, ts_ms=now
    pub fn sb(self, key: impl Into<String>) -> Self; // clean_text(.., 128)
    pub fn actor(self, a: impl Into<String>) -> Self; // clean_text(.., 64)
    pub fn ok(self, ok: bool) -> Self;
    pub fn dur_ms(self, ms: u64) -> Self;
    pub fn data(self, d: Value) -> Self;            // bound_data(d)
}

/// Serialized > MAX_DATA_BYTES => Value::String(truncated serialization + "...").
pub fn bound_data(v: Value) -> Value;
/// Drop control chars (incl. \n \r \t), keep at most `max_chars` chars.
pub fn clean_text(s: &str, max_chars: usize) -> String;

pub trait EventSink: Send + Sync {
    fn emit(&self, ev: UsageEvent);
    fn dropped(&self) -> u64 { 0 }
}
pub struct NoopSink;
impl EventSink for NoopSink { fn emit(&self, _: UsageEvent) {} }

// shortcut: process-global sink for call sites without a core handle (egress stats, record_audit). Tests filter by unique sb/actor.
static GLOBAL: RwLock<Option<Arc<dyn EventSink>>> = RwLock::new(None);
pub fn set_global(sink: Arc<dyn EventSink>);
pub fn emit_global(ev: UsageEvent); // no-op when unset

/// RpcOp -> lifecycle kind (Exec => Exec); read-only ops (List/Find/Logs/Stats...) => None (not logged).
pub fn kind_of_op(op: &ctcommon::proto::RpcOp) -> Option<EventKind>;
/// Monitor NodeEvent -> UsageEvent (DiskOver, CpuHot, Stopped=>SbStoppedByNode, MeasureFailed, DiskUnmeasurable), sb = key.
pub fn from_node_event(ev: &ctcommon::proto::NodeEvent) -> UsageEvent;

/// Test sink: collects in memory.
#[cfg(test)]
#[derive(Default)]
pub struct VecSink(pub std::sync::Mutex<Vec<UsageEvent>>);
```

- [ ] `events/log.rs` stub, chữ ký NGUYÊN VĂN (thân: `open_sink` trả `Ok(Arc::new(NoopSink))`, `tail` trả rỗng):

```rust
pub struct LogCfg { pub max_bytes: u64, pub keep: u32, pub chan_cap: usize, pub flush_ms: u64 }
impl LogCfg {
    pub const DEFAULT: LogCfg = LogCfg { max_bytes: 4 << 20, keep: 3, chan_cap: 4096, flush_ms: 200 };
    /// CTNODE_EVENTS_MAX_BYTES (256KiB..64MiB), CTNODE_EVENTS_KEEP (1..10); invalid => clamp + warn.
    pub fn from_env() -> LogCfg;
    pub fn clamped(self) -> LogCfg;
}
/// `<dir>` = `<state_dir>/events` (0700), file `events.jsonl` (0600). Needs a tokio runtime (spawns the writer).
/// CTNODE_EVENTS=off => NoopSink.
pub fn open_sink(dir: &std::path::Path, cfg: LogCfg) -> std::io::Result<std::sync::Arc<dyn super::EventSink>>;
pub struct Tail { pub events: Vec<super::UsageEvent>, pub next_seq: u64, pub truncated: bool }
/// Events with seq > after_seq from `events.jsonl.1` + `events.jsonl`, at most `limit` (<=500), read cap 2 MiB.
pub fn tail(dir: &std::path::Path, after_seq: u64, limit: usize, kinds: &[super::EventKind]) -> std::io::Result<Tail>;
```

- [ ] `events/health.rs` stub, chữ ký NGUYÊN VĂN (thân `spawn`: task chờ `stop.cancelled()`; `CoreProbe` trả rỗng/Ok):

```rust
#[async_trait::async_trait]
pub trait HealthProbe: Send + Sync {
    /// (ext id, Some(reason) if its child exited/failed to start)
    async fn ext_children(&self) -> Vec<(String, Option<String>)>;
    async fn runtime_ok(&self) -> Result<(), String>;
    /// (free_bytes, total_bytes) of state_dir
    fn host_disk(&self) -> Option<(u64, u64)>;
    /// (sandbox key, oom_kill counter, pids max counter); empty when cgroup paths are unknown
    async fn cgroup_counters(&self) -> Vec<(String, u64, u64)>;
}
pub struct HealthCfg { pub interval: std::time::Duration, pub runtime_timeout: std::time::Duration, pub disk_low_pct: u8, pub disk_low_bytes: u64 }
impl HealthCfg { pub fn from_env() -> HealthCfg; } // CTNODE_HEALTH_SECS 5..300, default 30; timeout 5s; 10%; 1 GiB
pub struct CoreProbe { /* T4 */ }
impl CoreProbe { pub fn new(core: std::sync::Arc<crate::core::NodeCore>) -> Self; }
pub fn spawn(probe: std::sync::Arc<dyn HealthProbe>, sink: std::sync::Arc<dyn super::EventSink>, cfg: HealthCfg,
             stop: tokio_util::sync::CancellationToken) -> tokio::task::JoinHandle<()>;
```

- [ ] `front/cli.rs` trait `Backend`: thêm `fn events(&self) -> Arc<dyn crate::events::EventSink> { Arc::new(crate::events::NoopSink) }` và `fn actor(&self) -> &'static str { "cli" }` (mặc định, fake cũ không phải sửa).
- [ ] Test (TDD) trong `mod.rs`: serde roundtrip 1 dòng; `deny_unknown_fields`; `bound_data` cắt > 512; `clean_text` bỏ `\n`/ký tự điều khiển + cắt; `kind_of_op` List => None, Exec => Exec; `from_node_event` đủ 5 biến thể.
- [ ] Done-when: `T(events::)` pass, `cargo check -p ctnode` sạch warning mới.
- [ ] Commit: `feat(events): usage event contract (schema v1, sink trait, stubs)`.

## Task 1: Writer jsonl + xoay vòng + tail

**Files:** `crates/node/src/events/log.rs` (chỉ file này).

- [ ] Test đỏ trước: (a) 10k sự kiện, `max_bytes`=64 KiB, keep=3 => đúng ≤4 file, tổng ≤ 4*64 KiB + 1 dòng, mọi dòng parse; (b) `seq` liên tục, mở lại sink tiếp tục từ dòng cuối (đọc tối đa 64 KiB đuôi); (c) kênh đầy (cap 4) + writer bị giữ => `dropped()>0` và sau đó có 1 dòng `events_dropped{n}`; (d) quyền dir 0700, file 0600; (e) `tail` cursor qua ranh giới `.1` -> hiện tại, `kinds` lọc, `limit` kẹp 500, `truncated` khi chạm 2 MiB; (f) `CTNODE_EVENTS=off` => Noop; (g) dòng cuối bị cắt dở (crash) được bỏ qua khi đọc seq/tail.
- [ ] Hiện thực: `emit` = gán seq (AtomicU64) + ts + `try_send`; writer tokio task với `BufWriter`, flush theo `flush_ms` hoặc 64 dòng; xoay vòng trước khi ghi dòng làm vượt `max_bytes` (rename `.k`->`.k+1`, xoá `.keep`); lỗi IO => `tracing::warn` tối đa 1 lần/phút, không panic.
- [ ] Done-when: `T(events::log)` pass hết (a)-(g).
- [ ] Commit: `feat(events): jsonl sink with size rotation and tail`.

## Task 2: Điểm phát + nối sink/health vào core

**Files:** `crates/node/src/front/cli.rs` (`run_local` `cli.rs:69-133`, `impl Backend for NodeCore` `cli.rs:135+`), `crates/node/src/core.rs`, `crates/node/src/egress/stats.rs` (+ file nối health nếu khác, xem bảng).

- [x] Test đỏ (fake Backend kiểu `cli.rs:392` trả `VecSink`): Create/Remove/Pause/Exec qua `run_local` => mỗi op đúng 1 sự kiện, `ok` đúng, `dur_ms` có; Exec ghi `exit_code/timed_out/truncated/out_bytes`, KHÔNG có argv/env/stdout (assert chuỗi marker vắng trong `serde_json::to_string`); lỗi `RtError` => `op_error{class}` không chứa thông điệp; List/Find/Logs/Stats => 0 sự kiện; op bị standalone từ chối trước dispatch => `op_error`.
- [x] `run_local`: `Instant` quanh `dispatch` (`cli.rs:115`), phát sau `after` (dùng kết quả cuối), `actor = be.actor()`; `out_bytes = stdout.len()+stderr.len()`.
- [x] `NodeCore`: thêm field `events: Arc<dyn EventSink>` (mặc định Noop trong `assemble*`), mở `log::open_sink(state_dir/events, LogCfg::from_env())` trong `start`/`start_with_probe` (`core.rs:438-442`), `events::set_global(...)`; phát `ext_rejected` cho từng `registry().rejected()` một lần lúc khởi động; `impl Backend for NodeCore` trả `self.events`, actor `"cli"`; MCP backend trả `"mcp"` (nếu MCP dùng chung impl, thêm field actor — ghi lại lựa chọn).
- [x] Tee monitor: tại `core.rs:942,946` thêm `events.emit(from_node_event(&ev))` trước `outbox.push(ev)`.
- [x] Nối health tick: tìm nơi có `Arc<NodeCore>` + stop token sống suốt daemon (kiểm `front/mod.rs:59 supervise`, nơi gọi `monitor()`); gọi `health::spawn(Arc::new(CoreProbe::new(core)), core.events.clone(), HealthCfg::from_env(), stop)`. Ghi file:dòng đã chọn trong commit message.
- [x] `egress/stats.rs::record_block` (`stats.rs:39`): `emit_global(EgressBlocked{host,port,reason}, sb=key)` với khử lặp (key,host) 60 s qua map giới hạn 1024 mục, đếm `suppressed` đưa vào sự kiện kế tiếp. Test khử lặp với clock tiêm được.
- [x] Done-when: `T(front::cli)` và `T(egress::stats)` và `T(core::)` pass; test hiện có không đổi kết quả.
- [x] Commit: `feat(events): emit lifecycle/exec/monitor/egress events`.

## Task 3: MCP tool `task_report`

**Files:** `crates/node/src/front/mcp.rs` (thêm `#[tool]` trong `#[tool_router] impl NodeTools`, `mcp.rs:558-800`), `README.md` (danh sách tool: 10 -> 11).

- [x] Grep test/README đếm cứng số tool (`tools/list`, "10 tool") và cập nhật.
- [x] Test đỏ (theo mẫu HTTP `mcp.rs:1123-1171`): hợp lệ => `{"seq":n}` và `VecSink` có `kind=outcome` với `task,status,purpose,note`; `task` sai charset/độ dài, `status` lạ, `note` > 200 => lỗi tham số; `sandbox` không tồn tại/không thuộc Local => "not found"; note chứa `\n` bị làm sạch; tính vào rate limit 60/min.
- [x] Mô tả tool: "Report the outcome of a task you ran on this node (no secrets in note)."
- [x] Sink lấy từ backend (`be.events()`); chế độ stdio (`be=None`) => gửi về daemon qua `op_sock` cần RpcOp mới — **không thêm RpcOp**: ở stdio trả lỗi "task_report needs the HTTP MCP frontend" (ghi `shortcut:`), trừ khi builder thấy cách rẻ hơn; báo lại.
- [x] Done-when: `T(front::mcp)` pass.
- [x] Commit: `feat(mcp): task_report tool writes outcome events`.

## Task 4: Health tick

**Files:** `crates/node/src/events/health.rs`, `crates/node/src/ext_mgr.rs` (thêm `pub(crate) async fn probe_children(&self) -> Vec<(String, Option<String>)>` dùng `try_wait` trên `runners`, `ext_mgr.rs:56-68`).

- [x] Spike 15 phút: xác định đường dẫn cgroup v2 của sandbox theo driver (podman / crun-direct / runsc-direct; grep `cgroup` trong `crun_direct/`, `podman/`). Có => hiện thực `cgroup_counters`; không => trả rỗng, ghi lý do trong commit và báo main (G1r sẽ thiếu OOM/pids).
- [x] Test đỏ với `FakeProbe`: edge-trigger (lỗi liên tiếp 3 tick => 1 sự kiện; hồi => 1 `*_recovered`); `runtime_ok` treo > timeout => `runtime_unresponsive` trong ≤ interval + timeout; disk free 5% => `host_disk_low`; counter oom tăng => `oom_kill{sb}`; `health_tick` tóm tắt mỗi 10 phút (clock tiêm); stop token dừng ≤ 1 s.
- [x] `CoreProbe`: `ext_mgr.probe_children()`, `active_runtime().list()` bọc timeout, `nix::sys::statvfs`/`libc::statvfs` trên `state_dir` (kiểm crate sẵn có trong Cargo.toml, không thêm dependency nếu tránh được).
- [x] Done-when: `T(events::health)` và `T(ext_mgr)` pass.
- [x] Commit: `feat(events): edge-triggered health tick`.

## Task 5: Admin `events_tail` + tee audit

**Files:** `crates/node/src/front/admin.rs`.

- [ ] `record_audit` (`admin.rs:66`): sau khi đẩy ring, `emit_global(Audit, actor, data={action, detail đã giới hạn})`. Ring + `audit_recent` giữ nguyên.
- [ ] Op `events_tail{after_seq?, limit?, kinds?}` gọi `log::tail(state_dir/events, ...)`; `required_permission_for_op` (`admin.rs:485`) thêm `"events_tail"` vào nhóm `admin`; không ghi audit cho chính op này.
- [ ] Test đỏ: kênh ext thiếu quyền `admin` => từ chối + `permission_denied` trong audit; có quyền => trả sự kiện sau cursor; `limit` 10000 => kẹp 500; `kinds` lạ => lỗi tham số.
- [ ] Done-when: `T(front::admin)` pass.
- [ ] Commit: `feat(admin): events_tail and audit tee`.

## Task 6: Bộ test thống kê + báo cáo

**Files:** `crates/node/src/events/stats_tests.rs`, `crates/node/tests/it_usage_faults.rs`.

- [x] Fake suite (spec 5.1): tiêm 6 lớp x 20, đo phát hiện/latency; 2000 exec fake 5 ms có/không sink; 100k emit; 100k sự kiện xoay vòng 256 KiB keep 3; 1000 op trộn + `task_report` join; marker riêng tư.
- [x] Báo cáo: ghi `usage-stats.json` (khoá: `detection{class:{injected,detected,p50_ms,p95_ms}}`, `overhead{exec_p50_us_off,exec_p50_us_on,exec_p95_us_off,exec_p95_us_on,overhead_p95_pct,emit_p50_ns,emit_p95_ns,cpu_us_per_event}`, `size{events,bytes_total,bytes_per_event,files}`, `completeness{ops,logged,dropped,join_rate}`, `privacy{marker_hits}`, `verdict{G1..G5: pass|fail}`) + `usage-stats.md` (bảng) vào `$CTNODE_STATS_OUT` (mặc định `$CARGO_TARGET_DIR/usage-stats/`).
- [x] Assert G1, G3, G4, G5 luôn; G2 chỉ khi `CTNODE_STATS_PERF=1` (chạy `--release`, debug quá nhiễu).
- [ ] Runtime thật `tests/it_usage_faults.rs` theo mẫu `tests/it_local.rs:13-20` (skip trừ khi `CTNODE_IT_SOCKET`; `CTNODE_IT_REQUIRE=1` thì bắt buộc): pids, OOM, disk, egress, exec timeout + overhead `true` x 200. Nếu API cần không public từ `tests/`, đặt trong `stats_tests.rs` với cùng cổng env.
- [x] Done-when (không root): đạt 2026-12-23, release + PERF, 5/5 pass, G1-G5 `pass`.
  Lệnh:
  `timeout 1200 devbox env CARGO_TARGET_DIR=$SLOT CARGO_BUILD_JOBS=4 CTNODE_STATS_OUT=$SLOT/usage-stats CTNODE_STATS_PERF=1 cargo test -p ctnode --release --lib events::stats_tests -- --nocapture --test-threads=1 2>&1 | tail -60`
  => pass, `usage-stats.md` có đủ 5 nhóm, `verdict` toàn `pass`. Trích bảng vào báo cáo.
- [x] Runtime thật (đã chạy `events::stats_tests::real_runtime_faults` trên host: G1r 4/5 đạt, G2 4.13% FAIL; lệnh gốc bên dưới không còn file `it_usage_faults`) (cần podman socket, main/người dùng quyết chạy ở đâu): `CTNODE_IT_SOCKET=<sock> CTNODE_IT_REQUIRE=1 ... cargo test -p ctnode --test it_usage_faults -- --nocapture`.
- [x] Commit: `test(events): usage stats suite with go/no-go report`.

## Task 7: Full suite một lần + kết luận

- [x] Trong worktree đã merge T0..T6: `df -h`, rồi `timeout 2400 devbox env CARGO_TARGET_DIR=$SLOT CARGO_BUILD_JOBS=4 cargo test --workspace > $SLOT/ut-full.log 2>&1` (chạy nền, không poll; đọc `tail -60` khi xong).
- [x] (Kết luận 2026-12-23: lần đo 1 **NO-GO** do G2 runtime thật 4.13% > 3% (tuần tự, n=200). Người dùng duyệt đo lại xen kẽ A/B theo phương án chốt trước: G2r gộp +2.12% (n=1500/nhánh) PASS → **GO**, giữ mặc định bật. Nhiễu exec lớn hơn hiệu ứng (2/3 vòng > 3%); chi phí telemetry đo trực tiếp p95 32.6 µs/exec.) Kết luận go/no-go theo spec 5.3; no-go => đổi mặc định `CTNODE_EVENTS=off`, báo người dùng kèm `usage-stats.md`.
- G2r đo lại (lần 2, xen kẽ A/B, phương án chốt trước, n=3x500): p95 gộp +2.12% <= 3% PASS (từng vòng -0.15/+8.38/+3.96%, nhiễu lớn); telemetry trên đường exec p95 33 us; thay G2 thật bằng lần 2 => GO.
- G2r/G1r trên runtime mặc định crun-direct (`CTNODE_IT_DRIVER=crun-direct`, n=3x500): G1r 5/5 (egress_blocked PASS), p95 gộp -2.61% (12815/12480 µs; vòng -0.83/-1.37/-1.27%), telemetry trực tiếp p95 23 µs, exec nền p50 6.5 ms (podman 290 ms, lần đo trước) => GO.
- [ ] Main: `mem_task update ctnode-0021`, chắt bài học, xoá spec/plan theo quy ước hub khi xong.

## Rủi ro bắt buộc (tóm tắt, chi tiết spec mục 6)

- Kiểm quyền phía server: `events_tail` chỉ admin UDS 0600 + quyền `admin`; `task_report` qua bearer + rate limit; `sandbox` chỉ owner Local.
- Thao tác lên chính mình: health tick chỉ ghi, không restart/stop; `events_tail` không tự ghi audit.
- Dữ liệu nhạy cảm: không argv/env/output/secret/thông điệp lỗi gốc; G5 kiểm bằng marker; file 0600.
- Global sink (`shortcut:`) có thể làm test song song nhiễu nhau: test lọc theo sb/actor duy nhất.
