# Thu thập sử dụng (usage telemetry) cho ctnode — thiết kế

Ngày: 2026-12-23. Task: ctnode-0021. Trạng thái: đã duyệt.

Quyết định của người dùng: Q1 server link không ghi (chỉ self-host); Q2 tham số qua env có kẹp khoảng; Q3 không ghi argv0; Q4 `events_tail` dùng quyền `admin` sẵn có; Q5 chấp nhận ngưỡng go/no-go, trượt thì mặc định tắt.

## 1. Bài toán

Người dùng muốn dùng ctnode lâu dài: cần (a) xác nhận vấn đề khi dùng (sự cố có thật, lúc nào, ở sandbox nào) và (b) biết ctnode được dùng làm gì (thao tác nào, kết quả việc ra sao). Nguyên tắc đã thống nhất: **core thu, ext hiểu/hành động**. Advisor (spec `2026-12-21-ext-advisor-self-evolution-design.md`) KHÔNG làm trong đợt này; đợt này chỉ tạo nguồn dữ liệu bền để advisor và người dùng đọc.

## 2. Hiện trạng (đã xác nhận trong code)

| Thứ | Bằng chứng | Hạn chế |
| --- | --- | --- |
| Audit ring RAM 200 sự kiện, mất khi restart | `crates/node/src/front/admin.rs:25,60-102` | Brief nói "1 call site" — **lệch**: có 7 call site (`admin.rs:508,587,704,757,790,817,836`), đều là thao tác admin/ext, không có exec/vòng đời qua MCP/CLI |
| Telemetry snapshot chỉ đếm | `crates/node/src/telemetry.rs:16-22` | `spawn_refresher` không thấy được gọi ngoài test (grep `serve.rs/main.rs/core.rs/front/mod.rs` không ra) — giả định: refresher chưa nối |
| Egress: đếm + ring `recent_blocked` | `crates/node/src/egress/stats.rs:21-64` | RAM, mất khi restart |
| Monitor đĩa định kỳ (10s) sinh `NodeEvent` | `monitor.rs:23,228-270,333-361`; đẩy vào `outbox` `core.rs:942,946` | `EventQueue` cap 256, drop-oldest (`agent.rs:286-306`), chỉ server link mới drain. **Self-host-only (cloud tạm tắt) => sự kiện monitor không ai đọc, rơi mất.** Monitor tắt hẳn với `CrunDirect` (`core.rs:902-905`) |
| Pipeline chung CLI + MCP | `front/cli.rs:69-133` `run_local` (dispatch -> `after`) ; MCP gọi qua `mcp.rs:463-474` | Điểm chèn duy nhất cho vòng đời + exec phía local; đường server link (`front/link.rs`) không qua đây |
| Kết quả exec có sẵn trường | `common/src/runtime.rs:62-70` `ExecOut{exit_code, truncated, timed_out}` | Đủ để ghi mà không đụng stdout/stderr |
| MCP tool đăng ký bằng `#[tool_router]`/`#[tool]` | `front/mcp.rs:558-800` — 10 tool: node_info, sandbox_create/list/exec/logs/delete/pause/unpause/update/stats | Thêm tool = thêm 1 hàm `#[tool]`; rate limit 60/min tools/call đã có (`mcp.rs:2,242-276`) |
| labels/owner | `core.rs:78-80` (owner scope), labels trong spec | Chưa có `purpose` |

### 2.1 Kết quả kiểm ext API v1

- Manifest `ExtensionManifest` (`ext_host.rs:276-303`): `features, ro_mounts, env, binary, sig, pubkey, limits, api, runtime, gpu, permissions, settings`. **Không có** khai báo subscribe sự kiện, **không có** đóng góp MCP tool, **không có** hook doctor.
- Quyền hợp lệ cố định 8 cái (`ext_host.rs:236-245`), không có quyền đọc sự kiện.
- Kênh ext -> core duy nhất: admin UDS NDJSON request/response theo kênh gắn ext (`admin.rs:492-515`, `required_permission_for_op` `admin.rs:472-490`). Không có push từ core sang ext.
- Sức khoẻ ext core biết được: `runners` (child process) trong `ExtensionManager` (`ext_mgr.rs:56-68,272-306`), log RAM 200 dòng/ext (`ext_mgr.rs:18,146-155`), `rejected` lúc load (`ext_host.rs:343-344,430`).

## 3. Kết luận đáng làm (từng phần)

| Phần | Kết luận | Lý do |
| --- | --- | --- |
| A. Log sự kiện bền jsonl | **Làm** | Lấp lỗ thật: self-host đang làm rơi sự kiện monitor; exec/vòng đời local không có dấu vết nào. Chèn ở 3 chỗ hẹp (`run_local`, outbox tee, `record_block`) + tee `record_audit`. Giữ nguyên ring audit/`audit_recent` (không đổi API admin), chỉ tee thêm vào log |
| B. Watchdog | **Làm bản thu gọn** | Monitor đĩa đã có (không làm lại). Thêm health tick core-only: ext child còn sống, runtime trả lời `list` trong hạn, đĩa trống của `state_dir`, và (có điều kiện) OOM/pids qua cgroup v2. **Bỏ** "gọi hook doctor của ext" (ext API không có hook, phải đổi giao thức ext — chi phí > lợi lúc này). **Bỏ** kiểm zombie (gVisor tự gặt trong sandbox; con của ctnode là ext => đã phủ bởi kiểm ext child) |
| C. MCP `task_report` | **Làm** | Rẻ (1 hàm `#[tool]`), là nguồn duy nhất trả lời "dùng làm gì / có ích không". Kèm trường `purpose` tuỳ chọn |
| D. Hook subscribe cho ext | **Bỏ push, làm pull** | Ext API v1 không có kênh push; thêm push cần backpressure, xử lý ext treo/chết, đổi manifest. Pull `events_tail{after_seq,limit}` qua admin UDS (quyền `admin` sẵn có) đủ cho advisor (spec advisor vốn đọc log/RPC) và không thể làm chậm core |

## 4. Thiết kế

### 4.1 Hợp đồng sự kiện (jsonl v1, một dòng một sự kiện)

```json
{"v":1,"seq":42,"ts_ms":1766448000000,"kind":"exec","sb":"local-x","actor":"mcp:tok1","ok":true,"dur_ms":812,"data":{"exit_code":0,"timed_out":false,"truncated":false,"out_bytes":1234}}
```

- `seq` u64 tăng đơn điệu xuyên restart (lúc mở đọc dòng cuối, tối đa 64 KiB đuôi file).
- `kind` (snake_case, enum đóng): `sb_create, sb_remove, sb_start, sb_stop, sb_pause, sb_unpause, sb_update, exec, op_error, disk_over, disk_unmeasurable, measure_failed, cpu_hot, sb_stopped_by_node, egress_blocked, ext_rejected, ext_unhealthy, ext_recovered, runtime_unresponsive, runtime_recovered, host_disk_low, oom_kill, pids_max, audit, outcome, events_dropped, health_tick`.
- `sb`: khoá sandbox (key/name local), không phải id container.
- `data`: JSON đã giới hạn (<= 512 byte khi serialize; vượt thì cắt thành chuỗi như `record_audit`).
- **Cấm ghi**: argv, env, workdir, stdout/stderr, nội dung file, giá trị config ext có `secret`, token. Exec chỉ ghi `exit_code, timed_out, truncated, out_bytes` (+ `argv0_base` là **câu hỏi Q3**, mặc định KHÔNG ghi).
- `op_error.data.class` = tên biến thể `RtError` (vd `Rejected`, `NotFound`, `Other`), không ghi thông điệp gốc (có thể chứa đường dẫn/ảnh).

### 4.2 Ghi log (A)

- File `<state_dir>/events/events.jsonl` (dir 0700, file 0600); xoay vòng theo kích thước: `max_bytes` mặc định 4 MiB, giữ `keep` = 3 bản (`.1..3`), trần đĩa ~16 MiB.
- Tham số: mặc định trong code, kẹp khoảng (`max_bytes` 256 KiB..64 MiB, `keep` 1..10), ghi đè qua env `CTNODE_EVENTS_MAX_BYTES` / `CTNODE_EVENTS_KEEP` (giả định — Q2). Sai thì kẹp + warn, không từ chối khởi động.
- Đường nóng không chặn: `emit()` = gán `seq` (AtomicU64) + `try_send` vào mpsc cap 4096; một writer task gom ghi (`BufWriter`, flush mỗi 200 ms hoặc 64 dòng). Đầy kênh => bỏ sự kiện, tăng `dropped`; writer ghi `events_dropped{n}` khi có chỗ.
- Lỗi IO => warn có rate-limit, không bao giờ làm fail thao tác người dùng (fail-open cho quan sát; thao tác vẫn fail-closed như cũ).
- Điểm phát:
  1. `run_local` (`cli.rs:114-124`): đo `Instant` quanh `dispatch`, phát theo loại op + kết quả; actor lấy từ Backend (cli/mcp).
  2. Tee outbox monitor (`core.rs:942,946`): map `NodeEvent` -> kind tương ứng (vẫn push outbox như cũ).
  3. `EgressMetrics::record_block` (`egress/stats.rs:39`): `egress_blocked{host,port,reason}` với khử lặp theo (sb,host) 60 s, đếm `suppressed`.
  4. `record_audit` (`admin.rs:66`): tee `kind=audit` (action, actor, detail đã giới hạn).
  5. Ext: `rejected` lúc load (một lần khi khởi động), start lỗi/child thoát (health tick).
- Trường thêm khi triển khai: khi dừng, số sự kiện bỏ được ghi ở lần mở sau là `events_dropped{n, reason:"shutdown"}`; `egress_blocked` chỉ báo tối đa 20 host mới/phút/sandbox, phần vượt gộp thành một sự kiện `{suppressed:n}` (không có host).

### 4.3 Health tick (B)

- Chu kỳ mặc định 30 s (kẹp 5..300 s, env `CTNODE_HEALTH_SECS`), chạy cho mọi driver (kể cả `CrunDirect`, nơi monitor đang tắt).
- Kiểm: (1) mỗi ext đang chạy: `try_wait` child — thoát => `ext_unhealthy{id,reason}`; (2) `rt.list()` với timeout 5 s — quá hạn/lỗi => `runtime_unresponsive`; (3) `statvfs(state_dir)` free < 10% hoặc < 1 GiB => `host_disk_low`; (4) có điều kiện: cgroup v2 `memory.events:oom_kill` và `pids.events:max` tăng so với lần trước => `oom_kill` / `pids_max` (cần xác định đường dẫn cgroup theo driver — Task 4 bước 1 spike; không xác định được thì bỏ (4) và ghi rõ trong báo cáo thống kê).
- Phát theo chuyển trạng thái (edge-triggered): chỉ ghi khi đổi từ ok -> lỗi và lỗi -> ok (`*_recovered`), tránh rác mỗi chu kỳ. `health_tick` tổng hợp 1 dòng mỗi 10 phút (đếm, không chi tiết) để biết watchdog còn sống.
- Mất/hồi tín hiệu cgroup: `health_tick` với `data.cgroup_read` = lý do lỗi (`ok:false`) hoặc `"recovered"` (`ok:true`), chỉ ghi khi đổi trạng thái.
- Phát hiện OOM/pids qua cgroup chỉ có ở driver podman và crun-direct; runsc và external chưa hỗ trợ.

### 4.4 MCP `task_report` (C)

- Tham số: `task` (1..64, `[A-Za-z0-9._:-]`), `status` (`ok|fail|partial`), `sandbox` (tuỳ chọn, phải là sandbox của chính owner Local — tra như `id_of`, `mcp.rs:539`), `purpose` (tuỳ chọn, 1..32 ký tự, cùng charset), `note` (tuỳ chọn, <= 200 ký tự, bỏ ký tự điều khiển).
- Ghi `kind=outcome`, `actor` = định danh token MCP (không phải giá trị token). Không trả dữ liệu nào khác ngoài `{"seq":n}`.
- Đi qua guard/rate limit hiện có (60/min tools/call theo token).

### 4.5 `events_tail` (D, pull)

- Op admin UDS `events_tail{after_seq?, limit<=500, kinds?}` quyền `admin` (thêm vào `required_permission_for_op`, `admin.rs:485`). Đọc file hiện tại + `.1` (đủ cho cursor gần), trả `{events, next_seq, truncated}`; đọc có trần 2 MiB/lượt.
- Không thêm quyền mới vào `VALID_PERMISSIONS` (tránh đổi manifest) — Q4.

## 5. Kiểm "thực sự hiệu quả": bộ test thống kê + go/no-go

### 5.1 Bộ fake (không root, chạy trong `cargo test`)

`crates/node/src/events/stats_tests.rs` (`#[cfg(test)]`, cần truy cập `pub(crate)` như `run_local`). Dùng Backend giả (mẫu có sẵn `cli.rs:392`, `mcp.rs:992`) + log thật trong tempdir. Sinh báo cáo `usage-stats.json` + `usage-stats.md` vào `$CTNODE_STATS_OUT` (mặc định `<CARGO_TARGET_DIR>/usage-stats/`).

| Nhóm | Kịch bản | Chỉ số |
| --- | --- | --- |
| Phát hiện | Tiêm 6 lớp x 20 lần: exec timeout (fake `timed_out`), exec exit 137 (giả OOM), create lỗi `RtError`, monitor `DiskOver` qua outbox tee, egress `record_block`, ext child chết (child thật `sleep` qua trait `ExtProbe`), runtime `list` treo (fake sleep > timeout) | tỉ lệ phát hiện mỗi lớp, thời gian phát hiện p50/p95 (ts sự kiện - ts tiêm), health interval = 1 s trong test |
| Chi phí | 2000 exec giả trễ 5 ms có/không sink; 100k `emit()` | exec p50/p95 hai chế độ, overhead %, `emit` p50/p95 ns, CPU µs/sự kiện (`getrusage` RUSAGE_SELF delta / N), byte/sự kiện TB |
| Kích thước | 100k sự kiện, `max_bytes`=256 KiB, keep=3 | số file, tổng byte <= max*(keep+1), mọi dòng parse được, `seq` liên tục |
| Đầy đủ | 1000 op trộn qua `run_local` | % op có sự kiện tương ứng; `task_report` có `sandbox` nối được với sự kiện `sb_*`/`exec` cùng `sb` (join rate) |
| Riêng tư | argv/env/stdout chứa chuỗi đánh dấu `SECRET-MARKER-…` | số lần xuất hiện trong mọi file log = 0 |

### 5.2 Bộ runtime thật (gated)

`crates/node/tests/it_usage_faults.rs`, theo mẫu `it_local.rs:13-20` (`CTNODE_IT_SOCKET`, `CTNODE_IT_REQUIRE=1` thì bắt buộc chạy). Cần podman socket (+ gVisor nếu `CTNODE_IT_GVISOR=1`). Kịch bản: cạn pids (`pids=32`, fork 100 `sleep`), OOM (`memory=64MiB`, cấp phát 200 MB), đĩa đầy (disk nhỏ + `dd`, đợi monitor), egress chặn (kết nối host ngoài allowlist), exec timeout (`sleep 10`, timeout 1). Ghi cùng định dạng báo cáo, thêm overhead exec thật (`true` x 200, có/không sink). Nếu builder không truy cập được API cần thiết từ `tests/`, chuyển thành test trong crate có cổng env tương tự.

### 5.3 Ngưỡng go/no-go

| ID | Tiêu chí | Ngưỡng |
| --- | --- | --- |
| G1 | Phát hiện lỗi tiêm (fake) | >= 95% tổng, mỗi lớp >= 90%; lỗi đường exec phát hiện đồng bộ; lỗi health p95 <= interval + 0.5 s |
| G1r | Phát hiện lỗi tiêm (runtime thật) | >= 4/5 lớp; lớp không phát hiện phải có lý do ghi trong báo cáo |
| G2 | Overhead exec p95 | <= 3% (fake 5 ms và thật); `emit` p95 <= 20 µs; CPU <= 10 µs/sự kiện |
| G3 | Kích thước | TB <= 300 byte/sự kiện; tổng đĩa <= max_bytes*(keep+1); 0 dòng hỏng |
| G4 | Đầy đủ | 100% op `run_local` có sự kiện khi không bão hoà; `dropped` được báo; join outcome = 100% khi có `sandbox` |
| G5 | Riêng tư | 0 lần xuất hiện marker |

No-go (một tiêu chí G1/G2/G5 trượt): giữ code nhưng mặc định tắt sink (env `CTNODE_EVENTS=off` thành mặc định), báo người dùng kèm báo cáo.

## 6. Rủi ro bắt buộc

- **Kiểm quyền phía server**: `events_tail` chỉ qua admin UDS 0600 + quyền `admin` cho kênh ext (`admin.rs:504-515`); `task_report` qua bearer + rate limit MCP; tham số `sandbox` chỉ nhận sandbox owner Local (scoped runtime), không cho tham chiếu sandbox server.
- **Thao tác lên chính mình**: health tick không tự sửa gì (chỉ ghi), không restart ext, không stop sandbox (việc đó vẫn của monitor cũ). Log không ghi sự kiện về chính việc đọc log (`events_tail` không vào audit) để tránh vòng khuếch đại.
- **Dữ liệu nhạy cảm**: cấm argv/env/output/secret (G5 kiểm); `note` do agent viết có thể chứa bí mật — giới hạn 200 ký tự và ghi rõ trong mô tả tool "không ghi bí mật"; quyền file 0600.
- **Tài nguyên**: trần đĩa cố định; writer không chặn đường nóng; khử lặp egress chống lũ (một sandbox bị chặn liên tục).
- **Đa phiên/đa tiến trình**: chỉ daemon ghi; chế độ MCP stdio (`mcp.rs:476`) gửi về daemon nên không mở file song song. Giả định một daemon một `state_dir` (đã có `lock.rs`).

## 7. Ngoài phạm vi

Advisor, push subscribe cho ext, hook doctor ext, gửi log lên server, UI xem log (ext-ui đọc được qua `events_tail` sau), đường server link (`front/link.rs`).

## 8. Câu hỏi / giả định cần người dùng quyết

- Q1. Đường server link (`link.rs`) không ghi — chấp nhận vì self-host-only?
- Q2. Tham số qua env (chưa có file config chung cho node) hay thêm mục vào standalone config? Mặc định đề xuất: env + kẹp.
- Q3. Có ghi `argv0_base` (tên chương trình, vd `python3`) cho exec không? Giúp trả lời "dùng làm gì" nhưng có rủi ro lộ tên script. Mặc định: không.
- Q4. Đọc sự kiện cho ext dùng quyền `admin` có sẵn hay thêm quyền `events:read` (đổi manifest/`VALID_PERMISSIONS`)?
- Q5. Ngưỡng go/no-go mục 5.3 có chấp nhận không (đặc biệt 3% overhead, 95% phát hiện)?
- Giả định chưa kiểm: `TelemetryHub::spawn_refresher` chưa được nối; vị trí nối health tick (`front/mod.rs::supervise` hoặc nơi spawn monitor) để Task 4 xác định; đường dẫn cgroup theo driver cho OOM/pids.
