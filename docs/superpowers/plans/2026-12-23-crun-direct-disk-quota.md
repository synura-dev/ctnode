# Plan: giới hạn đĩa cho driver `crun-direct` (ctnode-0028 phần C)

- **Task**: `ctnode-0028` (phần C, người dùng duyệt "làm ngay")
- **Repo**: `/media/networld/11. Agents/projects/ctnode` (main = a9929a1 khi lập plan)
- **Lệnh test**: `timeout 900 bash scripts/cargo.sh test -p ctnode <filter>` (test hẹp mỗi Task; full suite một lần ở Task 6)
- **Phụ thuộc cứng**: nhánh `fix/crun-guards` (crun_direct `with_guards`/capacity, `refuse_create`, `build_driver_registry` trong core.rs, `shortcut:` ở `monitor()`) PHẢI merge vào main trước Task 1. Mọi số dòng dưới đây là của a9929a1; builder grep lại sau merge.

## Quyết định

Chọn **(a) giám sát mềm định kỳ + dừng sandbox vượt trần**, tái dùng `monitor::{WorkMeter, refresh_except, tick}` như Podman. Báo đúng mức: crun-direct là `soft`, không bao giờ quảng bá `disk-hard`.

| Phương án | Kết luận | Lý do |
| --- | --- | --- |
| (a) du định kỳ + stop | **Chọn** | Rootless, không cần tải gì (`du`/`nice`/`ionice` có sẵn, `monitor::du_bytes` đã dùng), code đã có và đã test cho Podman |
| (b) file image loop / fuse2fs | Loại | `mount -o loop` cần root; fuse2fs không có sẵn (cấm tải), kernel overlay không nhận upper trên FUSE, chậm |
| (c) tmpfs có size cho upper | Giữ nguyên opt-in | Đã có `UpperMode::RamEphemeral` (`CTNODE_CRUN_UPPER_MODE=ram`, crun_direct/mod.rs:107-121); tốn RAM, không làm mặc định; chỉ ghi vào doctor |
| (d) project quota | Hoãn | Đặt projid/limit cần CAP_SYS_ADMIN (quotactl) → rootless không làm được; helper root hiện có (`disk_quota.rs`) gắn cứng `/var/lib/containers` của Podman. Ghi `shortcut:` |

Giới hạn còn lại (ghi rõ trong doctor): vượt trần trong khoảng 1 tick (10 s; ghi 1 GB/s ⇒ vượt tới ~10 GB trước khi bị dừng; vượt >125 % thì dừng ngay tick đầu, monitor.rs:356).

## Hiện trạng đã xác minh (a9929a1)

- `disk_bytes` chỉ đặt size tmpfs `/tmp` (crun_direct/mod.rs:487-491, trần `TMPFS_MAX_BYTES` 64 MiB, :34).
- `quota_bytes` của volume chỉ ghi meta (crun_direct/mod.rs:1632-1637 → volumes.rs:118-137).
- `disk_used` crun = `ops::dir_disk_used(work, upper)` (mod.rs:2352-2366; ops.rs:149-172): đếm `len` (kích thước biểu kiến, sparse/hardlink sai), không timeout, **bỏ qua im lặng thư mục không đọc được** ⇒ sandbox tạo thư mục 0700 bằng uid con (multi-uid map, uidmap.rs:30) là thoát đo. Không tính `ovl_work`, không tính `/data`.
- `monitor()` thoát sớm với CrunDirect (core.rs:1141-1145); phần còn lại nằm trong `#[cfg(feature = "runtime-podman")]`.
- `LimitStore` được set ở `NodeHooks::after` khi Create (agent.rs:727-736); bundle `meta.json` của crun KHÔNG có `disk_bytes`/`vol_id` (mod.rs:1804-1818).
- `NodeEvent::DiskOver`/`DiskUnmeasurable`/`MeasureFailed`/`Stopped` và ánh xạ telemetry đã có (proto.rs:373, events/mod.rs:172-176). stats_tests.rs:1267 ghi rõ "CrunDirect không chạy monitor nên không phát disk_over".
- Server không đọc tag `disk-hard` (grep chỉ thấy trong crates/node) ⇒ không cần tag Hello mới.
- `capacity()` crun = statvfs free của `state_root` (mod.rs:2512-2524): an toàn (server trừ allocation thêm lần nữa, disk_quota.rs:233-243).

## Task 0: Chuẩn bị (main làm)
- [ ] Merge `fix/crun-guards` vào main; commit plan này. Builder tạo worktree sau commit đó.

## Task 1: `WorkMeter` đo được nhiều thư mục bất kỳ (hợp đồng chung)
- **File**: `crates/node/src/monitor.rs`
- [x] Thêm `pub enum MeterPaths { PodmanVolume(PathBuf), Dirs(Arc<dyn Fn(&str) -> Vec<PathBuf> + Send + Sync>) }`; `WorkMeter::new` giữ nguyên (PodmanVolume), thêm `WorkMeter::with_paths(paths: MeterPaths, interval)`. `measure()` dùng resolver.
- [x] Thêm `du_bytes_multi(paths: &[PathBuf], timeout, userns_retry: Option<&Path>) -> Result<u64,String>`: lọc path không tồn tại; rỗng ⇒ `Ok(0)`; chạy `nice -n19 ionice -c3 du -sB1 -c -x -P <paths>` lấy dòng `total`. Exit != 0 và stderr có "Permission denied" và có `userns_retry` (bin `unshare` hỗ trợ `--map-auto`) ⇒ chạy lại một lần `unshare --user --map-auto -- nice … du …`. Còn lỗi ⇒ `Err` (không bao giờ trả tổng một phần). Tách hàm thuần `parse_du_total(stdout) -> Option<u64>`.
- [x] TDD (thư mục tạm, không mount): (1) 2 thư mục + 1 path thiếu ⇒ tổng >= số byte ghi; (2) file sparse 1 GiB (`set_len`) ⇒ < 1 MiB; (3) hardlink trong 2 thư mục đếm 1 lần; (4) thư mục `chmod 000` con, `userns_retry=None` ⇒ `Err` chứa "Permission denied" (bỏ qua nếu chạy bằng root: kiểm `geteuid()==0`); (5) `parse_du_total`; (6) `WorkMeter::with_paths` + resolver trả 2 dir ⇒ `work(key)` cache, `fail_count` tăng khi lỗi. Test cũ của `WorkMeter` giữ xanh.
- **Done-when**: `timeout 900 bash scripts/cargo.sh test -p ctnode monitor::` ⇒ pass, gồm 6 test mới.
- [x] Commit `feat(node): WorkMeter measures arbitrary dirs via du (userns retry)`.

## Task 2: crun-direct dùng meter, meta có `disk_bytes`/`vol_id`, bảng limit
- **Phụ thuộc**: Task 1.
- **File**: `crates/node/src/crun_direct/mod.rs`, `crates/node/src/crun_direct/ops.rs`
- [x] `CrunDirectDriver` giữ `disk_meter: Arc<WorkMeter>` (tạo trong `new`, chia sẻ qua `scoped_to`), resolver key→`[bundle/upper, bundle/ovl_work, bundle/work, bundle/ram]` (chỉ sau `valid_key`; đường dẫn dựng từ `bundle_dir`, không nhận path từ ngoài). `userns_retry` = `unshare` khi `detect_id_map_plan()` là multi-uid.
- [x] `disk_used(id)` = `self.disk_meter.work(id)` (cache, không walk mỗi RPC). Xóa `ops::dir_disk_used` + test của nó nếu không còn ai dùng (grep).
- [x] meta.json khi create thêm `"disk_bytes": spec.disk_bytes` và `"vol_id"` (nếu có `/data`), `"quota_bytes"`. Không ghi thêm gì nhạy cảm.
- [x] `pub(crate) fn disk_limits(&self) -> HashMap<String,(u64,bool)>` (handle unscoped): đọc meta mọi bundle; `disk_bytes` thiếu hoặc 0 ⇒ `DEFAULT_DISK_BYTES` (2 GiB, sbspec.rs:395; fail closed); `bool` = egress == proxy_allowlist (khớp agent.rs:731). `pub(crate) fn volume_of(&self, id) -> Option<(String,u64)>`.
- [x] TDD: sửa `logs_tail_and_disk_used_work_on_bundle` (mod.rs:3303) thành `>= 350` (du đếm block); test mới: meta có `disk_bytes`; `disk_limits` với bundle cũ không `disk_bytes` ⇒ 2 GiB; scoped handle vẫn chỉ thấy owner của mình (disk_used của sandbox owner khác ⇒ NotFound).
- **Done-when**: `timeout 900 bash scripts/cargo.sh test -p ctnode crun_direct::` ⇒ pass.
- [x] Commit.

### Điều chỉnh sau spike (host thật)
- `unshare --map-auto` không đọc được thư mục 0700 (AppArmor `unprivileged_userns`): thay retry bằng `nsenter -U --preserve-credentials -t <pid init từ crun state> du …`, thử mỗi khi du thường gặp "Permission denied" (kể cả single-uid). API: `WorkMeter::with_access` + `DuAccess::{Run, Stopped}` thay `with_userns_retry`.
- Sandbox đã dừng: không đo; giữ số đo cuối, chưa đo lần nào thì tính bằng trần `disk_bytes`. Đang chạy mà không đo được ⇒ lỗi (fail closed).
- Cho Task 5: `monitor::refresh` chỉ giữ cache của sandbox đang chạy (`retain`), nên sau một pass sandbox dừng được tính bằng trần.

## Task 3: `/data` theo `quota_bytes` (mềm) — song song được với Task 4
- **Phụ thuộc**: Task 1, 2.
- **File**: `crates/node/src/crun_direct/volumes.rs` (+ export trong mod.rs nếu cần)
- [x] Hàm thuần `pub(crate) async fn volume_pass(rt: &dyn Runtime, vols: &[(key,id,vol_id,quota)], meter: &WorkMeter, cfg) -> Vec<NodeEvent>`: gom theo `vol_id`, đo `data_dir` một lần/volume (meter riêng, resolver vol_id→data_dir, vol_id kiểm `vol_id_ok`), `quota_bytes == 0` ⇒ bỏ qua (xem câu hỏi), vượt ⇒ với MỖI sandbox running gắn volume: `DiskOver{key}` + `rt.stop(id,5)` + `Stopped{key}`. Dùng cùng luật 2 tick / >125 % như `monitor::tick`.
- [x] TDD với fake runtime (mẫu monitor.rs:480-540) + thư mục tạm: dưới quota ⇒ không event; >125 % ⇒ dừng cả 2 sandbox cùng volume ở tick đầu; sandbox stopped không bị đụng.
- **Done-when**: `timeout 900 bash scripts/cargo.sh test -p ctnode crun_direct::volumes::` ⇒ pass.
- [x] Commit.

## Task 4: Ngưỡng đĩa host + doctor + tài liệu stats — song song được với Task 3
- **Phụ thuộc**: Task 2.
- **File**: `crates/node/src/crun_direct/mod.rs` (create, `doctor_lines`), `crates/node/src/events/stats_tests.rs` (chuỗi :1267)
- [x] Trước khi mount rootfs ở create: `statvfs avail(state_root) < max(2 GiB, 5 % total)` ⇒ `RtError::Rejected("crun-direct: host disk low (<avail> free, reserve <r>)")` (fail closed; hàm thuần `disk_reserve_ok(total, avail) -> bool`).
- [x] `doctor_lines` thêm: `disk cap: soft (du every <interval>, stop over disk_bytes; /data by volume quota); hard: /tmp tmpfs only[, upper tmpfs (ram mode)]`.
- [x] stats_tests.rs:1267: bỏ câu "CrunDirect không chạy monitor…" (sẽ sai sau Task 5).
- [x] TDD: `disk_reserve_ok` biên (đúng 5 %, total nhỏ < 2 GiB); `format_…` của dòng doctor theo `UpperMode`.
- **Done-when**: `timeout 900 bash scripts/cargo.sh test -p ctnode crun_direct::` ⇒ pass.
- [x] Commit.

## Task 5: Nối vòng monitor cho CrunDirect trong core.rs
- **Phụ thuộc**: Task 2, 3, 4 đã merge.
- **File**: `crates/node/src/core.rs` (`monitor()` :1141, struct/ctor nếu cần handle crun unscoped), `crates/node/src/agent.rs` (chỉ test)
- [ ] Nhánh CrunDirect (ngoài `cfg(feature = "runtime-podman")`): spawn 1 task: mỗi `mcfg.interval`: `limits = LimitStore.snapshot()` hợp `crun.disk_limits()` (meta thắng) → `monitor::refresh(&crun, &crun.disk_meter, &limits, 2, mcfg.measure_fails_stop)` → `monitor::tick(&crun, &limits, &mut fails, &mcfg)` → `volume_pass`. Mọi event: `sink_of(&events).emit(from_node_event(&ev))`; `outbox.push(ev)` CHỈ cho key không phải `l-` (sandbox local không lộ lên server; builder đối chiếu cách `lp_mon` lọc owner ở core.rs:~895 và làm y hệt).
- [ ] Handle crun dùng cho monitor phải unscoped (owner None) — lấy từ registry sau `fix/crun-guards`; không dùng handle đã scoped (sẽ bỏ sót sandbox local).
- [ ] Đo chi phí: mỗi pass log `tracing::debug!("crun disk pass: n={} took={}ms")`; `warn!` một lần khi pass > interval/2. Bỏ `shortcut:` cũ ở `monitor()`; thêm `shortcut:` cho (d) hard quota chưa có.
- [ ] Test: (1) agent.rs test features: node CrunDirect không có `disk-hard`; (2) test core/monitor: fake crun runtime (dùng fake ở monitor.rs tests) qua hàm `crun_disk_pass(...)` tách thuần trong core.rs ⇒ sandbox vượt bị stop, `l-` key không vào outbox nhưng có trong events.
- **Done-when**: `timeout 900 bash scripts/cargo.sh test -p ctnode core::` và `… agent::` ⇒ pass.
- [ ] Commit.

## Task 6: Kiểm chứng cuối (builder, một lần)
- [ ] `timeout 1800 bash scripts/cargo.sh test -p ctnode > /tmp/…/full.log 2>&1` (chạy nền, có trần CPU theo memory hard-resource-caps) ⇒ 0 failed; `cargo clippy -p ctnode` sạch cảnh báo mới.
- [ ] Đo tay chi phí (`#[ignore]` test trong monitor.rs): cây 100k file nhỏ ⇒ in ms của `du_bytes_multi`; ghi số vào báo cáo (kỳ vọng < 1 s, nice/ionice idle).
- [ ] Reviewer (Cao/TB/Thấp).

## Rủi ro bắt buộc

- **Kiểm quyền phía server**: `disk_bytes` đến từ spec server đã resolve; local thì `Standalone::capacity_shortfall` chặn. Monitor dùng handle unscoped nội bộ, không mở thêm RPC nào. Không cho người dùng tắt monitor qua spec.
- **Thao tác lên chính mình**: monitor chỉ `stop` sandbox, không xóa dữ liệu; sandbox không thể tự miễn (không có cờ trong spec; key thiếu limit ⇒ 2 GiB). Không đo theo path do sandbox cung cấp; symlink không theo (`du -P`), không vượt mount (`-x`).
- **Thoát đo**: thư mục không đọc được ⇒ thử userns; vẫn lỗi ⇒ `DiskUnmeasurable` + stop sau `measure_fails_stop` (fail closed, monitor.rs:257-263).
- **Dữ liệu nhạy cảm**: meta.json có `secrets` (mod.rs:1813) — không log nội dung meta; event/log chỉ chứa key, số byte, path bundle; stderr của du chỉ lấy dòng đầu.
- **Chi phí**: du mỗi 10 s/sandbox, tối đa 2–3 song song, nice 19 + ionice idle; cây lớn ⇒ timeout ⇒ đếm lỗi (không treo loop).
- **Overshoot**: soft cap vượt được trong 1 tick; ghi trong doctor, không quảng cáo là hard.

## Giả định / câu hỏi

- Giả định: `quota_bytes == 0` của volume = không giới hạn (giữ hành vi hiện tại); nếu muốn fail closed thì đổi thành mặc định 2 GiB — cần người dùng chốt.
- Giả định: hành động khi vượt = `stop` (giống Podman), không `freeze`.
- Giả định: ngưỡng host = max(2 GiB, 5 % tổng fs của `CTNODE_HOME`), áp cho create của mọi owner.
- Chưa có: helper root cho project quota ngoài Podman, migration meta cho bundle cũ (xử lý bằng mặc định 2 GiB), tag `disk-soft` (không thêm vì server chưa đọc).

## Quyết định người dùng (2026-12-23)
- Volume `quota_bytes == 0`: áp mặc định 2 GiB (fail closed), không còn "không giới hạn".
- Dự trữ host khi create: max(2 GiB, 5%), áp mọi owner.
- Vượt trần: stop (như podman).
- Host: util-linux 2.41.3 (Ubuntu 26.04) nên `unshare --map-auto` có sẵn.
