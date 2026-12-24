# Plan: ctnode core độc lập, gỡ sạch "sandbox server" (link/join/owner Server)

- **Quyết định người dùng 2026-12-24**: core chỉ phục vụ chính chủ (cli/mcp/admin local). Xoá khỏi core mọi code chỉ để ctmgr ra lệnh qua link. Cần server sau này thì làm EXT riêng (không làm bây giờ, không giữ seam/stub cho nó). Pre-launch: không cờ beta, không tương thích ngược. State cũ (`<state>/creds.json`, sandbox không phải `l-*`) KHÔNG nạp, KHÔNG tự xoá; doctor cảnh báo một dòng.
- **Repo**: `/media/networld/11. Agents/projects/ctnode` (main = `ad50e0f` khi lập plan). Mọi số dòng là của `ad50e0f`; builder grep lại sau mỗi merge.
- **Kiến trúc đích**: `main.rs` (sb/mcp/doctor/install/update/serve cli,mcp) -> `serve` -> `NodeCore` (một registry driver, không scope owner) -> `agent::dispatch` + `NodeHooks::after` (limits, pkgcache local). Không WS, không creds, không outbox, không PTY, không volume `/data`.

## Ràng buộc cho mọi builder

- Worktree riêng trong repo: `git -C "/media/networld/11. Agents/projects/ctnode" worktree add ".worktrees/<task>" -b <branch>`; commit local, KHÔNG push, KHÔNG co-author.
- Cargo CHỈ trong devbox, offline, KHÔNG TẢI GÌ (thiếu crate = dừng, báo):
  - `B=<slot>` là một trong `tc-p1-a|b|c` do main giao (không hai builder chung slot); `df -h /` trước build, đĩa >= 85% thì dừng báo.
  - Build default: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo build --offline -p ctnode`
  - Build gọn (sau Task 1, feature `front-link` không còn): `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo build --offline -p ctnode --no-default-features --features front-mcp`
  - Test hẹp: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo test --offline -p ctnode <filter>` (common: `-p ctcommon`).
  - Mỗi Task: cả 2 build xanh + `cargo test --offline -p ctnode --no-run` (default và gọn) xanh + test hẹp ghi trong Task. Log ra `/tmp/claude-1000/...`/scratchpad, trích dòng `test result:` vào báo cáo.
- Chỉ xoá/sửa trong tập file của Task; cần chạm file ngoài tập: dừng, báo main.
- Không đọc `.env`, `*.pem`, `creds.json` thật trên máy; test dùng thư mục tạm.
- Test bị xoá phải là test của tính năng bị xoá; test của tính năng còn lại (limits, egress, disk cap, ext, GPU/GUI/swap local) chỉ được sửa cách dựng (bỏ `creds`, `Owner::Server` -> handle local), không được xoá. Mỗi Task liệt kê test xoá trong báo cáo.

## Quyết định (đã chọn, lý do)

| # | Vấn đề | Chọn | Lý do / bằng chứng |
| --- | --- | --- | --- |
| D1 | PTY | **Xoá** `pty_table.rs`, `podman/pty.rs`, `PtyOp/PtyEv/PTY_*` | Chỉ `agent.rs:448,522,618` (WS session) và `front/link.rs:48` dùng; cli/mcp/admin không có đường terminal (grep `pty_table|PtyBackend` chỉ ra agent/core/test). Terminal local = `ctnode sb exec` (RpcOp::Exec) đã có. Cần shell tương tác sau này: ext hoặc `crun exec -t` trực tiếp, thiết kế riêng. |
| D2 | `Owner` / `scoped_to` | **Gỡ hẳn** enum `front::Owner`, `Frontend::owner`, `scoped/scoped_to/active_runtime_for/runtime(owner)`, nhãn `ct.owner`, trường `owner` trong meta.json crun | Còn một chủ thì scope là code chết; scope cũ chính là nguồn lỗi (agent.rs:738 shortcut "rt là server list"). |
| D3 | Tiền tố `l-` | **Giữ** làm quy ước tên duy nhất: mọi key do core sinh là `l-*` (standalone `local_key`), `list/find` của mọi driver chỉ thấy key `l-*` | Sandbox local hiện có trên đĩa đều `l-*` nên vẫn chạy; bundle/container không `l-` (của server cũ) tự vô hình, không bị đụng. Các cổng `starts_with("l-")` trong spec (swap :24, gui :77, gpu :130, crun `spec/mod.rs:233`) gộp thành MỘT kiểm `key phải bắt đầu l-` ở `check_create`; bỏ nhánh "hosted". |
| D4 | Quota đĩa | **Bỏ** volume `/data` (`crun_direct/volumes.rs`, `volume_pass`, `volume_meter`, `CrunFails.volume`, `vol_id/quota_bytes` meta, `Data{Snapshot,Restore,Purge}`, `Runtime::data_*`, `SandboxSpec.data`, `storage.rs`). **Giữ** `disk_bytes` từng sandbox (du + stop), dự trữ host `disk_reserve_ok`, tmpfs `/tmp`, prjquota Podman (`disk_quota.rs`, `quota_helper`), `local_use` của standalone | Local đã bị chặn data (`crun_direct/mod.rs:1408-1409, 2027`, test :3755). Phần còn lại phục vụ local trực tiếp. Bỏ tag Hello `disk-hard`. |
| D5 | Capacity | **Bỏ** `LiveCapacity`, `watch_capacity`, `DISK_CHANGE_THRESHOLD_BYTES`, `gv_changed` notify. **Giữ** `RpcOp::Capacity` + `Runtime::capacity` nếu cli/mcp/admin/standalone còn gọi (builder grep; không ai gọi thì xoá ở Task 6) | `serve.rs:166` test + `link.rs:33` là chỗ dùng duy nhất của LiveCapacity. |
| D6 | Telemetry/events | **Bỏ** `EventQueue/Outbox`, lọc `l-` trong `report_node_events` (core.rs:961-973) -> chỉ `sink.emit`. **Giữ** event log local (`events/`), health, `TelemetryHub` (admin `telemetry_snapshot` dùng, admin.rs:576) | Outbox chỉ để gửi server. |
| D7 | Sàn gVisor cho sandbox server | **Bỏ** `stop_below_floor` (core.rs:501-526), `crun_refuses_server` (:126), `CrunDirectCfg.refuse_server` + `BELOW_FLOOR` nhánh server (crun_direct/mod.rs:1145, ~1374-1385), `refusing_server` PTY, `probe_exit/is_linked` (main.rs:1087-1098) + nhánh "server sandboxes" của doctor (main.rs:1102-1140). **Giữ** `usable_ext_level`, `ext_policy_refusal`, `min_isolation` (ext dùng) và kiểm `allow_unsafe = ["crun"]` cho local nếu đang có | Không còn sandbox server. Doctor crun-direct: lỗi probe gVisor chỉ cảnh báo (như node chưa join hiện nay). |
| D8 | `crates/common` | Sửa trực tiếp, không giữ tương thích | ctmgr có bản `ctcommon` riêng (`projects/ctmgr/Cargo.toml:14` -> `ctmgr/crates/common`), không trỏ vào ctnode; `exts/*/Cargo.toml` không phụ thuộc `ctcommon` (grep). Ext giao tiếp qua socket JSON admin/ext_host, không qua proto link. |
| D9 | `node_id` | Bỏ khỏi cấu hình; crun giữ mặc định `"local"` (crun_direct/mod.rs:147); chỉ dùng cho volume -> xoá cùng D4 nếu không còn ai đọc | `creds.node_id` (core.rs:265,291) là nguồn duy nhất khác. |
| D10 | Hello/roles/tier/topology tag | **Bỏ** `AgentCfg.{creds,dial,roles,tier}`, `Hooks::features/changed`, `NodeHooks.{gv,gv_changed,roles,tier,ext_features}` nếu không còn ai đọc. **Giữ** enum `NodeRole/NodeTier` nếu driver/paths/recipe còn dùng (grep ra 10+ file ngoài agent) — chỉ xoá `capability_tags/roles_from_features/tier_from_features` khi hết người gọi | Tránh lan sang recipe/driver ngoài phạm vi. |
| D11 | State cũ | Không nạp; doctor in đúng 1 dòng mỗi loại: `legacy: <state>/creds.json from server link is ignored (remove by hand if unused)` và `legacy: N non-local sandbox(es) on disk are ignored: <ids tối đa 5>...` kèm lệnh dọn tay. Không tự xoá, không tự stop | Quyết định người dùng; dữ liệu người dùng. Chỉ in id + đường dẫn, không in nội dung file creds. |
| D12 | Deps | Xoá `tokio-tungstenite` nếu chỉ agent dùng; `hmac` nếu chỉ `verify_proof`; `rustls/tokio-rustls/webpki-roots` GIỮ (updater.rs, image_store.rs, pkgcache/upstream.rs dùng) | grep đếm: tungstenite ở agent.rs/core.rs/main.rs/it_agent.rs; rustls cả image_store/pkgcache/updater. Builder grep lại trước khi xoá dep; `Cargo.lock` cập nhật offline (`cargo build --offline` tự gỡ). |

## Thứ tự & song song

```
T0 -> T1 -> T2 -> T3 -> T4 -> T5 -> T6a ┐
                                  └-> T6b ┤ (song song với T6a: file rời)
T7a (docs) song song được từ sau T1       ┤
                               T6a+T6b -> T7b -> T8
```
`core.rs`, `agent.rs`, `crun_direct/mod.rs`, `main.rs` bị nhiều Task chạm nên T1-T5 tuần tự. Song song: T6a ∥ T6b, T7a ∥ bất kỳ Task code nào.

## Task 0: Chuẩn bị (main)
- [x] Commit plan này trên main (`bash scripts/ops/commit-paths.sh` hoặc git trong repo dự án). Mọi nhánh dưới đây tạo SAU commit đó.
- [x] Ghi baseline: `git -C <repo> rev-parse HEAD` vào cột "trước" của Task 8.

## Task 1: Gỡ CLI/front `link`, `join`, `run`, `--dial`, feature `front-link`
- **File**: `crates/node/src/main.rs`, `crates/node/src/serve.rs`, `crates/node/src/front/mod.rs` (chỉ dòng `pub mod link;`), xoá `crates/node/src/front/link.rs`, `crates/node/Cargo.toml` (`[features]`).
- [x] main.rs: xoá `Cmd::Join` (:65-75), `Cmd::Run` (:154-158), cờ `--link-url/--token/--name` của `Serve` (:182-190), cờ `--dial`/`CTNODE_DIAL` (:26-27, :256-257, :404-422, :976), `Plan.join`, `join_locked` (:1191-1200), nhánh `Some((server, token))` của `start_daemon` (:471-501) -> chỉ lock + `placeholder_creds()` (tạm, Task 2 xoá), `policy_hosted` (:332-340) và test liên quan; dòng doc đầu file (:1). Help `serve --mode`: `cli | mcp`.
- [x] serve.rs: bỏ `Mode::Link`, nhánh `front-link` (:64-66), comment link (:33-34, :104-105); xoá test `link_together_*`, `live_capacity_updates_only_on_schedulable_change` (:158-212), sửa `one_frontend_per_mode`.
- [x] Cargo.toml: `default = ["front-mcp", "runtime-podman"]`, xoá `front-link = []`. Grep `front-link` toàn repo (scripts/, `.github/`, docs ngoài superpowers) -> đổi lệnh build gọn thành `--features front-mcp`.
- [x] Test main.rs: xoá test join/link/dial (:1258-1300 phần `linked`, :1484-1486, :1525-1531, :1573-1616 nhánh link); giữ test plan cli/mcp.
- **Done-when**: 2 build xanh; `cargo test --offline -p ctnode --bin ctnode` pass; `cargo test --offline -p ctnode serve::` pass; `grep -rn "Mode::Link\|front-link\|link_url" crates/` rỗng.
- [x] Commit `refactor(node)!: drop link/join/run CLI and front-link feature`.

## Task 2: Gỡ WS client, outbox, creds, capacity watch
- **Phụ thuộc**: T1.
- **File**: `crates/node/src/agent.rs`, `crates/node/src/core.rs`, xoá `crates/node/src/join.rs`, `crates/node/src/updater.rs`, `crates/node/src/lib.rs`, `crates/node/src/main.rs` (`placeholder_creds`), `crates/node/src/front/{mod.rs,admin.rs,cli.rs,mcp.rs}` (chỉ literal `AgentCfg` / `NodeHooks`), `crates/node/src/telemetry.rs` (test literal :154), xoá `crates/node/tests/it_agent.rs`, `crates/node/Cargo.toml` (deps D12).
- [x] agent.rs: xoá :192-641 (LiveCapacity, watch_capacity, EventQueue/Outbox, Backoff, hex_decode, verify_proof, ws_url, dial_target, wire_text, Ws, send_msg, session*, session_idle, run_loop*), :935-951 (`run`, `req_id`) và test của chúng. Giữ `dispatch`, `Hooks` (chỉ `local` + `after`), `NoHooks`, `NodeHooks`, `bring_up`, pkgcache*, `with_recipe`, `start_disk_quota`, `gate_direct` (grep: còn ai gọi thì giữ).
- [x] `AgentCfg`: xoá `creds`, `dial`, `roles`, `tier` (D10). Thêm `#[cfg(test)] pub(crate) fn AgentCfg::test(state_dir)` để thay ~15 literal test (core.rs ×10, admin.rs ×3, front/mod.rs :201, telemetry.rs :154) — giảm lặp, Task sau dùng chung.
- [x] NodeHooks: bỏ `gv`, `gv_changed`, `roles`, `tier`, `topology`, `ext_features` + `features()/changed()`; `after` Remove: diff limits với list của chính handle (giờ là toàn bộ sandbox local) — xoá comment shortcut :738-739.
- [x] core.rs: bỏ `outbox`, `gv_changed` (:138-139 và mọi chỗ truyền), `eager()` (:870-877), `hooks()` (:879-895), `report_node_events` chỉ còn `sink.emit` (D6), `creds.node_id` (:265-267, :291-293). Nếu `GvState.gv` chỉ còn để làm tag Hello: giữ probe (`gvisor()` vẫn chạy trước create) nhưng bỏ vector tag; builder ghi rõ chọn gì.
- [x] join.rs xoá; `check_scheme` + `server_name` chuyển vào `updater.rs` (private, giữ test của chúng nếu có trong join.rs).
- [x] Deps: grep rồi xoá `tokio-tungstenite`, `hmac` khỏi `crates/node/Cargo.toml` nếu hết người dùng (workspace `Cargo.toml` giữ nguyên nếu ctcommon còn dùng).
- [x] TDD (giữ hành vi): test có sẵn `local_events_never_reach_the_outbox` (core.rs:2359) đổi thành `node_events_go_to_the_usage_log` (sink nhận đủ event, kể cả `l-`); test limits sau create/remove ở cli.rs vẫn xanh.
- **Done-when**: 2 build + `--no-run` xanh; `cargo test --offline -p ctnode agent::` , `core::`, `front::`, `updater::` pass; `grep -rn "NodeCreds\|outbox\|Outbox\|LiveCapacity\|tungstenite\|verify_proof" crates/node` rỗng.
- [x] Commit `refactor(node)!: drop WS agent, creds, outbox and live capacity`.

## Task 3: Gỡ PTY (D1)
- **Phụ thuộc**: T2.
- **File**: xoá `crates/node/src/pty_table.rs`, `crates/node/src/podman/pty.rs`; `crates/node/src/podman/mod.rs` (:21 `pub use pty::PtyHandle`, `mod pty`), `crates/node/src/lib.rs`, `crates/node/src/core.rs` (`pty` field :142, `make_pty_backend` :563-590, test :2473-2540), `crates/node/src/crun_direct/mod.rs` (test :3761-3770), `crates/node/src/local.rs` (test :2266).
- [x] Không đụng `crates/common` ở Task này (PtyOp/PtyEv xoá ở T6a).
- [x] Kiểm `podman/exec_stream.rs` còn được exec thường dùng (podman/exec.rs:109) -> giữ.
- **Done-when**: 2 build + `--no-run` xanh; `cargo test --offline -p ctnode core::` pass; `grep -rn "pty_table\|PtyBackend\|PtyHandle" crates/node` rỗng.
- [x] Commit `refactor(node)!: drop server-only PTY`.

## Task 4: Gỡ volume `/data` và RPC Data* (D4)
- **Phụ thuộc**: T3.
- **File**: xoá `crates/node/src/crun_direct/volumes.rs`; `crates/node/src/crun_direct/mod.rs` (volume trong create ~:1997-2027, :2151, `data_layout` :1408-1420, `volume_of`, `volume_meter`, `data_*` impl ~:1942-2170, meta `vol_id/quota_bytes`, test :3700-3760), `crates/node/src/core.rs` (`crun_disk_pass` :928-942 phần volume, `CrunFails.volume`), `crates/node/src/agent.rs` (`dispatch` arm `DataSnapshot/DataRestore/DataPurge` :145-163), `crates/node/src/runsc_direct.rs` (~:300), `crates/node/src/spec/validate.rs` (:93-97), `crates/node/src/spec/tests.rs`, `crates/node/src/local.rs` / `podman/*` nếu có `data_*` (grep).
- [x] Giữ nguyên: `disk_meter`, `disk_limits`, `rotate_logs`, `disk_reserve_ok`, `DEFAULT_DISK_BYTES`, dòng doctor disk cap (bỏ vế `/data by volume quota`).
- [x] Không đụng `crates/common` (T6a xoá `RpcOp::Data*`, `Runtime::data_*`, `SandboxSpec.data`, `storage.rs`); ở Task này impl driver chỉ cần không override -> dùng mặc định của trait (trả `unsupported`).
- [x] TDD giữ: test `crun_monitor_stops_over_cap*` (core.rs:2114) vẫn xanh sau khi bỏ volume; xoá test volume_pass.
- **Done-when**: 2 build + `--no-run` xanh; `cargo test --offline -p ctnode crun_direct::` và `core::` pass; `grep -rn "volumes::\|volume_pass\|vol_id\|data_layout" crates/node` rỗng.
- [x] Commit `refactor(node)!: drop server /data volumes and snapshot/restore`.

## Task 5: Gỡ `Owner`, scope, sàn gVisor của server (D2, D3, D7)
- **Phụ thuộc**: T4.
- **File**: `crates/node/src/front/{mod.rs,cli.rs,mcp.rs,admin.rs}`, `crates/node/src/core.rs`, `crates/node/src/driver.rs`, `crates/node/src/local.rs` (:825-835, :1498-1510), `crates/node/src/crun_direct/mod.rs` (:1100-1155 `owner`/`key_owner`/`legacy_local_without_owner`, :1362, :1374-1385, :2981, `scoped_to`, `refuse_server`, `BELOW_FLOOR` nhánh server), `crates/node/src/runsc_direct.rs` (scope), `crates/node/src/standalone.rs` (:839), `crates/node/src/events/health.rs`, `crates/node/tests/it_local.rs`, `crates/node/tests/it_guard.rs` (phần server/link).
- [x] Thêm hằng duy nhất `pub(crate) const LOCAL_PREFIX: &str = "l-"` + `fn is_local_key(&str) -> bool` (ở `spec/mod.rs` hoặc `standalone.rs`, nơi `local_key` sống); mọi `list/find/inspect` của LocalPodman/crun/runsc lọc theo nó (thay lọc owner). Không ghi nhãn `ct.owner`/meta `owner` nữa; đọc thì bỏ qua.
- [x] core.rs: `build_driver_registry` bỏ tham số `owner`; bỏ `active_runtime_for`, `runtime(owner)`, `boot_runtime` (handle giờ đã thấy mọi sandbox local), `stop_below_floor`, `crun_refuses_server`; `serve.rs:102` bỏ gọi `stop_below_floor`. Test dùng `Owner::Server` (core.rs ~40 chỗ: ext runtime, kvm, registry) chuyển sang handle local với key `l-*` — KHÔNG xoá test ext/kvm/gpu.
- [x] crun-direct: bỏ `refuse_server`; luật crun cho local giữ y hệt hiện nay (nếu local đang cần `allow_unsafe=["crun"]` thì vẫn cần; nếu không thì vẫn không) — viết test khoá hành vi TRƯỚC khi sửa (đỏ-xanh không cần, đây là test bảo toàn).
- [x] Frontend trait: xoá `owner()`; enum `Owner` xoá.
- [x] TDD bảo toàn (viết trước khi sửa, chạy xanh trên code cũ): (1) sandbox `l-x` tạo bằng cli thấy trong `list`; (2) bundle crun `u1-old` trên đĩa không hiện trong `list` và `remove("u1-old")` trả NotFound (không đụng đĩa); (3) GPU/GUI/swap vẫn bị từ chối cho key không `l-` và chấp nhận cho `l-` như cũ.
- **Done-when**: 2 build + `--no-run` xanh; `cargo test --offline -p ctnode core:: crun_direct:: front:: local::` pass (filter từng cái); `grep -rn "Owner::\|scoped_to\|active_runtime_for\|refuse_server\|stop_below_floor" crates/node` rỗng.
- [x] Commit `refactor(node)!: single local owner, drop server isolation floor`.

## Task 6a: `crates/common` — xoá proto link (song song với 6b)
- **Phụ thuộc**: T5.
- **File**: `crates/common/src/proto.rs` (:25-156 `node_proof_msg`, `normalize_server_url`, `NodeMsg`, `ServerMsg`, `PTY_*`, `PtyOp`, `PtyEv`; :395-437 `JoinReq/JoinResp`; `RpcOp::Data*`, `RpcOk::SnapDone`, `RpcOp::Capacity` nếu D5 cho phép; test tương ứng :440-940), `crates/common/src/runtime.rs` (`data_*` trait methods), `crates/common/src/limits.rs` (`SandboxSpec.data`), xoá `crates/common/src/storage.rs` (nếu `vol_id_ok`/`FEATURE_DATA`/`node_req_msg` hết người dùng), `crates/common/src/roles.rs` (chỉ `capability_tags/roles_from_features/tier_from_features` nếu hết người gọi), `crates/common/src/lib.rs`, `crates/common/Cargo.toml` (hmac/sha2 nếu hết dùng), và chỗ gọi còn sót trong `crates/node` (chỉ sửa compile, không đổi hành vi).
- [x] Giữ: `RpcOp/RpcOk` phần cli dùng, `NodeEvent`, `encode/decode`, `MAX_FRAME/MAX_BLOB/XFER_CHUNK/xfer_id_ok`, `PROTO_VERSION` nếu socket cli dùng (grep).
- [x] `SandboxSpec` bỏ `data`: kiểm `deny_unknown_fields` — spec cũ của người dùng có `data` sẽ bị từ chối rõ ràng (chấp nhận được, pre-launch); ghi vào báo cáo.
- **Done-when**: `cargo test --offline -p ctcommon` pass; 2 build ctnode + `--no-run` xanh; `grep -rn "NodeMsg\|ServerMsg\|JoinReq\|PtyOp\|node_proof_msg\|DataSnapshot" crates/` rỗng.
- [x] Commit `refactor(common)!: drop link protocol, PTY and data volume types`.

## Task 6b: Doctor cảnh báo state cũ + dọn doctor/help (song song với 6a)
- **Phụ thuộc**: T5.
- **File**: `crates/node/src/main.rs` (doctor, help), hàm thuần mới trong `crates/node/src/standalone.rs` hoặc module doctor hiện có (builder chọn nơi `doctor_pids_warning` đang sống; KHÔNG chạm `crates/common`, `core.rs`, `crun_direct/`).
- [x] Hàm thuần `legacy_state_lines(state: &Path) -> Vec<String>`: `creds.json` tồn tại -> 1 dòng D11; quét `state/crun/bundles` + (Podman: không gọi podman trong hàm thuần — chỉ crun/runsc trên đĩa) tên không `l-` -> 1 dòng, tối đa 5 id rồi `+N`. Không đọc nội dung creds; không xoá gì.
- [x] doctor in các dòng đó (mức warning, không đổi mã thoát). Doctor crun-direct: lỗi probe gVisor chỉ cảnh báo (thay `probe_exit/is_linked`, D7).
- [x] TDD đỏ-xanh: tempdir có `creds.json` (nội dung bí mật giả `SECRET123`) + bundles `l-a`, `u1-b`, `u1-c` -> 2 dòng; dòng không chứa `SECRET123`; tempdir sạch -> rỗng; file vẫn còn sau gọi.
- **Done-when**: `cargo test --offline -p ctnode --bin ctnode legacy_` pass (hoặc filter theo module chọn); 2 build xanh.
- [x] Commit `feat(node): doctor flags ignored legacy server state`.

## Task 7a: Docs/README/deploy (song song từ sau T1; không đụng `crates/`)
- **File**: `README.md`, `deploy/v2/node-entrypoint.sh` (entrypoint node hosted: xoá file nếu chỉ phục vụ `join/run`, grep tham chiếu trong `deploy/`, `scripts/`), `docs/` ngoài `docs/superpowers/` (grep `join|--mode link|creds.json|front-link|ctnode run`), `scripts/*` nhắc `front-link`.
- [x] Không sửa spec/plan cũ trong `docs/superpowers/` (lịch sử). Thêm 1 đoạn README: "ctnode chạy độc lập cho chủ máy; điều khiển từ server = ext riêng (chưa có)".
- **Done-when**: `grep -rn "ctnode join\|--mode link\|front-link\|creds.json" README.md docs deploy scripts --exclude-dir=superpowers` rỗng (trừ dòng cảnh báo legacy nếu có).
- [x] Commit `docs: ctnode is standalone; drop join/link docs`.

## Task 7b: Quét sót + dead code
- **Phụ thuộc**: T6a, T6b merge.
- **File**: chỉ những file grep ra.
- [x] `grep -rniE "Owner::Server|\bjoin(ed)?\b.*server|\bws\b|websocket|outbox|creds|hello|link" crates/ --include=*.rs` -> mỗi kết quả: xoá nếu chỉ phục vụ server, giữ nếu nghĩa khác (`Path::join`, `link` symlink, `hello` test) — liệt kê quyết định trong báo cáo.
- [x] `cargo build` cả 2 cấu hình với `RUSTFLAGS=-Dwarnings`? Không (có thể vỡ vì cảnh báo cũ); thay bằng: đếm warning trước/sau, không được tăng; `#[allow(dead_code)]` mới thêm = 0.
- **Done-when**: 2 build + `--no-run` xanh; danh sách grep đã xử lý.
- [x] Commit `chore(node): sweep leftovers of the server link`.

## Task 8: Kiểm cuối + đo (một builder, một lần)
- **Phụ thuộc**: tất cả.
- [x] Full suite MỘT lần, nền, log file: `timeout 2700 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo test --offline --workspace > <scratch>/full.log 2>&1`; trích mọi dòng `test result:`; 0 failed. (IT cần podman socket bỏ qua như hiện nay — ghi rõ số ignored.)
- [x] Đo theo đúng quy trình `docs/superpowers/specs/2026-12-23-thin-core-bench.md` (systemd-run --user --scope MemoryMax=2G CPUQuota=200%, HOME/XDG tạm, 3 lần trung vị): size binary release default và gọn (`--features front-mcp`) ở `ad50e0f` (worktree riêng, cùng slot target, build trước) và HEAD mới; VmRSS daemon rỗng; số thread; cổng mở (phải 0 TCP/UDP). Ghi bảng "Sau (standalone cut)" vào cuối file bench đó.
- [x] `git diff --stat ad50e0f..HEAD -- crates/ | tail -1` -> số dòng xoá thực tế.
- [x] Grep cuối: `grep -rn "Owner::Server\|NodeCreds\|outbox\|creds\.json\|tungstenite\|PtyOp" crates/` chỉ còn dòng cảnh báo legacy của T6b.
- **Done-when**: full suite 0 failed; bảng bench có hàng mới; diff stat trong báo cáo.
- [x] Commit `docs(bench): standalone core cut numbers`.

## Rủi ro bắt buộc

- **Kiểm quyền phía server/daemon**: bỏ Owner không được mở rộng quyền: socket cli/mcp/admin giữ nguyên kiểm hiện có (quyền file socket, `mcp_token`, quyền `admin` của ext ở admin.rs:1279). Không Task nào được nới các kiểm này; reviewer đối chiếu diff `front/admin.rs`, `mcp_token.rs`.
- **Thao tác lên chính mình / dữ liệu sẵn có**: sandbox `l-*` trên đĩa phải còn list/start/stop được sau T5 (test bảo toàn T5 #1). Sandbox không `l-` bị bỏ qua chứ không xoá/stop (T5 #2). `remove`/`purge` chỉ nhận key `l-*` -> không thể vô tình xoá bundle server cũ.
- **Hạ isolation**: gỡ sàn server không được làm local chạy crun dễ hơn trước (T5 test khoá hành vi `allow_unsafe`). GPU/GUI vẫn đòi `l-` + crun opt-in.
- **Bí mật không vào log/audit**: T6b không đọc nội dung `creds.json`; test kiểm chuỗi bí mật không xuất hiện. Xoá `verify_proof`/`node_token` không được để lại log in token.
- **Egress/nft**: `bring_up` dựng lại từ nhãn container; bỏ nhãn `ct.owner` không được làm mất nhãn egress. Test egress (`it_proxy`, `wire::`) phải xanh ở T5.
- **Container server cũ đang chạy** (Podman restart policy) sẽ không còn ai quản; chỉ doctor báo (D11). Xem câu hỏi Q1.

## Giả định chưa kiểm chứng
- A1: cli/mcp/admin không gọi `RpcOp::Capacity`/`Runtime::capacity` ngoài standalone (chưa grep hết) -> T6a quyết.
- A2: `GvState.gv` tag chỉ để Hello; probe vẫn cần trước create (ext level dùng `usable_ext_level`) -> T2 xác nhận.
- A3: `NodeRole/NodeTier` còn dùng ngoài Hello (grep 10+ file) -> giữ enum.
- A4: sbspec `VolumeRef` không sinh `SandboxSpec.data` cho local (local đã bị chặn) -> T6a kiểm khi bỏ trường.
- A5: Ước tính dòng xoá ~4-6k (gồm test): agent.rs ~450 prod + test, link 56, join ~300?, pty_table ~690 + podman/pty ~150, volumes.rs ~?, it_agent.rs, proto ~400. Số thật đo ở T8.

## Câu hỏi để người dùng quyết (mặc định đã chọn, không chặn Task)
- Q1: Container/bundle server cũ đang chạy: mặc định chỉ cảnh báo + lệnh dọn tay; có muốn daemon tự STOP (không xoá) một lần lúc khởi động không?
- Q2: `SandboxSpec` có `data` từ file spec cũ: mặc định từ chối rõ ràng (pre-launch). Đồng ý?

## Kết quả Task 8 (2026-12-24, HEAD `318a674`)

Full suite: 1138 passed, 1 failed, 5 ignored. Ca đỏ `sbspec::tests::json_schema_matches_committed_file` do binary `ctcommon` cũ trong slot `tc-p1-a` còn nhúng đường dẫn worktree đã xoá `.worktrees/cut-t7b`; build lại từ checkout main rồi chạy `cargo test -p ctcommon`: 101 passed, 0 failed (không sửa code). Full suite không chạy lại.

| Hàng | Trước | Sau | Chênh |
| --- | ---: | ---: | ---: |
| Binary default (byte), so `ad50e0f` | 19094240 | 17986312 | -5,80% |
| Binary default (byte), so baseline `03c7ffa` | 18722008 | 17986312 | -3,93% |
| Binary gọn `front-mcp` (byte), so gọn-sau `e9a4cf8` (có `front-link`) | 17283992 | 16585704 | -4,04% |
| VmRSS daemon rỗng default, so `ad50e0f` | 12,2-12,7 MB | 11756 kB | khoảng -4% đến -7% |
| VmRSS daemon rỗng default (kB), so baseline `03c7ffa` | 12312 | 11756 | -4,52% |
| VmRSS daemon rỗng gọn (kB), so gọn-sau | 11648 | 11204 | -3,81% |
| Max RSS doctor default (kB), so baseline | 10212 | 10408 | không so ngang (doctor nay thoát mã 0, đi hết đường) |
| Max RSS doctor gọn (kB), so gọn-sau | 8896 | 8944 | +0,54% |
| `git diff --shortstat ad50e0f..HEAD -- crates/` | | 52 file, +994 / -8055 | |
| Dòng `crates/node/src` code / test (tách tại `mod tests`) | 42518 / 27366 | 39270 / 25020 | -3248 / -2346 |

- 3 lượt VmRSS kB: default 11368, 11756, 11864; gọn 11340, 11204, 11012. Doctor: default 9964, 10408, 10452; gọn 8968, 8944, 8880. 3 thread, 0 cổng TCP/UDP, `sb ls` rỗng ở cả 6 lượt. Load average 3,4-7,2.
- sha256 default `0ae6b3da7ef747a55b98929a1061504b41feabd7c045fca3a02b81f062dad34d`, gọn `9d0ce657d4ad8d13c3183388e9080d6a6486abeaac36dffc1ce864f39bb60b9d`.
- Cách tách code/test ở đây không tái lập được mốc cũ 38832 / 31052; tổng ở `ad50e0f` khớp (69884), tổng sau là 64290.
- Số đo ghi ở plan này, chưa ghi vào file bench (ngoài tập file được giao). `ad50e0f` không build lại, dùng số đã đo ngày 24.
- Grep cuối: chỉ còn `standalone.rs` (dòng cảnh báo legacy `creds.json` và test của nó).
