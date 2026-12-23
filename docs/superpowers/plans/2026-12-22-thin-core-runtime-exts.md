# Plan: Core gọn, gỡ Podman khỏi lõi ctnode (task ctnode-0023)

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Mỗi Task một `builder` trong worktree riêng; bước dùng checkbox `- [ ]`.

- **Spec**: `docs/superpowers/specs/2026-12-22-thin-core-runtime-exts-design.md` (mục tiêu), `specs/2026-12-22-ctnode-v2-architecture.md`, `specs/2026-12-22-crun-direct-runtime-design.md`.
- **Goal**: lõi `ctnode` chạy crun-direct (mặc định) mà không dựng/không cần Podman; Podman thành phần tuỳ chọn sau cargo feature `runtime-podman`; server link và PTY không phụ thuộc driver; registry dựng default theo `DriverKind`.
- **Architecture**: tách các "guard" dùng chung (staging, quota, local_use, gvisor gate, direct_egress, work meter) khỏi `LocalPodman` thành `NodeGuards`; `DriverRegistry` không còn slot default bắt buộc; mọi chỗ podman (`podman.rs`, `local.rs`, `PodmanDriver`, `PodmanBackend`, `PodmanCanary`, egress `rebuild`, gvisor drop-in) nằm sau `#[cfg(feature = "runtime-podman")]`.
- **Tech**: Rust 2021, tokio; cargo chạy trong `devbox` (`devbox env K=V cargo ...`, target slot `tc-p1-a|b|c`, `df` trước build); test runtime thật: build `--no-run` trong devbox, chạy binary test trên host.

## Lịch sử (plan 2026-12-22, 4 Task cũ)

| Task cũ | Trạng thái 2026-12-23 | Bằng chứng |
| --- | --- | --- |
| 1. `exts/ext-runtime-gvisor` + auto-detect runsc | Xong một phần; phần còn lại bị thay bởi worktree `r2-gvisor-ext` (gVisor signed built-in ext, `ext install gvisor`) | manifest + script bash `exts/ext-runtime-gvisor/ctnode-runtime-gvisor:8,12`; dò runsc theo HomeLayout `crates/node/src/crun_direct/mod.rs:188-223`, `layout.rs:187-188`, `core.rs:1881` |
| 2. `exts/ext-runtime-podman` | Chỉ có vỏ: manifest 11 dòng + script bash `status/doctor`; lõi không đọc nó, Podman vẫn built-in | `exts/ext-runtime-podman/ext-runtime-podman.toml:1-11`, `exts/ext-runtime-podman/ctnode-runtime-podman:30-37` |
| 3. Dọn core + doctor bảng runtime | Chưa làm. Doctor gVisor vẫn dùng `PodmanCanary` | `crates/node/src/main.rs:802`, `:839` |
| 4. Test thực tế 3 runtime | Chưa có kết quả/đo đạc | không có file kết quả trong `docs/superpowers/` |

## Hiện trạng đã xác minh (main 03c7ffa)

- `DriverKind::default() == CrunDirect`: `crates/node/src/driver.rs:23-30`.
- Registry luôn dựng `PodmanDriver` làm default: `core.rs:119-121`; `DriverRegistry::new(default)` bắt buộc default: `driver.rs:253-260`; `for_kind(Podman)`/`for_name("podman"|"gvisor"|"ct-runsc")` trả default: `driver.rs:332-334`, `:356-363`, `runtime_kind_of` `:323`.
- Ext runtime (cả OCI lẫn VM) đều chạy qua `PodmanDriver` (`--runtime <path>`): `core.rs:218-234`. Level probe ext OCI dùng `PodmanCanary`: `runtime_ext.rs:419-450`.
- PTY: chỉ CrunDirect dùng `CrunPtyBackend`; RunscDirect/External rơi về `PodmanBackend` (sai, không fail closed): `core.rs:388-401`.
- `NodeCore.lp: Arc<LocalPodman>` có mặt ở MỌI driver vì nó giữ guard dùng chung: struct `local.rs:62-83`; dùng ở `core.rs:84-99` (standalone/local_use, `runtime(owner)`), `:651` (hooks), `:985` (xfer staging), `RealBoot.lp/lp_mon` `core.rs:678-679`, `:712-724`.
- Server link: `NodeHooks.lp` (`agent.rs:671-684`) dùng cho `staging()`/`quota_state()` (`:692`, `:697`) và fallback `self.lp.list()` (`:734`); `bring_up(egress, &LocalPodman)` `agent.rs:757-762` (chỉ gọi ở nhánh Podman `core.rs:817`); `with_recipe` là dead code chỉ còn cho test `agent.rs:643-647`.
- Cargo features chỉ có `front-mcp`, `front-link`, `embed-gvisor`, `test-crun`: `crates/node/Cargo.toml:47-52`.
- Đính chính brief: `local.rs` (~4170 dòng) ở `crates/node/src/local.rs`, không phải `crates/common`; `crun_direct/` ở `crates/node/src/crun_direct/`. `crates/common` không có code podman.
- Có sẵn `SocketDriver` (JSON-RPC NDJSON qua UDS, `DriverKind::External`): `crates/node/src/socket_driver.rs:1-25`, `:576-578`; `exts/ext-runtime-vm` là crate riêng không phụ thuộc lib ctnode (`exts/ext-runtime-vm/Cargo.toml:21-27`).

## Quyết định kiến trúc

**Chọn: cargo feature `runtime-podman` ngay đợt này, nằm trong `default` (bật) để không vỡ người đang dùng `--driver podman`; bản build gọn = `--no-default-features --features front-mcp,front-link`. Ext binary Podman qua `SocketDriver` là giai đoạn 2 (ngoài plan này).**

Lý do:
1. Podman không chỉ là driver: `LocalPodman` đang giữ guard bảo mật dùng chung (egress gate, quota, staging, local_use, gvisor gate). Đưa sang tiến trình ext ngay sẽ kéo cả `check_create`/egress nft ra ngoài lõi, ngược nguyên tắc "lõi giữ kiểm soát an toàn". Phải tách guard trước (Task 3-4) rồi mới tách tiến trình được.
2. Feature gate cho đo được lợi ích thật (size/RSS bản không podman) mà không viết lại ~6k dòng.
3. Tương thích: build mặc định vẫn có podman; build gọn gặp `--driver podman` thì từ chối rõ ràng ("build không có runtime-podman"), không fallback.
4. Giai đoạn 2 (khi người dùng duyệt): đổi `default` bỏ `runtime-podman`; build `ctnode-runtime-podman` từ chính crate với feature bật, phục vụ giao thức `SocketDriver`; `exts/ext-runtime-podman` trỏ tới binary đó thay script bash.

Nguyên tắc chung cho mọi Task: không fallback âm thầm sang Podman; driver không có thì `RtError::Rejected` nêu tên driver.

## Xung đột với việc song song

- Worktree `r2-gvisor-ext` (chưa merge) sửa: `crates/node/src/{runtime_ext.rs, updater.rs, local.rs, recipe.rs, main.rs, ext_install.rs, gvisor/{builtin,mod,probe,embed}.rs}` (+ có thể `core.rs`: bản của nó lệch dòng, vd `PodmanDriver::new` ở `core.rs:91` so với main `:119`).
- Builder khác đang sửa `crates/node/src/crun_direct/*` và `exts/ext-advisor`.
- Hệ quả thứ tự: Task 1, 2, 3, 9 làm ngay (không chạm file của r2/crun_direct). Task 4-8 **chờ r2-gvisor-ext merge vào main** (chạm `local.rs`, `main.rs`, `runtime_ext.rs`, `gvisor/*`). Không Task nào được sửa `crun_direct/*`; giữ `DriverRegistry::new(default)` để test ở `crun_direct/mod.rs:2697-2701` vẫn biên dịch.

## Thứ tự & song song

```
T0 -> {T1, T2, T3, T9a} song song (khác file; T2 và T3 cùng core.rs nhưng khác hàm, merge T2 trước)
r2-gvisor-ext merge -> T4 -> T5 -> T6 -> {T7, T8} song song -> T9b -> T10
```

| Task | File set | Phụ thuộc | Song song |
| --- | --- | --- | --- |
| T0 commit đợt trước | plan này, `exts/ext-runtime-{podman,gvisor}/*` nếu còn untracked | - | - |
| T1 đo baseline | `docs/superpowers/specs/2026-12-23-thin-core-bench.md` (mới) | T0 | có |
| T2 registry theo DriverKind | `driver.rs`, `core.rs` (chỉ `build_driver_registry`) | T0 | có |
| T3 PTY fail closed | `pty_table.rs`, `core.rs` (chỉ `make_pty_backend`) | T0 | có (merge sau T2) |
| T4 tách `NodeGuards` | `guards.rs` (mới), `local.rs`, `lib.rs` | r2 merge | không |
| T5 link/core dùng guards | `agent.rs`, `core.rs`, `front/cli.rs` | T4 | không |
| T6 feature `runtime-podman` | `Cargo.toml`, `lib.rs`, `driver.rs`, `pty_table.rs`, `local.rs`, `core.rs`, `agent.rs`, `wire.rs`, `main.rs` | T5 | không |
| T7 ext OCI không qua podman | `core.rs` (vòng ext), `runtime_ext.rs` | T6 | có (với T8) |
| T8 doctor bảng runtime | `main.rs` | T6 | có (với T7) |
| T9a viết IT 3 runtime | `crates/node/tests/it_runtimes.rs` (mới) | T0 | có |
| T9b đo sau | file bench T1 | T6 | - |
| T10 chạy IT 3 runtime + review bảo mật | không sửa code | T7, T8, T9a | - |

---

### Task 0: Commit đợt trước (main làm)
- [x] `git -C <repo> status --short docs/superpowers exts/ext-runtime-podman exts/ext-runtime-gvisor`; file nào untracked thì commit (plan này + manifest/script ext) để worktree builder thấy.
- Done-when: `git -C <repo> ls-files docs/superpowers/plans/2026-12-22-thin-core-runtime-exts.md` in ra đường dẫn.

### Task 1: Đo baseline size + RSS (main 03c7ffa)
**Files:** tạo `docs/superpowers/specs/2026-12-23-thin-core-bench.md`.
- [x] `df -h` ổ chứa target slot; cần > 10 GB trống, thiếu thì dừng báo.
- [x] `timeout 1800 devbox env CARGO_TARGET_DIR=<slot> cargo build --release -p ctnode` (log ra file); ghi `stat -c %s target/release/ctnode`.
- [x] RSS lúc rảnh: chạy daemon cục bộ không link (xác nhận tên lệnh trong `Cmd` ở `crates/node/src/main.rs`, vd `serve`) với `--driver crun`, state dir tạm trong scratchpad, `sleep 10`, đọc `VmRSS`/`VmHWM` từ `/proc/<pid>/status`, rồi kill. Lặp 3 lần lấy trung vị. Thêm `/usr/bin/time -v ctnode doctor --driver crun` (Max RSS).
- [x] Ghi bảng: commit, lệnh, size, RSS daemon, RSS doctor, thời gian build.
- [x] Commit `docs: thin-core baseline bench`.
- Done-when: file bench có hàng `baseline 03c7ffa` với đủ 3 số; không còn tiến trình ctnode của Task chạy (`pgrep -f <state-tạm>` rỗng).

### Task 2: `DriverRegistry` dựng default theo `DriverKind`
**Files:** `crates/node/src/driver.rs`, `crates/node/src/core.rs` (chỉ `build_driver_registry`, dòng 111-237).
- [x] Test đỏ trong `driver.rs` `mod tests`: (a) `DriverRegistry::empty().with_crun_direct(stub)`: `for_kind(CrunDirect)` Ok; `for_kind(Podman)` Err chứa `"unsupported driver: podman"`; `for_name("podman")`, `for_name("gvisor")` Err; `runtime_kind_of("podman") == None`. (b) `DriverRegistry::new(stub)` giữ hành vi cũ (`for_kind(Podman)` Ok).
- [x] `default: Option<Arc<dyn SandboxDriver>>`; thêm `empty()`; giữ `new(default)` = `empty()` + gán podman (để `crun_direct/mod.rs:2697-2701` không đổi); `default_driver()` trả `Option` hoặc đổi tên `podman_driver()` (grep mọi call site, sửa trong file set).
- [x] Test đỏ trong `core.rs` tests: cfg `driver=CrunDirect` + crun giả (`CTNODE_CRUN_BIN` trỏ file thực thi tạm) → `driver_registry(Owner::Server)?.for_kind(Podman)` là Err (chứng minh không dựng PodmanDriver).
- [x] `build_driver_registry`: chỉ dựng `PodmanDriver` khi `cfg.driver == Podman`; ext runtime giữ nguyên `PodmanDriver` (Task 7 xử lý).
- [x] Commit.
- Done-when: `timeout 900 devbox env CARGO_TARGET_DIR=<slot> cargo test -p ctnode --lib driver::` và `... --lib core::` pass; trích dòng `test result: ok`.

### Task 3: PTY backend theo driver, fail closed
**Files:** `crates/node/src/pty_table.rs`, `crates/node/src/core.rs` (chỉ `make_pty_backend`, dòng 388-401).
- [x] Test đỏ `pty_table.rs`: `UnsupportedPty::new("runsc-direct")` mở phiên trả `Rejected("terminal_unsupported")` (mã trong allowlist của server); tên driver chỉ ghi vào log node.
- [x] Test đỏ `core.rs`: `make_pty_backend` với `driver=RunscDirect` và `External` không trả `PodmanBackend` (kiểm bằng lỗi khi open).
- [x] Thêm `UnsupportedPty` impl `PtyBackend`; `make_pty_backend` = `match cfg.driver { CrunDirect => Crun, Podman => Podman, RunscDirect | External => UnsupportedPty }`. shortcut: PTY runsc-direct (dùng `runsc exec -t`) để việc sau.
- [x] Commit.
- Done-when: `cargo test -p ctnode --lib pty_table::` và `--lib core::` pass (devbox, timeout 900).

### Task 4: Tách `NodeGuards` khỏi `LocalPodman` (không đổi hành vi) — sau khi r2-gvisor-ext merge
**Files:** tạo `crates/node/src/guards.rs`; sửa `crates/node/src/local.rs`, `crates/node/src/lib.rs`.
- [x] (bỏ rebase r2 theo quyết định người dùng: làm trên main hiện tại) Đọc lại `local.rs` struct (hiện `:62-83`) và các hàm `with_staging`, `staging`, `quota_state`, `set_local_use`, `set_gvisor`, `set_direct_egress`, `effective_recipe`, `with_work_meter`.
- [x] Test đỏ `guards.rs`: `NodeGuards` clone chia sẻ trạng thái (set_gvisor trên một bản thấy ở bản kia; `set_local_use` chỉ đặt một lần; `staging()` None khi không cấu hình).
- [x] `pub struct NodeGuards { gv, direct_egress, quota, staging, local_use, work }` (Arc bên trong). `LocalPodman` giữ `guards: NodeGuards` và các hàm cũ ủy quyền sang; `scoped*` clone guards.
- [x] Commit.
- Done-when: `cargo test -p ctnode --lib guards::` và `--lib local::` pass; `cargo test -p ctnode --lib` toàn bộ pass (một lần, log ra file).

### Task 5: Server link + NodeCore dùng `NodeGuards`, không cần `LocalPodman`
**Files:** `crates/node/src/agent.rs`, `crates/node/src/core.rs`, `crates/node/src/front/cli.rs`.
- [x] Test đỏ `agent.rs`: `NodeHooks` dựng với `guards` + `rt: Arc<dyn Runtime>` stub (không LocalPodman); `features()` có `xfer1` khi guards có staging, `disk-hard` khi quota ready; `after(Remove)` gọi `rt.list()` của stub.
- [x] `NodeHooks.lp` → `guards: NodeGuards`; `rt` thành bắt buộc (bỏ fallback `self.lp.list()` ở `agent.rs:734`). `with_recipe` (`:643-647`) chuyển vào `#[cfg(test)]`.
- [x] `NodeCore`: thêm `guards`; `standalone()` gọi `guards.set_local_use`; xfer sweeper (`core.rs:985`) lấy staging từ guards; `hooks()` truyền guards. `front/cli.rs:324` theo đó.
- [x] Commit.
- Done-when: `cargo test -p ctnode --lib agent::`, `core::`, `front::` pass.

### Task 6: Cargo feature `runtime-podman`
**Files:** `crates/node/Cargo.toml`, `lib.rs`, `driver.rs`, `pty_table.rs`, `local.rs`, `core.rs`, `agent.rs`, `wire.rs`, `main.rs` (chỉ cfg-gate, không đổi logic).
- [x] `Cargo.toml`: `runtime-podman = []`, `default = ["front-mcp", "front-link", "runtime-podman"]`.
- [x] Test đỏ `driver.rs` (chạy với build không feature): `"podman".parse::<DriverKind>()` vẫn Ok nhưng `build_driver_registry` với `driver=Podman` trả `Rejected("driver podman not built (enable feature runtime-podman)")`.
- [x] Gate: `pub mod podman; pub mod local;` trong `lib.rs`; `PodmanDriver`; `PodmanBackend`; `RealBoot.lp/lp_mon` + nhánh Podman trong `net()/gvisor()/monitor()` (`core.rs:796-935`); `bring_up` (`agent.rs:757`); `Egress::rebuild` (`wire.rs:414`); main.rs: lệnh `gvisor install` drop-in podman (`:277`, `:537-552`), doctor `PodmanCanary` (`:802`, `:839`). Test nào dùng `LocalPodman` (`front/admin.rs:895+`, `telemetry.rs:102+`, `tests/it_{local,gate,guard}.rs`) thêm `#[cfg(feature = "runtime-podman")]`.
- [x] Commit.
- Done-when (cả 3, devbox, timeout 1200 mỗi lệnh):
  - `cargo check -p ctnode --no-default-features --features front-mcp,front-link` exit 0;
  - `cargo test -p ctnode --lib --no-default-features --features front-mcp,front-link` pass;
  - `cargo test -p ctnode --lib` (default) pass, số test không giảm so với trước Task (ghi hai con số).

### Task 7: Ext runtime OCI chạy không qua Podman
**Files:** `crates/node/src/core.rs` (vòng ext trong `build_driver_registry`), `crates/node/src/runtime_ext.rs` (level probe).
- [x] Test đỏ `core.rs`: registry với `driver=CrunDirect`, 1 ext runtime `verified=Gvisor`, kind Oci → `for_name(<ext>)` trả driver `kind()==RunscDirect` (dùng `RunscDirectDriver` với `runsc_bin = rt.path`), không phải Podman; ext kind Vm không có podman → Err rõ "vm runtime needs driver socket" (hoặc `SocketDriver` nếu manifest có socket; xác nhận với `kvm.rs`/`socket_driver.rs` trước khi chọn).
- [x] Test đỏ `runtime_ext.rs`: khi không có podman, probe OCI dùng canary qua driver trực tiếp (không gọi `PodmanCanary`); ext không probe được → rejected (fail closed), không nâng mức.
- [x] Ext OCI dưới mức gVisor (vd crun-krun) khi không podman: từ chối kèm mã `needs_podman` (shortcut: chưa chạy OCI tuỳ ý qua crun-direct).
- [x] Commit.
- Done-when: `cargo test -p ctnode --lib runtime_ext::` và `core::` pass ở cả build default và `--no-default-features --features front-mcp,front-link`.

### Task 8: `ctnode doctor` bảng runtime
**Files:** `crates/node/src/main.rs`.
- [x] Test đỏ (test CLI trong `main.rs`, cạnh `runtime_and_driver_flags_parse` `:982`): hàm thuần `runtime_table(built_podman: bool, crun: Option<PathBuf>, runsc: Option<PathBuf>, exts: &[...]) -> String` cho các dòng `crun: ok (<path>) [core]`, `podman: not built` hoặc `podman: ok/missing socket`, `gvisor: ...`, mỗi ext một dòng.
- [x] Nối vào `doctor`; driver Podman mà build không có feature: in `podman: not built` và exit != 0.
- [x] Commit.
- Done-when: `cargo test -p ctnode --bin ctnode` pass ở cả 2 cấu hình feature.

### Task 9a: Integration test 3 runtime (viết sớm, chạy ở T10)
**Files:** tạo `crates/node/tests/it_runtimes.rs`.
- [x] 3 test: `crun_direct_smoke`, `podman_smoke` (`#[cfg(feature = "runtime-podman")]`), `gvisor_ext_smoke`: create → exec `echo ok` → stop → remove; kiểm egress bị chặn (curl ra ngoài fail) và không đọc được file host ngoài mount.
- [x] Gate bằng env `CTNODE_IT_RUNTIMES=crun,podman,gvisor`: test trong danh sách mà thiếu binary (crun/podman socket/runsc) thì **panic**, không skip im lặng (lỗi đã biết ở `scripts/cargo.sh:3-5`). Không có env thì `eprintln!` "skipped: set CTNODE_IT_RUNTIMES" và return.
- [x] Commit.
- Done-when: `cargo test -p ctnode --test it_runtimes --no-run` exit 0 (devbox).

### Task 9b: Đo sau
**Files:** `docs/superpowers/specs/2026-12-23-thin-core-bench.md`.
- [x] Lặp quy trình Task 1 cho 2 build: default (có podman) và gọn (`--no-default-features --features front-mcp,front-link`); thêm hàng, cột chênh lệch % so với baseline.
- Done-when: file có 3 hàng (baseline, default-sau, gọn-sau); tiến trình đo đã dừng.

### Task 10: Chạy IT 3 runtime trên host + review bảo mật
**Files:** không sửa code (chỉ thêm kết quả vào file bench).
- [x] Devbox: `cargo test -p ctnode --test it_runtimes --no-run --message-format=json` lấy đường dẫn binary test (build default có podman).
- [~] Host (ngoài devbox), có trần CPU/RAM: `CTNODE_IT_RUNTIMES=crun,podman,gvisor timeout 900 systemd-run --user --scope -p MemoryMax=4G -p CPUQuota=200% <bin-test> --test-threads=1` ; log ra file. gVisor: runsc lấy từ ext đã cài (`ctnode ext install gvisor` của r2) hoặc `~/.local/share/ctnode/store/runtimes/gvisor`.
- [~] Binary test bản gọn: chạy `CTNODE_IT_RUNTIMES=crun,gvisor` (podman_smoke không biên dịch).
- [x] `reviewer` duyệt diff T2-T8 theo mục rủi ro bên dưới.
- Done-when: log có `test result: ok. 3 passed` (default) và `2 passed` (gọn); ghi bảng 3 runtime x (smoke, egress chặn, thời gian create) vào file bench.
- Kết quả 2026-12-23 (main e9a4cf8, host Ubuntu rootless, không tải gì): crun PASS (default 6/6, gọn 5/6 do race exec EACCES -> sửa ở da95ad7, IT 10/10); podman PASS; gVisor FAIL cả 2 build: runsc_direct không cgroupsPath/--rootless + AppArmor unprivileged_userns (cần sudo) -> task ctnode-0029. Review tổng Cao=0 TB=5 (3 sửa ở da95ad7, 2 runsc-direct -> ctnode-0026). Bench: gọn -7,68% size, -5,39% RSS daemon.

## Rủi ro bắt buộc

- **Kiểm quyền phía server/lõi**: guard (`check_create` floor gVisor, egress gate, quota, local_use) phải còn chạy ở mọi driver sau T4-T6. Reviewer đối chiếu: mọi đường create của crun-direct/runsc-direct/ext vẫn qua cùng kiểm tra như trước; T6 không được cfg-gate mất kiểm tra không thuộc podman.
- **Fail closed**: không chỗ nào rơi về Podman khi driver yêu cầu thiếu (T2, T3, T6, T7 có test âm).
- **Thao tác lên chính mình**: node đang chạy sandbox Podman mà nâng lên bản gọn → sandbox cũ mồ côi. Bản gọn gặp state có container podman (label) chỉ cảnh báo trong doctor, không tự xoá.
- **Dữ liệu nhạy cảm**: thông báo lỗi/doctor chỉ in tên driver, đường dẫn binary; không in env, token, secrets dir, nội dung spec. Test bench dùng state dir tạm, xoá sau.
- **Tài nguyên máy**: build release + IT có trần (timeout, CPUQuota/MemoryMax), tối đa 2 build song song, `df` trước build.

## Giả định chưa kiểm chứng

- Daemon cục bộ có lệnh chạy không link để đo RSS (T1 xác nhận trong `main.rs`).
- `RunscDirectDriver` chạy được binary ext gVisor (đường dẫn từ manifest) như `runsc` thường (T7 xác nhận bằng IT).
- Xfer/staging dưới crun-direct hiện đi qua `LocalPodman` hay driver riêng: chưa đọc hết; T4/T5 phải grep `staging()` trước khi sửa.
- Danh sách file r2-gvisor-ext suy từ grep `builtin` trong worktree, chưa `git diff`.

## Câu hỏi cho người dùng

1. Khi nào bỏ `runtime-podman` khỏi `default` (bản phát hành gọn) và làm giai đoạn 2 (ext binary Podman qua `SocketDriver`)? Khuyến nghị: sau T10 có số đo, nếu ctnode chưa có người dùng thật thì bỏ luôn ở bản phát hành kế.
2. Bản gọn có cần PTY cho runsc-direct ngay không, hay chấp nhận "pty unsupported" (T3) tạm thời?
