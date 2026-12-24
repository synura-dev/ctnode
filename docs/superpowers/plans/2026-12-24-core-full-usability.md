# Plan: ctnode dùng đầy đủ chỉ với core (không cần ext)

- **Mục tiêu**: cài một mình ctnode là làm việc được như máy thật: vào shell tương tác, mở cổng dev server ra host, sandbox sống khi daemon tắt (CLI tự làm), ngủ đông khi rảnh, chép file vào/ra. Mọi thứ nằm trong core và phải lọt ngân sách máy nhỏ.
- **Chạy SAU** các Task còn lại của `2026-12-24-small-hw-perf-safety.md` (T3a', T3b', T4', T5, T7, T8). Plan này không làm lại chúng. Mọi nhánh tạo từ main SAU khi T5 và T8 merge. Số dòng dưới đây là của working tree lúc lập plan (main `571ea97`). T3b'/T4' sẽ đổi nhiều dòng `crun_direct/mod.rs` và `net.rs`, nên builder **grep theo tên hàm hoặc chuỗi**, không tin số dòng.
- **Quyết định người dùng (2026-12-24)**: ctnode là trình quản lý sandbox tập trung, core gọn nhất mà vẫn tự đủ. Runtime mặc định crun-direct nằm trong core. Ext chỉ là phần thêm tuỳ chọn (gVisor, VM, server). Sandbox phục vụ cả agent lẫn người, phải tốt hơn podman/docker trên máy yếu, và vẫn chạy, có mạng, vào được khi daemon tắt. Mỗi tính năng phải lọt ngân sách đo của perf T0.

## Bằng chứng đã xác nhận (file:dòng)

- **Socket CLI**: `front/cli.rs:352-354` `uid_allowed` = peer uid == euid của daemon; `:357-386` thư mục 0700, socket 0600; `:388-429` vòng phục vụ kiểm peer_cred và semaphore MAX_CONNS; `:457-477` mỗi dòng JSON có IDLE timeout (phiên shell dài sẽ bị cắt nếu không nâng cấp kết nối); `:492-505` `supported()` chặn xfer/pkgcache, comment `shortcut: ... cli users move files with exec/archive_put`.
- **Oneshot không daemon**: `oneshot.rs:1-8` chỉ ls/inspect/logs/stats chạy được khi không có daemon; rm/stop bị chặn vì "touch egress state that only a daemon has rebuilt". `:21-106` `SbCmd` không có Shell, Cp, cổng; `:108-114` `needs_daemon`; `:422` `run_with`. Daemon giữ StateLock suốt đời ở `main.rs:363-365`.
- **Exec**: `crun_direct/mod.rs:2783-2838` `crun exec`: stdin null, out/err pipe, `read_capped`, hết hạn thì kill. Không có tty và không có `kill_on_drop`. `exec_args` ở `:1116` (có `--no-new-privs`, test `:3695`). Wire `ExecReq` ở `common/src/runtime.rs:53-59` gồm {argv, workdir, env, timeout_secs, cap}, không có tty. Trong `crates/`, `console-socket` chỉ xuất hiện ở `gvisor/wrap.rs:94-112,665` (chuyển tiếp tham số cho runsc); không có `SCM_RIGHTS`, `TIOCSWINSZ`, `FICLONE`.
- **Mạng**: `net.rs:166-257` mọi builder args cứng `-t none -u none`, nên hiện không publish được cổng. `net.rs:465-520` spawn pasta `--foreground` + `kill_on_drop(true)` (là con của daemon). `PastaHandle` ở `:426-433`, `SandboxNetGuard` ở `:629-700` (Drop thì nhả IP và forget bảng egress). `mod.rs:1629-1732` `start_network_holder`, `:1737-1769` `spawn_network`.
- **Guard chỉ ở RAM**: `mod.rs:941-945` `ActiveSandboxGuards{rootfs, net_guard}`, `:1268` là `Arc<Mutex<HashMap>>`, mất khi daemon restart. `core.rs:1816-1837` có test cho thấy daemon restart vẫn thấy sandbox crun đang chạy, nhưng `agent.rs:238` `bring_up` chỉ `egress.rebuild` (podman) và không nhận lại pasta, guard, hay bind bảng egress của crun.
- **Freeze có sẵn**: `mod.rs:1904-1912` `freeze_sandbox` (crun pause = cgroup.freeze), `:1958-1966` `thaw_sandbox`; trait pause/unpause ở `:1997/:2001`; `RpcOp::Pause/Unpause` ở `common/src/proto.rs:29+`. Chưa có bộ tự freeze khi rảnh.
- **Cổng ở tầng spec**: `common/src/sbspec.rs:29-48` `Publish{None,Local,Tunnel}`, `Port{container,publish}`; `:110` `allow_ports`; `:532-539` từ chối `ports_not_allowed`; `:715` `Effective.ports`; `sbspec/docker.rs:126,135,457` parse `-p` (chỉ tcp, Local). Nhưng **wire `SandboxSpec` (`common/src/limits.rs:406-443`) không có trường ports**: cổng rơi mất giữa sbspec và driver.
- **Chép file**: driver đã có `xfer_put/get` (`mod.rs:2858-2923`) và `archive_put` (`:2840`); chỉ CLI chặn.
- **Log**: `console.log` là file (`mod.rs:1530`), có `rotate_logs` (`:1933`), nên log vẫn ghi khi daemon tắt.
- **List tốn CPU (ctnode-0037)**: `mod.rs:2662-2692` gọi `state_json` (fork `crun state`) cho từng bundle.
- **Stop**: `mod.rs:2368-2412` lấy `net_guard` rồi shutdown, hoặc `egress_table.forget`. Restart đọc meta egress ở `:2449-2452`.

## Repo CHƯA có (không giả định)

- `scripts/bench/small-hw/` và `budget.toml`: glob không thấy, vì perf T0 chưa merge. Task nào dùng ngân sách đều phụ thuộc T0; T0 chưa có thì dừng và báo main.
- Exec có tty, console-socket cho crun-direct, chuyển fd qua unix socket (SCM_RIGHTS), resize. PTY cũ đã gỡ ở core-cut D1.
- Trường `ports` trên wire, và bất kỳ đường forward cổng host->sandbox nào.
- Pasta tách khỏi daemon, pidfile có định danh, bước nhận lại sandbox (re-adopt) khi daemon khởi động lại.
- Bộ dò rảnh để tự freeze; reflink/FICLONE; CRIU; build từ Containerfile; `logs -f`.
- AGENTS.md/CLAUDE.md riêng của repo ctnode (glob không thấy).

## Ràng buộc cho mọi builder

- Worktree: `git -C "/media/networld/11. Agents/projects/ctnode" worktree add ".worktrees/<task>" -b <branch>`; commit local, KHÔNG push, KHÔNG co-author.
- Cargo CHỈ trong devbox, offline, KHÔNG TẢI GÌ (thiếu crate hoặc binary thì dừng, báo). `B` là một trong `tc-p1-a|b|c` do main giao; không hai builder chung slot. Chạy `df -h /` trước build; >= 85% thì dừng.
  - Build: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo build --offline -p ctnode`, và bản gọn `... --no-default-features --features front-mcp`.
  - Test hẹp: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo test --offline -p ctnode <filter>` (common thì `-p ctcommon`). Log ra scratchpad, trích dòng `test result:`.
- IT host thật (crun/pasta thật, ngoài devbox): `CTNODE_HOME` là bản copy tạm riêng của Task. Daemon chạy dưới `systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=100% -p TasksMax=512 timeout 600 <bin> ...`. Dừng daemon và xoá sandbox thử trước khi báo cáo. **Không in argv/cmdline của tiến trình khác** (chỉ pid, `exe`, starttime). Không đọc `.env`/`*.pem`/creds.
- TDD: test đỏ trên code cũ (trích output), xanh sau khi sửa. Chỉ sửa trong tập file của Task; cần chạm ngoài thì dừng, báo main. Không thêm crate (dùng `libc` sẵn có cho termios/ioctl/sendmsg).
- Ngân sách: Task có dòng "Ngân sách" phải chạy bench T0 trước/sau (cùng slot, 1 lõi/1 GiB, n=12) và so với `budget.toml`; vượt ngân sách thì không merge.
- Review: Task gắn **[SEC]** (đụng quyền socket, netns, PTY, fd passing, kill tiến trình) dùng `reviewer` Opus chuyên bảo mật; Task khác dùng reviewer thường.
- Commit: mỗi Task một commit local ở cuối, message `feat(<vùng>): <Task id> ...`; main merge.

## Thứ tự & song song

```
Bước 0: main commit plan này (builder worktree chỉ thấy bản đã commit)
S0 (spike, không merge) ─┬─> A1 -> A2 -> A3
                         ├─> B1 -> B2 -> B3 -> B4 -> B5
                         ├─> C1 -> C2 -> C3 (C3 sau B4)
                         └─> E1 (độc lập)      F1 (độc lập, sau T8)
D1 sau B2 + C1 + A2 (cần biết phiên shell/exec/cổng đang mở)
Phase 2: P1 snapshot/fork, P2 CRIU, P3 logs -f, P4 build Containerfile (ext)
```
- Tuần tự trong `crun_direct/mod.rs` và `net.rs`: thứ tự A2 -> B1 -> B2 -> B3 -> A3 -> D1. Chạy song song được: A1 (common), C1/C2 (`front/cli.rs`, `oneshot.rs`, module mới), E1 (`cli.rs` `supported` + oneshot). C1 và E1 cùng chạm `cli.rs`, nên C1 merge trước, E1 rebase. B4, C2, C3, E1 cùng chạm `oneshot.rs`, nên merge lần lượt rồi rebase.
- Ước lượng: mỗi Task khoảng 10 phút builder (A3, B2, C1 có thể tới 15 phút; quá thì tách); S0 khoảng 15 phút (8 câu, chỉ báo cáo). Tổng Phase 1 khoảng 15 Task, ~2,5-3 giờ builder nếu chạy tuần tự.

## Task S0: Spike trên host (không merge code) [SEC]

- **File**: chỉ script trong scratchpad của builder; báo cáo có/không kèm lệnh và output đã cắt.
- [ ] a. Không có daemon: `crun exec -t <id> sh` từ terminal thật có tương tác được không, có nhận SIGWINCH/resize không, thoát có trả mã đúng không.
- [ ] b. `crun exec --tty --console-socket <sock>`: nhận master fd qua SCM_RIGHTS bằng client Rust nhỏ (libc `recvmsg`), ghi/đọc được, `TIOCSWINSZ` có tác dụng.
- [ ] c. Pasta bỏ `--foreground` (tự daemon hoá) hoặc `setsid`: daemon bị `kill -9` thì sandbox Direct vẫn có mạng (`wget` ra ngoài).
- [ ] d. Pasta có tự thoát khi netns của sandbox chết không (giữ hay bỏ `--no-netns-quit`), để quyết cách dọn ctnode-0038.
- [ ] e. Pasta chế độ attach `-t 127.0.0.1/18080:8080`: host `curl 127.0.0.1:18080` tới `python3 -m http.server 8080` trong sandbox.
- [ ] f. Netns T3b' (Allowlist không pasta): helper `__userns` setns vào netns đã pin rồi `connect(127.0.0.1:8080)`, trả fd về daemon qua SCM_RIGHTS và splice được.
- [ ] g. `crun --version` có `+CRIU` không; `crun checkpoint` rootless chạy được không (chỉ ghi nhận).
- [ ] h. `ioctl(FICLONE)` trên FS chứa state (`stat -f`): btrfs/xfs-reflink hay ext4 (không hỗ trợ).
- **Done-when**: báo cáo 8 dòng a-h có/không, kèm lệnh. Main chỉnh A2/A3/B1/C1/C3/P1/P2 theo kết quả trước khi giao. Nếu (a) không thì C3 đổi sang "CLI tự làm console-socket như C1". Nếu (c) không thì B1 dùng `systemd-run --user --scope` cho pasta. Nếu (f) không thì A3 dùng phương án tiến trình forwarder trong netns (Q2) và báo chi phí RSS.

**Kết quả S0 (2026-12-24, binary `ctnode-bench-t0-bin`, crun 1.21, pasta 20260120; daemon đã `kill -9` trước khi thử a-h)**

- a PASS: `crun exec -t l-s0d sh` trên pty: tty có, `stty size` 24x80 -> 40x100, trap WINCH chạy, `exit 7` trả 7.
- b PASS: `--console-socket` (có và không `--detach`) nhận 1 fd qua SCM_RIGHTS, I/O + TIOCSWINSZ + WINCH chạy; client là Python `recv_fds`, chưa thử bằng Rust.
- c PASS: pasta `--foreground` hiện tại (daemon trong `systemd-run --scope`) sống sau `kill -9`, `wget` IPv4 ra ngoài vẫn được; chưa thử SIGTERM/systemd service (kill_on_drop, KillMode).
- d PASS (một phần): attach vào `/proc/<init>/ns/net` không `--no-netns-quit` thì pasta tự thoát (rc 0) khi sandbox chết; pasta holder của driver (có cờ) vẫn sống sau 4 s. Driver gắn pasta qua pid holder bị xoá ngay nên bỏ cờ có thể làm pasta thoát sớm (suy luận, chưa thử).
- e PASS: pasta thứ hai ở chế độ attach `-t 127.0.0.1/18080:8080` vào netns sandbox Allowlist: `curl` trả 200, `ss` chỉ thấy 127.0.0.1:18080.
- f PASS: helper setns (user+net) vào netns sandbox Allowlist, `connect(127.0.0.1:8080)`, gửi fd qua SCM_RIGHTS, tiến trình ngoài nhận được HTTP 200. `unshare -Urn` bị AppArmor chặn trên host này (phải vào userns do crun tạo).
- g FAIL: `+CRIU` và `/usr/sbin/criu` có, nhưng `crun checkpoint` rootless báo `checkpointing requires root`.
- h FAIL: state ở ext4, `cp --reflink=always` báo `Operation not supported`.

Ảnh hưởng: C3 dùng `crun exec -t` trực tiếp; A3 giữ phương án helper + fd; B1 không cần đổi sang scope riêng cho ca `kill -9`; P2 bỏ (rootless); P1 rơi về copy thường trên ext4.

## Task A1: Trường `ports` trên wire

- **File**: `crates/common/src/limits.rs` (SandboxSpec), `crates/common/src/sbspec.rs` (chuyển `Effective.ports` sang wire), `crates/node/src/oneshot.rs` (`Create { publish: Vec<String> }`, cờ `-p HOST:SB`).
- [x] Test đỏ: `SandboxSpec` serde round-trip có `ports: [{host:18080, container:8080, bind:"127.0.0.1"}]`; spec cũ thiếu trường thì deserialize ra `[]` (`#[serde(default)]`).
- [x] Thêm `pub struct PortMap { host: u16, container: u16, bind: IpAddr }`, mặc định bind `127.0.0.1`. Kiểm ở phía server (daemon) tại create, không chỉ ở CLI: host >= 1024, không trùng trong spec, tối đa 16 cổng, bind khác loopback bị từ chối trừ khi profile cho phép (`allow_ports` + cờ mới `allow_public_bind`, mặc định false).
- [x] Cờ CLI `ctnode sb create -p 18080:8080`; `-p 0.0.0.0:...` bị từ chối nếu profile không cho.
- [x] Commit.
- **Done-when**: `cargo test --offline -p ctcommon ports` và `-p ctnode oneshot::tests::create_publish` xanh, với >= 5 test mới (round-trip, default rỗng, <1024, trùng, bind public bị từ chối).

## Task A2: Publish cổng cho Direct qua pasta `-t` [SEC]

- **File**: `crates/node/src/crun_direct/net.rs` (args builder Direct), `crates/node/src/crun_direct/mod.rs` (`start_network_holder`, meta lưu ports để restart dùng lại).
- [x] Test đỏ: `build_pasta_args_*` có ports thì cho ra `-t 127.0.0.1/18080:8080`; không có ports thì vẫn `-t none`; `-u none` giữ nguyên.
- [x] Trước khi spawn, kiểm cổng host còn trống bằng bind thử rồi đóng ngay, để báo lỗi rõ thay vì để pasta chết. Ghi ports vào meta bundle; restart đọc lại.
- [x] Đổi cổng phải restart (pasta không thêm cổng lúc đang chạy). Ghi điều này vào `--help` của create. (Thực tế: cổng cố định từ create, chưa có lệnh đổi; `--help` ghi như vậy.)
- [x] Commit.
- **Done-when**: unit `cargo test --offline -p ctnode net::tests::pasta_publish` xanh; IT host: create `-p 18080:8080`, `python3 -m http.server 8080` trong sandbox, `curl -s -o /dev/null -w '%{http_code}' 127.0.0.1:18080` trả 200, `ss -ltn` chỉ thấy `127.0.0.1:18080`.
- **Ngân sách**: create p50 Direct không tăng quá 5 ms.

## Task A3: Publish cổng cho Allowlist/None (không pasta, sau T3b') [SEC]

- **File**: `crates/node/src/crun_direct/net.rs` (`PortForwarder` mới, cạnh `LoopbackForwarder`), `crates/node/src/crun_direct/mod.rs` (gắn vào `ActiveSandboxGuards`), `crates/node/src/main.rs` (op `__userns connect` nếu S0-f cần).
- [ ] Phương án nhẹ nhất (mặc định, xem Q2): daemon listen `127.0.0.1:HOST`. Mỗi accept gọi helper `__userns` setns vào netns đã pin, `connect(127.0.0.1:SB)`, trả fd qua SCM_RIGHTS, rồi `copy_bidirectional`. Không tạo tiến trình sống lâu, không thêm RSS khi không có kết nối.
- [ ] Giới hạn: tối đa 64 kết nối đồng thời mỗi cổng (khoá theo cặp sandbox + cổng host); kết nối rảnh 10 phút thì đóng.
- [ ] Mỗi accept chỉ nối vào đúng netns của sandbox sở hữu cổng: fd netns lấy từ guard, không lấy từ đường dẫn do người dùng đưa.
- [ ] Ghi nhận: khi daemon tắt, cổng Allowlist/None mất (Direct vẫn còn nhờ B1). Doctor (B5) ghi dòng này.
- [ ] Commit.
- **Done-when**: unit `net::tests::port_forwarder_*` xanh (giới hạn conn, đóng khi guard drop); IT host Allowlist `-p 18081:8080` thì `curl` trả 200; sandbox egress None cũng trả 200 mà vẫn không ra được Internet.
- **Ngân sách**: RSS daemon khi rảnh tăng <= 1 MB; không thêm tiến trình mỗi sandbox.

## Task B1: Pasta tách khỏi daemon, pidfile có định danh [SEC]

- **File**: `crates/node/src/crun_direct/net.rs` (`PastaHandle::spawn`), `crates/node/src/crun_direct/mod.rs` (`spawn_network`).
- [x] Test đỏ: `PastaHandle` lưu `<bundle>/pasta.json` = `{pid, starttime (/proc/pid/stat trường 22), exe}` (không lưu argv); `verify_identity(rec)` chỉ trả true khi `/proc/<pid>/exe` == pasta_bin và starttime khớp.
- [x] Spawn theo kết quả S0-c: bỏ `kill_on_drop`, `setsid` trong `pre_exec` (hoặc `systemd-run --user --scope`), stdout/stderr ra `<bundle>/pasta.log` (có cắt dung lượng), không để pipe nối về daemon.
- [x] Drop của guard KHÔNG còn kill pasta. Chỉ `stop`/`remove` (đường tường minh) mới kill, sau khi `verify_identity`.
- [x] Commit.
- **Done-when**: unit `net::tests::pasta_identity_*` xanh (exe khác thì false, starttime khác thì false, pid không tồn tại thì false); IT host: `kill -9` daemon, sandbox Direct `wget` ra ngoài vẫn được, `ps -o pid,ppid` cho thấy ppid của pasta không phải daemon.

## Task B2: Daemon khởi động lại nhận lại sandbox, dọn pasta mồ côi (ctnode-0038) [SEC]

- **File**: `crates/node/src/crun_direct/mod.rs` (hàm mới `readopt()` gọi khi driver init), `crates/node/src/agent.rs` (`bring_up` gọi `readopt` cho crun).
- [ ] Test đỏ (giả lập /proc qua trait nhỏ): bundle đang chạy + `pasta.json` hợp lệ thì dựng lại `ActiveSandboxGuards` (net_guard ở dạng "adopted", không giữ Child); bundle đã dừng + pasta còn sống + định danh khớp thì kill pasta; định danh không khớp (pid bị tái dùng) thì KHÔNG kill, chỉ xoá `pasta.json`.
- [ ] Nhận lại LoopbackPool: đánh dấu IP 127.10.x.y đang dùng theo meta, để IP cấp mới không trùng.
- [ ] Commit.
- **Done-when**: unit `crun_direct::tests::readopt_*` xanh (>= 4 ca); IT host: `kill -9` daemon, start lại, `ctnode sb ls` thấy sandbox chạy, `stop` thì pasta biến mất; kịch bản 0038 (kill -9 daemon rồi `crun kill` sandbox) thì sau khi daemon start không còn pasta mồ côi.

## Task B3: Khôi phục egress Allowlist khi daemon restart [SEC]

- **File**: `crates/node/src/crun_direct/mod.rs` (phần Allowlist trong `readopt`), egress table (grep `egress_table.set|bind`).
- [ ] Test đỏ: sau `readopt`, `egress_table` có lại binding IP nguồn -> sandbox id cho mọi sandbox Allowlist đang chạy; sandbox chưa dựng lại được thì egress đóng (fail closed), không mở Direct.
- [ ] Dựng lại forwarder proxy (và pkgcache nếu có) vào netns đã pin theo T3b'.
- [ ] Commit.
- **Done-when**: unit `readopt_allowlist_*` xanh; IT host: sandbox Allowlist, `kill -9` daemon, trong lúc daemon tắt domain được phép cũng không ra được (đóng); start daemon lại thì domain được phép ra được, domain lạ vẫn bị chặn.

## Task B4: CLI tự làm khi không có daemon (crun-direct) [SEC]

- **File**: `crates/node/src/oneshot.rs` (`needs_daemon`, `run_with`, doc `:1-8`).
- [ ] Test đỏ: không có daemon thì `exec`, `stop`, `start`, `pause`, `unpause`, `rm` của sandbox crun-direct egress Direct/None chạy qua backend local; `start`/`create` của Allowlist trả exit 2 kèm thông báo "egress allowlist cần daemon"; sandbox podman giữ nguyên exit 2.
- [ ] Mọi op local chỉ giữ StateLock trong lúc thao tác (không giữ suốt phiên) và chạy cùng các kiểm tra policy như daemon (gọi chung hàm, không chép lại logic).
- [ ] `stop`/`rm` local kill pasta theo `verify_identity` (B1).
- [ ] Commit.
- **Done-when**: `cargo test --offline -p ctnode oneshot::tests` xanh, thêm >= 6 test; IT host: daemon tắt, `ctnode sb exec <id> -- true` exit 0; `sb stop` thì sandbox và pasta đều tắt; `sb start` Direct có mạng.

## Task B5: Doctor nêu rõ phần nào còn hiệu lực khi daemon tắt

- **File**: phần doctor trong `crates/node/src/main.rs` (grep `Cmd::Doctor`) hoặc module doctor mà nó gọi.
- [ ] Dòng mới khi không có daemon: "đĩa: giới hạn mềm (monitor) TẠM DỪNG; quota XFS cứng vẫn áp dụng nếu có", "egress allowlist: ĐÓNG", "cổng publish Allowlist/None: tắt; Direct: còn", "freeze tự động: tắt".
- [ ] Commit.
- **Done-when**: test snapshot đầu ra doctor (2 ca: có daemon, không daemon) xanh.

## Task C1: `RpcOp::Shell` qua daemon, PTY trong sandbox [SEC]

- **File**: `crates/common/src/proto.rs` (op mới), `crates/node/src/crun_direct/mod.rs` (`exec_tty`), `crates/node/src/front/cli.rs` (nâng cấp kết nối), module mới `crates/node/src/front/fdpass.rs` (sendmsg/recvmsg SCM_RIGHTS bằng `libc`, không thêm crate).
- [x] Test đỏ: `Shell{id, argv (mặc định login shell của image, rơi về /bin/sh), rows, cols, term}`; thiếu id hoặc id lạ trả lỗi; sandbox đang freeze thì thaw trước.
- [x] Daemon tạo socket console 0600 trong thư mục bundle (0700), chạy `crun exec --tty --console-socket <sock> --no-new-privs ...` (giữ nguyên cap/seccomp/user của `exec_args`), nhận master fd, đặt cỡ ban đầu, chuyển fd cho client qua chính kết nối CLI (đã kiểm peer uid ở `cli.rs:352`), xoá file socket console. Daemon không đứng giữa luồng dữ liệu; chờ crun exit rồi gửi `{"exit":code}`.
- [x] Kết nối Shell thoát khỏi IDLE timeout từng dòng (`cli.rs:457-477`) nhưng vẫn chiếm 1 slot MAX_CONNS; tối đa 8 shell đồng thời mỗi sandbox.
- [x] MCP: KHÔNG thêm (request/response không hợp với PTY); exec hiện có là đủ (Q4).
- [x] Commit.
- **Done-when**: unit `fdpass::tests` (truyền fd qua socketpair) và `cli::tests::shell_*` xanh (peer uid khác bị từ chối, idle không cắt shell); IT host bằng client test nhận fd, ghi `echo hi\n` và đọc lại thấy `hi`.

## Task C2: `ctnode sb shell` phía client: raw tty, resize, thoát sạch [SEC]

- **File**: `crates/node/src/oneshot.rs` (`SbCmd::Shell`), module mới `crates/node/src/front/tty.rs` (termios raw/restore, SIGWINCH -> `TIOCSWINSZ` trên master, chép stdin/stdout).
- [x] Test đỏ: guard termios khôi phục khi Drop, kể cả khi panic hoặc nhận SIGINT/SIGTERM; stdin không phải tty thì chạy chế độ pipe, không raw.
- [x] Mã thoát của `ctnode sb shell` = mã của shell trong sandbox.
- [x] Commit.
- **Done-when**: unit `tty::tests` xanh; IT host với `script -qc "ctnode sb shell <id>"`: gõ `stty size`, đổi cỡ thì thấy số mới, `exit 3` thì mã thoát 3, terminal được trả lại (`stty -a` giống trước).
- **Ngân sách**: thời gian mở shell p50 <= exec p50 + 20 ms.

## Task C3: Shell khi không có daemon

- **File**: `crates/node/src/oneshot.rs`.
- [ ] Nếu S0-a có: chạy `crun exec -t` trực tiếp, kế thừa tty. Nếu không: CLI tự làm console-socket bằng `fdpass` của C1. Lấy StateLock chỉ lúc kiểm tra và spawn rồi nhả, để daemon khởi động được trong lúc shell mở.
- [ ] Commit.
- **Done-when**: `oneshot::tests::shell_local_*` xanh; IT host: daemon tắt, `sb shell` vào được; mở daemon trong lúc shell đang mở thì daemon lên bình thường.

## Task D1: Tự freeze khi rảnh, tự wake [SEC]

- **File**: `crates/node/src/monitor.rs` (dùng lại IdleFn của perf T6), `crates/node/src/crun_direct/mod.rs` (wake trong exec/shell/port accept).
- [ ] Rảnh = `cpu.stat usage_usec` tăng < 1% của 1 lõi trong N phút (mặc định N=15, chỉnh trong cfg, kẹp trong 5..1440) và không có exec/shell/kết nối cổng đang mở. Bật theo profile, mặc định TẮT (Q5).
- [ ] Wake: exec/shell/accept cổng (A3) gọi `thaw_sandbox` trước. Cổng Direct qua pasta không đánh thức được (pasta nằm ngoài cgroup sandbox; kết nối vào sẽ treo tới khi có thaw). Ghi rõ vào doc và `--help`.
- [ ] Commit.
- **Done-when**: unit `monitor::tests::idle_freeze_*` xanh (có phiên mở thì không freeze, đủ ngưỡng thì freeze, exec thì thaw); IT host N=1 phút: sau 70 s `cgroup.freeze`=1, `sb exec true` thành công và `cgroup.freeze`=0.
- **Ngân sách**: CPU nền không tăng (dùng chung tick monitor, không thêm timer).

## Task E1: `ctnode sb cp` vào/ra

- **File**: `crates/node/src/front/cli.rs` (`supported()` mở xfer cho cli, sửa comment `shortcut:`), `crates/node/src/oneshot.rs` (`SbCmd::Cp{src,dst}` dạng `id:/path`).
- [x] Dùng lại `xfer_put/get` của driver (`mod.rs:2858-2923`), không viết lại. Áp cùng giới hạn kích thước và kiểm đường dẫn (không `..` thoát khỏi rootfs, không theo symlink ra ngoài) như đường xfer hiện có.
- [x] Kiểm thêm: `HOME` trong process config có trỏ vào `/work` không (Q6), ghi kết quả vào báo cáo.
- [x] Commit.
- **Done-when**: `oneshot::tests::cp_*` và `cli::tests::supported_xfer` xanh; IT host: chép file 10 MB vào rồi ra, `sha256sum` khớp.

**Kết quả E1 (2026-12-24)**: chỉ chép một file (tối đa 256 MiB, daemon tự kẹp), đường sandbox phải là `id:/work/...` (xfer của driver gốc tại `work/`), không giữ mode. IT host: 10 MB vào/ra khớp sha256; `..` và symlink ra ngoài bị từ chối. Q6: `HOME=/root` (alpine, crun tự đặt), KHÔNG trỏ vào `/work` → cần Task nhỏ đặt `HOME=/work`. Còn hở (có sẵn, `ops.rs`): `get_read` mở lại file theo đường dẫn nên sandbox có thể tráo symlink giữa `get_open` và `get_read`.

## Task F1: `sb ls` rẻ (ctnode-0037), tuỳ chọn cpu.burst (ctnode-0039)

- **File**: `crates/node/src/crun_direct/mod.rs` (`list`).
- [ ] Đọc trạng thái từ pidfile + `/proc/<pid>` (kiểm cả starttime) thay vì fork `crun state` cho từng bundle; chỉ fallback `crun state` khi mơ hồ.
- [ ] (Tuỳ chọn, theo số đo) đặt `cpu.max.burst` cho sandbox có `cpus` < 1 để giảm độ trễ đuôi của exec.
- [ ] Commit.
- **Done-when**: `crun_direct::tests::list_*` xanh; IT host: `strace -f -c -e trace=execve ctnode sb ls` với 8 sandbox không còn `execve` crun.
- **Ngân sách**: `sb ls` p50 với N=8 <= 1/4 số cũ.

## Phase 2 (không làm trong đợt này)

- **P1 snapshot/fork**: chép upper + `/work` bằng `FICLONE`, rơi về copy thường; nguồn phải đang freeze hoặc stop. Core, tuỳ S0-h.
- **P2 CRIU**: chỉ khi S0-g có. Giữ ở dạng spike; đưa vào ext nếu tốn.
- **P3 `logs -f`**: theo dõi `console.log` (inotify); rẻ, có thể kéo lên Phase 1 nếu cần.
- **P4 build từ Containerfile**: ext (cần builder nặng, vượt ngân sách core).
- **P5 autostart** khi đăng nhập: unit systemd --user đã có ở `install.rs`; chỉ cần kiểm sandbox `restart=always` được start lại.

## Core hay ext

| Mục | Vị trí | Lý do |
| --- | --- | --- |
| shell, cp, publish cổng, sống khi daemon tắt, freeze tự động, ls rẻ | core | thiếu thì không dùng như máy thật; chi phí nhỏ, không thêm tiến trình thường trực |
| snapshot reflink | core (Phase 2) | ioctl, không thêm crate |
| CRIU, build Containerfile, publish qua tunnel (`Publish::Tunnel`), MCP shell | ext | nặng hoặc phụ thuộc ngoài |
| home bền | đã có `/work`; chỉ kiểm `HOME` (Q6) | không cần code mới nếu đã đúng |

## Rủi ro bắt buộc

- **Kiểm quyền phía server**: Shell, Cp, publish và các op local đều kiểm trong daemon hoặc trong hàm policy chung, không tin cờ CLI. Socket giữ 0700/0600 + peer uid == euid (`cli.rs:352`). Socket console tạo trong bundle 0700, quyền 0600, xoá ngay sau khi nhận fd. Fd chỉ gửi qua kết nối đã qua kiểm peer_cred.
- **Thao tác lên chính mình**: CLI local không được dừng hay xoá daemon đang chạy, và không giữ StateLock lâu. Kill pasta chỉ khi `verify_identity` khớp cả exe lẫn starttime, để pid bị tái dùng không làm giết nhầm tiến trình của người dùng. Re-adopt không bao giờ mở rộng egress (Allowlist dựng không xong thì đóng).
- **Cổng**: mặc định 127.0.0.1; bind công khai cần profile cho phép. Tối đa 16 cổng mỗi sandbox, 64 kết nối đồng thời mỗi cổng (khoá theo sandbox + cổng host), kết nối rảnh 10 phút thì đóng. Không publish cổng < 1024. Forwarder chỉ nối vào netns lấy từ guard.
- **PTY**: giữ `--no-new-privs`, caps, seccomp, user của `exec_args`; termios được khôi phục cả khi có tín hiệu; tối đa 8 shell mỗi sandbox.
- **Dữ liệu nhạy cảm**: không ghi argv, env, hay nội dung stdin/stdout của shell vào log/audit; `pasta.json` chỉ có pid, starttime, exe. Audit chỉ ghi `{op, id, exit, duration}`.
- **Khi daemon tắt**: egress Allowlist đóng, cổng Allowlist/None tắt, monitor đĩa mềm tạm dừng (quota XFS cứng vẫn áp dụng). Doctor ghi rõ (B5).

## Giả định chưa kiểm chứng (S0 trả lời)

- `crun exec -t` tương tác được khi không dùng console-socket (S0-a); console-socket + SCM_RIGHTS chạy rootless (S0-b).
- Pasta sống qua `kill -9` daemon khi tách session (S0-c); pasta tự thoát khi netns chết (S0-d); `-t` chạy được ở chế độ attach (S0-e).
- setns + connect vào netns đã pin của T3b' (S0-f); crun có `+CRIU` (S0-g); FS state hỗ trợ reflink (S0-h).
- IdleFn của perf T6 dùng lại được cho D1; `budget.toml` có sau perf T0.

## Câu hỏi (kèm mặc định; builder làm theo mặc định nếu chưa có trả lời)

- Q1. Bind cổng công khai (0.0.0.0): **ĐÃ CHỐT (A1, 2026-12-24)**: luôn từ chối ("public bind is not supported; use 127.0.0.1"); không có cờ profile (YAGNI, giữ ngân sách shortcut).
- Q2. Cổng Allowlist/None dùng forwarder trong daemon (nhẹ, mất khi daemon tắt) hay tiến trình forwarder tách riêng (sống khi daemon tắt, thêm khoảng 1-2 MB mỗi sandbox)? **Mặc định**: trong daemon.
- Q3. Daemon tắt thì egress Allowlist đóng hay chuyển sang Direct? **Mặc định**: đóng (fail closed).
- Q4. MCP có cần shell tương tác không? **Mặc định**: không; agent dùng exec.
- Q5. Freeze tự động có bật mặc định không? **Mặc định**: tắt; bật theo profile, N=15 phút.
- Q6. HOME trong sandbox có trỏ vào `/work` không? **Mặc định**: E1 kiểm; nếu chưa thì thêm Task nhỏ đặt `HOME=/work` trong env của process config (review thường).
- Q7. CLI local có được chạy `rm` khi daemon tắt không? **Mặc định**: có với crun-direct Direct/None; Allowlist cần daemon.
