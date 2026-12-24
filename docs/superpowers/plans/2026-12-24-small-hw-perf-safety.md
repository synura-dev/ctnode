# Plan: crun-direct chạy tốt máy nhỏ, an toàn, đủ tính năng

- **Mục tiêu**: giảm thời gian create/stop, RAM và CPU nền mỗi sandbox trên máy 1 lõi/1 GiB; cấp bộ capability podman rootless kèm seccomp mặc định; thêm egress `none`; admission tính overhead thật.
- **Chạy SAU** `2026-12-24-standalone-core-cut.md` T1-T5 (đã gỡ link/Owner/PTY/volume). Mọi Task tạo nhánh từ main SAU khi T5 merge. Số dòng dưới đây là của `ad50e0f`; core-cut đổi nhiều dòng `crun_direct/mod.rs` -> builder **grep theo tên hàm/chuỗi**, không tin số dòng. Không lập Task cho code core-cut xoá (`volume_meter`, `data_mount`, `floor/check_floor`, `owner`).
- **Quyết định người dùng (bắt buộc)**: (a) caps = bộ mặc định podman rootless, giữ `noNewPrivileges`, seccomp mặc định phải có cùng lúc với caps; (b) ưu tiên máy nhỏ, an toàn, đủ tính năng.

## Số đo gốc (release `ad50e0f`, 1 lõi/1 GiB, n=12; script `/tmp/claude-1000/s/310411449116/scratchpad/perf/`)

| Chỉ số | Direct | Allowlist | Nguồn tốn |
| --- | ---: | ---: | --- |
| create p50 | 143 ms | 133 ms | ~110 dựng mạng: holder crun ~45 + pasta ~43 + xoá holder ~20; crun create/start ~40 |
| exec `true` | 13 ms | 59 ms | chưa rõ |
| stop | ~3077 ms | ~3077 ms | init `sleep 60` foreground hoãn trap -> chờ hết timeout rồi KILL |
| RAM / sandbox | ~18 MB | ~18 MB | pasta 18,6 MB RSS (~16 anon); fuse-overlayfs 1,9 |
| CPU nền 60 s, N=8 | 2,9% | 8,5% với 20k file | monitor đĩa: `nice`+`ionice`+`nsenter`+`du` mỗi 10 s mỗi sandbox |

## Bằng chứng đã xác nhận (file:dòng ở `ad50e0f`)

- Init: `crun_direct/mod.rs:816` `trap 'exit 0' TERM INT; while :; do sleep 60; done`. Stop: `mod.rs:2416-2455` gửi TERM, poll `crun state` mỗi 100 ms tới `min(timeout,10)` s, rồi KILL.
- Caps rỗng hết: `mod.rs:821-827`; `noNewPrivileges: true` `:819`. **Không có seccomp**: grep `seccomp` trong `crates/node/src/crun_direct/` = 0 kết quả (chỉ có ở `sbspec/docker.rs` để từ chối `--security-opt`). Holder netns cũng không seccomp (`mod.rs:1716`).
- Exec: `mod.rs:2824-2841` `crun exec <id> argv` không truyền `--cap`/process.json -> thừa kế process của config (cần kiểm caps/seccomp áp vào exec, S1-g).
- Mạng: `net.rs:39-68` đã có `CrunEgressMode::None` nội bộ (chỉ qua `egress_override`); wire `ctcommon::limits::EgressPolicy` chỉ có `ProxyAllowlist|Direct` (`crates/common/src/limits.rs:156-161`). Allowlist = `pasta --splice-only` + `LoopbackForwarder` nguồn `127.10.x.y` để proxy nhận diện sandbox theo IP (`net.rs:1-6`, `mod.rs:1560-1625`). Holder: `mod.rs:1632-1690` ("pasta cannot attach to the sandbox itself, whose init is non-dumpable until `crun start`", `:1525`).
- Restart đọc meta: `mod.rs:2474-2477` `Some("direct") => Direct, _ => ProxyAllowlist` (giá trị lạ -> allowlist; khi thêm `none` phải map tường minh).
- Admission: `standalone.rs:752-803` `reserve` cộng đúng `spec.memory_bytes`, **không có overhead mỗi sandbox**; phần dành cho host `usable()` `:139-155` = max(512 MiB, 15%) (máy 1 GiB -> 512 MiB cho sandbox).
- Monitor: `monitor.rs:87-100` `du_run` bọc `nice -n19` + `ionice -c3`; `mod.rs:1263-1266` tiền tố `nsenter -U --preserve-credentials -t <pid> --`; `disk_meter` `mod.rs:1270-1283`; cgroup dir `mod.rs:2806 cgroup_dir`, đọc `cpu.stat` ở `ops.rs:38-60`.
- Dep `libc = "0.2.191"` đã có (`crates/node/Cargo.toml:25`); không có `nix`/`libseccomp` -> không thêm crate (offline).

## Repo CHƯA có (không giả định)

- Profile seccomp nào trong repo; module seccomp; test IT đo caps.
- Script bench trong repo (chỉ ở scratchpad, có thể bị dọn) -> T0 đưa vào repo.
- Cấu hình overhead per-sandbox trong `standalone` cfg.

## Ràng buộc cho mọi builder

- Worktree: `git -C "/media/networld/11. Agents/projects/ctnode" worktree add ".worktrees/<task>" -b <branch>`; commit local, KHÔNG push, KHÔNG co-author.
- Cargo CHỈ trong devbox, offline, KHÔNG TẢI GÌ (thiếu crate/binary = dừng, báo): `B` = một trong `tc-p1-a|b|c` do main giao, không hai builder chung slot; `df -h /` trước build, >= 85% thì dừng.
  - Build: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo build --offline -p ctnode` và bản gọn `... --no-default-features --features front-mcp`.
  - Test hẹp: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo test --offline -p ctnode <filter>` (common: `-p ctcommon`). Mỗi Task: 2 build + `--no-run` xanh + test hẹp; log ra scratchpad, trích dòng `test result:`.
- IT host thật (crun/pasta thật, không trong devbox): `CTNODE_HOME` = bản copy tạm từ `/tmp/claude-1000/s/310411449116/scratchpad/thin-t10/home` (copy vào thư mục tạm riêng của Task, không ghi vào bản gốc); daemon chạy dưới `systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=100% -p TasksMax=512 timeout 600 <bin> ...`; dừng daemon + xoá sandbox thử trước báo cáo. Không đọc `.env`/`*.pem`/creds.
- Đo trước/sau bằng CÙNG script bench (T0), cùng profile 1 lõi/1 GiB, n=12, p50/p90; "trước" = main ngay trước Task, "sau" = nhánh Task (cùng slot target).
- TDD: test đỏ trên code cũ (trích output) -> xanh sau sửa. Chỉ sửa trong tập file của Task; cần chạm ngoài tập: dừng, báo main.
- Review: Task đụng caps/seccomp/netns/egress (S1 không, T2, T3a, T3b, T4) -> `reviewer` Opus chuyên bảo mật; còn lại reviewer thường.

## Thứ tự & song song

```
T0 -> S1 (spike, không merge code) -> T1 -> T2 -> T3a -> T3b -> T4 -> T5 ┐
                         T6 (monitor) song song từ sau T1 ────────────┤-> T7 (exec, nếu còn) -> T8
```
- `crun_direct/mod.rs` bị T1, T2, T3a, T3b, T4 chạm -> tuần tự. T6 chạm `monitor.rs` + vùng `disk_meter/du_access` của `mod.rs` (khác hàm) -> song song được với T2-T4; xung đột text thì T6 rebase.
- T5 (`standalone.rs`) cần biến thể `EgressPolicy::None` của T4 -> sau T4; song song với T6/T7.
- **Sửa 2026-12-24 (plan `2026-12-24-rootfs-userns-overlay.md`, chỉ phần chưa làm)**: thứ tự mới `T2 -> R1..R5 (rootfs) -> T3a' -> T3b' -> T4' -> T5`; T6 song song nhưng phải merge trước R5. T3a cũ BỎ (rootfs cần userns có sẵn trước `crun create`); T3a'/T3b'/T4' định nghĩa ở mục "Thay đổi với plan perf" của plan rootfs và thay nội dung Task 3a/3b/4 dưới đây khi mâu thuẫn.

## Task 0: Chuẩn bị (builder nhỏ + main)
- **File**: `scripts/bench/small-hw/` (mới): `bench.py`, `run.sh`, `daemon.sh`, `wrap.sh`, `probe.py`, `extra.py`, `trace.py` copy từ `/tmp/claude-1000/s/310411449116/scratchpad/perf/`; `scripts/bench/small-hw/README.md`.
- [x] Main: commit plan này (2bda61f; core-cut merged 3dff464); xác nhận core-cut T5 đã merge (`git log --oneline -1` trên main ghi vào báo cáo).
- [x] Bỏ đường dẫn cứng: script nhận `CTNODE_BIN`, `CTNODE_HOME`, `OUT` qua env; mặc định in usage và thoát 2. Không copy `home/`, `state/`, log. (`daemon.sh`/`probe.py`/`extra.py`/`trace.py` gộp vào `bench.py` + `wrap.sh`.)
- [x] README: lệnh đo create/exec/stop (n=12), RAM (RSS daemon + pasta + helper), CPU nền 60 s (N=8, có/không 20k file); exec `cpus>=1` + `nr_throttled`.
- [x] Chạy 1 lần trên main (bin release) -> bảng "trước" trong README.
- [x] Phần B ngân sách (duyệt 2026-12-24): `budget.toml` + `check-budget.sh --static` (trước mỗi merge) / `--dynamic <results.txt>` (tuần/release); trần chỉ được hạ.
- **Done-when**: `bash scripts/bench/small-hw/run.sh` không env -> exit 2 + usage; với env -> in đủ 5 dòng chỉ số; `grep -rn "/tmp/claude-1000" scripts/bench` rỗng.
- [x] Commit `chore(bench): small-hardware bench scripts and core budget gate`.

## Spike S1: Kiểm khả thi trên host thật (chỉ báo cáo, không merge code)
- **File**: chỉ scratchpad của builder. <= 20 phút.
- [x] a. `crun --version` có `+SECCOMP` và `+CAP`; `pasta --version`.
- [x] b. `/usr/share/containers/seccomp.json` (containers-common) có trên máy không; nếu có: ghi sha256, kích thước, số syscall. KHÔNG tải nếu thiếu.
- [x] c. Container crun-direct netns mới (không pasta): `ip link`/`cat /proc/net/dev` trong sandbox -> `lo` UP chưa (crun có tự bật lo không).
- [x] d. Sau `crun start`: tiến trình con (python3 `os.setns` + `socket.send_fds`, hoặc C nhỏ) setns userns rồi netns theo `/proc/<init>/ns/{user,net}`, bind `127.0.0.1:<port>`, gửi fd qua socketpair; cha (netns host) accept được kết nối từ `crun exec <id> wget -O- 127.0.0.1:<port>`. Chạy trên host có `kernel.apparmor_restrict_unprivileged_userns=1` (ghi giá trị sysctl).
- [x] e. pasta attach trực tiếp vào init container SAU `crun start` (`--userns /proc/<pid>/ns/user --netns /proc/<pid>/ns/net`, args như `build_pasta_args_attach`) -> Direct ra mạng được không; thời gian.
- [x] f. `pasta --help`/`man pasta` local: cờ giảm RAM (kích thước buffer, số flow) — nếu có, đo RSS với/không cờ.
- [x] g. `crun exec` có thừa kế `capabilities` + `seccomp` của config không: sửa tay config.json bundle tạm với 1 cap + seccomp nhỏ (chặn `mkdir` bằng ERRNO) -> `crun exec` `grep Cap /proc/self/status` và `mkdir /tmp/x`.
- [x] h. busybox `sh -c "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait \$!; done"` làm PID 1: `crun kill TERM` -> thoát trong bao lâu; con `sleep` có bị giết theo pidns không.
- **Done-when**: báo cáo 8 dòng a-h có/không + số đo. Kết quả quyết định: b=không -> T2 dùng phương án B; d=không -> T3b đổi sang "giữ pasta splice nhưng bỏ holder" (chỉ T3a); e=không -> bỏ T3a; g=không -> T2 phải truyền `--process` cho exec.

**Kết quả S1**:
- G1 PASS: `/usr/share/containers/seccomp.json` 17525 B, sha256 `886ae167646b7e5db381ecf7c31e6de720a8e8da15cf3202fe1f67f424af2b75`. G2 PASS: crun 1.21 `+SECCOMP`. G3 PASS: `lo` UP. G4 PASS: setns + SCM_RIGHTS.
- G5 PASS: pasta attach sau start (pid file 24-30 ms). S1-h: TERM dừng trong 12 ms.
- G6 một phần: exec thừa kế caps + seccomp nhưng `NoNewPrivs=0` -> cần `crun exec --no-new-privs`.
- seccomp podman cho phép `unshare`/`mount`/`keyctl`/`ptrace`: người dùng chọn GIỮ y podman để chạy lồng được -> bất biến của T2 phải sửa theo.
- pasta không có cờ giảm RAM (bỏ ứng viên 7).

## Task 1: Stop tức thì
- **Phụ thuộc**: S1-h.
- **File**: `crates/node/src/crun_direct/mod.rs` (chuỗi init trong hàm dựng OCI spec, hàm `stop`), test trong cùng file.
- [x] Test đỏ (unit, thuần): hằng `INIT_ARGS` phải chứa `& wait` và không chứa `sleep 60; done` foreground; test IT ghi lại thời gian stop.
- [x] Đổi init: `trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done` (đưa thành `const INIT_SCRIPT`). Thức dậy 1 lần/giờ thay vì 1 phút (giúp T6 bỏ qua đo khi rảnh).
- [x] `stop`: poll đầu tiên sau 20 ms, rồi 100 ms (giữ trần `min(timeout,10)` + KILL như cũ). Không đổi ngữ nghĩa: TERM chỉ tới init như podman.
- [x] Sandbox cũ đang chạy vẫn dùng init cũ cho tới restart (không tự restart).
- **Done-when**: `cargo test --offline -p ctnode crun_direct::` pass; IT host: stop p50 <= 300 ms (trước ~3077), n=12, bằng `scripts/bench/small-hw`.
- [x] Commit `perf(crun): stop returns as soon as init handles TERM`.
- Đo T1 (debug, 1 lõi/1 GiB, n=10, script tạm vì T0 chưa làm): stop p50/p95 Direct 3059/3096 -> 49/162 ms; Allowlist 3050/3078 -> 37/144 ms.

## Task 2: Caps podman rootless + seccomp mặc định (cùng một commit)
- **Phụ thuộc**: T1, S1-a/b/g. Review bảo mật Opus.
- **File**: mới `crates/node/src/crun_direct/seccomp.rs`, mới `crates/node/src/crun_direct/seccomp_default.json` (dữ liệu nhúng `include_str!`), `crates/node/src/crun_direct/mod.rs` (khối `capabilities`, chèn `linux.seccomp`, `mod seccomp;`, dòng doctor nếu có), test.
- [x] Hằng `DEFAULT_CAPS` = `CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_FSETID, CAP_KILL, CAP_NET_BIND_SERVICE, CAP_SETFCAP, CAP_SETGID, CAP_SETPCAP, CAP_SETUID, CAP_SYS_CHROOT` (11). Đặt vào `bounding`, `effective`, `permitted`; `inheritable` và `ambient` rỗng (giống podman 4+). Giữ `noNewPrivileges: true`. Holder netns (nếu còn sau T3a) giữ caps rỗng.
- [x] Seccomp phương án A (S1-b có file): sao chép NGUYÊN VĂN `/usr/share/containers/seccomp.json` local vào `seccomp_default.json` (ghi nguồn + sha256 + version containers-common ở đầu `seccomp.rs`). `seccomp.rs`: hàm thuần `oci_profile(caps: &[&str], arch: &str) -> serde_json::Value` chuyển định dạng containers -> OCI: `defaultAction`, `defaultErrnoRet`, `architectures` theo `archMap` của arch hiện tại, giữ rule có `includes.caps ⊆ caps` (hoặc rỗng) và `includes.arches` khớp, bỏ rule có `excludes.caps ∩ caps ≠ ∅` hoặc `excludes.arches` khớp, giữ `args`/`errnoRet`.
- [ ] Phương án B (không dùng: có file local): viết tay profile allowlist = danh sách syscall của podman (từ man `containers.conf`/nguồn local khác nếu có), nếu không đủ nguồn local: DỪNG, báo main (không đoán danh sách).
- [x] Bất biến bắt buộc (test thuần trên `oci_profile(DEFAULT_CAPS,"x86_64")` và `"aarch64"`): `defaultAction` là ERRNO; KHÔNG cho phép `mount`, `umount2`, `pivot_root`, `kexec_load`, `bpf`, `perf_event_open`, `keyctl`, `add_key`, `request_key`, `ptrace` (nếu profile gốc chặn), `unshare`/`clone` cờ `CLONE_NEWUSER` (rule args); cho phép `read`, `write`, `chown`, `setuid`, `setgid`, `chroot`, `clone` thường. Sai bất biến -> test đỏ.
- [x] Fail-closed: crun không có `+SECCOMP` (S1-a) -> create từ chối `Unavailable("crun built without seccomp")`, doctor báo; KHÔNG âm thầm chạy không seccomp.
- [x] Exec: nếu S1-g cho thấy `crun exec` không thừa kế caps/seccomp, truyền `--process <bundle>/exec-process.json` sinh từ cùng hàm. Test IT kiểm exec.
- [x] IT host (thay Task "app thật cần caps"): trong sandbox busybox/alpine: `adduser -D u1 && chown u1 /work/f && su u1 -c id` (SETUID/SETGID/CHOWN), `nc -l -p 80` bind cổng < 1024 (NET_BIND_SERVICE), `chroot / true`; âm: `mount -t tmpfs x /mnt` lỗi EPERM, `unshare -U true` lỗi, `grep CapEff /proc/self/status` = mask 11 caps (`00000000800405fb`: bit 0,1,3,4,5,6,7,8,10,18,31), host thấy file chown thuộc subuid (không phải uid thật host). postgres/nginx chỉ thử nếu image có sẵn trong store local (không pull).
  - Đã chạy (Direct + Allowlist): PASS CapEff `00000000800405fb`, NNP 1, Seccomp 2, `chown 1000` trong `/work` (host 100999), bind cổng 80, `chroot /`, `unshare -U`, mount tmpfs trong userns lồng; âm PASS: mount ở userns gốc, ghi secret ro và `/etc/hosts`. FAIL (task storage): `chown` trên rootfs, `adduser`, `su u1`. Không thử postgres/nginx.
- [x] Ghi chú doc: `su`/`sudo` từ user thường bị `noNewPrivileges` chặn (khác podman mặc định) — chấp nhận, ghi vào dòng doctor/README.
- Thực tế (người dùng chọn giữ y podman để chạy lồng): `mount`/`unshare`/`clone NEWUSER`/`keyctl`/`ptrace` được phép, thay bất biến chặn ở trên; exec dùng `crun exec --no-new-privs` (không cần `--process`); phương án B không dùng.
- Còn mở: rootfs `fuse-overlayfs` chạy ngoài userns sandbox -> `chown` sang uid khác lỗi EPERM, uid khác root không exec được file image (`/work` bind chown được). Cần task storage riêng. Create p50 xem báo cáo T2.
- **Done-when**: `cargo test --offline -p ctnode crun_direct::seccomp` và `crun_direct::` pass; IT liệt kê từng lệnh dương/âm với exit code; create p50 không tăng quá 5 ms (seccomp nạp mỗi lần).
- [x] Commit `feat(crun)!: podman rootless default caps with default seccomp profile`.

## Task 3a: Bỏ holder container, pasta attach sau `crun start` (Direct và Allowlist)
- **T3a' BỎ (2026-12-24, theo số đo)**: xoá holder nền làm xong + review Opus (TB=2 race xoá nhầm holder cùng tên, đã sửa) nhưng A/B 3 lượt máy rảnh không cho p95 giảm ổn định >= 10% (R1 -14%/+8%, R2 +86%/+14%, R3 -15%/-30%); không đáng thêm code + rủi ro. Nhánh `perf/t3a` (fbc06dd) đã xoá. Ghi nhận: create đã chiếm id nguyên tử bằng `create_dir(bundle)`; restart/start cùng id chưa có khoá (task riêng).
- **ĐÃ THAY bằng T3a' (plan rootfs)**: holder giữ làm nguồn userns(+netns) mọi chế độ; chỉ đưa `crun delete` holder ra khỏi đường găng. Nội dung dưới đây chỉ để tham khảo.
- **Phụ thuộc**: T2, S1-e. Review bảo mật Opus (netns).
- **File**: `crates/node/src/crun_direct/mod.rs` (`start_network_holder`, `spawn_network`, `start_ns_holder`, `delete_ns_holder`, `sweep_netns_holders`, đường create/start/restart/bring_up), `crates/node/src/crun_direct/net.rs` (`build_pasta_args_*`, `PastaHandle`), test.
- [ ] Create: crun tự tạo userns (+ uidMappings) và netns mới; sau `crun start` (init đã dumpable) gọi pasta attach vào `/proc/<init>/ns/{user,net}`; pasta chưa sẵn sàng -> `crun delete --force` + lỗi (fail closed, như nay).
- [ ] Xoá holder và `netholder/`; giữ `sweep_netns_holders` một vòng để dọn rác cũ (đổi thành chỉ dọn, không tạo) — hoặc xoá nếu core-cut đã bỏ; ghi rõ.
- [ ] Kiểm pid: lấy pid từ `crun state` sau start, xác minh `/proc/<pid>/ns/net` khác netns daemon (`own_ns` hiện có) trước khi attach.
- [ ] TDD: test thuần args attach theo pid; IT: Direct `wget` ra ngoài OK; Allowlist proxy OK; restart + daemon restart (bring_up) vẫn có mạng.
- **Done-when**: `cargo test --offline -p ctnode crun_direct::net` + `crun_direct::` pass; IT create p50 Direct <= 90 ms (trước 143), không còn tiến trình/thư mục holder (`ls <state>/crun/bundles/*/netholder` rỗng).
- [ ] Commit `perf(crun): attach pasta to the sandbox after start, drop the netns holder`.

## Task 3b: Allowlist không pasta (bind listener trong netns sandbox, fd về daemon)
- **Sửa theo plan rootfs (T3b')**: helper nhận fd user/net đã ghim của holder (kế thừa) thay vì `--pid`, chạy trước `crun create`, là op `bind` của `ctnode __userns` (R1); phụ thuộc R5 thay cho T3a.
- **Phụ thuộc**: T3a, S1-c/d. Review bảo mật Opus.
- **File**: mới `crates/node/src/crun_direct/nsbind.rs`, `crates/node/src/main.rs` (subcommand ẩn `__nsbind` xử lý ĐẦU `main` trước khi dựng tokio), `crates/node/src/crun_direct/net.rs` (`LoopbackForwarder::from_listener`), `crates/node/src/crun_direct/mod.rs` (nhánh `ProxyAllowlist` của network setup + bring_up), test.
- [x] `__nsbind --pid <p> --port <a>[,<b>] --fd <n>`: process mới (đơn luồng) mở `/proc/<p>/ns/user` + `/proc/<p>/ns/net`, `setns` user rồi net (libc), tạo `TcpListener` `127.0.0.1:<port>` (backlog 128, CLOEXEC), gửi fd qua `SCM_RIGHTS` trên socketpair kế thừa `--fd`, thoát 0. Không đọc gì khác; argv chỉ số. Timeout 2 s phía daemon.
- [x] Daemon: nhận fd -> `std::net::TcpListener::from_raw_fd` -> tokio -> `LoopbackForwarder` dùng listener này (accept trong netns sandbox, connect tới proxy từ IP `127.10.x.y` như cũ: giữ nhận diện của `SandboxTable`/proxy/pkgcache không đổi).
- [x] Sandbox Allowlist: không pasta, không route ra ngoài; netns chỉ `lo`. Nếu S1-c cho thấy lo DOWN: helper bật lo (ioctl SIOCSIFFLAGS) trước bind.
- [x] Daemon restart: bring_up chạy lại `__nsbind` cho mỗi sandbox Allowlist đang chạy (fd cũ chết cùng daemon -> cổng trống).
- [x] Bất biến an toàn (test IT): từ sandbox Allowlist `wget http://1.1.1.1` (không proxy) thất bại; chỉ cổng proxy/pkgcache nghe trên 127.0.0.1; host không có cổng TCP mới mở (`ss -ltn` trước/sau giống nhau); sandbox A không kết nối được listener của B.
- [x] TDD: test thuần parse argv `__nsbind` (từ chối port 0, pid không số); test unit gửi/nhận fd qua socketpair trong cùng tiến trình (không setns).
- **Kết quả T3b' (2026-12-24)**: op `__userns bind` (không tạo `nsbind.rs`); `lo` đã UP sẵn. RSS/sandbox Allowlist 20374 -> 2014 kB; create p50 145 -> 82 ms (đích <= 70 của plan chưa đạt; lượt đo main lúc load ~2); exec p50 17 -> 12 ms; stop p50 40 -> 32 ms. Chưa IT tải gói qua pkgcache cổng 3129 (chỉ thấy listener).
- **Done-when**: `cargo test --offline -p ctnode nsbind` + `crun_direct::` + `wire::` + `egress::` pass; IT Allowlist: create p50 <= 70 ms (trước 133), RAM mỗi sandbox <= 4 MB (trước ~18), proxy allow/deny đúng như `it_proxy`.
- [ ] Commit `perf(crun)!: allowlist sandboxes get loopback-only netns without pasta`.

## Task 4: Egress `none`
- **Sửa theo plan rootfs (T4')**: None vẫn tạo holder (chỉ userns, cho mount rootfs); netns do crun tạo mới. Đích create None <= 90 ms (thay 60).
- **Phụ thuộc**: T3b. Review bảo mật Opus.
- **File**: `crates/common/src/limits.rs` (`EgressPolicy::None`, serde `none`), `crates/common/src/sbspec.rs` (`egress: none`, docker `--network none` nếu parser có), `crates/node/src/crun_direct/net.rs` (`resolve_egress_mode`), `crates/node/src/crun_direct/mod.rs` (meta `"none"`, restart parse map tường minh 3 giá trị, giá trị lạ -> lỗi chứ không phải allowlist), `crates/node/src/podman/*` (`--network=none`), `crates/node/src/runsc_direct.rs`, `crates/node/src/local.rs`, `crates/node/src/spec/*`, `crates/node/src/wire.rs`/`egress/*` (match thêm nhánh), `crates/node/src/front/{cli.rs,mcp.rs}` (giá trị cho phép), test.
- [x] Builder grep `EgressPolicy::` toàn `crates/` -> mọi `match` thêm nhánh `None` (compiler bắt). Không dùng `_ =>` mới.
- [x] None: không pasta, không nsbind, không `/etc/resolv.conf`, `/etc/hosts` chỉ localhost; không env proxy; pkgcache tắt.
- [x] TDD: serde round-trip `"none"`; meta `"none"` -> restart vẫn None (test đỏ trên code cũ vì `_ => ProxyAllowlist`); IT: trong sandbox None chỉ có `lo`, `wget` mọi đích thất bại.
- **Done-when**: `cargo test --offline -p ctcommon` + `-p ctnode crun_direct:: spec:: podman::` pass; IT create None p50 <= 60 ms, RAM <= 3 MB/sandbox.
- **Kết quả T4'** (2026-12-24, alpine, p50 n=12): create None 78 ms, RSS 1986 KB/sandbox, exec 12 ms, stop 32 ms; trong sandbox chỉ `lo`, không pasta; restart/daemon restart giữ None. CLI: `sb create --egress none`; MCP chưa có lựa chọn này.
- [x] Commit `feat(egress): none mode (no network) for all drivers`.

## Task 5: Admission tính overhead mỗi sandbox
- **Phụ thuộc**: T4. Song song T6/T7.
- **File**: `crates/node/src/standalone.rs` (cfg toml, `Entry`, `reserve`, `seed`, `used`), test cùng file; `crates/node/src/front/cli.rs` chỉ nếu test admission ở đó cần dựng lại.
- [x] Cfg mới `overhead_mib_direct` (mặc định 24, kẹp 0..=256), `overhead_mib_allowlist` (mặc định 4 sau T3b), `overhead_mib_none` (mặc định 3). Giá trị ngoài khoảng -> kẹp + 1 cảnh báo (theo "tunables in data, self-heal").
- [x] `reserve`: tổng mem = Σ(memory_bytes + overhead theo egress). `seed` sandbox có sẵn: egress đọc từ inspect/label; không đọc được -> dùng overhead lớn nhất (an toàn).
- [x] `used()`/hiển thị: báo riêng phần overhead để người dùng hiểu vì sao còn ít hơn.
- [x] TDD: máy giả usable 512 MiB, sandbox 128 MiB Direct: 4 cái = 608 > 512 -> cái thứ 4 bị từ chối (code cũ nhận 4 -> đỏ); None 3 MiB -> 3 cái vẫn vừa.
- **Done-when**: `cargo test --offline -p ctnode standalone::` + `front::cli` pass.
- [x] Commit `fix(standalone): admission counts per-sandbox network overhead`.

## Task 6: Monitor đĩa rẻ hơn
- **Phụ thuộc**: T1 (init thức 1 lần/giờ). Song song T2-T5 (khác hàm; xung đột text -> rebase).
- **File**: `crates/node/src/monitor.rs` (`du_run`, `WorkMeter::measure`, struct state), `crates/node/src/crun_direct/mod.rs` (chỉ `disk_meter`, `du_access`), test.
- [x] Bỏ 2 tiến trình bọc `nice`/`ionice`: đặt `setpriority(PRIO_PROCESS,0,19)` + `ioprio_set(IOPRIO_CLASS_IDLE)` (libc `syscall`) trong `pre_exec` của lệnh `nsenter`/`du`. Mỗi lần đo 2 exec thay vì 4.
- [x] Bỏ qua đo khi rảnh: `IdleFn(key) -> Option<u64>` trả `usage_usec` từ `<cgroup>/cpu.stat`. Bỏ qua `du` (giữ cache) khi: lần đo trước thành công, `usage_usec` không đổi, không có `bump` (API ghi) từ lần đo trước, và tuổi cache < `6 × interval`. Đọc cpu.stat lỗi -> đo như cũ (fail closed). `console.log` do sandbox ghi đều tốn CPU trong cgroup -> bị bắt.
- [x] Phân tích lách (ghi vào doc comment, có test): ghi qua `mmap` -> page fault tính CPU vào cgroup; writeback trễ không đổi `st_blocks` đã cấp phát (delalloc được tính trong `stat`); tiến trình ngoài cgroup ghi vào upper (fuse-overlayfs là tiến trình host): chỉ phục vụ syscall của sandbox -> sandbox vẫn tốn CPU. Rủi ro còn lại: ghi rất nhỏ trong < 1 µs CPU — chặn bằng trần tuổi 6×interval.
- [x] Không thêm khoảng đo thích ứng theo quota (overshoot = tốc độ ghi × khoảng; không đáng rủi ro).
- [x] TDD: meter giả với IdleFn trả cùng giá trị -> lần 2 không chạy `du` (đỏ trên code cũ); giá trị đổi -> chạy; IdleFn lỗi -> chạy; quá 6×interval -> chạy; test cũ `crun_monitor_stops_over_cap*` (core.rs) vẫn xanh.
- **Done-when**: `cargo test --offline -p ctnode monitor::` + `core::crun_monitor` pass; IT CPU nền 60 s N=8 × 20k file <= 2% (trước 8,5%), N=8 rỗng <= 1% (trước 2,9%).
- [x] Commit `perf(monitor): skip du for idle sandboxes, no nice/ionice wrappers`.

## Task 7: exec Allowlist (điều tra, sửa nếu nhỏ)
- **Phụ thuộc**: T3b (holder + pasta có thể là nguyên nhân). Đo lại trước; Allowlist exec <= 1,5× Direct thì đóng Task, chỉ ghi số.
- **File**: chỉ đọc; nếu sửa: `crates/node/src/crun_direct/mod.rs` (`exec`).
- [ ] `strace -f -tt -e trace=process,setns,openat` một `crun exec` trên mỗi chế độ (host, systemd-run scope), so khoảng cách lớn nhất. Ghi nguyên nhân + bằng chứng.
- [ ] Sửa chỉ khi < 30 dòng và không đổi bảo mật; khác thì ghi task mới qua main.
- **Done-when**: báo cáo nguyên nhân hoặc "đã hết sau T3b" kèm số n=12.
- [ ] Commit (nếu sửa) `perf(crun): <nguyên nhân>`.

## Task 8: Kiểm cuối + bảng số
- **Phụ thuộc**: tất cả.
- [ ] Full suite MỘT lần, nền, log file: `timeout 2700 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo test --offline --workspace > <scratch>/full.log 2>&1`; 0 failed; trích `test result:`.
- [ ] Bench release main sau cùng vs `ad50e0f` (cùng script, cùng profile): bảng create/exec/stop p50-p90 theo 3 chế độ, RAM/sandbox, CPU nền, số sandbox 128 MiB vừa máy 1 GiB. Ghi vào `scripts/bench/small-hw/README.md`.
- **Done-when**: 0 failed; bảng có đủ cột trước/sau.
- [ ] Commit `docs(bench): small-hardware results`.

## Bỏ / không làm (lý do)
- Khoảng đo đĩa thích ứng theo quota: tăng overshoot tỉ lệ thời gian; lợi ích đã có từ bỏ đo khi rảnh.
- Cờ RAM của pasta (ứng viên 7): gộp vào S1-f; sau T3b chỉ Direct còn pasta, chỉ làm nếu S1-f có cờ giảm >= 30% RSS.
- Task riêng "app thật cần caps": gộp vào IT của T2.

## Rủi ro bắt buộc
- **Kiểm quyền phía daemon**: không Task nào nới kiểm socket cli/mcp/admin; `__nsbind` là subcommand ẩn nhưng ai chạy được binary cũng chỉ setns được vào ns mà uid đó đã sở hữu (kernel kiểm) -> không leo quyền; vẫn từ chối pid không phải init sandbox do daemon quản (daemon truyền pid lấy từ `crun state`, helper kiểm `/proc/<pid>/ns/net` != netns của chính nó).
- **Caps mở rộng bề mặt**: 11 caps chỉ hiệu lực trong userns sandbox; seccomp phải vào CÙNG commit (T2), không được merge caps trước seccomp. Fail closed khi crun thiếu seccomp. Reviewer Opus đối chiếu bất biến chặn `mount/unshare(CLONE_NEWUSER)/keyctl/bpf`. DAC_OVERRIDE/CHOWN chỉ trên file thuộc dải subuid của sandbox; bind mount host (`/work`, secrets ro) vẫn theo quyền host -> kiểm IT: root sandbox không ghi được secret ro, không đọc file host ngoài mount.
- **Thao tác lên chính mình / dữ liệu sẵn có**: sandbox đang chạy giữ init/caps cũ cho tới restart; restart áp spec mới. Meta egress cũ (`direct`/`proxy_allowlist`) đọc đúng; giá trị lạ -> lỗi, không hạ về allowlist âm thầm (T4). Không tự stop/restart sandbox của người dùng.
- **Netns**: T3b đổi chỗ listener vào netns sandbox -> host không còn cổng nghe mới; IT so `ss -ltn`. Sandbox A/B cô lập (test). Lỗi nsbind -> create thất bại + dọn (fail closed).
- **Bí mật không vào log/audit**: log nsbind/seccomp chỉ id + pid + cổng; không log env sandbox (chứa proxy URL, secret mount path ok nhưng không nội dung). IT không đọc file secret thật.
- **Monitor fail-open?** Không: mọi lỗi đọc cpu.stat -> đo thật; trần tuổi cache bắt buộc.

## Giả định chưa kiểm chứng (S1 kiểm)
- G1: `/usr/share/containers/seccomp.json` có trên host (podman đã cài) -> nguồn seccomp không cần tải.
- G2: crun host build có `+SECCOMP`.
- G3: crun bật `lo` trong netns mới.
- G4: setns userns+netns của container đã start chạy được dưới `apparmor_restrict_unprivileged_userns=1` (spike cũ: `nsenter -U` chạy được; netns chưa thử).
- G5: pasta attach vào init container sau start được như attach vào holder.
- G6: `crun exec` thừa kế caps + seccomp của config.json.
- G7: con số đích (create <= 70/90 ms, RAM <= 4 MB) là ước lượng từ phân rã thời gian, chưa đo.

## Câu hỏi để người dùng quyết (mặc định đã chọn, không chặn Task)
- Q1: `noNewPrivileges` giữ (theo yêu cầu) -> `su`/`sudo` từ user thường trong sandbox không leo được root (podman mặc định cho phép). Mặc định: giữ, ghi rõ trong doctor/README.
- Q2: Egress mặc định khi spec không ghi: giữ `proxy_allowlist` (mặc định: giữ; `none` chỉ khi yêu cầu).
- Q3: Overhead admission dùng hằng mặc định (24/4/3 MiB) hay đo RSS thật lúc chạy? Mặc định: hằng + kẹp, đo thật để sau.
