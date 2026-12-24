# Plan: rootfs như Linux thật cho mọi uid (overlay kernel trong userns sandbox)

- **Mục tiêu**: trong sandbox crun-direct rootless, mọi uid dùng rootfs như máy Linux thật (`chown`, `su`, `adduser`, app tự đổi uid như postgres/nginx/sshd), không sudo, không FUSE, không tiến trình phụ mỗi sandbox.
- **Cách đã chọn (B, spike chạy thật)**: trong `pre_exec` của `crun create`: `setns(userns holder)` -> `setns(netns holder)` (nếu có) -> `unshare(CLONE_NEWNS)` -> mount `/` `MS_REC|MS_PRIVATE` -> [tmpfs ram] -> mount overlay kernel `userxattr` lên `<bundle>/rootfs` -> exec crun. Config bỏ namespace `user` (+ `uidMappings`) và bỏ `network` khi đã join netns holder. Spike: create +~0 ms, RAM -~2 MB (bỏ fuse-overlayfs), chown/su/adduser/mv chạy, host không thấy mount, `mount`/`umount /` trong sandbox bị từ chối, `crun exec/state/delete` từ host như cũ. Script spike: `/tmp/claude-1000/s/310411449116/scratchpad/rootfs-uid/b.py`, `c.py`.
- **Loại bỏ**: A (crun mount overlay lên `/` qua hook) không chạy; C (fuse-overlayfs trong userns) chạy nhưng tiến trình fuse sót sau delete, +2 MB.
- **Chạy SAU** plan perf `2026-12-24-small-hw-perf-safety.md` T2 (caps + seccomp) merge. Thay cho T3a của plan perf; T3b/T4/T6 của plan perf sửa theo (mục "Thay đổi với plan perf"). Số dòng dưới đây đọc trên cây hiện tại; T2 perf đổi dòng `mod.rs` -> builder **grep theo tên hàm/chuỗi**.

## Bằng chứng đã xác nhận (file:dòng, cây hiện tại)

- Mount rootfs trên host, ngoài userns: `storage.rs:515-622` `mount_rootfs` (kernel overlay -> lỗi quyền -> fallback fuse-overlayfs `:564-605`); gọi duy nhất ở `mod.rs:1750-1770` (`create`). Restart KHÔNG mount lại: `mod.rs:2060-2207` chỉ `rewrite_namespaces` + `crun create` trên `root.path` cũ (mount host còn sống) -> sau reboot/fuse chết thì restart hỏng (lỗi sẵn có, B sửa luôn vì mount lại mỗi lần).
- Holder userns+netns: `spawn_network` `mod.rs:1373-1423` chỉ dùng khi `plan.is_multi_uid()`; `start_ns_holder` `:1426-1502` (crun container `sleep 60`, caps rỗng, mapping của plan); fd user/net được ghim `pasta.pin_namespaces` `:1416`, holder xoá ngay `:1420`. Mode `None`: KHÔNG holder (`start_network_holder` `:1274-1276`; `create` `:1847`).
- Spec: `build_oci_spec` `mod.rs:531-612` (netns path `:582-585`, user ns path hoặc mới + `uidMappings` `:595-611`); `rewrite_namespaces` `:202-232` (restart).
- Giải nén layer: `image_store.rs:1250-1360` `unpack_tar_reader`: `set_preserve_permissions(true)`, không `preserve_ownerships`, `set_unpack_xattrs(false)`; whiteout `.wh.*` chỉ được kiểm tên `:1271-1285` rồi ghi nguyên văn thành file; bỏ block/char/fifo `:1350`. Chạy trong daemon (`unpack_layer` `:537-590`, `spawn_blocking`).
- Xoá bundle: `uidmap.rs:310-360` `remove_dir_all_rootless`: `std::fs::remove_dir_all` -> `unshare --user --map-auto rm -rf` -> `podman unshare rm -rf`.
- Đo đĩa: `du_access` `mod.rs:1062-1095` (chạy: `nsenter -U --preserve-credentials -t <init>`; dừng: `DuAccess::Stopped` chạy `du` từ host -> sau B không đọc được thư mục 0700 thuộc sub-uid). `disk_meter` `:1098-1111`.
- `commit_upper_to`/`commit_upper_to_dir` (`storage.rs:124`, `:795`): KHÔNG có caller ngoài test (grep toàn `crates/`).
- Layer GC: `try_lock_layer_gc` (`storage.rs:204`) không có caller ngoài test -> hiện không có GC layer.
- `RamEphemeral` chỉ bật qua env `CTNODE_CRUN_RAM_UPPER_MAX_BYTES` (`mod.rs:110-122`).

## Repo CHƯA có (không giả định)

- Module setns/userns dùng chung; subcommand ẩn chạy trong userns; layout layer v2 (chủ sở hữu thật + whiteout chuẩn overlay); trường `rootfs_layout`/`layers` trong `meta.json`; migrate bundle cũ; IT uid khác 0 trên rootfs.
- Upper trên ext4 (spike chạy trên fs hiện tại của scratchpad), seccomp+caps T2 + `/work` + secrets + pasta thật cùng lúc với B, `crun pause/update`, daemon dưới systemd service: CHƯA thử -> Spike R-S.

## Quyết định thiết kế (mặc định, lý do)

1. **Nguồn userns mỗi sandbox = holder crun cho MỌI chế độ mạng** (cả `None`): userns phải do crun tạo (crun có profile AppArmor cho userns; userns do ctnode/`unshare` tạo bị `apparmor_restrict_unprivileged_userns` tước caps -> không mount được). Holder tạo -> ghim fd user (+ net nếu có mạng) -> xoá holder. Giữ userns riêng mỗi sandbox (an toàn hơn podman rootless vốn dùng chung một userns); chung userns = câu hỏi Q1.
2. **`None`**: holder chỉ dùng cho userns; netns để crun tạo mới (giữ `{"type":"network"}` không path) -> chỉ `lo`.
3. **Userns bảo trì dùng chung của daemon (`MaintUserns`)**: tạo lười 1 lần bằng holder crun cùng mapping, ghim fd, xoá holder -> 0 tiến trình, sống tới khi daemon tắt. Dùng cho: giải nén layer, xoá bundle, đo/migrate upper của sandbox đã dừng. Mapping giống hệt userns sandbox (cùng `IdMapPlan`) -> cùng uid host.
4. **Helper trong userns = subcommand ẩn `ctnode __userns <op>`** (xử lý ĐẦU `main`, trước tokio, đơn luồng): daemon spawn `current_exe()` với fd userns kế thừa, `pre_exec` `setns(fd, CLONE_NEWUSER)`. Op: `unpack`, `rm`, `wh-migrate`. Không dùng shell `rm`/`unshare --map-auto`/`podman unshare` nữa.
5. **Rootfs gắn với vòng đời container**: không còn mount trên host; container chết -> overlay tự gỡ. `remove` không cần unmount (bundle layout 2). Restart mount lại mỗi lần từ `meta.json` (`rootfs_layout: 2`, `layers: [hex top->base]`, `upper_mode`).
6. **Layout layer v2 ở thư mục mới** (`image_layers_v2/<hex>`), giải nén trong `MaintUserns`: giữ uid/gid/mode từ tar; `.wh.X` -> chardev 0/0 `X`; `.wh..wh..opq` -> xattr `user.overlay.opaque=y` trên thư mục cha. Layer v1 cũ để nguyên (không xoá tự động); v2 giải nén lại từ blob trong `blobs/` (offline), thiếu blob mới pull.
7. **uid trong tar ngoài dải mapping** -> unpack lỗi rõ ràng (`image uses uid N, host subuid range only M`), không kẹp về 0 (kẹp làm sai quyền âm thầm).
8. **Bỏ fuse-overlayfs** (tạo mount) và `commit_upper_to*` (chết); giữ đường gỡ mount cũ (`unmount_and_cleanup`, `fusermount`) chỉ cho bundle layout 1 còn chạy lúc nâng cấp. Kernel < 5.11 (không `userxattr`) -> create từ chối + dòng doctor (fail closed).
9. **Daemon chạy root (`rootless=false`)**: giữ mount kernel overlay trên host như nay (không cần B); chỉ bỏ fallback fuse.

## Ràng buộc cho mọi builder

- Worktree: `git -C "/media/networld/11. Agents/projects/ctnode" worktree add ".worktrees/<task>" -b <branch>`; commit local, KHÔNG push, KHÔNG co-author.
- Cargo CHỈ trong devbox, offline, KHÔNG TẢI GÌ (thiếu crate/binary = dừng, báo). `B` = một trong `tc-p1-a|b|c` do main giao, không hai builder chung slot; `df -h /` trước build, >= 85% thì dừng. Trước mỗi lần test: `touch crates/*/src/lib.rs`.
  - Build: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo build --offline -p ctnode` và `... --no-default-features --features front-mcp`.
  - Test hẹp: `timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo test --offline -p ctnode <filter>`; log ra scratchpad, trích dòng `test result:`.
- IT host thật (crun/pasta thật, ngoài devbox): `CTNODE_HOME` = bản copy tạm từ `/tmp/claude-1000/s/310411449116/scratchpad/thin-t10/home` vào thư mục tạm riêng của Task (không ghi bản gốc); daemon dưới `systemd-run --user --scope -p MemoryMax=1G -p CPUQuota=100% -p TasksMax=16384 timeout 600 <bin> ...`; dừng daemon + xoá sandbox thử trước báo cáo. Không đọc `.env`/`*.pem`/creds. Script IT viết bằng Write (file), không heredoc dài, không `rm -rf` (kể cả trong chuỗi; dọn bằng lệnh `remove` của ctnode hoặc `find <dir> -delete` có đường dẫn tuyệt đối trong thư mục tạm của Task).
- `pre_exec` chỉ gọi syscall qua `libc` (async-signal-safe): mọi `CString`/chuỗi option dựng TRƯỚC `spawn`; không cấp phát, không log, không lock trong closure. Lỗi trả `io::Error::last_os_error()` -> spawn lỗi -> create lỗi (fail closed).
- TDD: test đỏ trên code cũ (trích output) -> xanh. Chỉ sửa trong tập file của Task; cần chạm ngoài: dừng, báo main.
- Review: R1, R3, R4, R5 -> `reviewer` Opus chuyên bảo mật; còn lại reviewer thường.

## Thứ tự & song song

```
R0 (main) -> R-S (spike, không merge) -> [perf T2 merged] -> R1 -> R2 -> R3 -> R4 -> R5 -> R6
                                                   perf T6 (monitor) ──────────────┘ (R5 cần T6 merged)
sau R3: perf T3a' -> T3b' -> T4' -> T5 (xem "Thay đổi với plan perf")
```
- R1 (userns + helper) là nền: R2 (image_store), R3 (mount trong ns), R5 (du/migrate) đều dùng.
- R2 chạm `image_store.rs` + `main.rs` (thêm op) -> song song được với R3 nếu R1 đã merge và R3 không chạm `image_store.rs`; nhưng IT của R3 cần layer v2 -> **R3 merge sau R2**. Mặc định chạy tuần tự để tránh xung đột `main.rs`/`userns.rs`.
- `crun_direct/mod.rs` bị R1, R3, R4, R5 chạm -> tuần tự.

## Task R0: Chuẩn bị (main)
- [x] Commit plan này + sửa đổi plan perf (`bash scripts/ops/commit-paths.sh "docs(plan): rootfs userns overlay" <2 file>` trong repo ctnode hoặc `git -C <repo> commit` các file docs) — builder worktree chỉ thấy cái đã commit.
- [x] Xác nhận perf T2 đã merge: `git -C <repo> log --oneline -5` ghi vào báo cáo.

## Spike R-S: Kiểm phần chưa thử (chỉ báo cáo, không merge code)
- **File**: chỉ scratchpad của builder, sửa từ `b.py`/`c.py` (copy, không sửa bản gốc). <= 20 phút. Chạy trên host thật (không devbox).
- [x] a. Upper + lower trên ext4 (thư mục trên `/` hoặc nơi `CTNODE_HOME` thật nằm; ghi `stat -f -c %T`), B chạy được; `df -T` của state_root thật.
- [x] b. B + config có caps 11 + seccomp của T2 (lấy từ nhánh/merge T2) + bind `/work` rw + secrets ro + pasta Direct và Allowlist thật: `adduser -D u1; chown u1 /home/u1; su u1 -c 'touch /home/u1/x'`; `/work` ghi được; secret ro không ghi được; `wget` ra ngoài (Direct) / qua proxy (Allowlist).
- [x] c. `crun pause`/`resume`, `crun update --memory` từ host trên container B.
- [x] d. Daemon giả lập dưới `systemd-run --user` dạng **service** (không `--scope`) -> B vẫn chạy (cgroup delegation).
- [x] e. Tạo whiteout: `mknod c 0 0` bằng user host (ngoài userns) có được không; trong `MaintUserns` có được không. `setfattr -n user.overlay.opaque -v y` trên thư mục thuộc sub-uid trong userns.
- [x] f. Bundle cũ trong bản copy `thin-t10/home`: upper chứa whiteout dạng nào (`find upper -name '.wh.*'`, `find upper -type c`, `getfattr -d -m - <dir>`); chủ sở hữu file upper; blob layer còn trong `blobs/` sau unpack không.
- [x] g. Holder: chỉ `crun create` (không `start`) có mở được `/proc/<pid>/ns/user` từ daemon không (nếu được: bớt ~1 lệnh crun mỗi create).
- [x] h. Đo create p50 n=12: hiện tại (host mount + fuse) vs B, Direct/Allowlist/None; RSS: tổng tiến trình thuộc sandbox.
- **Done-when**: báo cáo 8 dòng a-h có/không + số. Quyết định: a/b/d = không -> DỪNG plan, báo main; e host = có -> R2 giải nén whiteout không cần userns cho ca single-uid; f quyết định nội dung `wh-migrate` (R5); g = có -> R3 dùng holder không start.

**Kết quả R-S** (script `/tmp/claude-1000/s/310411449116/scratchpad/rootfs-rs/`): a ext4 PASS (`~/.cache` trên `/dev/nvme0n1p2`); b T2+pasta PASS (Direct/Allowlist/None: su, `/work`, secret ro, Seccomp 2, NNP 1, mount bị chặn, `unshare -U` chạy, host 0 mount); c pause/update PASS; d `systemd-run --user` service PASS.
e whiteout chardev 0/0 + `user.overlay.opaque` tạo được cả ngoài/trong userns. f bundle fuse cũ: whiteout file = chr 0,0; opaque = xattr `user.fuseoverlayfs.opaque=y` + `.wh..wh..opq` + chr `.wh..opq` -> R5 migrate: đặt `user.overlay.opaque=y`, xoá 2 file đó (trong userns).
g holder PHẢI create+start (chưa start thì `/proc/<pid>/ns/user` Permission denied). h create p50 Direct 139->135, Allow 128->122, None 49->94 ms; RSS Direct 22,5->20,8 MB, None 3,8->2,2 MB.

## Task R1: Userns dùng chung + helper `__userns` (nền)
- **Phụ thuộc**: R-S, perf T2 merged. Review bảo mật Opus.
- **File**: mới `crates/node/src/crun_direct/userns.rs`; `crates/node/src/main.rs` (nhánh `__userns` đầu `main`, trước tokio); `crates/node/src/crun_direct/mod.rs` (`start_ns_holder` tách thành hàm trả fd ghim dùng chung; `mod userns;`; thay mọi `uidmap::remove_dir_all_rootless`); `crates/node/src/crun_direct/uidmap.rs` (bỏ nhánh `unshare --map-auto` + `podman unshare`); test.
- [x] `userns.rs`: `struct NsFds { user: OwnedFd, net: Option<OwnedFd> }`; `async fn holder_fds(drv, plan, with_net: bool) -> RtResult<NsFds>` (tạo holder, mở fd, kiểm khác ns của daemon như `spawn_network` `:1407-1413`, xoá holder); `MaintUserns` (lười, `tokio::sync::OnceCell`, lỗi không cache).
- [x] `fn setns_pre_exec(user: RawFd, net: Option<RawFd>) -> impl FnMut() -> io::Result<()>` (chỉ libc `setns`; user trước, net sau). Test thuần không cần.
- [x] `ctnode __userns rm --root <state_root> <path>`: kiểm `path` canonical nằm trong `<state_root>/bundles/l-*` hoặc thư mục `.tmp-*` của layer store; từ chối symlink ở gốc; `remove_dir_all` (không theo symlink). Exit code 0/1/2, stderr 1 dòng, không in nội dung file.
- [x] Daemon: `fn remove_tree(path)`: `std::fs::remove_dir_all` trước; EACCES/EPERM -> spawn `__userns rm` trong `MaintUserns` (timeout 60 s).
- [x] Holder vẫn caps rỗng, `noNewPrivileges`, không mount gì ngoài `/usr,/bin,/lib,/lib64` ro (như nay).
- [x] TDD: test thuần kiểm path (`/etc`, `../`, symlink, bundle không `l-` -> từ chối; đỏ khi chưa có hàm); test unit `__userns` argv parse; IT host: tạo bundle có thư mục 0700 thuộc sub-uid (qua `MaintUserns` `mkdir`+`chown`) -> `remove_tree` xoá sạch, `std` một mình thì lỗi.
- **Done-when**: `cargo test --offline -p ctnode crun_direct::userns` + `crun_direct::uidmap` + `crun_direct::` pass; 2 build xanh; IT dòng "rm subuid dir ok"; `grep -rn "map-auto\|podman.*unshare" crates/node/src/crun_direct` rỗng.
- [x] Commit `feat(crun): shared maintenance userns and __userns helper`.

## Task R2: Layer v2 giữ uid + whiteout chuẩn overlay
- **Phụ thuộc**: R1. Review thường (+ phần tar: kiểm traversal giữ nguyên).
- **File**: `crates/node/src/crun_direct/image_store.rs` (`unpack_layer`, `unpack_tar_reader`, `get_cached`, `layer_dir`), `crates/node/src/paths.rs` hoặc nơi định nghĩa `HomeLayout::image_layers_dir` (thêm `image_layers_v2_dir`; builder grep `fn image_layers_dir`), `crates/node/src/main.rs` (op `unpack`), `crates/node/src/crun_direct/userns.rs` (spawn op), test.
- [x] `unpack_tar_reader(.., mode: UnpackMode::{V1Legacy, V2})`: V2 = `set_preserve_ownerships(true)`, `.wh.X` -> `mknod(X, S_IFCHR, 0)` (sau khi `sanitize_tar_path` + `ensure_no_symlink_ancestors` như cũ), `.wh..wh..opq` -> `setxattr(dir, "user.overlay.opaque", "y")`; vẫn bỏ block/char/fifo khác; giữ trần `max_unpacked_bytes`; bỏ bit setuid/setgid? KHÔNG (cần cho `su`; `noNewPrivileges` + quyền 0700 của store giới hạn) — ghi lý do trong doc comment.
- [x] `ctnode __userns unpack --blob <p> --media <t> --dest <tmpdir> --max <n>`: chạy trong `MaintUserns`, dest phải là `.tmp-*` trong `image_layers_v2_dir`; daemon rename atomic như cũ (lock `<hex>.unpack.lock` giữ ở daemon).
- [x] uid/gid tar ngoài mapping -> lỗi rõ (mục quyết định 7). Single-uid plan (không subuid) -> giải nén trong daemon, ownership bỏ, whiteout theo R-S/e.
- [x] `get_cached`: chỉ coi là có khi đủ layer trong v2; thiếu -> giải nén lại từ blob nếu blob còn (không mạng), thiếu blob -> pull. Không xoá `image_layers` v1.
- [x] Thư mục `image_layers_v2_dir` tạo mode 0700.
- [x] TDD: tar giả có `etc/passwd` uid 0, `var/lib/pg` uid 999 mode 0700, `a/.wh.b`, `c/.wh..wh..opq` -> sau unpack (IT host trong userns): uid/mode đúng (đọc trong userns), `a/b` là char 0/0, `c` có xattr; test cũ traversal/symlink/`.wh...` vẫn đỏ đúng chỗ; uid 200000 -> lỗi.
- **Done-when**: `cargo test --offline -p ctnode crun_direct::image_store` pass (unit); IT host 4 dòng trên ok; 2 build xanh.
- [x] Commit `feat(image): v2 layers keep owners and use overlay-native whiteouts`.

## Task R3: Mount rootfs trong ns của sandbox (create + restart)
- **Phụ thuộc**: R2. Review bảo mật Opus (namespace, mount).
- **File**: `crates/node/src/crun_direct/storage.rs` (mới `OverlayPlan` + `fn apply_in_child(&OverlayPlan) -> io::Result<()>`; `RootfsMount` -> `RootfsLease` chỉ giữ `LayerUseLock`), `crates/node/src/crun_direct/mod.rs` (`create`, `restart`, `run_crun_create` nhận `Option<(NsFds, OverlayPlan)>`, `build_oci_spec`, `rewrite_namespaces`, `start_network_holder`/`spawn_network` lấy fd từ `userns::holder_fds` cho mọi chế độ, `bundle_meta` thêm `rootfs_layout`/`layers`/`upper_mode`, `remove` bỏ unmount cho layout 2, `ActiveSandboxGuards`), test.
- [x] `OverlayPlan::new(bundle, lowers, upper_mode)`: dựng sẵn CString target/options (`lowerdir=..,upperdir=..,workdir=..,userxattr`, dùng `escape_overlay_path`/`build_overlay_mount_options` có sẵn), tmpfs options khi `RamEphemeral`. Tạo thư mục `rootfs/upper/ovl_work` TRƯỚC spawn (từ host).
- [x] `apply_in_child`: `unshare(CLONE_NEWNS)` -> `mount(NULL,"/",NULL,MS_REC|MS_PRIVATE)` -> [tmpfs `ram` + `mkdir ram/upper`, `ram/ovl_work`] -> `mount("overlay", rootfs, "overlay", MS_NODEV, opts)`. Chỉ syscall.
- [x] `run_crun_create`: `pre_exec` = `setns_pre_exec(user, net)` rồi `apply_in_child`. Holder cho MỌI chế độ (None: `with_net=false`). Netns Direct/Allowlist = netns holder (pasta gắn như nay), fd net ghim trong `NetGuard`; None: chỉ fd user, giữ trong guard tới khi container chạy (rồi có thể thả).
- [x] `build_oci_spec`/`rewrite_namespaces` chế độ B: không có entry `user`, không `uidMappings/gidMappings`; không entry `network` khi đã join netns holder; None giữ `{"type":"network"}`. `root.path` = `<bundle>/rootfs`.
- [x] Restart: đọc `layers` từ meta (layout 2) -> `layer_dir` v2 -> `OverlayPlan` -> holder mới -> create. Layout 1 -> R5 (tới lúc đó: lỗi rõ "sandbox created by older ctnode; restart unsupported until migrate" — không âm thầm mount host).
- [x] Fail closed: setns/unshare/mount lỗi -> create lỗi, `crun delete --force`, dọn bundle; KHÔNG fallback mount trên host khi rootless.
- [x] TDD: test thuần `build_oci_spec` chế độ B không có `user`/`uidMappings` (đỏ trên cũ); `OverlayPlan` options đúng + escape; meta có `layers` top->base; IT host (image busybox/alpine có sẵn trong store, không pull): `adduser -D u1 && chown -R u1 /home/u1 && su u1 -c 'touch /home/u1/f && id -u'`; `mkdir /var/lib/pg && chown 999:999 /var/lib/pg && chmod 700 /var/lib/pg` + `su` thành uid 999 ghi được; file xoá từ lower (`rm /etc/motd`) không hiện lại sau restart; `mount -t tmpfs x /mnt` + `umount /` bị từ chối; host `grep <bundle> /proc/self/mountinfo` rỗng; `stop`+`restart` 3 lần vẫn chạy; daemon kill -9 + start lại: sandbox đang chạy vẫn exec được.
- **Done-when**: `cargo test --offline -p ctnode crun_direct::` + `crun_direct::storage` pass; IT liệt kê từng lệnh dương/âm + exit code; create p50 Direct không tăng > 5 ms so với main (script `scripts/bench/small-hw` nếu T0 perf đã có, không thì script R-S/h).
- [x] Commit `feat(crun)!: mount the sandbox rootfs inside its user namespace`.

## Task R4: RamEphemeral trong ns + dọn fuse/commit chết
- **Phụ thuộc**: R3. Review thường.
- **File**: `crates/node/src/crun_direct/storage.rs` (bỏ `mount_fuse_overlayfs`, `build_fuse_overlayfs_args`, `detect_fuse_overlayfs_bin`, `select_backend` nhánh fuse, `commit_upper_to*`, `CommitStats`; giữ `unmount_and_cleanup` + `try_fusermount` cho layout 1), `crates/node/src/crun_direct/mod.rs` (doctor `:380-390`, `disk_cap_line`, `detect_upper_mode_from_env` doc), test tương ứng.
- [x] Ma trận tham chiếu trước khi xoá: `grep -rn "fuse_overlayfs\|FuseOverlayfs\|commit_upper\|CommitStats\|CTNODE_FUSE_OVERLAYFS_BIN" crates/ docs/ README*` -> ghi vào báo cáo, sửa hết (doc/README/doctor).
- [x] RamEphemeral: tmpfs trong ns (R3) -> mất khi container dừng; doc + dòng doctor ghi "ram upper: lost on stop".
- [x] Doctor: `overlayfs: userxattr ok (in sandbox userns)` / `missing (kernel < 5.11): crun-direct disabled`.
- **Done-when**: `cargo test --offline -p ctnode crun_direct::storage` + `crun_direct::` pass; grep ma trận chỉ còn nhánh legacy unmount; IT RamEphemeral: ghi file, stop, start -> file mất, host không còn tmpfs nào trong mountinfo.
- [x] Commit `refactor(crun)!: drop fuse-overlayfs and dead commit path`.

## Task R5: Đo đĩa sandbox đã dừng + migrate bundle cũ
- **Phụ thuộc**: R4, perf T6 merged (cùng `du_run` pre_exec). Review bảo mật Opus.
- **File**: `crates/node/src/monitor.rs` (`DuAccess` thêm biến thể `InUserns(Arc<OwnedFd>)`, `du_run` pre_exec setns), `crates/node/src/crun_direct/mod.rs` (`du_access` nhánh stopped -> `MaintUserns`; `restart` nhánh layout 1), `crates/node/src/main.rs` + `userns.rs` (op `wh-migrate`), test.
- [x] `du_access` stopped: `DuAccess::InUserns(maint.user)`; lỗi lấy MaintUserns -> Err (không đo từ host rồi báo thiếu).
- [x] `wh-migrate --root <state_root> <bundle>` (trong MaintUserns): nội dung theo R-S/f — `.wh.X` -> chardev 0/0 `X`, `.wh..wh..opq` -> xattr; idempotent; chỉ trong `<bundle>/upper`.
- [x] Restart bundle layout 1: gỡ mount host cũ nếu còn (`unmount_and_cleanup`) -> `wh-migrate` -> layers: resolve `meta.image` qua `get_cached` (v2, unpack lại từ blob) -> ghi meta `rootfs_layout: 2` + `layers` -> đường R3. Lỗi bất kỳ -> `RtError::Other("sandbox created by older ctnode: rootfs migrate failed: <lỗi>; recreate it")`, bundle giữ nguyên (không xoá dữ liệu người dùng). Sandbox layout 1 đang chạy lúc nâng cấp: không đụng tới khi người dùng restart/remove.
- [x] TDD: test thuần nhận dạng layout từ meta (thiếu trường = 1); IT: bundle cũ copy từ `thin-t10/home` -> restart chạy, file đã xoá trước nâng cấp vẫn không hiện; du sandbox dừng có thư mục 0700 sub-uid ra số > 0 (đỏ trên code cũ: Err/0).
- **Done-when**: `cargo test --offline -p ctnode monitor::` + `crun_direct::` pass; IT 2 dòng trên ok.
- [x] Commit `feat(crun): measure stopped sandboxes and migrate old bundles in userns`.

## Task R6: Kiểm cuối + số đo + review bảo mật
- **Phụ thuộc**: R1-R5.
- [x] Full suite MỘT lần, nền, log file: `timeout 2700 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/cargo/target/$B cargo test --offline --workspace > <scratch>/full.log 2>&1`; 0 failed; trích `test result:`.
- [ ] IT gom đủ ca (một script, chạy 1 lần): chown/su/adduser; thư mục kiểu postgres (uid 999, 0700) tạo + ghi bởi uid 999; nginx-like bind :80 dưới uid 0 rồi worker uid khác (nếu image có sẵn local); whiteout xoá file lower thật; ca âm: `mount`, `umount /`, ghi secret ro, đọc file host ngoài mount, `unshare -U` lồng (theo quyết định seccomp T2: cho phép) — ghi kết quả từng dòng.
- [ ] Bảng trước/sau (main trước R1 vs sau R5, cùng script, 1 lõi/1 GiB, n=12): create/stop p50-p90 3 chế độ, RSS/sandbox (không còn fuse-overlayfs), số tiến trình host/sandbox.
- [x] `reviewer` Opus (2026-12-24: Cao=0 TB=0 Thấp=3, đã sửa ở merge 09abec2) bảo mật đọc diff R1..R5: pre_exec async-signal-safe, kiểm path `__userns`, fail closed, không mount host khi rootless, không log nội dung secret.
- **Done-when**: 0 failed; bảng đủ cột; review 0 mức Cao.
- [x] Commit `docs(bench): rootfs userns results`.

**Kết quả R6** (2026-12-24, HEAD `7053f05`)

Full suite: 1169 passed, 0 failed, 8 ignored (lib ctnode: `983 passed; 0 failed; 8 ignored`).

Số đo: release default, daemon `--scope` CPUQuota=100% MemoryMax=1G, n=12, load máy 3,0-4,3 (không rảnh). "Trước" = số gốc `ad50e0f` của plan perf (không đo lại; `ad50e0f` chưa có caps/seccomp). Cột sau là p50 / p95.

| Chỉ số | Direct trước | Direct sau | Allowlist trước | Allowlist sau | None sau |
| --- | ---: | ---: | ---: | ---: | ---: |
| create (ms) | 143 | 110 / 144 | 133 | 123 / 133 | chưa đo |
| exec `true` (ms) | 13 | 57 / 99 | 59 | 34 / 59 | chưa đo |
| stop, timeout 3 s (ms) | ~3077 | 56 / 65 | ~3077 | 37 / 42 | chưa đo |
| RSS/sandbox N=1,5,8 (MB, pasta + init) | ~18 | 20,1 / 20,1 / 20,1 | ~18 | 19,9 / 19,9 / 19,9 | chưa đo |

- RSS sau: pasta ~18,2 MB + `sh`+`sleep` ~1,9-2,0 MB; 3 tiến trình/sandbox, không còn fuse-overlayfs. Daemon 14,8-15,1 MB, không tăng đáng kể theo N.
- None chưa đo: daemon CLI không có đường chọn egress `none` (chỉ `egress_override` trong test).
- exec Direct 57 ms so với 13 ms: chưa rõ do tải máy hay hồi quy, cần đo lại lúc máy rảnh.

IT ca gom (Direct, daemon thật), PASS: `adduser`/`chown`/`su`; uid 999 ghi thư mục 0700; uid 0 bind :80; xoá file lower; `mount` và `umount /` bị từ chối; không đọc được file host; `unshare -U` lồng được; host không có mount của bundle; stop + start giữ whiteout và chủ sở hữu. Chưa chạy: ghi secret ro (daemon CLI không gắn secret), nginx worker khác uid (không có image local).

## Thay đổi với plan perf (`2026-12-24-small-hw-perf-safety.md`, chỉ phần chưa làm)
- **T3a cũ (bỏ holder, crun tự tạo userns, pasta attach sau start) -> BỎ**: B cần userns có sẵn TRƯỚC `crun create` để mount overlay trong `pre_exec`. Thay bằng **T3a'**: holder giữ làm nguồn userns(+netns) mọi chế độ; xoá container holder ra khỏi đường găng (ghim fd -> `crun delete` holder chạy nền, lỗi chỉ log) + R-S/g nếu holder không cần `start`. Đích create Direct <= 120 ms (thay 90).
- **T3b -> T3b'**: `__nsbind` nhận fd user/net ĐÃ GHIM (kế thừa) thay vì `/proc/<pid>/ns/*`, chạy được TRƯỚC `crun create`; gộp thành op `bind` của `__userns` (R1). Bất biến an toàn giữ nguyên.
- **T4 -> T4'**: None vẫn tạo holder (chỉ userns); netns do crun tạo. Đích create None <= 90 ms (thay 60); RAM <= 3 MB giữ.
- **T5**: `overhead_mib_*` trừ ~2 MB fuse-overlayfs (mặc định Direct 22); quyết vẫn ở T5.
- **T6**: không đổi; R5 dựng trên `du_run` pre_exec của T6.
- Thứ tự gộp: `perf T2 -> R1 -> R2 -> R3 -> R4 -> R5 -> perf T3a' -> T3b' -> T4' -> T5`; perf T6 song song, phải merge trước R5.

## Rủi ro bắt buộc
- **Kiểm quyền phía daemon**: không nới kiểm socket cli/mcp/admin. `__userns` là subcommand ẩn: ai chạy được binary chỉ setns được vào userns mà uid đó đã sở hữu (kernel kiểm) -> không leo quyền; vẫn kiểm path (chỉ trong `bundles/l-*`, `.tmp-*` của store) để lỗi/nhầm của daemon không xoá nhầm file host của người dùng (root trong userns = uid host của người dùng).
- **Thao tác lên chính mình / dữ liệu sẵn có**: không tự restart/xoá sandbox người dùng; layout 1 migrate chỉ khi người dùng restart, lỗi thì giữ nguyên bundle + báo rõ; layer v1 không xoá tự động (dọn tay sau, câu hỏi Q3). Không auto-unmount bundle đang chạy.
- **Mount/namespace**: mount chỉ trong ns riêng (MS_PRIVATE trước mọi mount -> không lan ra host); IT kiểm mountinfo host rỗng. `pre_exec` lỗi -> fail closed. Không mount host khi rootless (bỏ fallback).
- **Setuid trong layer**: giữ bit setuid để `su` trong sandbox chạy; trên host các file này nằm trong store 0700 của user daemon; setuid tới sub-uid không cho quyền hơn user daemon. Ghi trong doc comment.
- **uid lạ trong tar**: lỗi rõ, không kẹp.
- **Bí mật không vào log/audit**: log chỉ id, pid, op, mã lỗi; không log env, nội dung secret, nội dung file upper; `__userns` stderr 1 dòng không chứa dữ liệu file.
- **Mapping đổi** (`/etc/subuid` sửa giữa các lần chạy): upper cũ hiện `nobody` trong sandbox -> doctor so mapping lưu trong meta (`id_map_hash`) với hiện tại, lệch thì cảnh báo, không tự chown.

## Giả định chưa kiểm chứng (R-S kiểm)
- G1: B chạy với upper/lower trên ext4, dưới systemd service, cùng seccomp+caps T2, /work, secrets, pasta (R-S a,b,d).
- G2: `mknod` whiteout 0/0 và `user.overlay.opaque` tạo được trong userns (R-S e).
- G3: `crun pause/update` từ host không bị ảnh hưởng (R-S c).
- G4: blob layer còn sau unpack -> v2 giải nén lại offline (R-S f).
- G5: định dạng whiteout trong upper bundle cũ (fuse-overlayfs rootless) (R-S f).
- G6: `HomeLayout` nằm ở `paths.rs` (builder grep `fn image_layers_dir`).

## Câu hỏi để người dùng quyết (mặc định đã chọn, không chặn Task)
- Q1: userns riêng mỗi sandbox (mặc định, an toàn hơn podman; tốn holder ~45-65 ms mỗi create/restart) hay chung một userns như podman rootless (create nhanh hơn, root sandbox A có caps trên ns của B nếu lấy được handle)?
- Q2: Bỏ hẳn fuse-overlayfs (mặc định: bỏ; kernel < 5.11 thì crun-direct từ chối) hay giữ làm đường lùi chỉ-uid-0?
- Q3: Layer v1 cũ: giữ tới khi người dùng dọn (mặc định) hay thêm lệnh `ctnode image prune --legacy`?
- Q4: uid trong image vượt dải subuid (vd image dùng uid 100000 khi dải 65536): lỗi (mặc định) hay map về `nobody`?
