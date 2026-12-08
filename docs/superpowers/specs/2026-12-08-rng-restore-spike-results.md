# RNG sau restore snapshot: kết quả spike (Task 0.3)

## Quyết định v0.1
Self-host (owner=local) restore bị chặn: `Rejected("restore-disabled: rng")` (`LocalPodman::data_restore`, `crates/node/src/local.rs`; `RunscDirectDriver::data_restore`, `crates/node/src/runsc_direct.rs`). Snapshot/fork thuộc D13, ngoài v0.1. Lý do chặn: chưa chứng minh được tầng userspace của guest (xem dưới), nên không mở restore.

## Đã kiểm thật (runsc release-20261109.0, pin gvisor.lock, tải bằng scripts/fetch-gvisor.sh)
Môi trường: shell host bị chặn (AppArmor `apparmor_restrict_unprivileged_userns`=1 nên `runsc --rootless` lỗi `re-executing self: permission denied`; `podman --runtime runsc` lỗi cgroup/systemd; `podman checkpoint` cần root). Chạy được trong node lồng `ctmgr-it-node` (privileged, root) bằng `podman exec --user root`:

`runsc --root=R --network=none --ignore-cgroups --platform=systrap --overlay2=none` + bundle busybox (loop `sleep 1`):
1. `run -detach c1`, `exec c1 od -An -N16 -tx1 /dev/urandom` và `/dev/random`.
2. `checkpoint --image-path=I c1` -> `checkpoint.img pages.img pages_meta.img`.
3. `restore --image-path=I --bundle=b-c2 -detach c2` và `b-c3` (cùng một ảnh I), mỗi bản đọc 16 byte hai lần.

Output (urandom / random):
- c1 trước checkpoint: `f5 22 f4 5d ...d7` / `09 2b 4a 6f ...dc`
- c2 lần 1: `2a 41 be 67 ...5d` / `de 7c e3 e7 ...f6`; lần 2: `cb a2 1c 95 ...22` / `13 35 53 69 ...3b`
- c3 lần 1: `c1 a2 b5 ed ...6e` / `45 6e 7f c5 ...b3`; lần 2: `28 bf 1e 84 ...51` / `90 a1 ed 73 ...fc`
Kết luận đã kiểm: **`/dev/urandom` và `/dev/random` trong sentry KHÔNG lặp lại giữa các bản restore từ cùng ảnh**. "Sentry lấy entropy host mới" là SUY LUẬN từ output này, CHƯA kiểm mã nguồn gVisor.

Lệnh đã chạy (chép từ `logs/spike4.sh` và `logs/spike4-result.txt` của worktree, log untracked; T = thư mục spike, R = binary runsc, F = cờ chung):
```
F="--root=T/rs --network=none --ignore-cgroups --platform=systrap --overlay2=none"
rg() { timeout 30 R $F exec "$1" /bin/sh -c 'od -An -N16 -tx1 /dev/urandom; od -An -N16 -tx1 /dev/random'; }
timeout 60 R $F run -detach -bundle T/b c1
rg c1
timeout 90 R $F checkpoint --image-path=T/img c1
for n in c2 c3; do   # bundle T/b-$n = config.json của T/b + symlink rootfs
  timeout 90 R $F restore --image-path=T/img --bundle=T/b-$n -detach $n
  rg $n; rg $n
done
```
Output then chốt (dòng 1 = /dev/urandom, dòng 2 = /dev/random, 16 byte đầy đủ):
```
c1:     f5 22 f4 5d d0 e3 b4 8d 76 d0 5c 7d ee 07 79 d7
        09 2b 4a 6f 0c ae 48 66 06 aa 02 aa e0 b1 f3 dc
c2 #1:  2a 41 be 67 1b 22 6b 59 90 0f d3 9c 77 66 eb 5d
        de 7c e3 e7 3d f4 b9 2f d7 2a e4 94 0f 4b cd f6
c2 #2:  cb a2 1c 95 f9 b4 f0 4c 7c b4 bf 72 03 88 5f 22
        13 35 53 69 80 0c 49 f1 68 15 66 d9 0b b5 f3 3b
c3 #1:  c1 a2 b5 ed 50 a8 a6 18 67 37 d3 c3 48 4f e0 6e
        45 6e 7f c5 d7 2f 89 94 cf 65 e9 2f 3b ee a0 b3
c3 #2:  28 bf 1e 84 32 21 36 71 fd a7 73 85 e7 20 9a 51
        90 a1 ed 73 e7 ef 66 0c 20 71 39 9d 49 fd a0 fc
```

## Mọi đường restore trong code 
- `crates/node/src/agent.rs:88-89` RpcOp::DataRestore -> `rt.data_restore`
- `crates/common/src/runtime.rs:157` default trait: `data_unsupported` (runtime không override)
- `crates/node/src/driver.rs:137` ủy quyền `inner.data_restore`
- `crates/node/src/local.rs:535` LocalPodman: chỉ owner=Server -> `data_unsupported`; Local/None -> `restore-disabled: rng` (fail closed)
- `crates/node/src/runsc_direct.rs:691` RunscDirectDriver: luôn `restore-disabled: rng`

## Chưa kiểm (suy luận)
- `getrandom(2)` syscall trực tiếp (kỳ vọng cùng nguồn với /dev/urandom của sentry, chưa đo riêng).
- Trạng thái RNG trong userspace của guest nằm trong ảnh checkpoint (pool OpenSSL/BoringSSL/Go/Python `random`, ASLR/canary đã chọn, nonce/session đã sinh): mọi bản restore thừa kế nguyên. OpenSSL 3 reseed khi `fork()`; restore không phải fork nên không kích hoạt. Busybox trong spike không có thư viện này nên không đo được.
- Chưa đo cơ chế hook reseed sau restore.

## Khuyến nghị v0.2
1. Đo thêm trong node lồng: guest có Python/OpenSSL đã seed trước checkpoint, so `random.random()`, `openssl rand`, `getrandom` giữa >= 2 bản restore.
2. Kernel-level đã ổn; xử lý userspace: hook exec sau restore (ghi entropy, ép reseed/restart tiến trình giữ CSPRNG), ghi rõ app cache RNG vẫn rủi ro.
3. Mặc định an toàn: một ảnh = một bản sống (restore tiêu thụ ảnh); nhiều bản chỉ khi hook reseed đã đo.
4. Giữ `restore-disabled: rng` cho đến khi bước 1 có số đo.
