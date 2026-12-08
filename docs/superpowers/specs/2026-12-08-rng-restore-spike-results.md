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
Kết luận đã kiểm: **`/dev/urandom` và `/dev/random` trong sentry KHÔNG lặp lại giữa các bản restore từ cùng ảnh** (sentry lấy entropy host mới). Log: `logs/spike4-result.txt` (trong worktree, không commit nếu logs/ bị ignore).

## Chưa kiểm (suy luận)
- `getrandom(2)` syscall trực tiếp (kỳ vọng cùng nguồn với /dev/urandom của sentry, chưa đo riêng).
- Trạng thái RNG trong userspace của guest nằm trong ảnh checkpoint (pool OpenSSL/BoringSSL/Go/Python `random`, ASLR/canary đã chọn, nonce/session đã sinh): mọi bản restore thừa kế nguyên. OpenSSL 3 reseed khi `fork()`; restore không phải fork nên không kích hoạt. Busybox trong spike không có thư viện này nên không đo được.
- Chưa đo cơ chế hook reseed sau restore.

## Khuyến nghị v0.2
1. Đo thêm trong node lồng: guest có Python/OpenSSL đã seed trước checkpoint, so `random.random()`, `openssl rand`, `getrandom` giữa >= 2 bản restore.
2. Kernel-level đã ổn; xử lý userspace: hook exec sau restore (ghi entropy, ép reseed/restart tiến trình giữ CSPRNG), ghi rõ app cache RNG vẫn rủi ro.
3. Mặc định an toàn: một ảnh = một bản sống (restore tiêu thụ ảnh); nhiều bản chỉ khi hook reseed đã đo.
4. Giữ `restore-disabled: rng` cho đến khi bước 1 có số đo.
