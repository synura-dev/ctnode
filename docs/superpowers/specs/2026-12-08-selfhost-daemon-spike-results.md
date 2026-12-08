# Spike S1: chỗ chạy daemon ctnode tự host (A1 host-native vs A2 Quadlet sibling)

Ngày 2026-12-08. Máy: podman 5.7.0 rootless, netavark + pasta, cgroup v2, `nft` có, không có `runsc` trên host. Binary đo là `target/debug/ctnode` (243 MB, debug, chưa phải release). Script: `scripts/spike/` (`a1-nft.sh`, `daemon.sh`, `run-bg.sh`); mọi lệnh bọc `systemd-run --user --scope -p CPUQuota=200% -p MemoryMax=4G`, đối tượng đặt tên `s1-`, đã xóa hết.

## Bảng

| Tiêu chí | A1 host-native | A2 Quadlet `--topology sibling` |
| --- | --- | --- |
| nft mặc định được? cần quyền gì | Có, không root: `podman unshare --rootless-netns nft -f` áp bảng `inet` với `iifname "podman3" drop` trong netns rootless (exit=0); trước luật `echo >/dev/tcp/10.89.2.1/53` -> `CONNECT_OK`, sau luật -> `CONNECT_BLOCKED`. `nft` trực tiếp trên host: `Operation not permitted (you must be root)`. Trong netns CapEff = `000001ffffffffff`. Cần: người dùng chạy được `podman unshare`, đúng `egress_apply_cmd = ["podman","unshare","--rootless-netns","nft","-f","-"]`. Lưu ý: netns rootless dùng chung mọi container rootless của user, bảng `netavark` có sẵn nằm cạnh | Chưa đo. Daemon trong container không thấy netns rootless của host; cần `podman unshare` host (qua socket không có API này) hoặc nsenter/quyền đặc biệt. Suy luận từ cấu trúc, không có số đo |
| Cold start (đến lệnh đầu trong sandbox) | Daemon sẵn sàng (socket `cli/ctnode.sock`): 0.24 s và 0.24 s (2 lần). Đến lệnh đầu trong sandbox: chưa đo. `sb create` lỗi lần 1 `sandbox etc dir: Permission denied` (recipe mặc định trỏ `/var/lib/containers`; sửa bằng `[pkg_cache] dir`), lần 2 `podman HTTP 500: ... not enough unused IDs in user namespace` (recipe prod dùng `userns = auto:size=1024`, host này thiếu subuid) | Unit start -> socket sẵn sàng: 0.45 s (gồm tạo container). Đến lệnh đầu: chưa đo. `sb create` lỗi `Rejected: not enough node capacity for another sandbox` (chưa tìm nguyên nhân, có thể đọc capacity trong container) |
| RAM nền daemon | VmRSS 17.0-19.3 MB (`grep VmRSS /proc/<pid>/status`, 3 lần: 16984, 18920, 19348 kB), binary debug, chưa có sandbox | VmRSS ctnode trong container 18.5-18.9 MB (18508, 18860 kB); `podman stats` cả container: 4.08-4.38 MB (số cgroup, không gồm file cache binary) |
| File/unit tạo trên host | Chỉ thư mục `--state`: `cli/ctnode.sock`, `ctnode.lock`, `xfer/`; không unit, không file ngoài state (trước `install`/`gvisor install`, chưa chạy các lệnh này) | `~/.config/containers/systemd/s1-node.container` + unit sinh `/run/user/1000/systemd/generator/s1-node.service` + container `s1-node` + thư mục state mount + recipe. Gỡ: xóa file `.container`, `daemon-reload`. Đã kiểm gỡ sạch |

## Chưa đo và lý do
- gVisor (`ctnode gvisor install`): host không có `runsc`, chạy với `CTNODE_ALLOW_CRUN=1`; không so sánh được.
- Cold start tới lệnh đầu của sandbox: cả hai phương án bị chặn bởi điều kiện recipe/host nói trên (userns auto, capacity). Không đoán số.
- Binary release: chưa build (tốn thời gian); RSS release sẽ khác.
- Cold start podman thuần (không qua ctnode) không đo.

## Khuyến nghị
A1 khả thi cho nft: áp được INPUT guard trong netns rootless mà không cần quyền root, và có đo hiệu lực chặn. A2 có thể chạy daemon trong container (RAM tương đương, dựng/gỡ bằng một file Quadlet) nhưng nft chưa chứng minh được và `sb create` còn lỗi capacity. Nghiêng A1 cho self-host mặc định (ít file, nft chạy được), giữ A2 là tùy chọn sau khi chứng minh được đường áp nft từ container. Cả hai khả thi ở mức khởi chạy daemon nên cần người dùng chốt (câu 3 spec). Việc cần làm tiếp: cấp subuid cho userns auto, tìm nguồn "node capacity" trong A2, đo lại cold start với release.
