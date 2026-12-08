> Ghi chú lịch sử (tiếng Việt, nội bộ): có thể đã lỗi thời, xem `docs/README.md`.

# Plan: Node Scale v2 (1 Binary Đa Vai Trò, Tối Ưu Máy Yếu, Hybrid Cloud/Local)

> **Ngày chốt:** 2026-12-07
> **Repo:** `/path/to/ctmgr`
> **Base HEAD:** `7a5dd7a` (`main`, đã merge `ctmgr-0028` catatonit PID1 + `--init`)
> **Mục tiêu:** Tập trung phát triển `ctnode` chạy cực tốt trên phần cứng yếu (mật độ cao, an toàn fail-closed gVisor, scale ngang tắt ngang không ảnh hưởng) để tự dùng (dogfooding) trước khi mở thương mại hóa.

---

## 1. Kiến trúc đã duyệt (chốt 2026-12-07)

1. **1 Binary `ctnode` — Batteries-included Core + Đa Vai Trò (`--role`):**
   - Chạy không cần extension vẫn dùng được ngay 100% (chế độ **standalone** tự dùng lẫn **ghép cụm** nhiều máy yếu).
   - 3 vai trò bật bằng cờ: `--role compute` (sandbox/stateless), `--role storage` (`/data` bền), `--role edge` (ingress/preview/egress proxy).
   - **Hybrid:** Trên Cloud tách vai trò theo cấu hình máy; Local self-host chạy trọn bộ (standalone) hoặc nối ngược lên Cloud (`--role compute --dial <server>`).
2. **2 đường nối mở rộng sạch (tránh ép khung Container và Wasm):**
   - `SandboxDriver` (cho OS thu nhỏ): `PodmanDriver` (có sẵn), `RunscDirectDriver` (Giai đoạn 1 — bỏ Podman cho Fast Lane), `FirecrackerDriver` (sau này cho `tier=dedicated`).
   - `AppRunner` (cho Stateless/Wasm/UI): nhận request/event → trả response, không giả định có OS/shell.
   - **Extension ngoài** (Wasm runtime, UI renderer, S3 storage nâng cao): bắt buộc ký số `minisign`, chạy tách tiến trình / Wasm sandbox có trần RAM/CPU riêng qua Unix socket (extension chết không kéo sập lõi).
3. **Khắc phục 5 lỗ hổng đã rà:**
   - **Ngủ 2 nấc:** Nấc 1 `freeze` (idle vài giây → 0% CPU, giữ RAM) → Nấc 2 `stop` (idle vài phút hoặc RAM node > 75% → 0% RAM, giữ đĩa, wake tự động).
   - **Tắt ngang không mất `/data`:** Tách `/work` (tạm) và `/data` (bền, sync nền theo chu kỳ ngắn + lease/fencing token chống split-brain).
   - **Bỏ Podman có kiểm soát:** `RunscDirectDriver` chạy trên rootfs/overlayfs read-only đã chuẩn bị sẵn, không tự viết lại OCI image manager.
   - **Chạy liên tục (Always-on/Heavy):** Phân hạng node (`tier=burst` vs `tier=dedicated`); tách Edge giữ kết nối TCP/WebSocket khỏi Compute.
4. **Định hướng kinh doanh sau giai đoạn tự dùng (Compute-for-Credit + Zero-Trust Metering):**
   - Self-host cơ bản miễn phí; bật `--share-idle` đổi **Điểm Năng Lượng** (không tiền mặt) dùng tính năng Cloud nâng cao.
   - **Server nắm sổ cái duy nhất** (node không tự lưu chi phí), chỉ tính điểm cho việc thật hoàn thành + canary check chống gian lận.

---

## 2. Cơ sở đo đạc thực tế (2026-12-07, `ctmgr-0022`)
- RAM nền: `sandbox-node` **19.17 MB**, `sandbox-server` **5.71 MB** (0 zombie).
- Độ trễ trung vị (`--network=none`, lệnh `true`):
  - `podman run --rm` (warm): `crun` **226 ms** vs `ct-runsc` **269 ms** (+43 ms).
  - `podman exec`: `crun` **142 ms** vs `ct-runsc` **148 ms** (+6 ms).
- **Kết luận:** Nút thắt độ trễ nằm ở **Podman (~140–225 ms)**, không phải gVisor.

---

## 3. Lộ trình triển khai (SDD — mỗi Task 1 builder worktree → test → reviewer → merge)

### Giai đoạn 1 — Tối ưu lõi Compute trên máy yếu (Ưu tiên làm ngay)
- [x] **Task 1.1 (`ctmgr-0017` — Ngủ 2 nấc):**
  - Kiểm tra cơ chế `freeze-on-idle` hiện có ở `crates/node` + `crates/server`.
  - Hoàn thiện cấu hình ngủ 2 nấc: idle `T1` → `freeze` (0% CPU); idle `T2` hoặc RAM node vượt ngưỡng (vd 75%) → `stop` (0% RAM, tự wake ở lệnh sau).
  - Test tự động + đo RAM/CPU thực tế khi freeze và stop.
- [x] **Task 1.2 (Tách trait `SandboxDriver`):**
  - Định nghĩa trait `SandboxDriver` trong `crates/node` (`create/start/exec/freeze/thaw/stop/delete/stats`) và bọc `LocalPodman` thành `PodmanDriver` không đổi hành vi.
  - Test regression đầy đủ cho `crates/node`.
- [x] **Task 1.3 (Spike & triển khai `RunscDirectDriver` cho Fast Lane):**
  - Chạy `runsc` trực tiếp trên rootfs/overlayfs read-only đã chuẩn bị sẵn (bỏ Podman/conmon).
  - Bật chọn driver theo phân khúc/cấu hình; đo lại độ trễ `boot + exec` (mục tiêu < 100 ms) và RAM/sandbox.
- [x] **Task 1.4 (`ctmgr-0010` — Package cache + Prebuilt images):**
  - Hoàn thiện pull-through package cache trong `ctnode` + bộ image dựng sẵn cho ngôn ngữ phổ biến để giảm I/O nặng trong gVisor.
- [x] **Task 1.5 (`ctmgr-0024` — Standalone tự tính limit để tự dùng):**
  - Hoàn thiện chế độ standalone tự tính giới hạn theo sức máy (không cần user/gói) để bắt đầu dogfooding hàng ngày.

### Giai đoạn 2 — Tách Data & Đa Vai Trò (`--role`)
- [x] **Task 2.1 (Cờ `--role` & `tier` capability):**
  - Thêm `--role compute|storage|edge` (mặc định bật đủ cho standalone) và khai báo `tier=burst|dedicated` khi join cụm (`ctmgr-0020` capacity event + backpressure).
- [x] **Task 2.2 (Storage v2 — Tách `/data` khỏi node, `ctmgr-0025`):**
  - Tách `/work` (tạm) và `/data` (bền); sync nền theo chu kỳ ngắn + lease/fencing token chống split-brain khi node tắt ngang.
- [x] **Task 2.3 (Bật phòng thủ sâu `nft` cho `ctmgr-0026`):**
  - Tùy chọn auto-probe/bật `egress_apply_cmd = ["nft", "-f", "-"]` trong container node khi có `CAP_NET_ADMIN` để khóa cứng INPUT trong rootless netns.

### Giai đoạn 3 — Đường nối `AppRunner` & Extension (Wasm / Cloud Hybrid)
- [x] **Task 3.1 (Trait `AppRunner` & Extension Host ký `minisign`):**
  - Định nghĩa `AppRunner` riêng cho Stateless/Wasm/UI; cơ chế nạp extension tách process qua Unix socket có xác thực chữ ký `minisign` và trần tài nguyên riêng.
- [x] **Task 3.2 (Hybrid Local-to-Cloud & Failover):**
  - Test thực tế ghép 2–3 máy yếu (gồm máy local nối ngược qua `--dial`), thử tắt ngang 1 node và xác nhận failover + bảo toàn `/data`.

### Giai đoạn 4 — Tự dùng (Dogfooding) & Chuẩn bị thương mại hóa
- [x] **Task 4.1 (Đo đạc tổng thể sau tối ưu):**
  - Chạy lại benchmark (nhẹ + I/O nặng `npm`/`cargo`) và eval thực tế (`ctmgr-0027`).
- [x] **Task 4.2 (Chốt chiến lược kinh doanh & Compute-for-Credit):**
  - Dựa trên số liệu tự dùng để chốt biểu phí Cloud (`ctmgr-0029`) và cơ chế `--share-idle` đổi Điểm Năng Lượng (Server-side Ledger + canary check).
