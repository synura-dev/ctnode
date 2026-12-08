# ctnode OSS v0.1 — design (delta trên spec self-host)

Ngày: 2026-12-08. Trạng thái: thiết kế, quyết định người dùng chốt 2026-12-08 (mục 2); còn câu hỏi mở mục 9.
Repo: `ctnode` (tách từ ctmgr `0a1b25c`, commit đầu `a210237`, Apache-2.0 + DCO).
Nền: `2026-12-08-selfhost-single-binary-design.md` (gọi tắt "spec SH"). Tài liệu này CHỈ ghi phần thay đổi; mục nào không nhắc thì giữ nguyên spec SH.
Plan: `docs/superpowers/plans/2026-12-08-ctnode-oss-v01.md` (thay `2026-12-08-selfhost-single-binary.md`).

## 1. Mục tiêu

`ctnode` mã nguồn mở (Apache-2.0) làm lõi node cơ bản, mang thương hiệu; mọi tính năng nâng cao đi qua extension hoặc bản build sau. Một file, một lệnh cài, dưới user hiện tại, gỡ sạch; không cần KVM/K8s; chạy image OCI theo spec kiểu Docker; MCP + API HTTP cho agent.

## 2. Bảng quyết định (chốt 2026-12-08)

| # | Chủ đề | Quyết định | Thay đổi so với spec SH |
| --- | --- | --- | --- |
| D1 | Giấy phép | Apache-2.0, đóng góp theo DCO (`Signed-off-by`); nâng cao = extension/bản build sau; repo chỉ cấp phần cơ bản | Trả lời Q1 spec SH |
| D2 | Kiến trúc binary | Phương án A (chỉ `ctnode serve --mode cli,mcp`, không server) | Q2 = A |
| D3 | Chỗ chạy daemon | Spike S1 quyết A1 (host-native) / A2 (container-wrapped); A2 nếu A1 không bật được nft mặc định | Q3 giữ quy tắc spec SH mục 4 |
| D4 | Đĩa | Mềm mặc định (monitor dừng sandbox khi vượt), cứng (XFS loop) tùy chọn | Q4 = mềm |
| D5 | Vượt trần | Báo lỗi có cấu trúc; `--clamp` chỉ khi người gọi xin | Q5 = lỗi |
| D6 | cloudflared | Ghim phiên bản + sha256; dùng bản PATH nếu >= phiên bản tối thiểu | Q6 |
| D7 | Trust extension | Mặc định chỉ khóa dự án; khóa chủ máy opt-in (`trust = both` trong policy) | Q7 = project |
| D8 | Định dạng spec | Nhận YAML + JSON; chuẩn mô tả = JSON Schema (`schema/spec-v1.schema.json`) | Q8 + thêm JSON Schema |
| D9 | Profile | Bảng spec SH mục 5.4 như đề xuất | Q9 |
| D10 | Lõi v0.1 | init/doctor, spec v1 4 lớp + lỗi có cấu trúc + dry-run (`plan`), MCP + API HTTP (OpenAPI; SDK Python/TS tối thiểu), egress allowlist, trần tài nguyên, giao thức extension v1 đóng băng | Thêm API HTTP + OpenAPI + SDK |
| D11 | Extension v1 | Giữ cơ chế hiện có: manifest TOML trong `--ext-dir`, minisign, Unix socket `AppRunner`; KHÔNG pack trailer, KHÔNG WASM | Như spec SH, nay đóng băng thành "v1" |
| D12 | Runtime | Runtime (kể cả gVisor) đi qua extension; gVisor là extension mặc định được ký đi kèm. Lõi giữ SÀN CÁCH LY (mục 3) | MỚI; thay hàng "runtime" bảng mục 7 spec SH |
| D14 | Gateway-guard | Mode có `cli`/`mcp` bật guard INPUT nft (drop theo `iifname` của bridge sandbox, fail closed khi thiếu nft/bridge/netns sai); `serve --mode link,cli` cũng bật guard cho cả sandbox hosted: chủ ý, an toàn hơn | ctmgr-0026 |
| D13 | Ngoài v0.1 | Proxy giữ secret, snapshot/rollback/fork, URL/domain riêng, nhiều node, SSO/audit nâng cao, node n8n/Dify, profile db/vm chạy thật -> extension/bản sau (có thể trả phí) | Thu hẹp phạm vi |

## 3. Runtime qua extension + sàn cách ly (D12)

### 3.1 Hiện trạng (đã xác minh)
- `SandboxDriver: Runtime` chỉ thêm `kind()/name()/supports_fast_lane()` (`crates/node/src/driver.rs:38-44`); `DriverKind::{Podman, RunscDirect}` (`driver.rs:11-15`); `DriverRegistry` fail-closed khi thiếu fast lane (`driver.rs:178-188`).
- gVisor không phải driver mà là OCI runtime dưới podman: tên `ct-runsc` (`gvisor/mod.rs:13`), drop-in containers.conf (`gvisor/mod.rs:11,45`), nguồn binary nhúng (`gvisor/embed.rs:16-34`, feature `embed-gvisor`, sha512). Tenant luôn chạy `GVISOR_RUNTIME` trừ `allow_crun_for_tests` (`spec.rs:165-177`, `recipe.rs:77-94`).
- Sàn hiện tại: `check_create` từ chối khi `!r.gvisor_ready && !r.allow_crun_for_tests` (`spec.rs:386-388`); `gvisor_ready` chỉ đặt từ probe canary (`gvisor/probe.rs:189`, `local.rs:211`, `core.rs:425`), không đọc được từ TOML (`recipe.rs:240`). Probe canary đã có mã lỗi bằng chứng `leak-meminfo`, `leak-cpu`, `leak-dmi` (`gvisor/probe.rs:32-34`).
- Extension: `ExtensionManifest{name, features, ro_mounts, env, binary?, sig?, pubkey?, limits?, startup_timeout_ms?}` `deny_unknown_fields` (`ext_host.rs:235-250`); `binary` tùy chọn => extension "chỉ dữ liệu" đã khả thi. `AppRunner{kind, invoke, health}` (`crates/common/src/app_runner.rs:73-77`).
- Topology `Nested|Sibling` (`recipe.rs:11-14`), driver chọn ở `core.rs:78-145`.

### 3.2 Đề xuất (ít đụng nhất): extension runtime loại `oci`
Không biến `SandboxDriver` thành RPC ở v0.1. Extension runtime = gói ký cung cấp một OCI runtime cho `PodmanDriver` (đúng cách gVisor đang chạy). Lõi vẫn sở hữu: đăng ký drop-in, cgroup, egress, quota, probe.

Manifest v1 thêm hai trường tùy chọn (đóng băng cùng phần còn lại):
```toml
api = 1                       # phiên bản giao thức extension; thiếu = 1
[runtime]
kind = "oci"                  # v0.1 chỉ "oci"; "driver" (Runtime qua socket) để dành v0.2+
name = "ct-runsc"             # tên OCI runtime đăng ký vào podman
binary = "runsc"              # tương đối thư mục extension
sig = "runsc.minisig"         # bắt buộc; cùng keyring với extension
sha256 = "<hex>"              # ghim thêm
args = ["--platform=systrap"] # cờ runtime; lõi lọc danh sách cấm (vd --network=host)
isolation = "gvisor"          # khai báo: userns-container | gvisor | microvm
```
Luồng lõi: verify chữ ký + sha -> chép vào `state/runtimes/<name>/<sha>/` chế độ 0500 (tránh TOCTOU, như `embed::ensure_extracted`) -> ghi drop-in trỏ bản chép -> PROBE -> đưa vào `RuntimeRegistry` với `verified: IsolationLevel`.

### 3.3 Sàn cách ly (hợp đồng lõi, không extension nào đổi được)
- `IsolationLevel` có thứ tự: `none (crun) < userns-container < gvisor < microvm`.
- Lõi PROBE bằng canary do lõi chọn theo mức khai báo, không tin khai báo:
  - chung: cgroup áp thật (mem hog exit 137, pids, cpu) = probe hiện có;
  - `userns-container`: `uid_map` không phải identity, seccomp mode 2, không thấy PID host;
  - `gvisor`: các bằng chứng hiện có (`leak-meminfo`, `leak-cpu`, `leak-dmi`) + kernel do sentry báo khác kernel host;
  - `microvm`: `boot_id` và `/proc/version` khác host, có cờ hypervisor (chỉ định nghĩa probe; không có runtime microvm ở v0.1).
- Probe thất bại cho mức khai báo -> runtime bị loại hẳn (không tự hạ mức), ghi doctor + audit mã lỗi.
- `policy.min_isolation` (mặc định chờ câu hỏi Q-C, đề xuất `gvisor`) áp cho tenant code. `check_create`: không runtime nào có `verified >= min_isolation` -> `Rejected("isolation_below_floor")` (fail closed), KHÔNG tự lùi về crun. `none` chỉ khi policy chủ máy `allow_unsafe=["crun"]` (cảnh báo + nhãn `ct.unsafe=crun` + audit, như spec SH mục 6).
- `gvisor_ready: bool` thay bằng `isolation_verified: Option<(runtime, IsolationLevel)>` (runtime-only, không serde từ TOML, giữ test `recipe.rs:240`); `tenant_runtime()` trả runtime đã chọn từ registry thay hằng số.
- `RunscDirect` giữ trong lõi (experimental), chỉ chạy khi extension `gvisor` đã verified; binary `runsc` lấy từ bản chép của extension.

### 3.4 gVisor = extension mặc định được ký
- Đóng gói `extensions/gvisor/` (manifest + runsc + chữ ký, không tiến trình). Bản phát hành "một file": nội dung gói nhúng vào binary (thay nội dung `embed-gvisor` hiện tại) nhưng đi CÙNG đường verify + probe như extension ngoài; tắt được bằng policy. Bản build không nhúng: `ctnode ext install gvisor` tải gói ghim sha.
- Lồng nhau: cả `Nested` và `Sibling` giữ nguyên; runtime extension đăng ký vào podman của topology đang chạy. Không runtime extension nào -> lõi khởi được, `doctor` báo, mọi `create` bị từ chối (trừ allow_unsafe).
- Cách ly lớp ngoài (ctnode tự chạy trong VM/gVisor) KHÔNG được tính vào sàn per-sandbox ở v0.1 (giả định A3, mục 8).

## 4. API HTTP + SDK (D10)
- Front mới `front/http.rs` (feature `front-http`), `serve --mode cli,mcp,http`; bind loopback mặc định; cùng token tĩnh + rate limit với MCP (spec SH mục 6, hợp đồng 2026-12-04 mục 5: khóa theo token 60 call/phút burst 20; khóa IP 10 phút sau 20 auth sai/10 phút). Endpoint ánh xạ 1-1 tool MCP: `POST /v1/sandboxes:plan`, `POST /v1/sandboxes`, `GET /v1/sandboxes[/{name}]`, `POST /v1/sandboxes/{name}/exec`, file read/write, `DELETE`.
- `openapi/ctnode-v1.yaml` sinh từ type (test đồng bộ). SDK: `sdk/python`, `sdk/typescript` mỏng (chỉ client + type), hoặc chỉ hướng dẫn sinh từ OpenAPI nếu thiếu thời gian (quyết ở Task H2).

## 5. Sẵn sàng công khai (đã xác minh vị trí)
- Chuỗi riêng tư/nội bộ: `scripts/cargo.sh:2-67` (`localhost/devbox:1`, `~/docker-data/rust-anything`, `CTMGR_*`, `clean -p ctmgr` dòng 67), `scripts/it-node.sh`, `scripts/fetch-gvisor.sh:3,12`, `scripts/limits.sh:70`, `Containerfile.node:15,23,27`, `deploy/v2/node-entrypoint.sh`.
- Đường dẫn trên host mang tên ctmgr: `gvisor/mod.rs:11` (`60-ctmgr-ct-runsc.conf`), `gvisor/probe.rs:206,210` (`ctmgr-delegate.conf`), `quota_helper.rs:27` (`/run/ctmgr-quota`), `main.rs:67,70` (`/var/lib/ctmgr`), `install.rs` (~40 chỗ), `hostmem.rs` (~21), `podman/exec.rs`, `podman/pty.rs`, `pkgcache/upstream.rs:242` (UA). Đổi tên => `uninstall` phải nhận cả tên cũ (máy hosted đang chạy).
- KHÔNG đổi: chuỗi domain-separation ký `ctmgr-v2|...` (`crates/common/src/proto.rs:28`, `storage.rs:20`) = giao thức dây với server ctmgr; đổi phải bump giao thức phối hợp hai repo.
- Lệch brief: `disk_quota.rs`, `local.rs` KHÔNG chứa "ctmgr" (grep -i); `ctcommon::roles` KHÔNG phải server-only: `agent.rs:38,414,433` (front link) dùng `NodeTier`, `capability_tags` -> giữ.
- Có sẵn: `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `SECURITY.md` (TODO email dòng 6-7), `README.md`. CHƯA có: `.github/` (CI), workflow phát hành, `extensions/`, `schema/`, `openapi/`, `sdk/`, TRADEMARKS.

## 6. Phụ thuộc chéo với ctmgr
`ctmgr/crates/server/Cargo.toml:37,51` dùng `ctcommon.workspace`, `ctnode.workspace` (path trong workspace ctmgr). Sau khi ctnode ổn định: ctmgr bỏ `crates/common`, `crates/node` nội bộ, trỏ git dependency (tag/rev) tới repo ctnode; làm trong repo ctmgr (Task X1 plan), không trong repo này. Cho tới lúc đó: mọi sửa lõi node làm ở ctnode trước, ctmgr chỉ nhận qua X1.

## 7. Thay đổi tiêu chí đo (bổ sung spec SH mục 11)
- 0 sandbox chạy dưới runtime có `verified < min_isolation`; runtime khai báo sai mức bị loại (test extension giả khai `gvisor` nhưng là crun).
- CI công khai xanh: fmt, clippy `-D warnings`, unit test, gitleaks 0 phát hiện.
- Release: mỗi artifact có `.sha256` + `.minisig`; README quickstart chạy được từ đầu trên máy sạch.

## 8. Giả định chưa kiểm chứng
- A1: `cargo` có trên host để chạy lệnh test dạng `systemd-run --user --scope` (nếu không: dùng `scripts/cargo.sh` sau Task P1).
- A2: canary hiện có tách được theo mức (userns/gvisor) mà không đổi hành vi hosted.
- A3: cách ly lớp ngoài không thay sàn per-sandbox ở v0.1.
- A4: `front/mcp.rs` chạy trên HTTP nên front HTTP dùng lại được tầng listener/token (chưa đọc).
- A5: thêm dependency `schemars` (JSON Schema) được chấp nhận.

## 9. Câu hỏi mở (người dùng quyết)
- Q-A: Email tác giả commit khi public (metadata hiện là email cá nhân): dùng `<id>+<user>@users.noreply.github.com`? Có viết lại lịch sử trước khi public không?
- Q-B: Tên repo/org GitHub công khai (và tên crate trên crates.io nếu publish).
- Q-C: Mức cách ly tối thiểu mặc định trong `policy.toml` self-host: `gvisor` (đề xuất) hay `userns-container`?
- Q-D: Khóa ký phát hành: ký tay trên máy người dùng hay secret CI (GitHub Actions)?
- Q-E: Bản "một file" nhúng gói gVisor (to hơn ~40-60 MB) hay tách tải lúc `init`?
