# ctmgr self-host: một binary cài trên máy Linux của user, chạy được ngay — design

Ngày: 2026-12-08. Trạng thái: bản thiết kế, CHỜ người dùng duyệt (mục 12 câu hỏi mở). Làm TRƯỚC hosted. Phạm vi: `crates/common`, `crates/node` (ctnode), docs/deploy; `crates/server` (ctmgr) chỉ dùng lại schema sau MVP.

## 1. Mục tiêu và định hướng (người dùng chốt 2026-12-08)

Hạ tầng sandbox kiểu container (chạy image OCI như Docker), bảo mật + hiệu năng theo từng dịch vụ. KHÔNG làm sản phẩm prompt-to-app.

1. Cấu hình là trọng tâm: 4 lớp `spec < profile < policy < node`; policy thắng; spec chỉ chọn/siết trong khuôn.
2. Extension giữ cơ chế hiện có; hoãn `ctnode pack` trailer và WASM. Sàn an toàn (cách ly, egress, quota, trần RAM/pids) nằm trong LÕI.
3. Self-host: cài dưới user hiện tại, gỡ sạch, trần tự tính theo sức máy (không user/gói), chủ máy được nới lỏng kèm cảnh báo, ingress qua extension tunnel. Cùng spec/profile với hosted.
4. `ctnode init`/`doctor` dò khả năng máy -> danh sách profile khả dụng; thiếu tối thiểu thì từ chối rõ. Nền tảng: Linux x86_64/arm64, cgroup v2.

## 2. Hiện trạng (đã xác minh trong code, HEAD lúc đọc)

- Hai binary: `ctnode` (crate `crates/node`) và `ctmgr` (crate `crates/server`, CLI chỉ `serve` + `adm`, `crates/server/src/main.rs:10-21`). `ctmgr` phụ thuộc crate `ctnode` (`crates/server/Cargo.toml:51`) => gộp chiều ngược (ctnode chứa server) sẽ tạo vòng phụ thuộc.
- ctnode đã gần "một binary self-host": subcommand `join|install|uninstall|quota-helper|gvisor|mcp|doctor|export|update|run|sb|serve` (`crates/node/src/main.rs:47-166`); `serve --mode cli,mcp,link` chung một core (`main.rs:146-165`, `serve.rs`, `core.rs`, `front/{cli,mcp,link}.rs`); feature `front-mcp`, `front-link`, `embed-gvisor` (`crates/node/Cargo.toml:47-51`); multicall `runsc-ct` (`main.rs:333-335`).
- Vai trò node đã có: `NodeRole::{Compute,Storage,Edge}`, không có tag `role:*` = đủ vai trò (`crates/common/src/roles.rs:5-24,86-107`); cờ `--role`, `--tier`, `--driver podman|runsc-direct`, `--topology nested|sibling`, `--ext-dir` (`main.rs:14-45`).
- Standalone tự tính trần theo sức máy (`crates/node/src/standalone.rs:1-5,119-123`; spec `2026-12-04-node-standalone-design.md` mục 6). MCP node: `sandbox_create|list|exec|logs|delete`, owner=local, chặn `privileged` (`front/mcp.rs:706-827` test). CHƯA có tool file read/write hay publish cổng ở MCP node.
- Extension: `ext_host.rs:1-11` (minisign verify in-memory, `O_NOFOLLOW`, exec từ `/proc/self/fd`, `env_clear`, RLIMIT_AS/CPU, SO_PEERCRED), `ExtensionManifest` (`ext_host.rs:237-249`: name, features, ro_mounts, env, binary, sig, pubkey, limits). `SandboxDriver` + `DriverRegistry` (`driver.rs:11,38,46,159`), `runsc_direct.rs` (không hỗ trợ data_restore `runsc_direct.rs:691-692`).
- Kiểm create fail-closed: `spec.rs:378-417` (gvisor_ready, userns, cgroup controllers gồm `memory.swap.max`). `resources()` đặt `memory.swap = memory + swap_bytes` (`spec.rs:364-375`).
- Host: `ctnode install` (ủy quyền cgroup, một lần sudo; `--disk-quota` XFS loop TÙY CHỌN; `--mem zram|zswap`), `ctnode uninstall` (`main.rs:61-91`). Daemon hiện chỉ chạy TRONG image node (Q3 spec 2026-12-04 mục 10); mặc định đường dẫn `/var/lib/ctnode`, `/etc/ctnode/recipe.toml`, `/run/podman/podman.sock` (`main.rs:16-22`) là đường dẫn trong container.
- Đã đo (plan node-scale-v2 mục 2): RAM nền node 19.17 MB, server 5.71 MB; `podman run` warm ct-runsc 269 ms, exec 148 ms.

CHƯA có trong repo: schema spec sandbox có version; khái niệm profile; file policy tách khỏi `standalone.toml`; parser cú pháp docker run/compose; dry-run/plan; lỗi có cấu trúc theo lớp; kho secret; `ctnode init`; file năng lực node (caps); extension loại ingress; quick tunnel; unit systemd --user cho daemon trên host; uninstall toàn bộ; eval "agent viết spec đúng lần đầu".

## 3. Phạm vi MVP self-host

Luồng: cài -> `init`/`doctor` -> tạo sandbox từ image -> exec/file qua MCP -> publish cổng qua tunnel -> gỡ.

1. Cài: tải `ctnode-<ver>-<arch>-linux-musl` + `.sha256` + `.minisig`, kiểm, đặt `~/.local/bin/ctnode`. `ctnode setup` (một lần sudo chỉ cho ủy quyền cgroup nếu thiếu) ghi unit `systemd --user` + manifest các thứ đã tạo.
2. `ctnode init` = doctor + ghi `~/.config/ctnode/node.toml` (caps + profile khả dụng); thiếu tối thiểu -> exit 2 kèm mã lỗi + cách sửa.
3. `ctnode sb plan|create -f spec.yaml` hoặc `ctnode sb run <image> [-p 8080] [-e K=V] [--profile web]` (tập con docker run); MCP `sandbox_create` nhận cùng spec v1.
4. MCP loopback (token tĩnh đã có): thêm `sandbox_file_read|sandbox_file_write`, `sandbox_plan`, `sandbox_inspect` (cấu hình hiệu lực).
5. `ports: [{container: 8080, publish: tunnel}]` -> extension ingress `cloudflared` (quick tunnel không tài khoản, hoặc tunnel có tên bằng token của chủ máy) trả URL.
6. `ctnode uninstall --all [--purge-data]`: dừng unit, xóa sandbox owner=local, gỡ ủy quyền cgroup do ctnode tạo, xóa đúng file trong manifest.

Ngoài phạm vi: prompt-to-app; WASM/`ctnode pack`; Firecracker/profile `vm` chạy thật (chỉ dò KVM + báo "chưa hỗ trợ"); nhiều máy self-host (dùng `link` tới server sau); billing; UI web; compose nhiều dịch vụ có network riêng (chỉ nhận `services.<one>` hoặc từng service độc lập, không `depends_on`/network tùy biến); snapshot/restore ở self-host cho tới khi lỗi RNG đóng (mục 9).

## 4. Kiến trúc binary (lựa chọn + lý do)

| Phương án | Mô tả | Được | Mất |
| --- | --- | --- | --- |
| A (đề xuất) | Self-host = CHỈ `ctnode` (`serve --mode cli,mcp`), không có tiến trình server. Hosted giữ `ctmgr` + `ctnode` tách vai trò như nay. | Đã có 80% (core, cli, mcp, standalone limits, update minisign); không vòng phụ thuộc; RAM nền ~19 MB; một file. | MCP node ít tool hơn MCP server -> phải bổ sung file/publish/plan (mục 3). |
| B | Multicall: `ctmgr` thêm subcommand `node ...` (server đã phụ thuộc ctnode) -> một file chạy cả hai vai. | Một artifact cho cả self-host lẫn hosted. | Kéo SQLite/web/OAuth/billing vào máy user không cần; binary to; bề mặt tấn công lớn. |
| C | Một tiến trình server+node (server với `AppState.local = Some(..)`, hiện luôn `None` theo spec 2026-12-04 mục 2). | Dùng lại MCP server đầy đủ. | Mang khái niệm user/gói/billing vào self-host, trái định hướng 4 (không user/gói). |

Đề xuất A. Giữ khả năng tách vai trò hosted: `--role compute|storage|edge` + `--mode link` không đổi. Self-host sau này muốn nhiều máy: một ctnode chạy `--mode cli,mcp,link` nối server (gỡ chặn link+cli/mcp cần NodeEvent capacity, spec 2026-12-04 mục 3).

Chỗ chạy daemon (quyết định cần spike S1, mục 10):
- A1 Host-native: ctnode chạy thẳng dưới user (systemd --user), dùng podman rootless của user (`$XDG_RUNTIME_DIR/podman/podman.sock`), đăng ký runtime `ct-runsc` vào `~/.config/containers/containers.conf.d`. Egress proxy + nft phải nằm trong một netns có `CAP_NET_ADMIN` (vd `podman unshare --rootless-netns` hoặc netns riêng do ctnode tạo bằng userns).
- A2 Container-wrapped: `ctnode up` tự sinh Quadlet chạy chính binary này (bind-mount, read-only) trong một container tối giản `--topology sibling` (đường đã có, đã kiểm ở hosted); netns của container giữ nft/proxy.
Tiêu chí chọn: nft INPUT bật mặc định được (ctmgr-0026), không cần user Linux riêng, uninstall sạch, cold start. Mặc định đề xuất A2 nếu A1 không bật được nft mặc định trong S1.

## 5. Mô hình cấu hình 4 lớp

Thứ tự áp: `effective = clamp(spec ⊕ profile_defaults, policy ∩ node)`.
- spec (user/agent, <= 10 trường): chỉ CHỌN profile và SIẾT (giá trị <= trần). Giá trị vượt trần -> lỗi (không kẹp im lặng), trừ khi `--clamp` (in cảnh báo).
- profile (nền tảng định nghĩa, built-in, có version): mặc định + trần mềm + cờ cho phép (vd `ports`, `egress`).
- policy (self-host = `~/.config/ctnode/policy.toml`; hosted = admin/gói): trần cứng, allowlist image/registry, egress được phép, nới lỏng (`allow_unsafe`).
- node (`node.toml` do `init` ghi + recipe): runtime có, extension bật, sức chứa còn lại.

Lỗi có cấu trúc (hợp đồng, gói 0):
```json
{"error":"rejected","layer":"policy","field":"resources.memory","asked":"8GiB","limit":"4GiB","reason":"policy.max_memory","hint":"giảm memory hoặc sửa policy.toml"}
```
`layer ∈ spec|profile|policy|node`; một lỗi đầu tiên theo thứ tự trường cố định; `plan` trả TẤT CẢ lỗi.

### 5.1 Schema spec v1 (ví dụ YAML; JSON tương đương)
```yaml
version: v1            # bắt buộc; lạ -> lỗi layer=spec
name: blog             # [a-z0-9-]{1,40}, key local thêm tiền tố l-
profile: web           # web|db|dev|job|vm; bỏ trống = dev
image: ghcr.io/x/blog:1.2   # hoặc dir+cmd (dưới đây), một trong hai
# dir: ./site          # bind ro vào /work, image mặc định của profile
cmd: ["node", "server.js"]
env: {NODE_ENV: production}
secrets: [DB_PASSWORD]      # chỉ TÊN; giá trị trong kho secret (5.3)
ports: [{container: 8080, publish: tunnel}]   # publish: none|local|tunnel
resources: {cpus: 1, memory: 512MiB, disk: 2GiB}   # chỉ siết dưới trần
volumes: [{name: data, mount: /data}]             # volume có tên do node quản
egress: allowlist           # none|allowlist|direct (direct cần policy)
```
Tối thiểu chạy được: `{version: v1, image: nginx}` hoặc `{version: v1, dir: ., cmd: [...]}`.

### 5.2 Tập con docker run/compose
`docker run`: `-d`, `--name`, `-e/--env`, `--env-file`(-> env, KHÔNG thành secret), `-p host:cont` (host bỏ qua; -> publish local), `-v name:/path` (volume có tên; bind path tuyệt đối chỉ khi policy cho), `--cpus`, `-m/--memory`, `-w`, `--entrypoint`, image, cmd. Cờ không hỗ trợ (`--privileged`, `--cap-add`, `--device`, `--network host`, `--pid host`, `-v /:/x`, `--security-opt`) -> lỗi `layer=spec` nêu cờ. compose: `services.<s>.{image,command,environment,ports,volumes,deploy.resources.limits}`; khóa khác -> cảnh báo bỏ qua hoặc lỗi nếu nới quyền.

### 5.3 Secret
`ctnode secret set NAME` (đọc stdin) -> `~/.local/share/ctnode/secrets/` 0600 (file theo tên, giá trị không qua argv). Spec chỉ tham chiếu tên; inject lúc create qua env (hoặc file `/run/secrets/NAME` nếu profile yêu cầu). `inspect`/`plan`/audit/log chỉ in tên + `***`.

### 5.4 Bảng profile (built-in v1)

| profile | mặc định | trần mềm | mạng | lưu trữ | ngủ | runtime |
| --- | --- | --- | --- | --- | --- | --- |
| web | 0.5 cpu, 256 MiB, 1 GiB | 2 cpu, 2 GiB | ports cho phép, egress allowlist | /work tạm, volume tùy chọn | freeze idle | gVisor |
| db | 1 cpu, 512 MiB, 5 GiB | 4 cpu, 8 GiB | không publish tunnel mặc định, egress none | volume bắt buộc `/data` | không freeze | gVisor |
| dev | 1 cpu, 1 GiB, 5 GiB | 4 cpu, 8 GiB | egress allowlist + pkgcache | /work bền | freeze -> stop | gVisor |
| job | 1 cpu, 512 MiB, 2 GiB | 4 cpu, 8 GiB | egress allowlist, không ports | tạm, xóa khi xong, TTL | n/a | gVisor (runsc-direct nếu có) |
| vm | - | - | - | - | - | cần KVM + Firecracker: MVP chỉ báo `unavailable` |

Con số là đề xuất, chốt ở gói 0 (Task 1). Profile khả dụng = profile mà `node.toml` thỏa yêu cầu.

## 6. Mô hình tin cậy

- Code trong sandbox: KHÔNG tin. Mặc định gVisor, fail closed (`spec.rs:386-388`), egress qua proxy allowlist, không chạm host LAN/loopback/gateway listener (ctmgr-0026).
- Agent/MCP client: tin có giới hạn (token tĩnh, loopback, rate limit theo spec 2026-12-04 mục 5); chỉ thao tác owner=local.
- Chủ máy: tin. Được nới lỏng qua `policy.toml` `allow_unsafe = ["crun", "hostinet"]`; mỗi lần dùng: cảnh báo ở `plan`/`create`, nhãn `ct.unsafe=<x>` trên sandbox, ghi audit; `inspect` hiện rõ. Không bao giờ bật ngầm; spec không tự xin được (chỉ policy).
- Extension: tin theo khóa ký. Keyring = khóa dự án (nhúng binary) + khóa chủ máy (`policy.toml` `extension_keys`), cấu hình `trust = project|owner|both`. Extension chạy tách tiến trình (ext_host), chết không kéo sập lõi; KHÔNG được thay sàn an toàn.
- Binary: sha256 + minisign (đã có `ctnode update`).

## 7. Điểm cắm extension

| điểm cắm | hợp đồng | MVP |
| --- | --- | --- |
| runtime | `SandboxDriver` (`driver.rs:38`) | trong lõi: podman+ct-runsc, runsc-direct; crun chỉ khi `allow_unsafe` |
| net | trong LÕI (egress proxy, nft) | không mở extension |
| storage | `ExtensionManifest.features = ["storage:<kind>"]` | hoãn (S3/Garage là hosted) |
| ingress | manifest `features = ["ingress:tunnel"]`, AppRunner op `publish{key, port}` -> `{url}` / `unpublish` | cloudflared quick + named tunnel |
| observe | `features = ["observe"]`, nhận sự kiện (create/stop/oom) chỉ đọc | hoãn; chỉ định nghĩa hợp đồng |

Sàn an toàn (cách ly, egress, quota, trần RAM/pids/swap, disk) chỉ nằm trong lõi; extension không đổi được. Ingress chỉ nhận đích `127.0.0.1:<cổng publish do lõi mở>`, không địa chỉ tùy ý.

## 8. Đường dẫn self-host (XDG, user hiện tại)

Binary `~/.local/bin/ctnode`; config `~/.config/ctnode/{policy.toml,node.toml,recipe.toml}`; state `~/.local/share/ctnode/` (secrets, volumes, mcp-tokens.json, audit); runtime `$XDG_RUNTIME_DIR/ctnode/` (socket); unit `~/.config/systemd/user/ctnode.service`; manifest cài `~/.local/share/ctnode/installed.json`. Mặc định cũ (`/var/lib/ctnode`...) giữ nguyên khi chạy trong image node (phát hiện bằng env/cờ), không đổi hành vi hosted.

## 9. Lỗi chặn phải đóng trước/song song (Task 0)

- ctmgr-0011: swap không giới hạn, quota đĩa 2 GiB không áp. Đã thấy: `resources()` đặt `memory.swap = memory + swap_bytes` (`spec.rs:367`); quota đĩa cứng chỉ có khi `install --disk-quota` (XFS loop, tùy chọn). CHƯA xác minh: ct-runsc có áp `memory.swap.max` thật không; "2 GiB không áp" do thiếu `--disk-quota` hay do monitor. Self-host: phải có swap = 0 thực đo được và disk cap mặc định (cứng hoặc monitor dừng sandbox), `doctor` báo mức áp.
- ctmgr-0026: sandbox tới listener `0.0.0.0` trên gateway rootless netns. Task 2.3 (plan 2026-12-07) chỉ thêm nft INPUT TÙY CHỌN khi có `CAP_NET_ADMIN`. Self-host: bật mặc định, không bật được -> từ chối tạo sandbox có mạng (fail closed); proxy/pkgcache bind IP gateway thay vì 0.0.0.0.
- RNG trùng sau restore snapshot: vị trí code restore CHƯA xác minh (spec stateless-apps / s0 spike). Self-host MVP: tắt restore snapshot cho tới khi có reseed + cấm restore cùng snapshot vào >1 instance song song.
- Plan node-scale-v2 Task 3.2 (failover nhiều máy) và 4.1 (benchmark sau tối ưu) đã tick nhưng không có số đo trong plan: ghi lại thành mục kiểm (Task 0.4).

## 10. Rủi ro + fallback

| Rủi ro | Fallback |
| --- | --- |
| Host-native không bật được nft trong netns rootless (S1) | A2 container-wrapped `--topology sibling` |
| gVisor không chạy (kernel cũ, seccomp, arm64 platform) | `init` từ chối, gợi ý `allow_unsafe=["crun"]` + cảnh báo; không tự lùi |
| Không có cgroup v2 delegation | `ctnode setup` một lần sudo; không sudo -> từ chối rõ |
| Máy không có podman | `init` báo + lệnh cài theo distro; không tự cài |
| cloudflared không có/khác khóa ký | extension tải bản pin sha256; quick tunnel lỗi -> `publish: local` vẫn chạy |
| Agent viết spec sai nhiều | `sandbox_plan` + lỗi có `hint`; eval đo (mục 11) |
| Spec self-host lệch hosted | schema + resolver ở `crates/common`, server dùng lại cùng hàm |

## 11. Tiêu chí đo

- Thời gian cài (tải binary -> `init` xanh, không tính pull image): < 5 phút trên máy sạch có podman.
- Cold start `create -> exec echo` (image đã có): p50 < 1.5 s, p95 < 3 s (baseline run warm 269 ms).
- RAM nền daemon idle (`cli,mcp`, 0 sandbox): < 30 MB RSS (baseline 19.17 MB).
- Agent viết spec đúng lần đầu: >= 90% trên bộ eval 20 yêu cầu (đúng = `plan` không lỗi + sandbox lên + kiểm chức năng).
- An toàn: 0 sandbox chạy không gVisor khi không `allow_unsafe`; 0 kết nối từ sandbox tới gateway listener; swap đo = 0; ghi vượt disk cap bị chặn/dừng.
- Gỡ: sau `uninstall --all --purge-data` không còn file/unit/cgroup drop-in nào trong manifest.

## 12. Câu hỏi mở (người dùng quyết)

1. Mở mã nguồn self-host (open-core) hay chỉ phát binary? Giấy phép nào?
2. Phương án binary A (chỉ ctnode) có được không, hay muốn B (một file chứa cả server)?
3. Daemon host-native (A1) hay container-wrapped (A2) nếu S1 cho thấy cả hai khả thi?
4. Disk cap mặc định self-host: cứng (XFS loop, cần sudo + file image) hay mềm (monitor dừng sandbox khi vượt)?
5. Spec vượt trần: lỗi (đề xuất) hay kẹp + cảnh báo mặc định?
6. Extension tunnel tải cloudflared từ đâu (release Cloudflare pin sha256) và có cho chủ máy dùng cloudflared có sẵn trên PATH không?
7. Trust mặc định extension: `project` hay `both`?
8. Định dạng spec chính: YAML hay JSON (cả hai parse được; doc/eval dùng cái nào)?
9. Giá trị profile (mục 5.4) chốt như đề xuất?
