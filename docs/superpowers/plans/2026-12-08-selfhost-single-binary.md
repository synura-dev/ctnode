> SUPERSEDED 2026-12-08 bởi `docs/superpowers/plans/2026-12-08-ctnode-oss-v01.md` (spec `docs/superpowers/specs/2026-12-08-ctnode-oss-v01-design.md`). Giữ làm tham chiếu "SH Task x".

# Self-host single binary (ctnode) Implementation Plan

> For agentic workers: REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Mỗi Task một `builder` trong worktree riêng tạo TRONG repo (`git -C "<repo>" worktree add "<repo>/.worktrees/<task>" -b <branch>`), commit local, không push, không co-author. Sau mỗi Task một `reviewer`.

**Goal:** Một file `ctnode` cài dưới user hiện tại, `init` dò máy, tạo sandbox từ image bằng spec v1 4 lớp, exec/file qua MCP, publish cổng qua tunnel, gỡ sạch.

**Architecture:** Spec `docs/superpowers/specs/2026-12-08-selfhost-single-binary-design.md` (phương án A: self-host chỉ ctnode `serve --mode cli,mcp`; schema + resolver dùng chung ở `crates/common`).

**Repo:** `/path/to/ctmgr`. Lệnh test: `timeout 900 cargo test -p <crate> <filter> 2>&1 | tail -40`. Builder mở `scripts/cargo.sh` trước: nếu repo yêu cầu wrapper (giới hạn CPU/RAM) thì dùng wrapper thay `cargo`. Test podman/gVisor thật: chỉ ở Task có ghi "thật", chạy một lần, log ra file.

**Cấm chung:** sửa hành vi hosted (`--mode link`, `/var/lib/ctnode` trong image) ngoài phạm vi Task; nới sàn an toàn; log token/secret/env exec.

## Thứ tự và phụ thuộc

```
0.0 (main commit spec/plan)
0.1 swap/disk  0.2 gateway-0026  0.3 RNG-gate  0.4 audit-số-đo  S1 spike-daemon   (song song)
1 hợp đồng common::sbspec  (merge trước mọi Task 2+)
2 resolver   3 parser docker/compose   4 profiles   5 init/caps   6 XDG paths   (song song sau 1; 5 cần 6? không: 5 nhận path qua tham số)
7 policy.toml (sau 2,6)   9 secrets (sau 1,6)
8 wire plan/create/inspect vào cli+mcp (sau 2,3,4,5,7)
10 MCP file tools (sau 8)   11 ingress ext + publish (sau 8, S1)   12 keyring ext (sau 7)
13 setup/up/uninstall --all (sau 6, S1)
14 e2e + đo (sau 0.1, 0.2, 8, 10, 11, 13)   15 eval spec (sau 8)   16 docs (cuối)
```
Song song tối đa 2-3 builder (cargo nặng). Gói 0.x và S1 không chạm `crates/common/src/sbspec.rs`.

---

### Task 0.0: Commit spec/plan (main)
- [ ] Main commit 2 file docs này trên `main` để worktree builder thấy.
Done-when: `git -C <repo> log -1 --stat` có 2 file.

### Task 0.1: ctmgr-0011 swap + disk cap (TDD)
Files: `crates/node/src/spec.rs`, `crates/node/src/gvisor/probe.rs`, `crates/node/src/monitor.rs`, `crates/node/src/standalone.rs` (chỉ nếu cần), test cùng file.
- [ ] Root cause trước: đọc tracker ctmgr-0011 (main cung cấp nội dung trong brief), xác nhận ct-runsc có ghi `memory.swap.max` vào cgroup sandbox không (`spec.rs:364-375` đặt `swap = memory + swap_bytes`), và đường disk cap khi không `--disk-quota`.
- [ ] Test đỏ: owner=local spec có `swap_bytes` khác 0 -> bị ép 0 ở self-host; disk vượt trần -> monitor dừng sandbox (Fake).
- [ ] Sửa; thêm mục `doctor` "swap-enforced", "disk-cap: hard|soft|none".
- [ ] Thật (một lần, có timeout, log vào `<worktree>/logs/`): sandbox 256 MiB chạy `stress`/ghi bộ nhớ -> OOM, `memory.swap.current` = 0; `dd` vượt disk -> dừng.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode spec:: monitor::` xanh; log thật có swap 0.

### Task 0.2: ctmgr-0026 gateway listener (TDD, bảo mật)
Files: `crates/node/src/egress/nft.rs`, `crates/node/src/egress/proxy.rs`, `crates/node/src/core.rs`, `crates/node/src/recipe.rs`, `crates/node/src/pkgcache/server.rs`.
- [ ] Test đỏ: `nft::render` cho self-host luôn có luật INPUT drop từ subnet sandbox trừ proxy/pkgcache port; core self-host không có `egress_apply_cmd` áp được -> create có mạng bị `Rejected("gateway-guard")`.
- [ ] Proxy/pkgcache bind IP gateway sandbox thay `0.0.0.0` (giữ hành vi hosted nếu recipe cũ đặt rõ).
- [ ] Thật: sandbox `nc -z <gateway> <port listener khác>` -> thất bại; proxy vẫn hoạt động.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode egress::` xanh + log thật.

### Task 0.3: RNG sau restore — chặn ở self-host + spike reseed
Files: nơi restore snapshot trong `crates/node` (builder grep `restore` trước; `runsc_direct.rs:691` chỉ là stub), `crates/node/src/standalone.rs`.
- [ ] Ghi file:dòng mọi đường restore. Self-host (owner=local): restore -> `Rejected("restore-disabled: rng")` (test).
- [ ] Spike (không merge code spike): cách reseed sau `runsc restore` (sentry getrandom vs CSPRNG trong process), ghi kết quả vào `docs/superpowers/specs/2026-12-08-rng-restore-spike-results.md`.
- [ ] Commit.
Done-when: test reject xanh; file kết quả có kết luận + đề xuất.

### Task 0.4: Mục kiểm số đo node-scale-v2 Task 3.2 / 4.1
Files: `docs/superpowers/plans/2026-12-07-node-scale-v2.md` (chỉ thêm mục "Kiểm: chưa có số đo"), `scripts/` (bench script nếu chưa có).
- [ ] Thêm dưới Task 3.2, 4.1: "[ ] Số đo: failover thời gian/bảo toàn /data" và "[ ] Benchmark npm/cargo trong gVisor: p50/p95, RAM".
- [ ] Commit.
Done-when: diff chỉ thêm dòng kiểm.

### Task S1: Spike chỗ chạy daemon (A1 host-native vs A2 container-wrapped)
Files: chỉ `docs/superpowers/specs/2026-12-08-selfhost-daemon-spike-results.md` (+ script spike trong `scripts/spike/`, không vào build).
- [ ] A1: ctnode `serve --mode cli` dưới user, podman rootless socket user, `gvisor install` vào containers.conf.d user; thử áp nft trong rootless netns.
- [ ] A2: Quadlet chạy binary bind-mount ro trong container tối giản `--topology sibling`.
- [ ] Đo: nft mặc định được?, cold start, RAM nền, các file tạo ra (cho uninstall).
- [ ] Commit kết quả; main hỏi người dùng nếu cả hai khả thi (câu 3 spec).
Done-when: file kết quả có bảng 2 phương án x 4 tiêu chí + khuyến nghị.

### Task 1: Hợp đồng `ctcommon::sbspec` (gói 0, merge trước khi song song)
Files: `crates/common/src/sbspec.rs` (mới), `crates/common/src/lib.rs`, `crates/common/Cargo.toml` (serde_yaml nếu chưa có).
- [ ] Ghi NGUYÊN VĂN type: `SpecV1` (mục 5.1 spec), `ProfileName`, `Profile`, `Policy` (trần, image allowlist, egress, `allow_unsafe`, `extension_keys`, `trust`), `NodeCaps` (cgroup_v2, delegated, userns, gvisor, kvm, nft, podman, runtimes, extensions, capacity), `Effective`, `LayerError{layer, field, asked, limit, reason, hint}`, `Layer` enum; `fn resolve(&SpecV1, &Profile, &Policy, &NodeCaps) -> Result<Effective, Vec<LayerError>>` thân `todo!()` không được; để trả `Err(vec![])` + `// shortcut:` tới Task 2.
- [ ] Test serde round-trip YAML/JSON, `version` lạ -> lỗi, ví dụ tối thiểu `{version: v1, image: nginx}` parse được.
- [ ] Commit.
Done-when: `timeout 600 cargo test -p ctcommon sbspec` xanh; `cargo check --workspace` xanh.

### Task 2: Resolver 4 lớp (TDD)
Files: `crates/common/src/sbspec.rs` (chỉ thân `resolve` + test).
- [ ] Ma trận test: spec siết dưới trần -> giữ; spec vượt profile soft -> lỗi `layer=profile`; vượt policy -> `layer=policy`; node thiếu runtime/caps -> `layer=node`; policy thắng profile; `allow_unsafe` chỉ từ policy; `plan` trả đủ lỗi, thứ tự cố định.
- [ ] Commit.
Done-when: `timeout 600 cargo test -p ctcommon sbspec::resolve` xanh.

### Task 3: Parser docker run/compose -> SpecV1 (parser)
Files: `crates/common/src/sbspec/docker.rs` (hoặc `sbspec_docker.rs`), test cùng file.
- [ ] Bảng cờ mục 5.2: cờ hỗ trợ -> trường; cờ cấm -> `LayerError{layer:spec, field:"--privileged"}`; quoting, `-e K=V`, `-p 8080`, `-p 80:8080`, `--memory 512m`.
- [ ] compose: một/many services -> `Vec<SpecV1>`; khóa nới quyền -> lỗi.
- [ ] Commit.
Done-when: `timeout 600 cargo test -p ctcommon docker` xanh, >= 20 case.

### Task 4: Profile built-in
Files: `crates/common/src/sbspec/profiles.rs`.
- [ ] Bảng mục 5.4 (giá trị chờ câu 9), `vm` = yêu cầu `kvm` + driver firecracker -> không khả dụng MVP; `fn available(&NodeCaps) -> Vec<ProfileName>`.
- [ ] Commit.
Done-when: `timeout 600 cargo test -p ctcommon profiles` xanh.

### Task 5: `ctnode init` + doctor dò caps
Files: `crates/node/src/caps.rs` (mới), `crates/node/src/main.rs` (subcommand `Init`, `Doctor --json`), `crates/node/src/gvisor/probe.rs` (dùng lại).
- [ ] Dò: cgroup v2 + controllers delegated (cpu cpuset io memory pids), userns, podman version/socket, gVisor chạy canary, KVM (`/dev/kvm` rw), nft trong netns, arch x86_64/arm64. Ghi `node.toml` 0600 qua path tham số (Task 6 cấp mặc định).
- [ ] Thiếu tối thiểu (cgroup v2, delegation, podman, gVisor hoặc allow_unsafe crun) -> exit 2, in mã + cách sửa.
- [ ] Test với probe giả (trait) cho từng thiếu.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode caps::` xanh; `ctnode init --help` có.

### Task 6: Đường dẫn XDG self-host
Files: `crates/node/src/paths.rs` (mới), `crates/node/src/main.rs` (default của `RunOpts`).
- [ ] Trong image node (env `CTNODE_IN_IMAGE=1` hoặc file marker, builder chọn và ghi) giữ mặc định cũ; ngoài -> mục 8 spec. Cờ tường minh luôn thắng.
- [ ] Test: hai môi trường -> hai bộ path; test cũ `main.rs` (clap) xanh không sửa.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode paths:: tests::` xanh.

### Task 7: `policy.toml` self-host
Files: `crates/node/src/standalone.rs`, `crates/node/src/policy_file.rs` (mới).
- [ ] Đọc `policy.toml` -> `ctcommon::sbspec::Policy`; trần tự tính từ `AutoLimits` (`standalone.rs:119`) khi bỏ trống; `standalone.toml` cũ vẫn đọc (map sang Policy, cảnh báo deprecated); file hỏng -> fail closed.
- [ ] `allow_unsafe` -> cảnh báo một dòng khi `serve` khởi + audit.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode standalone:: policy_file::` xanh.

### Task 8: `sb plan|run|create -f` + inspect hiệu lực (cli + mcp)
Files: `crates/node/src/oneshot.rs`, `crates/node/src/front/cli.rs`, `crates/node/src/front/mcp.rs`, `crates/node/src/core.rs` (map `Effective` -> `ctcommon::SandboxSpec`).
- [ ] Một chokepoint `resolve -> SandboxSpec -> run_local` (giữ `front::cli::run_local`, `standalone.rs:2`). Nhãn `ct.spec.version`, `ct.profile`, `ct.unsafe`.
- [ ] MCP: `sandbox_plan`, `sandbox_create` nhận spec v1 (giữ tham số cũ tương thích), `sandbox_inspect` trả Effective (secret che).
- [ ] Test Fake: lỗi có `layer`; plan không tạo gì; inspect không lộ secret.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode front:: oneshot::` xanh.

### Task 9: Kho secret
Files: `crates/node/src/secrets.rs` (mới), `main.rs` (`secret set|ls|rm`).
- [ ] Giá trị từ stdin, file 0600 trong thư mục 0700, tên `[A-Z0-9_]{1,64}`; inject lúc create; không log/audit giá trị (test grep log).
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode secrets::` xanh.

### Task 10: MCP file tools
Files: `crates/node/src/front/mcp.rs`, dùng lại `crates/node/src/xfer/` hoặc op archive (`podman/archive.rs`).
- [ ] `sandbox_file_read{name,path,max}` / `sandbox_file_write{name,path,content_b64}`; trần kích thước; path chuẩn hóa; owner=local; tính vào trần op nặng.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode front::mcp` xanh.

### Task 11: Extension ingress + publish
Files: `crates/node/src/ext_host.rs` (feature `ingress:tunnel`), `crates/node/src/ingress.rs` (mới), `extensions/cloudflared/` (manifest + wrapper), `core.rs`.
- [ ] Lõi mở cổng publish loopback cho sandbox (đích chỉ `127.0.0.1:<port lõi cấp>`); extension nhận `publish{key,port}` -> `{url}`; quick tunnel (không tài khoản) hoặc named tunnel token chủ máy (đọc từ kho secret, không log).
- [ ] Extension chết -> sandbox vẫn chạy, `publish` báo `unavailable`.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode ingress::` xanh (extension giả); thật một lần lấy URL quick tunnel.

### Task 12: Keyring extension
Files: `crates/node/src/ext_host.rs`, `policy_file.rs`.
- [ ] Khóa dự án nhúng + `extension_keys` từ policy; `trust = project|owner|both`; chữ ký khóa lạ -> từ chối (test).
- [ ] Commit.
Done-when: `timeout 600 cargo test -p ctnode ext_host::` xanh.

### Task 13: `setup` / `up` / `uninstall --all`
Files: `crates/node/src/install.rs`, `crates/node/src/selfhost_unit.rs` (mới), `main.rs`.
- [ ] Theo kết quả S1: ghi unit systemd --user (A1) hoặc Quadlet (A2); mọi file tạo ghi vào `installed.json`; `uninstall --all [--purge-data]` xóa đúng danh sách + sandbox owner=local + drop-in delegate do ctnode tạo; idempotent.
- [ ] Test tempdir HOME giả: setup -> uninstall -> không còn file trong manifest; file không do ctnode tạo không bị xóa.
- [ ] Commit.
Done-when: `timeout 900 cargo test -p ctnode install:: selfhost_unit::` xanh.

### Task 14: E2E self-host + đo
Files: `scripts/selfhost-e2e.sh` (mới), log trong worktree.
- [ ] Máy sạch/VM hoặc devbox (main chọn): tải binary -> verify -> setup -> init -> `sb run nginx -p 80 --profile web` -> MCP exec + file -> publish tunnel -> curl URL -> uninstall --all. Đo mục 11 spec (thời gian cài, cold start p50/p95 x20, RSS idle, swap 0, gateway chặn).
- [ ] Commit script + số đo vào spec mục 11 (cột "đo được").
Done-when: script exit 0, có bảng số.

### Task 15: Eval "agent viết spec đúng lần đầu"
Files: `evals/selfhost-spec/` (20 yêu cầu + kỳ vọng), `scripts/eval-spec.sh`.
- [ ] Mỗi case: prompt yêu cầu -> agent gọi `sandbox_plan/create` -> chấm (plan không lỗi, sandbox lên, kiểm chức năng). Báo tỉ lệ.
Done-when: script in tỉ lệ; >= 90% hoặc ghi danh sách lỗi để sửa hint/schema.

### Task 16: Docs
Files: `deploy/selfhost/README.md` (mới), `deploy/v2/README.md` (liên kết).
- [ ] Cài, init, ví dụ spec, bảng profile, nới lỏng + cảnh báo, tunnel, gỡ, khóa công khai minisign.
Done-when: mọi lệnh trong README khớp `ctnode <cmd> --help` (review).

## Rủi ro bắt buộc
- Kiểm quyền phía node: mọi đường (cli, mcp, oneshot) qua một chokepoint `resolve -> run_local`; MCP chỉ owner=local; foreign key -> NotFound (giữ `local.rs` managed()).
- Thao tác lên chính mình: không op nào chạm container node/podman socket/daemon; `uninstall --all` chỉ xóa sandbox owner=local và file trong manifest.
- Dữ liệu nhạy cảm: secret, token MCP, token tunnel không vào log/audit/inspect/plan (test grep log ở Task 8, 9, 11).
- Rate limit MCP: giữ nguyên hợp đồng 2026-12-04 mục 5 (khóa theo token: 60 tools/call/phút burst 20; khóa IP 10 phút sau 20 auth sai/10 phút); tool mới (`plan`, file) tính vào đó, file_write tính vào trần 4 op nặng.
- Nới lỏng: chỉ policy bật; không có đường spec/MCP bật `allow_unsafe`.
