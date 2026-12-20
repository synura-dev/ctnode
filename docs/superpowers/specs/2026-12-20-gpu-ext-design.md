# GPU ext cho ctnode — thiết kế

Ngày: 2026-12-20. Trạng thái: nháp (planner), chờ người dùng chốt mục "Open decisions".
Plan: `docs/superpowers/plans/2026-12-20-gpu-ext.md`.

## 1. Mục tiêu

Cho sandbox local (`l-*`) của ctnode dùng GPU NVIDIA qua crun + CDI, và nhanh hơn đường "podman + CDI trần" ở các chỗ đo được:
khởi động lạnh, JIT lần chạy lại, lỗi OOM khi nhiều sandbox chung GPU, tốc độ llama. Mỗi tối ưu có metric, baseline và công tắc tắt để A/B.

Nói thẳng kỳ vọng: thông lượng tính thuần (sgemm, h2d/d2h) **không thể** vượt bare-metal; mục tiêu cho các metric đó là "không chậm hơn A-podman quá 3%".
Phần thắng thật nằm ở thời gian khởi động, JIT, ổn định khi chia GPU và cấu hình llama.

## 2. Hiện trạng (đã xác minh, file:dòng)

| Điều | Bằng chứng |
| --- | --- |
| gVisor cấm `nvproxy` (flag bị lọc) | `crates/node/src/gvisor/wrap.rs:48`, test `wrap.rs:456-466` |
| Chỉ có cờ khai báo `supports_gpu`, không ai dùng | `crates/common/src/isolation.rs:41` |
| Không có CDI/nvidia/CUDA trong `crates/` | grep rỗng (chỉ `--device /dev/kvm` ở `sbspec/docker.rs:904`, `gvisor/probe.rs:306`) |
| Tiền lệ cấp device: GUI cấp `/dev/dri/renderD128` chỉ khi `sel.name=="crun"` và key `l-*` | `crates/node/src/spec/mod.rs:228-250`; kiểm ở `spec/validate.rs:73-84`; CLI `--gui` ở `oneshot.rs:59-61,217-238,244-276` |
| crun cho tenant chỉ khi owner policy `allow_unsafe=["crun"]`; nhãn `ct.unsafe` + dòng audit | `policy_file.rs:136-151,202-205`; `spec/runtime.rs:58-75`; `local.rs:921-924` |
| Ext runtime không được khai `isolation = none` (nên KHÔNG làm GPU bằng "ext runtime crun") | `isolation.rs:65-76` |
| Ext v1 chỉ cho ro_mount/env/feature tag, `deny_unknown_fields`, `api` phải = 1 | `ext_host.rs:239-258,453-458,623-659` |
| `ext_env` áp cho **mọi** sandbox (không lọc theo GPU) | `spec/mod.rs:225-227`, nối ở `core.rs:396-398` |
| Manifest ext luôn phải ký minisign bằng khóa tin cậy | `ext_host.rs:319-359,436-444` |
| Luồng create: `check_create` (đồng bộ) -> `select_runtime` -> `create_spec_with` -> nhãn -> `p.create` -> kiểm runtime | `local.rs:755-931` |
| Nhãn `ct.cap.*` được đọc lại sau restart (mẫu cho "state từ nhãn, không RAM") | `local.rs:904-908` |
| `ext-llm-runtime` có `gpu_layers` (mặc định 0), `batch_size`, `ubatch_size`, `flash_attn`, chọn thiết bị Vulkan | `exts/ext-llm-runtime/src/config.rs:54-69,107,175-190,389-396,446-477` |
| `SandboxSpec` không có `Default`; 19 chỗ `gui: None/Some` trong 9 file src | `crates/common/src/limits.rs:379-418`; grep `gui: (None|Some)` |
| `bench/gpu/` CHƯA có trong repo lúc viết (builder song song đang làm) | Glob `bench/gpu/**` rỗng |

Máy thử (do người dùng/brief cung cấp, chưa đo lại): GTX 1050 3 GB (Pascal, sm_61), driver 580, CDI `/etc/cdi/nvidia.yaml`, persistence mode Disabled, không có root, gnome-shell đang giữ GPU.

Repo CHƯA có: module `gpu`, trường GPU trong `SandboxSpec`/`Policy`/`NodeRecipe`, dò VRAM, CLI `--gpu`, `--mode ctnode` trong bench. Không có migration hay DB nào liên quan (state nằm ở nhãn container + file lock trong state dir).

## 3. Thiết kế

### 3.1 Đường cấp GPU (fail closed, 3 lớp cùng phải mở)

1. **Owner policy** (`policy.toml`, chủ máy): mục mới
   ```toml
   allow_unsafe = ["crun"]          # bắt buộc, đã có sẵn
   [gpu]
   devices = ["nvidia.com/gpu=0"]   # allowlist tên CDI; rỗng = tắt GPU
   vram_reserve_mb = 256            # chừa cho desktop/driver
   ctx_overhead_mb = 192            # context CUDA mỗi sandbox ngoài gpu_mem_mb (đo 130 MiB làm tròn 64; kẹp 0..=4096); admit: mỗi sandbox chạy chiếm mem+overhead, yêu cầu mới cần req+overhead
   optimizations = ["jit_cache", "lazy", "keeper", "admission"]  # công tắc A/B
   ```
   `devices` khác rỗng mà thiếu `crun` trong `allow_unsafe` -> `policy_invalid` (như luật `min_isolation=none` ở `policy_file.rs:137-143`). Tên device phải khớp `nvidia.com/gpu=<số>` (v1 không cho `all`; khóa nhãn `ct.gpu` = đúng chuỗi này, admission cộng dồn theo index); khác -> `policy_invalid`.
2. **Ext GPU có chữ ký**: manifest ext thêm mục tùy chọn `[gpu]` (vẫn `api = 1`; node cũ gặp field lạ sẽ `manifest_invalid` = fail closed):
   ```toml
   name = "gpu"
   features = ["ext:gpu-cuda"]
   [gpu]
   cdi_devices = ["nvidia.com/gpu=0"]
   env = { CUDA_MODULE_LOADING = "LAZY", CUDA_CACHE_MAXSIZE = "1073741824" }
   ```
   `gpu.env` chỉ nhận khóa trong allowlist cứng ở core (`CUDA_MODULE_LOADING`, `CUDA_CACHE_MAXSIZE`, `CUDA_CACHE_DISABLE`, `CUDA_DEVICE_MAX_CONNECTIONS`); khóa khác -> `manifest_invalid`. Env này chỉ vào sandbox GPU (khác `ext_env` toàn cục). Tối đa 1 ext khai `[gpu]`; ext thứ hai -> `manifest_invalid` (duplicate).
3. **Yêu cầu từng sandbox**: `SandboxSpec.gpu: Option<GpuSpec { gpu_mem_mb: u32, device: Option<String> }>`. Kiểm ở `check_create` (phía node, không tin client): key `l-*`; policy `allow_unsafe` chứa `crun` (không buộc runtime của node sang crun: per-sandbox crun, sandbox có `gpu` chạy crun riêng, sandbox không gpu giữ runtime node, vd gVisor); device (mặc định phần tử đầu) thuộc **giao** của policy `devices` và ext `cdi_devices`; `1 <= gpu_mem_mb <= 65536`. Sai -> `RtError::Rejected` với mã cố định: `gpu_not_enabled`, `gpu_requires_local`, `gpu_requires_crun`, `gpu_device_not_allowed`, `gpu_mem_invalid`.

Cấp device: thêm `{"path": "nvidia.com/gpu=0"}` vào mảng `devices` của SpecGenerator (gộp với `/dev/dri/renderD128` của GUI nếu có). Giả định chưa kiểm: libpod REST nhận tên CDI trong `devices[].path` như CLI `--device` (podman >= 4.1). Task 3 có bước kiểm thật; nếu sai thì fallback là đọc `/etc/cdi/nvidia.yaml` và tự chuyển thành danh sách device node + mount (phức tạp hơn, ghi Open decision D6).

Nhãn: `ct.unsafe=crun` (sẵn có) + `ct.gpu=<device>` + `ct.gpu.mem=<mb>` + `ct.isolation.reduced=gpu`. Audit: `tracing::warn!(target:"audit", key, device, gpu_mem_mb, "sandbox_gpu_granted")`; không ghi env, không ghi UUID GPU.

Start/restart sandbox cũ có nhãn `ct.gpu`: nếu device không còn trong allowlist hiện tại -> từ chối `gpu_device_not_allowed` (cùng tinh thần `allowed_runtimes`, `spec/runtime.rs:77-100`).
`Update` giới hạn trực tiếp không được đổi GPU (sandbox không tự nâng VRAM cho mình).

### 3.2 Module và seam (theo ctmgr scale seams)

Thư mục mới `crates/node/src/gpu/`:
- `mod.rs`: kiểu hợp đồng (`GpuRecipe`, `GpuExtDecl`, `GpuOpt`, `Admit`, mã lỗi) + trait `GpuInventory`.
- `spec.rs`: hàm thuần `apply_gpu(cs: &mut Value, s: &SandboxSpec, r: &NodeRecipe, jit_vol: Option<&str>)`.
- `admit.rs`: hàm thuần `admit(req_mb, reading, reserved_mb, reserve_mb) -> Admit`.
- `inventory.rs`: `NvidiaSmi` impl `GpuInventory` (`nvidia-smi --query-gpu=index,memory.total,memory.free,persistence_mode,compute_cap --format=csv,noheader,nounits`, timeout 2 s, lỗi -> fail closed).
- `keeper.rs`: job nền giữ fd device, lấy lease bằng `flock` trên `<state>/gpu-keeper.lock`.
- `doctor.rs`: dòng doctor.

Không state RAM toàn cục: VRAM đã cấp = tổng nhãn `ct.gpu.mem` của container đang chạy trên cùng device (đọc từ podman mỗi lần admit). Khóa admit: `flock` `<state>/gpu-<idx>.lock` quanh đoạn "đọc VRAM -> cộng nhãn -> create" để hai create song song không cùng thấy VRAM trống.

### 3.3 Tối ưu (mỗi mục: metric, baseline, cách tắt)

| ID | Tối ưu | Cơ chế | Metric chính | Baseline | Tắt để A/B |
| --- | --- | --- | --- | --- | --- |
| a | Cache JIT bền | volume rw `ctgpu-jit-<owner>-<sha12(image digest)>` mount `/var/cache/ctgpu-jit`; env `CUDA_CACHE_PATH`, `CUDA_CACHE_MAXSIZE` | `jit_relaunch_ms`, `jit_first_launch_ms` ở sandbox thứ 2 | A-podman (cache trong container, mất khi rm) | bỏ `jit_cache` khỏi `optimizations` |
| b | Nạp module lười | env `CUDA_MODULE_LOADING=LAZY` | `init_to_first_kernel_ms` (+ đề xuất thêm `vram_after_init_mb`, D4) | A-podman | bỏ `lazy` |
| c | gpu-keeper không root | khi persistence Disabled: một tiến trình giữ mở `/dev/nvidiactl` + `/dev/nvidia<idx>` (+ `/dev/nvidia-uvm` nếu có) | `wall_cold_start_ms` | A-podman, máy headless | bỏ `keeper` |
| d | Kiểm VRAM trước khi start | `admit`: `free - vram_reserve_mb - đã cấp >= gpu_mem_mb`, sai -> từ chối `gpu_vram_insufficient` (v1 không xếp hàng, D2) | `oom_failures`, `multi4_p95_iter_ms` | A-podman chạy 4 job không kiểm | bỏ `admission` |
| e | Chia GPU | time-slicing mặc định của driver (không cần làm gì); MPS sau cờ = pha 2, chỉ thiết kế | `multi{1,2,4}_agg_gflops` | A-podman | n/a |
| f | Hồ sơ llama | `ext-llm-runtime` đọc `best.json` của `bench/gpu/llama` -> `gpu_layers`, `flash_attn`, `batch_size`, `ubatch_size` | `llama_pp512_tps`, `llama_tg128_tps` | `gpu_layers=0` hiện tại và mặc định llama | không truyền `--profile` |
| g | Warm pool | pha 2, chỉ ghi ý | `wall_cold_start_ms` | | |

Ghi chú kỹ thuật (giả định cần đo, không khẳng định):
- (a) chỉ có tác dụng khi binary thiếu SASS sm_61 và phải JIT từ PTX; gpubench cần một biến thể build PTX-only, nếu không delta ~0.
- (b) CUDA >= 12.2 đã mặc định lazy, nên delta có thể ~0 với image mới; vẫn giữ cho image CUDA 11.7-12.1.
- (c) gnome-shell đang giữ GPU trên máy thử nên driver đã "ấm"; delta kỳ vọng ~0 ở đây, chỉ có ý nghĩa trên máy headless. Việc mở device node có đủ giữ trạng thái driver hay không chưa kiểm chứng; nếu không đủ, fallback là keeper tạo một context CUDA tối thiểu (cần libcuda trên host).
- (d) time-slicing không chặn được một sandbox dùng quá `gpu_mem_mb` khai báo; `admission` chỉ ngăn xếp chồng lúc start. Chặn cứng cần MPS (`CUDA_MPS_PINNED_DEVICE_MEM_LIMIT`) ở pha 2.

### 3.4 Đo và so sánh

Ba cột bắt buộc: **A-bare** (chạy thẳng trên host), **A-podman** (podman + CDI trần), **B-ctnode** (ctnode, mọi tối ưu bật). Thêm **B-ctnode-off** (ctnode, `optimizations = []`) để tách "chi phí ctnode" khỏi "lợi ích tối ưu", và mỗi tối ưu một lần chạy chỉ tắt riêng nó.
Bảng cuối có cột "nghĩa là gì" bằng lời thường, ví dụ `wall_cold_start_ms`: "thời gian từ lúc bấm chạy đến lúc GPU bắt đầu làm việc; thấp hơn là tốt".
Hợp đồng JSON giữ nguyên định dạng `bench/gpu` (mode, ts, host, runs, metrics{median,p95,unit,better}); `mode` thêm giá trị `ctnode` và `ctnode-off`.

## 4. Rủi ro bắt buộc

| Rủi ro | Giảm thiểu |
| --- | --- |
| Kiểm quyền phía server/node | mọi điều kiện nằm ở `check_create` + `admit` trên node; client CLI/MCP chỉ gửi yêu cầu. Sandbox của server (`u*`) bị từ chối GPU ở v1. |
| Thao tác lên chính mình | sandbox không gọi được API node; `Update` giới hạn không đổi GPU; nhãn `ct.*` người dùng không đặt được (`validate_labels`). |
| Giảm cách ly | GPU chỉ đi crun (không gVisor); bắt buộc `allow_unsafe crun` + allowlist + ext ký; nhãn `ct.isolation.reduced=gpu`; doctor in cảnh báo. |
| Cache JIT bị đầu độc chéo | volume theo `owner + image digest`; v1 chỉ owner Local nên không chia giữa tenant khác nhau. |
| Dữ liệu nhạy cảm trong log/audit | audit chỉ ghi key, device, gpu_mem_mb; không env, không UUID GPU, không đường dẫn model. |
| `nvidia-smi` treo/thiếu | timeout 2 s, lỗi -> từ chối `gpu_inventory_unavailable` (không cấp mù). |

## 5. Rủi ro kỹ thuật và fallback

| Rủi ro | Khả năng | Fallback |
| --- | --- | --- |
| gVisor nvproxy không hỗ trợ Pascal (chưa xác minh) | cao | giữ cấm nvproxy; GPU chỉ qua crun |
| CUDA 13 bỏ biên dịch cho Pascal; driver 580 là nhánh cuối hỗ trợ Pascal (chưa xác minh trên máy) | cao | image bench và llama ghim CUDA 12.x; doctor cảnh báo khi compute_cap < 7.5 |
| libpod REST không nhận tên CDI trong `devices` | trung bình | dịch CDI yaml sang device node + mount (D6) |
| Keeper không có tác dụng vì gnome-shell | cao trên máy này | báo "không đổi" là kết quả hợp lệ; đo lại trên máy headless/Colab |
| gpubench không JIT (có sẵn SASS) | trung bình | thêm biến thể PTX-only vào bench |
| VRAM 3 GB quá nhỏ cho 4 job + desktop | cao | `multi4` dùng kích thước ma trận nhỏ; `vram_reserve_mb` đo từ gnome-shell |

## 6. Open decisions (người dùng chốt)

- D1. Cửa sổ khóa admit: khóa theo **device** (file lock mỗi GPU), giữ trong suốt create; ngưỡng `free - reserve - đã cấp >= gpu_mem_mb`. Đồng ý? (khác: khóa theo owner).
- D2. VRAM thiếu: v1 **từ chối** ngay (`gpu_vram_insufficient`) hay **xếp hàng** (cần hàng đợi có lease, thêm 1-2 Task)? Mặc định đề xuất: từ chối.
- D3. `vram_reserve_mb` mặc định 256 MB có đủ cho gnome-shell không, hay đo rồi đặt?
- D4. Thêm metric `vram_after_init_mb` vào hợp đồng bench (đụng builder `bench/gpu` đang chạy)?
- D5. llama trong sandbox dùng bản CUDA hay Vulkan (config hiện chọn Vulkan, `config.rs:446-477`)? Ảnh hưởng image và CDI.
- D6. Nếu libpod không nhận CDI qua REST: chấp nhận tự dịch CDI yaml không?
- D7. Nơi lưu bảng so sánh cuối: đề xuất `bench/gpu/results/2026-12-xx/compare.md` trong repo ctnode.
- D8. Sandbox server (`u*`) có cần GPU sau này không (khi bật lại cloud)? v1 từ chối.
- D9. Cache JIT: chỉ theo owner+digest (đề xuất) hay mỗi sandbox một volume (an toàn hơn, mất lợi ích khi tạo sandbox mới)?

### Quyết định đã chốt (2026-12-20)
- D1 khóa theo device. D2 v1 từ chối (`gpu_vram_insufficient`), xếp hàng để pha 2. D3 mặc định 256 MB, chỉnh lại theo số đo `vram_after_init_mb`.
- D4 thêm `vram_after_init_mb` ở T12 (không đụng builder bench đang chạy). D5 CUDA là chính; Vulkan giữ làm fallback, quyết theo số đo llama-bench.
- D6 chấp nhận tự dịch CDI yaml nếu libpod REST không nhận tên CDI. D7 `bench/gpu/results/2026-12-20/compare.md`. D8 v1 từ chối GPU cho sandbox `u*`. D9 cache JIT theo owner+digest.
