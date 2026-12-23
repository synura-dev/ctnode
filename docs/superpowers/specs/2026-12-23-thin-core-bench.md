# Bench: thin-core baseline (ctnode-0023, Task 1)

Đo ngày 2026-12-23. Commit build: `d386840` (so với `03c7ffa` chỉ thêm file plan, mã không đổi). Feature mặc định (`front-mcp,front-link`, còn Podman trong lõi, không `embed-gvisor`).

| Hàng | Size binary (byte) | RSS daemon rảnh, VmRSS kB (3 lần / trung vị) | Max RSS doctor, kB (3 lần / trung vị) | Thời gian build |
| --- | ---: | ---: | ---: | ---: |
| baseline 03c7ffa | 18722008 | 11904, 12312, 12472 / **12312** | 10000, 10260, 10212 / **10212** | 516 s |

### Sau (Task 9b, commit `e9a4cf8`)

% là chênh lệch so với baseline; số âm là giảm. Hai cột RSS là trung vị 3 lần.

| Hàng | Size binary (byte) | % size | VmRSS daemon kB (3 lần / trung vị) | % RSS daemon | Max RSS doctor kB (3 lần / trung vị) | % RSS doctor | Thời gian build |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| default-sau (có Podman) | 18741984 | +0,11% | 12176, 12056, 12244 / **12176** | -1,10% | 10136, 10148, 9912 / **10136** | -0,74% | 149 s |
| gọn-sau (`front-mcp,front-link`) | 17283992 | -7,68% | 11512, 11708, 11648 / **11648** | -5,39% | 8992, 8772, 8896 / **8896** (không so ngang) | -12,89% (không so ngang) | 81 s |

- `size` default: text 18302836, data 433208, bss 2400; sha256 `fef14be1604e2c604400ff56c7514bf7433a52af246207b6d241329100a4a915`.
- `size` gọn: text 16878040, data 402160, bss 4824; sha256 `512db557b4f85ea1d60deee87501a0152981797eef790584665d51c71308fcb3`.
- Build: `cargo build --offline --release -p ctnode` (bản gọn thêm `--no-default-features --features front-mcp,front-link`), cùng target `/cargo/target/tc-p1-b`, binary default được copy ra trước khi build gọn. Build tăng dần, không so được với 516 s của baseline. rustc 1.100.0.
- Đo cùng quy trình Task 1, hai binary xen kẽ. Load average lúc đo 1,4-3,6 (baseline đo ở 6-7). VmHWM bằng VmRSS, 3 thread, 0 cổng TCP/UDP, `sb ls` trả rỗng ở cả 6 lượt.
- Doctor default thoát mã 1 sớm như baseline (`not-embedded: runsc check failed; swap: memory.swap.max missing`, ~0,01 s). Doctor gọn thoát mã 0 và đi đường khác (`podman: not built`, `host gVisor probe not checked (needs feature runtime-podman)`), nên RSS doctor của nó không so ngang được. Policy vẫn là `min_isolation=Gvisor` và `runsc: not found`, vậy mã 0 này không chứng minh node chạy được sandbox.
- Khoảng `d386840..e9a4cf8` còn có các thay đổi khác (crun, PTY, guards, gVisor ext), nên chênh lệch default không chỉ do việc gate Podman. So default-sau với gọn-sau mới tách được phần Podman: size -1457992 byte, RSS daemon -528 kB.

### Chi tiết baseline

- `size`: text 18283404, data 432112, bss 1800. ELF x86-64 PIE, liên kết động, đã strip (`[profile.release] strip = true`).
- sha256: `08cb0992036ddf68b312c6cfcb858bb215bcb4b806aa3ef36b5f24d595bea0dd`.
- VmHWM bằng VmRSS ở cả 3 lần; daemon có 3 thread, không mở cổng TCP/UDP (chỉ 2 Unix socket `cli`, `admin`).

## Lệnh

```sh
devbox env CARGO_TARGET_DIR=/cargo/target/tc-p1-b cargo build --release -p ctnode
podman cp devbox:/cargo/target/tc-p1-b/release/ctnode <tmp>/ctnode
stat -c %s <tmp>/ctnode
ctnode serve --mode cli --driver crun     # sleep 10, đọc /proc/<pid>/status
/usr/bin/time -v ctnode doctor --driver crun
```

Daemon và doctor chạy với `HOME`, `CTNODE_HOME`, `CTNODE_STATE`, `XDG_{DATA,STATE,CONFIG}_HOME`, `XDG_RUNTIME_DIR` trỏ vào thư mục tạm, không link server, trong `systemd-run --user --scope -p MemoryMax=2G -p CPUQuota=200%`. Một lượt chạy thêm xác nhận `ctnode sb ls` trả danh sách rỗng qua daemon (VmRSS 12284 kB, không tính vào trung vị).

## Môi trường và giới hạn khi so sánh

- Host 8 CPU, 22 GiB RAM, kernel 7.0.0-48-generic, crun 1.21; build trong `devbox`, rustc 1.100.0.
- Load average lúc build: 2.87 đầu, 8.17 cuối; lúc đo RSS: 6-7.
- Thời gian build là build trên slot đã có 3.1 GB artifact (203 dòng `Compiling`), không phải clean build; chỉ để tham khảo.
- `doctor` thoát mã 1 (`not-embedded: runsc check failed; swap: memory.swap.max missing`), chạy < 0,01 s: số RSS của nó là đường thoát sớm này, không gồm probe sandbox. Task 9b phải đo cùng điều kiện.
