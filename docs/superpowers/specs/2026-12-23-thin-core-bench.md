# Bench: thin-core baseline (ctnode-0023, Task 1)

Đo ngày 2026-12-23. Commit build: `d386840` (so với `03c7ffa` chỉ thêm file plan, mã không đổi). Feature mặc định (`front-mcp,front-link`, còn Podman trong lõi, không `embed-gvisor`).

| Hàng | Size binary (byte) | RSS daemon rảnh, VmRSS kB (3 lần / trung vị) | Max RSS doctor, kB (3 lần / trung vị) | Thời gian build |
| --- | ---: | ---: | ---: | ---: |
| baseline 03c7ffa | 18722008 | 11904, 12312, 12472 / **12312** | 10000, 10260, 10212 / **10212** | 516 s |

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
