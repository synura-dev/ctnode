# ctnode-ext-hw-accel

Native `ext v1` UDS extension for `ctnode` providing L1-cache-segmented CPU compute kernels.

## Protocol
- Binds a Unix domain socket at `--socket <path>` or `CTNODE_EXT_SOCK`.
- Empty connect-and-close health-probe safe.
- Single-line NDJSON `AppRequest` / `AppResponse` frames (`headers` as `[["k","v"]]`, `body` base64-encoded).
- Bounded concurrency (`--max-concurrency`, default `2`), returning `429` on overload.

## Routes
- `GET /health` → `200 {"status":"ok","ext":"hw-accel"}`
- `POST /v1/perfect` → body `{"limit": N}` (`N <= 50_000_000`), computes perfect numbers via V3 L1 32 KiB Segmented Divisor-Sum Sieve.

## Build & Test
```bash
cargo test
cargo build --release
```

## Run
```bash
CTNODE_EXT_SOCK=/tmp/ctnode-hw-accel.sock ./target/release/ctnode-ext-hw-accel
```
