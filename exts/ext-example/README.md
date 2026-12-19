# ext-example

Minimal public reference implementation of a `ctnode` `ext v1` native extension.

## Protocol
- Binds a Unix domain socket at `CTNODE_EXT_SOCK`.
- Accepts empty connect-and-close health probes.
- Exchanges single-line NDJSON `AppRequest` / `AppResponse` frames (`headers` as `[["k","v"]]`, `body` base64-encoded).
- Exposes `GET /health` and `POST /echo`.

## Build & Test
```bash
cargo test
cargo build --release
```

## Load in `ctnode`
Copy `ext-example.toml.example` into your `--ext-dir`, update paths, sign both the binary and manifest with `minisign`, and start `ctnode --ext-dir <dir> --ext-trusted-key <base64>`.
