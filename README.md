# ctnode

ctnode is a single-binary sandbox runtime for AI agents. It runs untrusted
workloads in rootless podman containers, with an egress filter and a package
cache, and exposes them over MCP and a CLI.

Status: pre-alpha. Interfaces and on-disk formats may change without notice.

## Platform

Linux only. The node needs rootless podman and cgroup v2 delegation. There is
no macOS or Windows support.

## What works today

- `ctnode serve --mode cli,mcp` or `ctnode serve --mode link`: one daemon, frontends chosen by `--mode`. `link` cannot be combined with `cli`/`mcp` yet (it needs live capacity updates).
- Rootless podman driver, CPU/RAM/disk limits, soft disk quota (hard XFS quota
  is opt-in via `ctnode install --disk-quota`).
- Egress filtering (nftables) with an allowlist, and a package cache.
- Extensions: TOML manifest in `--ext-dir`, minisign-signed, Unix socket. The signing key must be trusted by the node owner: `--ext-trusted-key <base64>` (repeatable, or `CTNODE_EXT_TRUSTED_KEYS` comma-separated); the manifest `pubkey` alone is never trusted, and with no key configured nothing loads. Every manifest must be signed (`<name>.toml.minisig`, minisign over the manifest file) by a trusted key, and `ro_mounts` sources must resolve (symlinks followed) inside `--ext-dir`. Extensions skipped at load (unsigned_manifest, untrusted_key, bad_signature, mount_outside_ext_dir) are listed by `ctnode doctor`.
- gVisor (`runsc`) support is in the node today. Per the design it is moving
  to an optional, signed extension; the core will keep a minimum isolation
  floor.
- `ctnode doctor`, `ctnode export`, `ctnode update`.

## Planned (not in the code yet)

- Sandbox spec v1 (YAML/JSON, JSON Schema) with a dry-run `plan` command.
- HTTP API with OpenAPI, plus minimal Python and TypeScript SDKs.
- `ctnode init`.
- Structured errors when a request exceeds a limit.

## Layout

- `crates/common` (`ctcommon`): shared protocol, limits and runtime types.
- `crates/node` (`ctnode`): the node binary.

## Build and test

    cargo build -p ctnode
    cargo test -p ctnode

Integration tests (`crates/node/tests/it_*.rs`) need podman and runsc and are
not part of the default test run. `scripts/cargo.sh` runs cargo in a container
image and `scripts/it-node.sh` starts a nested podman test node.

A release image is described in `Containerfile.node`.

## More

- `CONTRIBUTING.md`, `SECURITY.md`, `TRADEMARKS.md`
- `docs/README.md`: about the design notes (Vietnamese).

## License

Apache License 2.0, see `LICENSE`. The name and logo are not licensed, see
`TRADEMARKS.md`.
