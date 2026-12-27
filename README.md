# ctnode

**Single-binary, fail-closed sandbox runtime for AI agents — default `crun-direct` runtime, optional gVisor/Podman drivers, and MCP.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2021-orange.svg)](Cargo.toml)
[![Ext API](https://img.shields.io/badge/ext--api-v1-brightgreen.svg)](exts/ext-example/README.md)

> **Status:** pre-alpha. Interfaces and on-disk formats may change without notice.

ctnode is a standalone node that serves the machine's owner: you drive it locally through the CLI, MCP and the admin socket. Control from a server will be a separate extension later (not available yet).

## Why ctnode?

- **Fail-closed isolation:** Defaults to the `crun-direct` driver (crun, no gVisor). Optional `podman` and `runsc-direct` drivers (or runtime extensions) run untrusted agent workloads in gVisor (`runsc`) sandboxes and refuse to create them when it is not ready.
- **`crun-direct` rootfs:** kernel overlayfs inside the sandbox's user namespace (Linux >= 5.11; older kernels are refused). `CTNODE_CRUN_UPPER_MODE=ram` keeps rootfs writes in a size-capped tmpfs that is **lost when the sandbox stops** (Linux >= 6.6).
- **Zero-port MCP integration:** `ctnode mcp stdio` forwards MCP tool calls over a local Unix socket (`podman exec -i ctnode ctnode mcp stdio`) — no open TCP ports, no tokens required on the host.
- **Network & resource guardrails:** Built-in nftables egress allowlist, package cache, and per-sandbox CPU/RAM/PID/disk limits (default: 512 MiB RAM, 0.5 CPU, 512 pids, no swap, 2 GiB soft disk).
- **Signed native extensions (`ext v1`):** Extend the node with isolated, minisign-verified processes over Unix domain sockets without bloating the core binary.

## Architecture

```text
  AI Client (Claude Code / Cursor / MCP)
                   │
                   ▼  (MCP stdio or CLI)
         ┌───────────────────┐
         │      ctnode       │  single binary (Rust)
         │  egress + cache   │  default: crun-direct
         └────┬─────────┬────┘
              │         │
  crun-direct │         │  ext v1 (NDJSON over UDS)
  (opt:runsc) │         │  minisign + peer_cred + rlimits
              ▼         ▼
     ┌─────────────┐  ┌──────────────────┐
     │  Sandboxes  │  │ Signed Extensions│
     │ (crun; opt. │  │ (exts/*)         │
     │   gVisor)   │  └──────────────────┘
     └─────────────┘
```

## Quickstart (Linux)

> Supported topology: nested rootless Podman on **Linux x86_64** with cgroup v2, `/dev/fuse`, and cgroup delegation (`cpu cpuset io memory pids`).

**1. Pull the node image** (~750 MB, includes `ctnode` + pinned, sha512-verified gVisor):
```bash
podman pull ghcr.io/synura-dev/ctnode-node:latest
```

**2. Verify cgroup v2 delegation on the host:**
```bash
cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers
```
If `cpu cpuset io memory pids` are already listed, skip to step 3. Otherwise install the systemd drop-in once (requires `sudo`):
```bash
curl -fsSLO https://github.com/synura-dev/ctnode/releases/latest/download/ctnode-linux-x86_64
curl -fsSLO https://github.com/synura-dev/ctnode/releases/latest/download/ctnode-linux-x86_64.sha256
sha256sum -c ctnode-linux-x86_64.sha256
chmod +x ctnode-linux-x86_64
./ctnode-linux-x86_64 install
```
*(Log out and back in, then re-check. Use `./ctnode-linux-x86_64 uninstall` to revert.)*

**3. Start the node:**
```bash
podman run -d --name ctnode --init --privileged --device /dev/fuse \
  --pids-limit 16384 --security-opt label=disable \
  -v ctnode-data:/var/lib/containers \
  ghcr.io/synura-dev/ctnode-node:latest
```
*(Keep `--pids-limit >= 6000`; the node reserves 4096 pids. Optional: add `--device /dev/kvm` for gVisor KVM platform.)*

**4. Verify & run your first sandbox:**
```bash
podman exec ctnode ctnode doctor                                     # default driver: crun (no gVisor)
podman exec ctnode ctnode sb create demo
podman exec ctnode ctnode sb exec demo -- sh -c 'uname -r'            # default is crun-direct: the host kernel
podman exec ctnode ctnode sb ls
podman exec ctnode ctnode sb rm demo
```
`sb` subcommands: `ls`, `inspect`, `logs`, `exec`, `stats`, `create`, `start`, `stop`, `restart`, `rm`.

**Secrets** (read from stdin only, never argv/env; injected into sandboxes via read-only `0400` bind mounts at `/run/secrets/<NAME>` and cleaned on stop/remove):
```bash
printf %s "$VAL" | podman exec -i ctnode ctnode secret set NAME
podman exec ctnode ctnode secret list
podman exec ctnode ctnode secret rm NAME
```

## Connect an AI Client (MCP)

Exposed MCP tools: `node_info`, `sandbox_create`, `sandbox_exec`, `sandbox_file`, `sandbox_control`, `sandbox_query`, `task_report` (record a task's outcome in the node's local usage log; HTTP endpoint only, not `mcp stdio`).

- **Claude Code:**
  ```bash
  claude mcp add ctnode -- podman exec -i ctnode ctnode mcp stdio
  claude mcp list
  ```
- **Other MCP clients (Cursor, Claude Desktop):**
  ```json
  {
    "mcpServers": {
      "ctnode": {
        "command": "podman",
        "args": ["exec", "-i", "ctnode", "ctnode", "mcp", "stdio"]
      }
    }
  }
  ```
- **HTTP frontend (optional):** `ctnode serve --mode cli,mcp` listens on `127.0.0.1:7801` inside the container with bearer tokens (`ctnode mcp token new|list|revoke`). Use `stdio` for host clients.

## Security & Isolation

| Layer | Mechanism |
| --- | --- |
| **Runtime** | Sandboxes run on crun by default; the `podman` and `runsc-direct` drivers use gVisor (fail closed) |
| **Network** | nftables egress allowlist + local package cache |
| **Resource caps** | Per-sandbox RAM (512 MiB), CPU (0.5), PIDs (512), no swap, disk cap (2 GiB soft; hard XFS via `ctnode install --disk-quota`). On crun the soft disk cap enforced only while daemon runs: sandboxes left running after it stops are not measured until it starts again |
| **Extensions (`ext v1`)** | `minisign`-verified manifests & binaries (`--ext-trusted-key` / `CTNODE_EXT_TRUSTED_KEYS`), `O_NOFOLLOW`, `RLIMIT_AS`/`RLIMIT_CPU`, `peer_cred` (`uid`+`pid`) on every UDS connection |

## Extensions (`ext v1`)

`ctnode` loads signed extensions from `--ext-dir` when trusted keys are configured (`--ext-trusted-key <base64>` or `CTNODE_EXT_TRUSTED_KEYS`). With no trusted key configured, nothing loads; skipped extensions are reported by `ctnode doctor`.

- **Directory convention (`exts/`):** Extensions under `exts/*` are ignored by default in `.gitignore` so local/private extensions are never pushed to the public core repo. Only the explicitly un-ignored extensions are tracked: [`exts/ext-example/`](exts/ext-example/), `ext-hw-accel/`, `ext-service/`, `ext-runtime-gvisor/`, `ext-runtime-podman/`, and `ext-runtime-vm/`.
- **Public reference:** [`exts/ext-example/`](exts/ext-example/) is the minimal `ext v1` template (`GET /health`, `POST /echo`).

## Workspace Layout

- `crates/common` (`ctcommon`): shared protocol, limits, and runtime types.
- `crates/node` (`ctnode`): single node binary (`serve`, `sb`, `mcp`, `secret`, `doctor`, `export`, `update`, `install`).
- `exts/`: `ext v1` reference and optional runtime/service extensions listed in `.gitignore` (other `exts/*` are git-ignored; `ext-ui` is deprecated and no longer un-ignored).

## Build & Test

```bash
cargo build -p ctnode
cargo test -p ctnode
```

To embed pinned gVisor into a local build:
```bash
CT_GVISOR_TARBALL=$(scripts/fetch-gvisor.sh) cargo build -p ctnode --features embed-gvisor
```

Build the container image from source:
```bash
podman build -t ctnode-node -f Containerfile.node .
```

*(Integration tests `crates/node/tests/it_*.rs` require podman + `runsc` and are not part of the default test run; see `scripts/cargo.sh` and `scripts/it-node.sh`.)*

## Limitations

- Linux x86_64 only (no aarch64, Windows, or macOS native builds yet).
- Running `ctnode` directly on a rootless host is not supported yet; run inside the nested Podman container above.
- `sb exec` runs argv directly without a shell; wrap pipes/redirects with `sh -c '...'`.
- Planned (not yet implemented): Sandbox spec v1 + `plan`, HTTP OpenAPI + Python/TS SDKs, `ctnode init`.

## License

Apache License 2.0 — see [LICENSE](LICENSE). The name and logo are not licensed; see [TRADEMARKS.md](TRADEMARKS.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md).
