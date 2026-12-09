# ctnode

ctnode is a single-binary sandbox runtime for AI agents. It runs untrusted
workloads in gVisor sandboxes under rootless podman, with an egress filter and
a package cache, and exposes them over MCP and a CLI.

Status: pre-alpha. Interfaces and on-disk formats may change without notice.

## Quickstart (Linux)

The supported way to run a node is inside a podman container (nested
topology). Running `ctnode` directly on a rootless host cannot create gVisor
sandboxes: `runsc` needs a writable cgroup, and you get systemd "Access
denied" or `cgroup.subtree_control: permission denied`.

Released binaries and the image are Linux x86_64 only (no aarch64, Windows or
macOS builds yet).

Host requirements: Linux, cgroup v2, rootless podman, `/dev/fuse`, and cgroup
delegation of cpu, cpuset, io, memory and pids to your user.

1. Pull the image (`ghcr.io/synura-dev/ctnode-node`). It already contains the
   `ctnode` binary with gVisor embedded (pinned and sha512-checked, see
   `crates/node/gvisor.lock`).

       podman pull ghcr.io/synura-dev/ctnode-node:latest

2. Check cgroup delegation on the host. The controllers cpu, cpuset, io, memory
   and pids must be delegated to your user:

       cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers

   If the output already lists `cpu cpuset io memory pids`, skip the rest of
   this step. Otherwise run `ctnode install` once: it writes a systemd drop-in
   that delegates those controllers to your user, and needs sudo one time. It
   is a subcommand of the binary, so you need a `ctnode` binary on the host.
   Download the static Linux x86_64 binary from the latest
   [Release](https://github.com/synura-dev/ctnode/releases/latest) and verify it:

       curl -fsSLO https://github.com/synura-dev/ctnode/releases/latest/download/ctnode-linux-x86_64
       curl -fsSLO https://github.com/synura-dev/ctnode/releases/latest/download/ctnode-linux-x86_64.sha256
       sha256sum -c ctnode-linux-x86_64.sha256
       chmod +x ctnode-linux-x86_64
       ./ctnode-linux-x86_64 install

   Log out and in again if delegation was just added, then re-run the check.
   `./ctnode-linux-x86_64 uninstall` removes what `install` created.

3. Start the node (container `ctnode`, volume `ctnode-data`). With no
   credentials it runs a standalone `serve` (log line
   `node: no creds, starting standalone serve`).

       podman run -d --name ctnode --init --privileged --device /dev/fuse \
         --pids-limit 16384 --security-opt label=disable \
         -v ctnode-data:/var/lib/containers \
         ghcr.io/synura-dev/ctnode-node:latest

   Keep `--pids-limit` at 6000 or more: the node reserves 4096 pids, and with
   less `sb create` fails with "not enough node capacity ... pids".

4. Check and use it. No `--state` flag is needed (the image sets `CTNODE_STATE`).
   The first `sb create` is slow because it has to pull the alpine image.

       podman exec ctnode ctnode doctor              # expect: gvisor: ready
       podman exec ctnode ctnode sb create demo
       podman exec ctnode ctnode sb exec demo dmesg | head -3   # "Starting gVisor..."
       podman exec ctnode ctnode sb ls
       podman exec ctnode ctnode sb rm demo

   `sb` subcommands: `ls`, `inspect`, `logs`, `exec`, `stats`, `create`,
   `start`, `stop`, `restart`, `rm`. See `ctnode sb --help`.

   Default limits per sandbox: 512 MiB RAM, 0.5 CPU, 512 pids, no swap, 2 GiB
   disk (soft). `ctnode --version` prints the version.

### Secrets

Values are read from stdin only (never argv or env), and the command refuses
to read from a terminal. Names are `[A-Z0-9_]`.

    printf %s "$VAL" | podman exec -i ctnode ctnode secret set NAME
    podman exec ctnode ctnode secret list
    podman exec ctnode ctnode secret rm NAME

Injecting secrets into sandboxes is not implemented yet.

### Fail closed

If gVisor is not ready the node refuses to create sandboxes
(`isolation_below_floor: gvisor not ready (...)`). It never falls back to a
weaker runtime.

## Connect an AI client

The node has an MCP frontend (streamable HTTP, bearer token, tools
`node_info`, `sandbox_create`, `sandbox_list`, `sandbox_exec`, `sandbox_logs`,
`sandbox_delete`). It only binds `127.0.0.1` inside the container and refuses
to start without a token. A published podman port does not reach a loopback
bind (the connection is reset), and the node never listens on a network
address. So clients talk to it over stdio: `podman exec -i` runs a small
bridge inside the container that forwards each JSON-RPC line to
`127.0.0.1:7801`. Nothing is exposed on the host.

1. Start the node with the MCP frontend (same flags as Quickstart, plus
   `-e CTNODE_MODE=cli,mcp`). Create a token, then restart so the node sees it
   (it refuses `mcp` mode while the token store is empty). `--state` is
   required for the token commands:

       podman run -d --name ctnode --init --privileged --device /dev/fuse \
         --pids-limit 16384 --security-opt label=disable \
         -e CTNODE_MODE=cli,mcp -v ctnode-data:/var/lib/containers \
         ghcr.io/synura-dev/ctnode-node:latest
       TOKEN=$(podman exec ctnode ctnode mcp token new --state /var/lib/containers/ctnode)
       podman restart ctnode

   The token is shown once. List or revoke with `ctnode mcp token list|revoke
   <id> --state /var/lib/containers/ctnode`.

2. Claude Code:

       BRIDGE='import sys,os,urllib.request as u
       for l in sys.stdin:
        r=u.Request("http://127.0.0.1:7801/mcp",l.encode(),{"Authorization":"Bearer "+os.environ["CTNODE_MCP_TOKEN"],"Content-Type":"application/json","Accept":"application/json, text/event-stream"})
        b=u.urlopen(r,timeout=300).read().decode().strip()
        if b: print(b,flush=True)'
       claude mcp add ctnode -e CTNODE_MCP_TOKEN="$TOKEN" -- \
         podman exec -i -e CTNODE_MCP_TOKEN ctnode python3 -c "$BRIDGE"

   Other MCP clients (Cursor, Claude Desktop): put the same command in the
   client's config, with the bridge code as the last argument:

       {
         "mcpServers": {
           "ctnode": {
             "command": "podman",
             "args": ["exec", "-i", "-e", "CTNODE_MCP_TOKEN", "ctnode", "python3", "-c",
                      "<BRIDGE code from above, as one string with \\n line breaks>"],
             "env": { "CTNODE_MCP_TOKEN": "<token>" }
           }
         }
       }

   The token sits in the client's config file; keep that file private.

Tested with Claude Code headless (`claude -p`, `--mcp-config` with the JSON
above): the model created a sandbox, ran `uname -a && dmesg | head -2` in it
(output showed `4.19.0-gvisor` and `Starting gVisor...`), then deleted it.
Not tested with Cursor or Claude Desktop.

## Limitations

- Linux only. Windows and macOS only through a Linux VM (untested).
- Running the node directly on a rootless host is not supported yet; use the
  container above.
- The gVisor KVM platform has not been tried.
- The disk cap is soft by default (hard XFS quota is opt-in via
  `ctnode install --disk-quota`).

## What works today

- `ctnode serve --mode cli,mcp` or `ctnode serve --mode link`: one daemon, frontends chosen by `--mode`. `link` cannot be combined with `cli`/`mcp` yet (it needs live capacity updates).
- Rootless podman driver, CPU/RAM/disk limits.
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
- Secret injection into sandboxes.

## Layout

- `crates/common` (`ctcommon`): shared protocol, limits and runtime types.
- `crates/node` (`ctnode`): the node binary.

## Build from source

Only needed if you do not want the released binary and image. Build the image
yourself (the Containerfile downloads the pinned gVisor tarball and embeds it):

    podman build -t ctnode-node -f Containerfile.node .

Then use `ctnode-node` instead of `ghcr.io/synura-dev/ctnode-node:latest` in
step 3. A host binary can be copied out of the image:

    podman create --name ctnode-bin ctnode-node && podman cp ctnode-bin:/usr/local/bin/ctnode ./ctnode-host && podman rm ctnode-bin

## Build and test

    cargo build -p ctnode
    cargo test -p ctnode

A plain `cargo build` has no embedded gVisor. To embed it:
`CT_GVISOR_TARBALL=$(scripts/fetch-gvisor.sh) cargo build -p ctnode --features embed-gvisor`.

Integration tests (`crates/node/tests/it_*.rs`) need podman and runsc and are
not part of the default test run. `scripts/cargo.sh` runs cargo in a container
image and `scripts/it-node.sh` starts a nested podman test node.

## More

- `CONTRIBUTING.md`, `SECURITY.md`, `TRADEMARKS.md`
- `docs/README.md`: about the design notes (Vietnamese).

## License

Apache License 2.0, see `LICENSE`. The name and logo are not licensed, see
`TRADEMARKS.md`.
