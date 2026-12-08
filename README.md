# ctnode

ctnode is a single-binary sandbox runtime for AI agents. It runs untrusted
workloads inside gVisor (`runsc`) sandboxes, with an egress filter and package
cache, and exposes them over MCP and a CLI.

Status: pre-alpha. Interfaces and on-disk formats may change without notice.

## Layout

- `crates/common` (`ctcommon`): shared protocol, limits and runtime types.
- `crates/node` (`ctnode`): the node binary (podman driver, gVisor, MCP front).

## Build and test

    cargo build -p ctnode
    cargo test -p ctcommon -p ctnode --lib

Integration tests (`crates/node/tests/it_*.rs`) need podman and runsc and are
not run by the commands above. `scripts/cargo.sh` runs cargo in a container
image and `scripts/it-node.sh` starts a nested podman test node.

A release image is described in `Containerfile.node`.

## License

Apache License 2.0, see `LICENSE`.
