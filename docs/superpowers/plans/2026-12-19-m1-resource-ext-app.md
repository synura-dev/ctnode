# M1 Implementation Plan: Resource Primitives & `ext-app`

## Task 1: Core Resource Primitives
- [ ] `crates/common/src/limits.rs`: add `cpuset_cpus`, `io_weight`, `nice` to `SandboxSpec` + validation helpers.
- [ ] `crates/common/src/sbspec.rs`: add `cpuset_cpus`, `io_weight`, `nice` to `Resources`, validate & propagate in `resolve()`.
- [ ] `crates/common/src/runtime.rs` & `proto.rs`: add `ResourceUpdate`, `Runtime::update`, `RpcOp::Update`.
- [ ] `crates/node/src/spec.rs` & `runsc_direct.rs`: map `cpuset_cpus` and `io_weight`; implement `RunscDirectDriver::update` (`Rejected`).
- [ ] `crates/node/src/agent.rs`, `driver.rs`, `local.rs`: wire `RpcOp::Update` -> `PodmanDriver` -> `LocalPodman::update` -> `Podman::update`.
- [ ] `crates/node/src/oneshot.rs`: add `SbCmd::Pause`, `SbCmd::Unpause`, `SbCmd::Update`.
- [ ] `crates/node/src/front/mcp.rs`: add `sandbox_pause`, `sandbox_unpause`, `sandbox_update`, `sandbox_stats`.
- [ ] Unit tests + `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace --lib --bins`.

## Task 2: Extension CLI Dispatch & `ext-app`
- [ ] Wire external subcommand dispatch in `crates/node/src/main.rs` and `ext_host.rs`.
- [ ] Implement `ext-app` binary/crate with zero-config default file-locked sandbox profile.
- [ ] Integration tests and verification.
