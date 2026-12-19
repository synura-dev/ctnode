# M1 Design: Resource Primitives, Extension CLI Dispatch & `ext-app`

## Scope
Milestone 1 adds fine-grained cgroup resource controls to `ctnode` core, enables CLI dispatch to installed extensions, and introduces `ext-app` for zero-config default file-locked app sandboxes.

## 1. Core Resource Primitives (Task 1)
- **Spec & Limits (`ctcommon`)**:
  - Extend `SandboxSpec` and `sbspec::Resources` with `cpuset_cpus: Option<String>`, `io_weight: Option<u16>`, `nice: Option<i8>` (all `#[serde(default)]` to preserve backward compatibility with `deny_unknown_fields`).
  - Validation: `cpuset_cpus` non-empty `[0-9,-]`, `io_weight` in `1..=10000`, `nice` in `-20..=19`.
- **Runtime Spec Mapping (`ctnode`)**:
  - `spec.rs` (Podman): map `cpuset_cpus` -> `cpu.cpus`, `io_weight` -> `blockIO.weight`.
  - `runsc_direct.rs` (OCI): map `cpuset_cpus` -> `cpu.cpus`.
- **Live Update (`Runtime::update`)**:
  - Add `ResourceUpdate` (`cpus`, `cpuset_cpus`, `cpu_weight`, `io_weight`, `memory_bytes`) and `RpcOp::Update`.
  - `LocalPodman` / `PodmanDriver` forward to `Podman::update`; `RunscDirectDriver` returns `RtError::Rejected`.
- **CLI & MCP Surface**:
  - `ctnode sb`: add `pause`, `unpause`, `update` (`--cpus`, `--cpuset`, `--cpu-weight`, `--io-weight`, `--memory`).
  - MCP frontend: add `sandbox_pause`, `sandbox_unpause`, `sandbox_update`, `sandbox_stats`.

## 2. Extension CLI Dispatch & `ext-app` (Task 2)
- **CLI Dispatch**: `ctnode <ext> ...` resolves installed extension manifests in `ext_dir` via `ext_host` and forwards arguments/stdio.
- **`ext-app`**: Zero-config extension that launches application sandboxes with default read-only/file-locked root and scoped workspace mounts, leveraging M1 resource primitives.
