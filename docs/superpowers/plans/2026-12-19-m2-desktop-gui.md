# M2 Plan: Desktop GUI Capability

Two parallel tasks with disjoint file ownership:

## Task 1: Core Opt-in GUI Capability (`feat/m2-gui-capability`)
- **Files**: `crates/common/src/limits.rs`, `crates/common/src/lib.rs`, `crates/node/src/spec.rs`, `crates/node/src/oneshot.rs`, plus `SandboxSpec` literal updates in `crates/common` and `crates/node`.
- **Scope**:
  1. Add `GuiSpec` + `GuiSpec::validate()` + `SandboxSpec::gui` (`#[serde(default)]`).
  2. Enforce fail-closed gVisor check in `check_create()` and emit mounts/env/devices/`shm_size` in `create_spec_with()`.
  3. Add `--gui` flag to `ctnode sb create` in `oneshot.rs`.
  4. Unit tests for serde backward-compat, path traversal validation, gVisor fail-closed, and `SpecGenerator` output on `crun`.
- **Verify**: `cargo fmt --all --check`, `scripts/cargo.sh clippy --workspace --all-targets -- -D warnings`, `scripts/cargo.sh test --workspace --lib --bins`.

## Task 2: `ext-desktop-gui` & `ext-app --gui` (`feat/m2-ext-desktop-gui`)
- **Files**: `Cargo.toml`, `crates/ext-desktop-gui/*`, `crates/ext-app/*`.
- **Scope**:
  1. Host desktop capability probe (Wayland, PipeWire, DRM renderD128, fonts).
  2. `.desktop` entry generator for sandboxed GUI apps.
  3. `--gui` flag on `ext-app` passing `GuiSpec` to the runner.
- **Verify**: workspace fmt, clippy, unit tests.
