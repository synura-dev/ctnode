# M2 Design: Desktop GUI Capability (`GuiSpec` + `ext-desktop-gui` + `ext-app --gui`)

## Goal
Enable opt-in Linux desktop GUI apps (Wayland + PipeWire + DRM render node + host fonts) inside local `ctnode` sandboxes without weakening default headless/gVisor isolation.

## Architecture

### 1. Core Opt-in GUI Capability (`ctcommon` + `ctnode`)
- **`ctcommon::limits::GuiSpec`**:
  - `wayland_socket: Option<String>`
  - `pipewire_socket: Option<String>`
  - `dri_render: bool`
  - `fonts_ro: bool`
  - `shm_size_bytes: Option<u64>`
  - Attached to `SandboxSpec` as `#[serde(default, skip_serializing_if = "Option::is_none")] pub gui: Option<GuiSpec>` for full backward compatibility.
  - `GuiSpec::validate()` enforces:
    - Socket paths must start with `/run/user/`, length `<= 256`, no `..`, no `\0`, no `:`.
    - `shm_size_bytes` (when set) must be within `16 MiB ..= 2 GiB`.
- **Fail-closed on gVisor (`crates/node/src/spec.rs`)**:
  - `check_create()` rejects any `SandboxSpec` with `gui.is_some()` when the selected runtime is `gVisor` (`ct-runsc` / `IsolationLevel::Gvisor`), returning an explicit error requiring a local `crun` / `allow_unsafe` profile. Never silently downgrades isolation.
  - `create_spec_with()` (non-gVisor only) maps `GuiSpec` into libpod `SpecGenerator`:
    - `wayland_socket` -> `rw` bind mount at `/run/ctnode-gui/wayland-0`, env `XDG_RUNTIME_DIR=/run/ctnode-gui`, `WAYLAND_DISPLAY=wayland-0`.
    - `pipewire_socket` -> `rw` bind mount at `/run/ctnode-gui/pipewire-0`.
    - `fonts_ro` -> `ro` bind mount `/usr/share/fonts` -> `/usr/share/fonts`.
    - `dri_render` -> device `/dev/dri/renderD128`.
    - `shm_size_bytes` -> `shm_size`.
- **CLI opt-in (`crates/node/src/oneshot.rs`)**:
  - `ctnode sb create <name> [--gui]` probes `XDG_RUNTIME_DIR` / `WAYLAND_DISPLAY` and populates `GuiSpec`.

### 2. Extension `ext-desktop-gui` (Task 2)
- Host probe for Wayland, PipeWire, `/dev/dri/renderD128`, and `/usr/share/fonts`.
- `.desktop` launcher generation for sandboxed GUI apps.
- `ext-app --gui` integration wired to `GuiSpec`.
