# M3: `ext-power-governor` Design

## Goal
Provide a lightweight power-aware governor (`ctnode-power-governor`) for `ctnode` sandboxes on Linux laptops and desktops. It probes host power supply and CPU hybrid topology via sysfs, plans/applies `ctnode sb update` resource profiles, and runs a 2-tier idle state machine (`Active -> Throttled -> Paused -> Active`).

## Architecture
Crate: `crates/ext-power-governor` (lib `ctnode_ext_power_governor`, bin `ctnode-power-governor`).

### 1. Hardware Probe (`probe.rs`)
Reads from an injectable `sysfs_root: &Path` (default `/sys`):
- **Power supply** (`<sysfs>/class/power_supply/*`):
  - `type == "Mains"`: reads `online` (`1` -> AC online).
  - `type == "Battery"`: reads `capacity` (`u8`) and `status` (`Charging`/`Discharging`/`Full`/etc.).
  - Determines `PowerSource`: `Ac`, `Battery`, or `Unknown`.
- **CPU topology** (`<sysfs>/devices/system/cpu/cpu[0-9]+/`):
  - Reads `cpufreq/cpuinfo_max_freq` (kHz) per CPU ID.
  - Groups distinct max frequencies: if >= 2 distinct frequencies exist, CPUs at the highest frequency are `p_cores` and lower-frequency CPUs are `e_cores`.
  - If all CPUs share the same frequency (or no cpufreq), `e_cores = None` and `all_cores` holds all discovered CPUs.
  - Formats sorted CPU IDs into compact cpuset ranges (e.g. `[4, 5, 6, 7]` -> `"4-7"`, `[0, 1, 4, 5]` -> `"0-1,4-5"`).

### 2. State Machine & Profile Planner (`governor.rs`)
- `PowerProfile`: `Eco`, `Balanced`, `Boost`.
- `GovernorState`: `Active`, `Throttled`, `Paused`.
- `GovernorConfig`:
  - `idle_throttle_secs: u64` (default `30`)
  - `idle_pause_secs: u64` (default `120`)
  - `cpu_idle_threshold_pct: f64` (default `2.0`)
  - `no_auto_pause: bool` (default `false`)
- `ActivitySample`: `cpu_pct: f64`, `network_active: bool`, `audio_active: bool`.
- `GovernorAction`: `Throttle`, `Pause`, `Restore`.
- `Governor::step(sample, now_secs) -> Option<GovernorAction>`:
  - Idle when `cpu_pct <= threshold && !network_active && !audio_active`.
  - Active -> idle for `>= idle_throttle_secs` -> `Throttled` (`Throttle`: `e_cores` if present, `--cpus 0.25`, `--io-weight 100`).
  - Throttled -> idle for `>= idle_pause_secs` and `!no_auto_pause` -> `Paused` (`Pause`: `ctnode sb pause`).
  - Any activity while `Throttled` or `Paused` -> `Active` (`Restore`: `unpause` if paused + restore profile).
- `build_update_args(sandbox, profile, e_cores, on_battery) -> Vec<String>` builds `["sb", "update", sandbox, ...]`.

### 3. CLI (`main.rs`)
- `probe [--json] [--sysfs-root <path>]`
- `plan <sandbox> [--profile eco|balanced|boost] [--on-battery] [--sysfs-root <path>] [--json]`
- `apply <sandbox> [--profile eco|balanced|boost] [--on-battery] [--sysfs-root <path>] [--dry-run]`
- `watch <sandbox> [--profile eco|balanced|boost] [--idle-throttle-secs 30] [--idle-pause-secs 120] [--no-auto-pause] [--interval-secs 5] [--once]`
- Uses `CTNODE_BIN` env var (default `"ctnode"`).
