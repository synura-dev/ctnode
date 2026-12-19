# M3: `ext-power-governor` Implementation Plan

1. Add `crates/ext-power-governor` to root `Cargo.toml` workspace members.
2. Create `crates/ext-power-governor/Cargo.toml` with `anyhow`, `clap`, `serde`, `serde_json` from workspace and `tempfile` dev-dependency.
3. Implement `src/probe.rs`:
   - `PowerSource`, `PowerInfo`, `CpuTopology`, `HostProbe` structs.
   - `probe_host(sysfs_root: &Path) -> HostProbe`.
   - `format_cpuset(cpus: &[u32]) -> String`.
   - Unit tests: simulated hybrid laptop on battery (45%, 4 P-cores 5GHz + 8 E-cores 3.6GHz) and homogeneous desktop on AC.
4. Implement `src/governor.rs`:
   - `PowerProfile`, `GovernorState`, `GovernorConfig`, `ActivitySample`, `GovernorAction`, `Governor`.
   - `build_update_args`, `build_throttle_args`, `parse_stats_sample`.
   - Unit tests: 2-tier transitions (`Active -> Throttled -> Paused -> Active`), `no_auto_pause=true`, network/audio active preventing pause, and `build_update_args` matrix.
5. Implement `src/lib.rs` and `src/main.rs` with `probe`, `plan`, `apply`, `watch` subcommands.
6. Run `cargo fmt --all --check`, `cargo clippy -j 2 --workspace --all-targets -- -D warnings`, and `cargo test -j 2 --workspace --lib --bins -- --test-threads=2`.
7. Commit locally on `feat/m3-ext-power-governor`.
