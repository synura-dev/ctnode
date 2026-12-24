# Stable channel

The user's daemon only ever runs a stable build that passed every gate.

Stable = `--no-default-features --features channel-stable`: crun-direct only (sandboxes, `--allow`,
direct `-p`, `app` through ctnode-app, MCP front). The podman driver is not built; runsc-direct and
gVisor are refused at run time. `ctnode --version` and `ctnode doctor` show the channel.

    bash scripts/release/promote.sh --build-only     # build + gates, daemon and links untouched (= --dry-run)
    bash scripts/release/promote.sh                  # same, then switch the daemon
    bash scripts/release/promote.sh --switch-only    # switch to the build already verified for HEAD

Passing all gates writes `<candidate>/.verified` (commit, time, step results, sha256 of the binary); none is
written for a dirty tree. `--switch-only [<candidate dir>]` refuses (exit 1) without it, for another commit
than HEAD, a changed binary, or when older than `PROMOTE_MAX_AGE` seconds (default 86400).

Gates: release build under the front-mcp size ceiling, tests with both the default and the
stable features,
`check-budget.sh --static`, `gate.sh --quick --rounds 2`, `smoke-store.sh`. The switch happens only when
`ctnode sb ls` is empty (else exit 3, nothing changed); it is asked before the build and again before the switch. `~/.local/bin/ctnode{,-app}` must be symlinks.
A unit file is restarted as is (its `ExecStart` must go through `stable/ctnode` or `~/.local/bin/ctnode`); a
transient unit is rebuilt with the same arguments, `TasksMax`, `MemoryMax` and environment. A failed or
terminated switch or live smoke restores the previous links and daemon.
Test of those paths (stubs, temporary HOME): `bash scripts/release/test-promote.sh`.

Versions live in `~/.local/opt/ctnode/<sha>-stable/`, `stable` points to the current one and
`~/.local/bin/ctnode{,-app}` point through it. The current and 2 previously promoted versions are kept.
Logs and `history.jsonl`: `~/.cache/ctnode-promote/`. Promote needs cargo, so no timer runs it; the
nightly timer (`scripts/bench/stability/`) re-checks the current stable binary.
