# Small-hardware bench and core budget (crun-direct)

Target machine: 1 core / 1 GiB. The daemon runs under `systemd-run --user --scope -p CPUQuota=100%
-p MemoryMax=1G -p TasksMax=16384`. Sandbox cgroups sit next to that scope, not inside it; they are
limited by their own spec (and the node admits at most 1 CPU in total).

Needs: linux, systemd user session, crun, pasta, podman with `docker.io/library/alpine:3.22.8` already
local (`podman save` only, nothing is pulled), python3.

## Bench

    CTNODE_BIN=<release binary> CTNODE_HOME=<template home> OUT=<new ext4 dir> bash run.sh [all|lat|ram|cpu]

`CTNODE_HOME` is copied (never written) and needs `store/` with an image ref for alpine 3.22.8. `OUT`
is kept afterwards (it holds files owned by sub-uids). Run on an idle machine and check `load1_before`.
Metrics go to `$OUT/results.txt`. A full run takes about 8 minutes.

| Phase | Measures |
| --- | --- |
| `lat` | create / stop p50, p95 (n=12), exec `true` on a warm sandbox (n=40), `nr_throttled` of sandbox and daemon; sandbox `cpus=$CPUS` (>=1) |
| `ram` | daemon RSS idle; RSS per sandbox (daemon growth + helpers such as pasta + processes inside) at N=8 |
| `cpu` | CPU of daemon scope + 8 sandboxes over 60 s, idle and after 20k files each |

`ram` and `cpu` use `cpus=0.1` so 8 sandboxes fit the 1-core admission. Latency uses `cpus>=1` because
at 0.1 CFS throttling dominates the numbers. `TRACE=1` adds crun/pasta begin/end times in `$OUT/trace.log`.

## Core budget

    bash check-budget.sh --static                 # before each merge: release builds in devbox (offline), no daemon
    bash check-budget.sh --dynamic $OUT/results.txt   # weekly / per release

Ceilings are in `budget.toml`. Over a ceiling: exit 1 and a `FAIL` line. Well under: a `hint` line to
lower it (ratchet: lower only). `loc_test` is printed but has no ceiling, so adding tests is never
blocked. `CARGO_SLOT` picks the devbox target slot (default `tc-p1-a`); two builds of different commits
in one slot need `cargo clean -p ctnode -p ctcommon` in between.

Line counts are `crates/node/src/**/*.rs`; "test" is test files plus everything from an inline
`#[cfg(test)] mod` to the end of its file. `dup_crates` is the number of crates resolved in more than one
version (`cargo tree -e normal` of ctnode).

## Baseline: main 571ea97 (2026-12-24), before the perf plan's remaining tasks

Static:

| Metric | Value |
| --- | ---: |
| release binary, default features | 18171448 B |
| release binary, `front-mcp` only | 16643896 B |
| lines, code / test | 36330 / 29645 |
| `shortcut:` / `allow(dead_code)` | 62 / 12 |
| duplicated crates | 10 |

Dynamic (8-core host, load 2.45 before, 0.92 after; default binary):

| Metric | direct | allowlist |
| --- | ---: | ---: |
| create p50 / p95 ms | 117 / 133 | 97 / 146 |
| exec p50 / p95 ms (nr_throttled 0) | 14 / 18 | 16 / 18 |
| stop p50 / p95 ms | 49 / 54 | 34 / 37 |
| RSS per sandbox kB | 20770 | 20378 |
| CPU, 8 idle sandboxes, % of one core | 1.49 | 1.75 |
| CPU, 8 sandboxes with 20k files each | 3.24 | 3.37 |

Daemon RSS idle: 13332 kB.
