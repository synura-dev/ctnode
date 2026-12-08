# gVisor memory.high: measured results (2026-12-08)

Question: spec.rs `mem_high()` sets `memory.high` (mem - max(mem/8, 32MiB) = 224MiB for 256MiB) on gVisor sandboxes so sentry page
cache does not lose to `memory.max`. Suspicion: guest anonymous RAM lives in sentry memfd, no swap, so passing `high` throttles the
sentry instead of OOM-killing, and the sandbox hangs.

## Setup
Container `ctmgr-it-node` (nested podman, cgroupfs), runtime `/opt-gv/runsc-ittest` (runsc, `--overlay2=none --network=sandbox --directfs=false`),
image alpine 3.22.8. Sandbox: `--memory 256m --memory-swap 256m --pids-limit 128 --network none -v <vol>:/work`, with or without
`--cgroup-conf memory.high=234881024`. Cgroup read at `/sys/fs/cgroup/libpod_parent/libpod-<id>/` inside the node. Exec wrapped in `timeout`.
Driver script: `podman exec ctmgr-it-node bash exp2.sh <name> <high|nohigh> '<cmd>' <watch_secs>` (runs the exec in the background and samples
`memory.current`/`memory.events` every 5 s, then `memory.pressure`, `inspect` State, and an `exec echo alive` probe).

## 1. Anonymous hog `tail /dev/zero`

| | memory.high=224M | no memory.high |
|---|---|---|
| outcome | HANG: never killed | killed at ~15 s |
| memory.events | `high 172999` (still rising), `max 0`, `oom 0`, `oom_kill 0` | `max 1951 oom 1 oom_kill 1` |
| memory.current | stuck at ~240 MB (above high, below max) for >5 min | 201 MB at 10 s, then cgroup dead |
| memory.pressure | `full avg10=22.25 avg60=23.29 total=45.3 s` | n/a (cgroup gone) |
| container State | Running, unresponsive: `exec echo alive` with `timeout 20` never returns | `exited`, `OOMKilled=true`, `ExitCode=137` |
| exec result | `podman exec` not returning until killed by `timeout` | `exec_rc=128`, `waiting on PID 2 ... WaitPID failed: EOF` (sentry died) |

Hang case: after >3 min `high` kept growing, `oom_kill` stayed 0 and the sandbox could not run a trivial exec; `rm -f` needed
`cgroup.kill`. Confirms the suspicion: with `memory.high` the kernel throttles the sentry (anon memory in memfd cannot be reclaimed,
no swap) and never reaches `max`, so no OOM kill happens. Without it the sandbox is OOM-killed in ~15 s (`OOMKilled=true`, `oom_kill 1`).

## 2. Page-cache hog `dd if=/dev/zero of=/work/f bs=1M count=800` (3x the limit)

| | memory.high=224M | no memory.high |
|---|---|---|
| dd | rc=0, 1.4 s | rc=0, 2.5 s |
| memory.events | `high 530`, `max 0`, `oom_kill 0` | `max 566`, `high 0`, `oom 0`, `oom_kill 0` |
| memory.current (steady) | ~232 MB | peaks 266 MB, settles ~219-244 MB |
| State / alive probe | running, `alive` | running, `alive` |
| pressure | ~0 | ~0 |

Without `memory.high` the kernel reclaims page cache at `memory.max` (566 `max` events) with no OOM and no stall: the loss-to-max
scenario that motivated `mem_high()` did not reproduce here (rootfs `--overlay2=none`, host-backed /work, clean cache after `dd`).
Dirty/mixed cases: see section 4.

## 3. pids exhaustion on gVisor (for the `cgroup_limits_applied` test)
`--pids-limit 128`, 300 background `sleep` in a loop, polling `pids.current`/`pids.events` every 0.1 s (script `exp3.sh`):
`pids.max=128`, `cur` 48 -> 70 -> 108, then `pids.events max 1` and the sentry dies (`WaitPID ... EOF`, exec_rc=128).
State: `exited`, `ExitCode=2`, `OOMKilled=false`. On gVisor the fork bomb is not refused (no `FAIL`): the whole sandbox is stopped,
by pids and not by OOM. The cgroup is removed once stopped, so the test can only assert `OOMKilled=false` and `ExitCode!=0` for this arm.
The OOM arm asserts `State.OOMKilled=true`.

## 4. Dirty writer and anon+cache mix, gVisor, NO memory.high (added)
Same setup (`--memory 256m --memory-swap 256m`, no `--cgroup-conf`), driver `exp4.sh` (samples `memory.current`/`memory.events` every 5 s, then State and an `exec echo alive` probe).

| case | result | memory.events | State |
|---|---|---|---|
| `dd if=/dev/zero of=/work/f bs=1M count=800` (no fsync, 3x limit) | rc=0, 0.8 s (~960 MB/s), sandbox keeps running | `max 566 oom 0 oom_kill 0`; current steady ~263 MB; host Dirty ~6 MB after | running, `alive` |
| anon 150M held (`dd bs=150M \| sleep 20`) only | fine, current 173 MB, released after | `max 0 oom_kill 0` | running, `alive` |
| anon 150M held + `dd` 600M (no fsync) | dd rc=0 in 0.65 s; whole 40 s window stable | `max 744 oom 0 oom_kill 0`; current ~264 MB | running (probe n/a, exec was my 40 s sleep) |

An earlier mixed attempt using `tail /dev/zero` as the "150M" hog was OOM-killed (`OOMKilled=true`, exit 137): that hog is unbounded
(tail buffers all of /dev/zero), so it is the anon case from section 1, not a dirty-cache failure. Result: heavy dirty writes do not OOM a
gVisor sandbox without `memory.high`; the kernel reclaims cache at `max` (events `max` rises, `oom_kill` stays 0). No extra mechanism needed.

## Conclusion
- `memory.high` is harmful for anonymous memory on gVisor (sandbox hangs, never OOM-killed); it is not needed for plain file-write cache in this test.
- Recommendation: stop setting `memory.high` for the gVisor path in `spec.rs::resources` (drop `mem_high`/its test), or only after a
  reproducer shows cache beating `max`. Done in branch `nohigh`: `resources(s)` never sets `unified`, `mem_high` removed.
