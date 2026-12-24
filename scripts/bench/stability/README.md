# Stability gate for crun-direct

crun-direct becomes the default runtime only when it passes both parts.

| Part | Script | Target |
| --- | --- | --- |
| A. stability | `gate.sh` | 0 failed steps over N rounds |
| B. overhead vs plain rootless podman | `bench-vs-podman.sh` | no management metric worse than podman (ratio >= 0.95, i.e. 5% noise): management RAM per sandbox (N=10), stop p50, create p50, direct density; density >= podman in none/allowlist; exec p50 >= 5x |
| B. run time inside the sandbox | same | CPU, disk write/read, loopback network not slower than podman + 5% |

## Run

    bash gate.sh --quick --bin <ctnode>                  # each merge: 4 sandboxes, 2 rounds, about 2 min
    bash gate.sh --full [--rounds N] --bin <ctnode>      # nightly: 6 sandboxes, 10 rounds, one example.com request per round
    bash bench-vs-podman.sh --bin <ctnode>               # nightly: <= 20 min, appends to history.jsonl

`bench-vs-podman.sh` ends with `GATE: PASS` or `GATE: FAIL`. Exit code is non-zero when anything fails. Needs: systemd user session, podman with
`docker.io/library/alpine:3.22.8` already local (`podman save`, never pulled), crun, pasta, jq, curl, python3.

Everything runs under `~/.cache/ctnode-gate-<ts>` with its own units (`ctnode-gate-*`, `gatebench-*`) and
ports 13128-13429, 14080, 14180; the user's daemon and ctnode store are not touched. The bench creates
containers named `gatebench-*` in the podman store and removes them. Gate results (one JSON line per
step, then the verdict) stay in `~/.cache/ctnode-gate-results/` (`GATE_OUT`).

## Matrix (per round)

Sandboxes in allowlist, none and direct (`-p` with an `nc` responder; alpine has no httpd applet) modes:
create, exec/shell exit code, `cp` checksum; daemon `kill -9` and `systemctl stop` (published port must
answer while it is down and after restart, exec must work after restart); `sb ls` complete and one more
create after restart; create refused while the proxy port is taken; a second daemon beside the first;
after `rm`, no helper left in the daemon unit, no sandbox cgroup with processes, ports closed.

## How the numbers are measured

- Both sides are timed through their CLI. Latency uses 512MiB / 0.5 cpu and pasta networking on both.
- Network modes: ctnode `none` and `proxy_allowlist` (no pasta) against podman `--network none`; ctnode `direct`
  against podman default (pasta).
- Management RAM = RSS of every process that is not the workload (daemon, pasta, conmon, podman pause),
  divided by 10 sandboxes. Shared pages count once per process on both sides.
- Density = sandboxes (64MiB / 0.1 cpu, `sleep`) alive in a slice with MemoryMax=2G, until a create fails or 60.
  ctnode refuses once the declared limits reach `overcommit_ratio` x usable RAM (default 3, cpu 4) or free
  RAM is nearly gone, podman never refuses; the reason is in `density_stops`.
- Stop: the sandbox handles SIGTERM; `ctnode sb stop` against `podman stop` (default `-t 10`, and `-t 0`).
- CPU/disk/net are medians of 5 at 1 cpu, timed inside the sandbox with `/proc/uptime` (10 ms steps).
  Disk write is 384 MiB + fsync (below the 512 MiB limit; 1 GiB got dd OOM-killed on both runtimes).
  Disk read comes from page cache on both sides.
- Run on an idle machine; `load1` is stored in the history line.

## Nightly timer

`ctnode-gate-nightly.service` / `.timer` run `gate.sh --full` and the bench on the current stable binary
(`~/.local/opt/ctnode/stable/ctnode`, see `scripts/release/`). The service is capped (3G, 2 CPUs, 4096 tasks, 2 h, nice 10, idle IO) and exits 0 with
"no stable yet" until a first promote. No script installs them. Check `REPO`, copy both to `~/.config/systemd/user/`, then `systemctl --user daemon-reload` and
`systemctl --user enable --now ctnode-gate-nightly.timer`.
