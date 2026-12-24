# Stability gate for crun-direct

crun-direct becomes the default runtime only when it passes both parts.

| Part | Script | Target |
| --- | --- | --- |
| A. stability | `gate.sh` | 0 failed steps over N rounds |
| B. overhead vs plain rootless podman | `bench-vs-podman.sh` | helper RSS per sandbox, daemon RSS, stop p50, exec p50, density >= 10x; create p50 >= 3x |
| B. run time inside the sandbox | same | CPU, disk write/read, loopback network not slower than podman + 5% |

## Run

    bash gate.sh --quick --bin <ctnode>                  # each merge: 4 sandboxes, 2 rounds, about 2 min
    bash gate.sh --full [--rounds N] --bin <ctnode>      # nightly: 6 sandboxes, 10 rounds, one example.com request per round
    bash bench-vs-podman.sh --bin <ctnode>               # nightly: <= 20 min, appends to history.jsonl

Exit code is non-zero when anything fails. Needs: systemd user session, podman with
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
- Helpers = every process that is not the workload (conmon, pasta, forwarders; for ctnode also the daemon's
  growth), divided by 8 sandboxes.
- Daemon RSS is compared with podman's only resident process, the rootless pause process (a few kB), so a
  10x win there is not reachable for any daemon; the number is reported as it is.
- Density is an estimate: 2GiB / (sandbox cgroup `memory.current` + helper RSS). It does not fill the machine.
- CPU/disk/net are medians of 3 at 1 cpu, timed inside the sandbox with `/proc/uptime` (10 ms steps).
  Disk read comes from page cache on both sides.
- Run on an idle machine; `load1` is stored in the history line.

## Nightly timer

`ctnode-gate-nightly.service` / `.timer` are samples and are not installed by any script. Edit the two
paths, copy both to `~/.config/systemd/user/`, then `systemctl --user daemon-reload` and
`systemctl --user enable --now ctnode-gate-nightly.timer`.
