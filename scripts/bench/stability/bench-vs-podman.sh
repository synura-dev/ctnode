#!/usr/bin/env bash
# ctnode crun-direct vs plain rootless podman (not ctnode's podman driver): same image, same limits.
# usage: bench-vs-podman.sh --bin <ctnode> [--history <file>]
set -uo pipefail
HERE="$(dirname "$(readlink -f "$0")")"

usage() { echo "usage: bench-vs-podman.sh --bin <ctnode> [--history <file>]" >&2; exit 2; }

CTNODE_BIN="" HISTORY="$HERE/history.jsonl"
ARGS=("$@")
while [ $# -gt 0 ]; do
  case $1 in
    --bin) CTNODE_BIN=${2:-}; shift ;;
    --history) HISTORY=${2:-}; shift ;;
    *) usage ;;
  esac
  shift
done
[ -x "$CTNODE_BIN" ] || usage
CTNODE_BIN=$(readlink -f "$CTNODE_BIN")

# whole run <= 18 min, low priority (the daemon unit gets Nice=10 too, so both sides run equal)
if [ -z "${BENCH_INNER:-}" ]; then
  BENCH_INNER=1 exec timeout -k 90 "${BENCH_TIMEOUT:-1100}" nice -n 10 ionice -c2 -n7 bash "$0" "${ARGS[@]}"
fi

# shellcheck source=lib.sh
. "$HERE/lib.sh"

N_LAT=${N_LAT:-10} N_EXEC=${N_EXEC:-30} N_RUN=${N_RUN:-5}
N_MEM=10 N_MAX=${N_MAX:-60} # management RAM is read at N_MEM, density stops at N_MAX
P="v$$" PM="gatebench-$$"
# one capped slice per side (no dash: a dash would nest slices)
CT_SLICE="gbct$$.slice" PM_SLICE="gbpm$$.slice"
PORT=13428 PUB=14180
for p in $PORT $((PORT + 1)) $PUB; do
  listening "$p" && { echo "bench: port $p already in use" >&2; exit 2; }
done
# $1 = idle program of every sandbox: handles TERM at once, so `stop` times the runtime, not a grace period
IDLE='trap "exit 0" TERM; sleep 100000 & wait'

pm() { timeout 60 podman "$@"; }

cleanup() {
  trap - EXIT INT TERM
  local c
  for c in $(timeout 30 podman ps -a --format '{{.Names}}' --filter "name=^$PM-"); do
    pm rm -f -t 0 "$c" >/dev/null 2>&1
  done
  for c in $(systemctl --user list-units --plain --no-legend "$PM-*.scope" | awk '{print $1}'); do
    systemctl --user stop "$c" 2>/dev/null
  done
  if [ -n "${ROOT:-}" ]; then
    for c in $(sb a ls 2>/dev/null | jq -r '.ok.items[].key' 2>/dev/null); do
      sb a rm "${c#l-}" >/dev/null 2>&1
    done
    node_stop a
    kill_boxes "$P"
    free_root
  fi
  for c in "$CT_SLICE" "$PM_SLICE"; do
    timeout 30 systemctl --user stop "$c" 2>/dev/null
    timeout 30 systemctl --user revert "$c" >/dev/null 2>&1
  done
}
trap cleanup EXIT
trap 'exit 1' INT TERM

die() { echo "bench: $*" >&2; [ -f "${ROOT:-/nonexistent}/a/daemon.log" ] && tail -c 1000 "$ROOT/a/daemon.log" >&2; exit 1; }

mktroot
node_init a $PORT $((PORT + 1))
for s in "$CT_SLICE" "$PM_SLICE"; do
  timeout 30 systemctl --user set-property --runtime "$s" MemoryMax=2G MemorySwapMax=0 || die "cannot cap $s"
done
# the gate unit's CPUQuota=200% is dropped here: admission would count 2 cpus for ctnode while podman sees the host
node_start a "--slice=$CT_SLICE" -pCPUQuota= || die "daemon did not start"
mkdir "$ROOT/pmwork"

median() { sort -n | awk '{a[NR]=$1} END{if(!NR) exit 1; print (NR%2) ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2}'; }

timed() { # <file> <command...> : append wall ms; any failure aborts the bench
  local f=$1 t
  shift
  t=${EPOCHREALTIME/[.,]/}
  "$@" >"$ROOT/last.log" 2>&1 || die "failed: ${*:1:3}: $(tail -c 400 "$ROOT/last.log")"
  awk -v a="$t" -v b="${EPOCHREALTIME/[.,]/}" 'BEGIN{printf "%.1f\n", (b-a)/1000}' >>"$f"
}

pm_run() { # <name> <cpus> <mem> <pids> [podman run args...]; scope, conmon and container stay in PM_SLICE
  local n=$1 cpus=$2 mem=$3 pids=$4
  shift 4
  timeout 60 systemd-run --user --scope -q --slice="$PM_SLICE" --unit "$PM-$n" -- \
    podman run -d --pull=never --name "$PM-$n" --cgroup-parent "$PM_SLICE" --cpus "$cpus" --memory "$mem" \
    --memory-swap "$mem" --pids-limit "$pids" "$@" "$IMG" sh -c "$IDLE"
}

ct_create() { # <name> <cpus> <mem bytes> <egress> [disk bytes]
  local allow='[]'
  [ "$4" = proxy_allowlist ] && allow='["example.com"]'
  rpc a "$(jq -nc --arg k "$1" --arg i "$IMG" --argjson c "$2" --argjson m "$3" --arg e "$4" --argjson a "$allow" \
    --argjson d "${5:-1073741824}" \
    '{op:"create",spec:{key:$k,image:$i,cpus:$c,cpu_weight:50,memory_bytes:$m,swap_bytes:0,pids:128,nofile:1024,disk_bytes:$d,egress:$e,egress_allow:$a,labels:{}}}')"
}

echo "load1 before: $(cut -d' ' -f1 /proc/loadavg)"
LOAD=$(cut -d' ' -f1 /proc/loadavg)

# ---- latency: CLI against CLI, default ctnode limits (512MiB, 0.5 cpu), network = pasta on both ----
sleep 2
sb a create "${P}w" --image "$IMG" --egress direct >/dev/null && sb a rm "${P}w" >/dev/null || die "ctnode warm-up"
pm_run w 0.5 512m 512 >/dev/null && pm rm -f -t 0 "$PM-w" >/dev/null || die "podman warm-up"
pm_lat() { # <name>
  pm run -d --pull=never --name "$PM-$1" --cpus 0.5 --memory 512m --memory-swap 512m --pids-limit 512 "$IMG" sh -c "$IDLE"
}
for i in $(seq 1 "$N_LAT"); do
  timed "$ROOT/ct.create" sb a create "${P}l$i" --image "$IMG" --egress direct
  timed "$ROOT/ct.stop" sb a stop "${P}l$i" # ctnode's default grace period
  sb a rm "${P}l$i" >/dev/null
  timed "$ROOT/pm.create" pm_lat "l$i"
  timed "$ROOT/pm.stop" pm stop "$PM-l$i" # podman's default, -t 10
  pm rm -f -t 0 "$PM-l$i" >/dev/null
  pm_lat "k$i" >/dev/null || die "podman run for stop -t 0"
  timed "$ROOT/pm.stop0" pm stop -t 0 "$PM-k$i"
  pm rm -f -t 0 "$PM-k$i" >/dev/null
done
sb a create "${P}x" --image "$IMG" --egress direct >/dev/null || die "ctnode create for exec"
pm_run x 0.5 512m 512 >/dev/null || die "podman run for exec"
sleep 1
for i in $(seq 1 "$N_EXEC"); do
  timed "$ROOT/ct.exec" sb a exec "${P}x" true
  timed "$ROOT/pm.exec" pm exec "$PM-x" true
done
sb a rm "${P}x" >/dev/null
pm rm -f -t 0 "$PM-x" >/dev/null

# ---- management RAM at N=10 and measured density in a 2GiB slice, one network mode at a time ----
# Both sides: every process of the slice is management, except the sh/sleep of a sandbox's own cgroup.
slice_cg() { echo "/sys/fs/cgroup$(systemctl --user show -P ControlGroup "$1")"; }

workload_dir() { # <cgroup dir> -> 0 when it is a sandbox/container cgroup
  case ${1##*/} in
    l-* ) return 0 ;;
    libpod-conmon-*) return 1 ;;
    libpod-*.scope | container) [[ $1 == *libpod-* && $1 != *libpod-conmon-* ]] ;;
    *) return 1 ;;
  esac
}

# sets HELP_KB (management RSS), ALIVE (sandboxes still running) and HELPERS (count per command)
scan_slice() { # <slice>
  local f d p c w
  local -A seen=()
  HELP_KB=0 ALIVE=0 HELPERS=""
  for f in $(find "$(slice_cg "$1")" -name cgroup.procs); do
    d=${f%/cgroup.procs}
    w=0
    for p in $(cat "$f" 2>/dev/null); do
      c=$(comm_of "$p")
      [ -n "$c" ] || continue # exited between the listing and the read
      if workload_dir "$d" && { [ "$c" = sh ] || [ "$c" = sleep ]; }; then
        w=1
      else
        HELP_KB=$((HELP_KB + $(rss_of "$p")))
        seen[$c]=$((${seen[$c]:-0} + 1))
      fi
    done
    ALIVE=$((ALIVE + w))
  done
  for c in "${!seen[@]}"; do HELPERS+="$c:${seen[$c]} "; done
}

density() { # <ct|pm> <mode> ; writes mem.<ct|pm>.<mode> (KB per box) and den.<ct|pm>.<mode> (count)
  local side=$1 mode=$2 i made=0 why="" slice extra=() t_end=$((SECONDS + 150))
  [ "$side" = ct ] && slice=$CT_SLICE || slice=$PM_SLICE
  [ "$mode" != none ] || extra=(--network none)
  for i in $(seq 1 "$N_MAX"); do
    [ "$SECONDS" -lt "$t_end" ] || { why="time limit"; break; }
    if [ "$side" = ct ]; then
      ct_create "${P}m$i" 0.1 67108864 "$mode" 268435456 >"$ROOT/last.log" 2>&1 || { why=$(tail -c 200 "$ROOT/last.log"); break; }
    else
      pm_run "m$i" 0.1 64m 128 "${extra[@]}" >"$ROOT/last.log" 2>&1 || { why=$(tail -c 200 "$ROOT/last.log"); break; }
    fi
    made=$i
    if [ "$i" = "$N_MEM" ]; then
      sleep 4
      scan_slice "$slice"
      [ "$ALIVE" = "$N_MEM" ] || die "$side $mode: $ALIVE of $N_MEM sandboxes found in $slice"
      if [ "$side" = pm ]; then
        local pause
        pause=$(cat "${XDG_RUNTIME_DIR:-/run/user/$UID_N}/libpod/tmp/pause.pid" 2>/dev/null)
        HELP_KB=$((HELP_KB + $(rss_of "${pause:-0}")))
        HELPERS+="pause:$(comm_of "${pause:-0}") "
      fi
      echo $((HELP_KB / N_MEM)) >"$ROOT/mem.$side.$mode"
      echo "mgmt $side $mode: ${HELP_KB} kB at N=$N_MEM; $HELPERS"
    fi
  done
  sleep 2
  scan_slice "$slice"
  echo "$ALIVE" >"$ROOT/den.$side.$mode"
  echo "density $side $mode: created $made, alive $ALIVE${why:+; stopped: $why}"
  [ -z "$why" ] || echo "$side $mode stopped at $made: $why" >>"$ROOT/stops"
  [ -s "$ROOT/mem.$side.$mode" ] || die "$side $mode: fewer than $N_MEM sandboxes"
  for i in $(seq 1 $((made + 1))); do
    if [ "$side" = ct ]; then sb a rm "${P}m$i" >/dev/null 2>&1; else pm rm -f -t 0 "$PM-m$i" >/dev/null 2>&1; fi
  done
  sleep 2
}
density ct none
density ct proxy_allowlist
density ct direct
density pm none
density pm pasta

# ---- inside the sandbox: 1 cpu, 512MiB, /work on the same ext4; seconds from /proc/uptime ----
ct_create "${P}r" 1.0 536870912 none 2147483648 >/dev/null || die "ctnode create for run phase"
pm_run r 1.0 512m 128 --network none -v "$ROOT/pmwork:/work" >/dev/null || die "podman run for run phase"
wrap() { echo "read a _ </proc/uptime; { $1; } >/dev/null 2>&1 || exit 1; read b _ </proc/uptime; echo \"\$a \$b\""; }
run_one() { # <out file> <ct|pm> <script>
  local out
  if [ "$2" = ct ]; then
    out=$(SB_T=180 sb a exec --timeout 150 "${P}r" sh -c "$3") || die "ctnode workload (rc=$?, ${1##*/}): $out"
  else
    out=$(timeout 180 podman exec "$PM-r" sh -c "$3") || die "podman workload (rc=$?, ${1##*/}): $out"
  fi
  awk '{printf "%.2f\n", $2-$1}' <<<"$out" >>"$1"
}
W_cpu=$(wrap 'dd if=/dev/zero bs=1M count=512 | sha256sum')
# 1 GiB so that the 10 ms step of /proc/uptime is ~1%; removing the previous file is outside the timed part
W_dwrite="rm -f /work/big.bin; sync; $(wrap 'dd if=/dev/zero of=/work/big.bin bs=1M count=1024 conv=fsync')"
df -P "$ROOT" | awk 'NR==2{exit !(($3+2621440)*100 < 80*($3+$4))}' || die "not enough disk: the 1 GiB files would pass 80% use"
run_one /dev/null ct "$(wrap 'dd if=/dev/zero of=/work/bench.bin bs=1M count=256 conv=fsync')" # input of dread
run_one /dev/null pm "$(wrap 'dd if=/dev/zero of=/work/bench.bin bs=1M count=256 conv=fsync')"
W_dread=$(wrap 'for i in 1 2 3 4 5 6 7 8; do dd if=/work/bench.bin of=/dev/null bs=1M; done')
# bash-free loopback transfer; the listener must be up before the sender starts
W_net="nc -l -p 9000 >/dev/null & sleep 0.3; $(wrap 'dd if=/dev/zero bs=1M count=100 | nc 127.0.0.1 9000; wait')"
for i in $(seq 1 "$N_RUN"); do
  for k in cpu dwrite dread net; do
    v=W_$k
    run_one "$ROOT/ct.$k" ct "${!v}"
    run_one "$ROOT/pm.$k" pm "${!v}"
  done
done

# ---- report ----
touch "$ROOT/stops"
: >"$ROOT/rows"
FAILED=0
# ratio: podman/ctnode >= t; more: ctnode/podman >= t (bigger is better); parity: ctnode <= podman * t
# Gate: no management metric worse than podman (5% noise), exec p50 >= 5x, run time <= +5%,
# density >= podman for none/allowlist
row() { # <metric> <ctnode> <podman> <kind: ratio|more|parity> <target>
  local r ok want
  r=$(awk -v c="$2" -v p="$3" -v k="$4" 'BEGIN{ n=(k=="more")?c:p; d=(k=="more")?p:c; if (d+0<=0) print "null"; else printf "%.2f", n/d }')
  ok=$(awk -v c="$2" -v p="$3" -v k="$4" -v t="$5" 'BEGIN{ if (c+0<=0 || p+0<=0) print "false"; else if (k=="ratio") print (p/c>=t) ? "true":"false"; else if (k=="more") print (c/p>=t) ? "true":"false"; else print (c<=p*t) ? "true":"false" }')
  [ "$ok" = true ] || FAILED=$((FAILED + 1))
  [ "$4" = parity ] && want="<=+5%" || want=">=${5}x"
  jq -nc --arg m "$1" --argjson c "$2" --argjson p "$3" --argjson r "$r" --argjson ok "$ok" --arg t "$want" \
    '{metric:$m,ctnode:$c,podman:$p,ratio:$r,target:$t,pass:$ok}' >>"$ROOT/rows"
}
val() { cat "$ROOT/$1"; }
# ctnode mode : podman mode it is compared with
for pair in none:none proxy_allowlist:none direct:pasta; do
  c=${pair%:*} p=${pair#*:}
  d=1.0
  [ "$c" = direct ] && d=0.95
  row "mgmt_rss_kb_n10_${c}_vs_pm_$p" "$(val "mem.ct.$c")" "$(val "mem.pm.$p")" ratio 0.95
  row "density_2g_${c}_vs_pm_$p" "$(val "den.ct.$c")" "$(val "den.pm.$p")" more "$d"
done
row stop_p50_ms_vs_pm_t10 "$(median <"$ROOT/ct.stop")" "$(median <"$ROOT/pm.stop")" ratio 0.95
row stop_p50_ms_vs_pm_t0 "$(median <"$ROOT/ct.stop")" "$(median <"$ROOT/pm.stop0")" ratio 0.95
row exec_p50_ms "$(median <"$ROOT/ct.exec")" "$(median <"$ROOT/pm.exec")" ratio 5
row create_p50_ms "$(median <"$ROOT/ct.create")" "$(median <"$ROOT/pm.create")" ratio 0.95
for k in cpu dwrite dread net; do
  row "run_${k}_s" "$(median <"$ROOT/ct.$k")" "$(median <"$ROOT/pm.$k")" parity 1.05
done

printf '\n%-44s %10s %10s %7s %8s %s\n' metric ctnode podman ratio target pass
jq -r '[.metric,.ctnode,.podman,(.ratio|tostring),.target,(if .pass then "yes" else "NO" end)]|@tsv' "$ROOT/rows" |
  while IFS=$'\t' read -r m c p r t ok; do printf '%-44s %10s %10s %7s %8s %s\n' "$m" "$c" "$p" "$r" "$t" "$ok"; done

SHA=$(git -c safe.directory='*' -C "$HERE" rev-parse --short HEAD)
jq -sc --rawfile stops "$ROOT/stops" --arg sha "$SHA" --arg date "$(date -Is)" --arg bin "$("$CTNODE_BIN" --version)" --argjson load "$LOAD" \
  '{sha:$sha,date:$date,bin:$bin,load1:$load,density_stops:($stops|split("\n")|map(select(.!=""))),metrics:(map({(.metric):{ctnode,podman,ratio,pass}})|add)}' \
  "$ROOT/rows" >>"$HISTORY" || die "cannot append history"
echo "history: $HISTORY"
echo "failed targets: $FAILED"
[ "$FAILED" = 0 ] && echo "GATE: PASS" || echo "GATE: FAIL"
[ "$FAILED" = 0 ]
