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

# whole run <= 20 min, low priority (the daemon unit gets Nice=10 too, so both sides run equal)
if [ -z "${BENCH_INNER:-}" ]; then
  BENCH_INNER=1 exec timeout -k 90 "${BENCH_TIMEOUT:-1100}" nice -n 10 ionice -c2 -n7 bash "$0" "${ARGS[@]}"
fi

# shellcheck source=lib.sh
. "$HERE/lib.sh"

N_LAT=${N_LAT:-10} N_EXEC=${N_EXEC:-30} N_BOX=${N_BOX:-8} N_RUN=${N_RUN:-3}
P="v$$" PM="gatebench-$$"
PORT=13428 PUB=14180
for p in $PORT $((PORT + 1)) $PUB; do
  listening "$p" && { echo "bench: port $p already in use" >&2; exit 2; }
done
# $1 = idle program of every sandbox: answers TERM at once, so `stop` times the runtime, not the grace period
IDLE='trap "exit 0" TERM; sleep 100000 & wait'

pm() { timeout 60 podman "$@"; }

pm_scope() { echo "$PM-$1.scope"; }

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
}
trap cleanup EXIT
trap 'exit 1' INT TERM

die() { echo "bench: $*" >&2; [ -f "${ROOT:-/nonexistent}/a/daemon.log" ] && tail -c 1000 "$ROOT/a/daemon.log" >&2; exit 1; }

mktroot
node_init a $PORT $((PORT + 1))
node_start a || die "daemon did not start"
mkdir "$ROOT/pmwork"

median() { sort -n | awk '{a[NR]=$1} END{if(!NR) exit 1; print (NR%2) ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2}'; }

timed() { # <file> <command...> : append wall ms; any failure aborts the bench
  local f=$1 t
  shift
  t=${EPOCHREALTIME/[.,]/}
  "$@" >"$ROOT/last.log" 2>&1 || die "failed: ${*:1:3}: $(tail -c 400 "$ROOT/last.log")"
  awk -v a="$t" -v b="${EPOCHREALTIME/[.,]/}" 'BEGIN{printf "%.1f\n", (b-a)/1000}' >>"$f"
}

pm_run() { # <name> <cpus> <mem> <pids> [podman run args...]
  local n=$1 cpus=$2 mem=$3 pids=$4
  shift 4
  timeout 60 systemd-run --user --scope -q --unit "$PM-$n" -- \
    podman run -d --pull=never --name "$PM-$n" --cpus "$cpus" --memory "$mem" --memory-swap "$mem" \
    --pids-limit "$pids" "$@" "$IMG" sh -c "$IDLE"
}

ct_create() { # <name> <cpus> <mem bytes> <egress>
  rpc a "$(jq -nc --arg k "$1" --arg i "$IMG" --argjson c "$2" --argjson m "$3" --arg e "$4" \
    '{op:"create",spec:{key:$k,image:$i,cpus:$c,cpu_weight:50,memory_bytes:$m,swap_bytes:0,pids:128,nofile:1024,disk_bytes:1073741824,egress:$e,egress_allow:[],labels:{}}}')"
}

echo "load1 before: $(cut -d' ' -f1 /proc/loadavg)"
LOAD=$(cut -d' ' -f1 /proc/loadavg)

# ---- latency: CLI against CLI, default ctnode limits (512MiB, 0.5 cpu), network = pasta on both ----
sleep 2
DAEMON_KB=$(rss_of "$(systemctl --user show -P MainPID "$(unit_of a).service")")
PAUSE_PID=$(cat "${XDG_RUNTIME_DIR:-/run/user/$UID_N}/libpod/tmp/pause.pid" 2>/dev/null)
PAUSE_KB=$(rss_of "${PAUSE_PID:-0}")
for p in $(pgrep -u "$UID_N" -x catatonit); do [ "$p" = "$PAUSE_PID" ] || [ "$PAUSE_KB" != 0 ] || PAUSE_KB=$(rss_of "$p"); done

sb a create "${P}w" --image "$IMG" --egress direct >/dev/null && sb a rm "${P}w" >/dev/null || die "ctnode warm-up"
pm_run w 0.5 512m 512 >/dev/null && pm rm -f -t 0 "$PM-w" >/dev/null || die "podman warm-up"
for i in $(seq 1 "$N_LAT"); do
  timed "$ROOT/ct.create" sb a create "${P}l$i" --image "$IMG" --egress direct
  timed "$ROOT/ct.stop" sb a stop "${P}l$i" --timeout 3
  sb a rm "${P}l$i" >/dev/null
  timed "$ROOT/pm.create" pm run -d --pull=never --name "$PM-l$i" --cpus 0.5 --memory 512m --memory-swap 512m \
    --pids-limit 512 "$IMG" sh -c "$IDLE"
  timed "$ROOT/pm.stop" pm stop -t 3 "$PM-l$i"
  pm rm -f -t 0 "$PM-l$i" >/dev/null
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

# ---- memory: N sandboxes of each, helpers = every process that is not the workload ----
MAIN=$(systemctl --user show -P MainPID "$(unit_of a).service")
BASE_KB=$(rss_of "$MAIN")
for i in $(seq 1 "$N_BOX"); do
  ct_create "${P}m$i" 0.1 67108864 direct >/dev/null || die "ctnode create $i of $N_BOX"
done
sleep 4
CT_HELP=0 CT_CGMEM=0
for p in $(cg_pids "$(unit_cg a)"); do
  [ "$p" = "$MAIN" ] || CT_HELP=$((CT_HELP + $(rss_of "$p")))
done
for d in $(box_dirs "${P}m"); do
  CT_CGMEM=$((CT_CGMEM + $(cat "$d/memory.current") / 1024))
  for p in $(cg_pids "$d"); do
    case $(comm_of "$p") in sh | sleep) ;; *) CT_HELP=$((CT_HELP + $(rss_of "$p"))) ;; esac
  done
done
GROW=$(($(rss_of "$MAIN") - BASE_KB))
[ "$GROW" -gt 0 ] || GROW=0
CT_BOX_KB=$(((CT_HELP + GROW) / N_BOX))
CT_MEM_KB=$(((CT_CGMEM + CT_HELP + GROW) / N_BOX))
[ "$(box_dirs "${P}m" | wc -l)" = "$N_BOX" ] || die "ctnode sandbox cgroups not found"
for i in $(seq 1 "$N_BOX"); do sb a rm "${P}m$i" >/dev/null; done

for i in $(seq 1 "$N_BOX"); do
  pm_run "m$i" 0.1 64m 128 >/dev/null || die "podman run $i of $N_BOX"
done
sleep 4
PM_HELP=0 PM_CGMEM=0
for i in $(seq 1 "$N_BOX"); do
  read -r cpid mpid <<<"$(pm inspect -f '{{.State.ConmonPid}} {{.State.Pid}}' "$PM-m$i")"
  d="/sys/fs/cgroup$(cut -d: -f3 "/proc/$mpid/cgroup")"
  PM_CGMEM=$((PM_CGMEM + $(cat "$d/memory.current") / 1024))
  sc=$(systemctl --user show -P ControlGroup "$(pm_scope "m$i")")
  extra=""
  [ -z "$sc" ] || extra=$(cg_pids "/sys/fs/cgroup$sc")
  for p in $(printf '%s\n' "$cpid" $extra | sort -u); do
    PM_HELP=$((PM_HELP + $(rss_of "$p")))
  done
done
PM_BOX_KB=$((PM_HELP / N_BOX))
PM_MEM_KB=$(((PM_CGMEM + PM_HELP) / N_BOX))
for i in $(seq 1 "$N_BOX"); do pm rm -f -t 0 "$PM-m$i" >/dev/null; done

# ---- inside the sandbox: 1 cpu, 512MiB, /work on the same ext4; seconds from /proc/uptime ----
ct_create "${P}r" 1.0 536870912 none >/dev/null || die "ctnode create for run phase"
pm_run r 1.0 512m 128 --network none -v "$ROOT/pmwork:/work" >/dev/null || die "podman run for run phase"
wrap() { echo "read a _ </proc/uptime; { $1; } >/dev/null 2>&1 || exit 1; read b _ </proc/uptime; echo \"\$a \$b\""; }
run_one() { # <out file> <ct|pm> <script>
  local out
  if [ "$2" = ct ]; then
    out=$(SB_T=180 sb a exec --timeout 150 "${P}r" sh -c "$3") || die "ctnode workload: $out"
  else
    out=$(timeout 180 podman exec "$PM-r" sh -c "$3") || die "podman workload: $out"
  fi
  awk '{printf "%.2f\n", $2-$1}' <<<"$out" >>"$1"
}
W_cpu=$(wrap 'dd if=/dev/zero bs=1M count=512 | sha256sum')
W_dwrite=$(wrap 'dd if=/dev/zero of=/work/bench.bin bs=1M count=256 conv=fsync')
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
: >"$ROOT/rows"
FAILED=0
row() { # <metric> <ctnode> <podman> <kind: ratio|parity> <target>
  local r ok
  r=$(awk -v c="$2" -v p="$3" 'BEGIN{ if (c+0<=0) print "null"; else printf "%.2f", p/c }')
  # ratio = podman / ctnode (bigger is better); parity passes when ctnode <= podman * 1.05
  ok=$(awk -v c="$2" -v p="$3" -v k="$4" -v t="$5" 'BEGIN{ if (c+0<=0) print "false"; else if (k=="ratio") print (p/c>=t) ? "true":"false"; else print (c<=p*t) ? "true":"false" }')
  [ "$ok" = true ] || FAILED=$((FAILED + 1))
  jq -nc --arg m "$1" --argjson c "$2" --argjson p "$3" --argjson r "$r" --argjson ok "$ok" \
    --arg t "$([ "$4" = ratio ] && echo ">=${5}x" || echo "<=+5%")" \
    '{metric:$m,ctnode:$c,podman:$p,ratio:$r,target:$t,pass:$ok}' >>"$ROOT/rows"
}
row helpers_rss_kb_per_box "$CT_BOX_KB" "$PM_BOX_KB" ratio 10
row daemon_rss_kb "$DAEMON_KB" "$PAUSE_KB" ratio 10
row stop_p50_ms "$(median <"$ROOT/ct.stop")" "$(median <"$ROOT/pm.stop")" ratio 10
row exec_p50_ms "$(median <"$ROOT/ct.exec")" "$(median <"$ROOT/pm.exec")" ratio 10
# estimate: (sandbox cgroup memory.current + helper RSS) per box; density = 2GiB / that
row mem_per_box_kb_density_est "$CT_MEM_KB" "$PM_MEM_KB" ratio 10
row create_p50_ms "$(median <"$ROOT/ct.create")" "$(median <"$ROOT/pm.create")" ratio 3
for k in cpu dwrite dread net; do
  row "run_${k}_s" "$(median <"$ROOT/ct.$k")" "$(median <"$ROOT/pm.$k")" parity 1.05
done

printf '\n%-28s %10s %10s %7s %8s %s\n' metric ctnode podman ratio target pass
jq -r '[.metric,.ctnode,.podman,(.ratio|tostring),.target,(if .pass then "yes" else "NO" end)]|@tsv' "$ROOT/rows" |
  while IFS=$'\t' read -r m c p r t ok; do printf '%-28s %10s %10s %7s %8s %s\n' "$m" "$c" "$p" "$r" "$t" "$ok"; done
echo "density in 2GiB (estimate): ctnode $((2097152 / CT_MEM_KB)), podman $((2097152 / PM_MEM_KB))"

SHA=$(git -c safe.directory='*' -C "$HERE" rev-parse --short HEAD)
jq -sc --arg sha "$SHA" --arg date "$(date -Is)" --arg bin "$("$CTNODE_BIN" --version)" --argjson load "$LOAD" \
  '{sha:$sha,date:$date,bin:$bin,load1:$load,metrics:(map({(.metric):{ctnode,podman,ratio,pass}})|add)}' \
  "$ROOT/rows" >>"$HISTORY" || die "cannot append history"
echo "history: $HISTORY"
echo "failed targets: $FAILED"
[ "$FAILED" = 0 ]
