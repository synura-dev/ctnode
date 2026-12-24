#!/usr/bin/env bash
# Stability gate for crun-direct: N rounds of a sandbox matrix, 0 failures allowed. See README.md.
# usage: gate.sh --quick|--full [--rounds N] --bin <ctnode>
set -uo pipefail
HERE="$(dirname "$(readlink -f "$0")")"

usage() { echo "usage: gate.sh --quick|--full [--rounds N] --bin <ctnode>" >&2; exit 2; }

MODE="" ROUNDS="" CTNODE_BIN=""
ARGS=("$@")
while [ $# -gt 0 ]; do
  case $1 in
    --quick) MODE=quick ;;
    --full) MODE=full ;;
    --rounds) ROUNDS=${2:-}; shift ;;
    --bin) CTNODE_BIN=${2:-}; shift ;;
    *) usage ;;
  esac
  shift
done
[ -n "$MODE" ] && [ -x "$CTNODE_BIN" ] || usage
[ -n "$ROUNDS" ] || { [ "$MODE" = full ] && ROUNDS=10 || ROUNDS=2; }
[[ $ROUNDS =~ ^[1-9][0-9]*$ ]] || usage
CTNODE_BIN=$(readlink -f "$CTNODE_BIN")

# wall clock ceiling for the whole run; TERM reaches the EXIT trap
if [ -z "${GATE_INNER:-}" ]; then
  GATE_INNER=1 exec timeout -k 180 "${GATE_TIMEOUT:-3600}" bash "$0" "${ARGS[@]}"
fi

# shellcheck source=lib.sh
. "$HERE/lib.sh"

PORT_A=13128 PORT_B=13228 PORT_C=13328 PUB=14080
for p in $PORT_A $((PORT_A + 1)) $PORT_B $((PORT_B + 1)) $PORT_C $((PORT_C + 1)) $PUB; do
  listening "$p" && { echo "gate: port $p already in use" >&2; exit 2; }
done

OUT="${GATE_OUT:-$HOME/.cache/ctnode-gate-results}"
mkdir -p "$OUT"
RES="$OUT/gate-$TS.jsonl"
P="g$$"
FAILS=0 TOTAL=0 ROUND=0 HTTPD_PID=""

record() { # <step> <0|1 rc> <ms> [detail]
  local ok=true
  TOTAL=$((TOTAL + 1))
  [ "$2" = 0 ] || { ok=false; FAILS=$((FAILS + 1)); }
  jq -nc --argjson round "$ROUND" --arg step "$1" --argjson ok "$ok" --argjson ms "$3" --arg detail "${4:-}" \
    '{round:$round,step:$step,ok:$ok,ms:$ms} + (if $ok then {} else {detail:$detail} end)' | tee -a "$RES"
}

step() { # <name> <command...> : ok = rc 0
  local name=$1 t out rc
  shift
  t=$(now_ms)
  out=$("$@" 2>&1)
  rc=$?
  record "$name" $((rc != 0)) $(($(now_ms) - t)) "rc=$rc $(tail -c 300 <<<"$out")"
  return "$rc"
}

cleanup() {
  trap - EXIT INT TERM
  [ -n "$HTTPD_PID" ] && kill "$HTTPD_PID" 2>/dev/null
  if [ -n "${ROOT:-}" ]; then
    local n
    for n in a b c; do
      [ -d "$ROOT/$n" ] || continue
      node_stop "$n" kill
    done
    kill_boxes "$P"
    sleep 1
    free_root
  fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mktroot
node_init a $PORT_A $((PORT_A + 1))

# ---- checks ----
rc_is() { # <expected> <command...>
  local want=$1 got
  shift
  "$@" </dev/null
  got=$?
  echo "got rc=$got want=$want"
  [ "$got" = "$want" ]
}

cp_roundtrip() { # <node> <sandbox>
  local f="$ROOT/cp.in" g="$ROOT/cp.out"
  head -c 1048576 /dev/urandom >"$f"
  rm -f "$g"
  sb "$1" cp "$f" "$2:/work/cp.bin" && sb "$1" cp "$2:/work/cp.bin" "$g" &&
    [ "$(sha256sum <"$f")" = "$(sha256sum <"$g")" ]
}

http_200() {
  local i code
  for i in 1 2 3 4 5 6 7 8; do
    code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PUB/")
    [ "$code" = 200 ] && return 0
    sleep 0.3
  done
  echo "http code $code"
  return 1
}

# alpine has no httpd applet: a looping nc answers 200
start_httpd() {
  sb a exec "$1" -- sh -c "nohup setsid sh -c 'while true; do printf \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok\" | nc -l -p 8080 >/dev/null; done' >/dev/null 2>&1 </dev/null &"
}

lists_all() { # <node> <sandbox...>
  local n=$1 out s
  shift
  out=$(sb "$n" ls) || { echo "$out"; return 1; }
  for s in "$@"; do
    jq -e --arg k "l-$s" '.ok.items | any(.key == $k and .state == "running")' >/dev/null <<<"$out" ||
      { echo "missing or not running: l-$s in $out"; return 1; }
  done
}

not_listed() { # <node> <sandbox>
  local out
  out=$(sb "$1" ls) || return 0 # no daemon and no offline list: nothing registered
  ! jq -e --arg k "l-$2" '.ok.items | any(.key == $k)' >/dev/null <<<"$out"
}

# create <node> <name> <egress> [hostport:sbport]; small limits so the whole matrix fits the 2G/200% node
create() {
  local ports="[]" allow="[]"
  [ -z "${4:-}" ] || ports="[{\"bind\":\"127.0.0.1\",\"host\":${4%:*},\"container\":${4#*:}}]"
  [ "$3" = proxy_allowlist ] && allow='["example.com"]'
  rpc "$1" "$(jq -nc --arg k "$2" --arg i "$IMG" --arg e "$3" --argjson p "$ports" --argjson a "$allow" \
    '{op:"create",spec:{key:$k,image:$i,cpus:0.1,cpu_weight:50,memory_bytes:67108864,swap_bytes:0,pids:128,nofile:1024,disk_bytes:268435456,egress:$e,egress_allow:$a,ports:$p,labels:{}}}')"
}

port_taken_refused() {
  node_init c $PORT_C $((PORT_C + 1))
  mkdir -p "$ROOT/www"
  python3 -I -m http.server "$PORT_C" --bind 127.0.0.1 --directory "$ROOT/www" >/dev/null 2>&1 &
  HTTPD_PID=$!
  local i out rc=0
  for i in $(seq 1 30); do listening "$PORT_C" && break; sleep 0.2; done
  node_start c >/dev/null 2>&1 || true # refusing to boot is also a refusal
  if out=$(create c "${P}c" proxy_allowlist 2>&1); then
    echo "create succeeded with proxy port taken: $out"
    sb c rm "${P}c"
    rc=1
  elif ! { echo "$out"; cat "$ROOT/c/daemon.log"; } | grep -i 'proxy port' >/dev/null; then
    echo "refused for an unrelated reason: $out"
    rc=1
  fi
  not_listed c "${P}c" || { echo "refused sandbox got registered"; rc=1; }
  node_stop c
  kill "$HTTPD_PID" 2>/dev/null
  wait "$HTTPD_PID" 2>/dev/null
  HTTPD_PID=""
  return $rc
}

two_daemons() { # <sandbox of node a>
  [ -d "$ROOT/b" ] || node_init b $PORT_B $((PORT_B + 1))
  local rc=0
  node_start b || { echo "second daemon did not start: $(tail -c 300 "$ROOT/b/daemon.log")"; node_stop b; return 1; }
  create b "${P}b" proxy_allowlist || rc=1
  sb b exec "${P}b" -- true || { echo "exec on b failed"; rc=1; }
  sb a exec "$1" -- true || { echo "exec on a failed while b runs"; rc=1; }
  not_listed a "${P}b" || { echo "a lists b's sandbox"; rc=1; }
  sb b rm "${P}b" || rc=1
  node_stop b
  sb a exec "$1" -- true || { echo "exec on a failed after b stopped"; rc=1; }
  return $rc
}

# only the daemon itself may remain in the unit; no sandbox cgroup with processes; ports closed
no_orphans() {
  local rc=0 cg main p d
  sleep 2
  cg=$(unit_cg a)
  main=$(systemctl --user show -P MainPID "$(unit_of a).service")
  for p in $(cg_pids "$cg"); do
    [ "$p" = "$main" ] || { echo "leftover in daemon unit: pid $p ($(comm_of "$p"))"; rc=1; }
  done
  for d in $(box_dirs "$P"); do
    [ -z "$(cg_pids "$d")" ] || { echo "sandbox cgroup still has processes: ${d##*/}"; rc=1; }
  done
  ! listening $PUB || { echo "published port $PUB still listening"; rc=1; }
  return $rc
}

ports_closed() {
  local p rc=0
  for p in $PORT_A $((PORT_A + 1)) $PUB; do
    ! listening "$p" || { echo "port $p still listening"; rc=1; }
  done
  return $rc
}

# daemon dies (kill -9 or systemctl stop), sandboxes must keep serving, and work again after restart
daemon_loss() { # <kill|stop> <boxes...>
  local how=$1 s
  shift
  node_stop a "$how"
  step "${how}_curl_while_down" http_200
  step "${how}_daemon_restart" node_start a
  step "${how}_curl_after_restart" http_200
  for s in "$@"; do
    step "${how}_exec_${s#"$P"r"$ROUND"}" sb a exec "$s" -- true
  done
}

step daemon_start node_start a || tail -c 2000 "$ROOT/a/daemon.log" >&2

for ROUND in $(seq 1 "$ROUNDS"); do
  R="${P}r$ROUND"
  BOXES=()
  add() { # <tag> <egress> [ports]
    if step "create_$1" create a "$R$1" "$2" "${3:-}"; then BOXES+=("$R$1"); fi
  }
  add allow proxy_allowlist
  add none none
  add pub direct "$PUB:8080"
  add allow2 proxy_allowlist
  if [ "$MODE" = full ]; then
    add none2 none
    add direct direct
  fi

  for s in "${BOXES[@]}"; do
    t=${s#"$R"}
    step "exec_rc_$t" rc_is 3 sb a exec "$s" -- sh -c 'exit 3'
    step "shell_rc_$t" rc_is 7 sb a shell "$s" -- sh -c 'exit 7'
    step "cp_sha_$t" cp_roundtrip a "$s"
  done
  [ "$MODE" = full ] && step example_com sb a exec "${R}allow" -- sh -c 'wget -q -T 15 -O /dev/null http://example.com'

  step httpd_start start_httpd "${R}pub"
  step curl_published http_200

  daemon_loss kill "${BOXES[@]}"
  daemon_loss stop "${BOXES[@]}"

  step restart_ls_all lists_all a "${BOXES[@]}"
  step restart_admission_create create a "${R}adm" none && BOXES+=("${R}adm")

  step proxy_port_taken port_taken_refused
  step two_daemons two_daemons "${R}none"

  for s in "${BOXES[@]}"; do
    step "rm_${s#"$R"}" sb a rm "$s"
  done
  step no_orphans no_orphans
  # whatever a failed round left behind must not poison the next one
  kill_boxes "$R"
done

node_stop a
step ports_closed_after_stop ports_closed

VERDICT=PASS
[ "$FAILS" = 0 ] || VERDICT=FAIL
jq -nc --arg v "$VERDICT" --arg mode "$MODE" --argjson rounds "$ROUNDS" --argjson total "$TOTAL" --argjson failed "$FAILS" \
  --arg steps "$(jq -r 'select(.ok|not)|.step' "$RES" 2>/dev/null | sort | uniq -c | awk '{printf "%s:%d ",$2,$1}')" \
  '{verdict:$v,mode:$mode,rounds:$rounds,steps:$total,failed:$failed,failed_steps:($steps|rtrimstr(" "))}' | tee -a "$RES"
echo "results: $RES"
[ "$VERDICT" = PASS ]
