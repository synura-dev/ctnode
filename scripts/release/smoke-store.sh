#!/usr/bin/env bash
# Smoke of a binary on a temporary store (own root, unit and ports; the user's daemon is not touched):
# --allow, direct -p, shell exit code, cp checksum, image from a non-default registry allowed by standalone.toml.
# usage: smoke-store.sh --bin <ctnode>
set -uo pipefail
HERE="$(dirname "$(readlink -f "$0")")/../bench/stability" # lib.sh finds rpc.py through HERE
[ "${1:-}" = --bin ] && [ -x "${2:-}" ] || { echo "usage: smoke-store.sh --bin <ctnode>" >&2; exit 2; }
CTNODE_BIN=$(readlink -f "$2")
# shellcheck source=../bench/stability/lib.sh
. "$HERE/lib.sh"

PORT=13528 PUB=14280
for p in $PORT $((PORT + 1)) $PUB; do
  listening "$p" && { echo "smoke: port $p already in use" >&2; exit 2; }
done
P="s$$" FAILS=0

cleanup() {
  trap - EXIT INT TERM
  if [ -n "${ROOT:-}" ]; then
    node_stop a kill
    kill_boxes "$P"
    sleep 1
    free_root
  fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

step() { # <name> <command...>
  local name=$1 out rc
  shift
  out=$("$@" </dev/null 2>&1)
  rc=$?
  if [ $rc = 0 ]; then echo "ok    $name"; else
    echo "FAIL  $name rc=$rc $(tail -c 300 <<<"$out")"
    FAILS=$((FAILS + 1))
  fi
}

rc_is() { local want=$1; shift; "$@"; [ $? = "$want" ]; }

cp_sha() {
  head -c 1048576 /dev/urandom >"$ROOT/cp.in"
  sb a cp "$ROOT/cp.in" "$1:/work/cp.bin" && sb a cp "$1:/work/cp.bin" "$ROOT/cp.out" &&
    cmp "$ROOT/cp.in" "$ROOT/cp.out"
}

published() {
  local i
  sb a exec "${P}d" -- sh -c "nohup setsid sh -c 'while true; do printf \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok\" | nc -l -p 8080 >/dev/null; done' >/dev/null 2>&1 </dev/null &" || return 1
  for i in 1 2 3 4 5 6 7 8; do
    [ "$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PUB/")" = 200 ] && return 0
    sleep 0.3
  done
  return 1
}

mktroot
node_init a $PORT $((PORT + 1))
# same alpine layers under a registry that only standalone.toml allows
KG=kg.invalid/smoke:1
refs="$ROOT/a/home/store/images/refs"
jq -c --arg i "$KG" '.image=$i' "$refs/$REF_KEY.json" >"$refs/$(printf %s "$KG" | sha256sum | cut -c1-64).json"
printf 'images = ["docker.io/library/*", "kg.invalid/*"]\n' >"$ROOT/a/state/standalone.toml"

step daemon_start node_start a
step create_allow sb a create "${P}a" --image "$IMG" --allow example.com
step create_direct sb a create "${P}d" --image "$IMG" --egress direct -p "$PUB:8080"
step create_kg_image sb a create "${P}k" --image "$KG"
step shell_rc rc_is 7 sb a shell "${P}a" -- sh -c 'exit 7'
step cp_sha cp_sha "${P}a"
step publish_200 published
step exec_kg sb a exec "${P}k" -- true
for s in a d k; do step "rm_$s" sb a rm "$P$s"; done

[ "$FAILS" = 0 ] && echo "smoke: PASS" || echo "smoke: FAIL ($FAILS)"
[ "$FAILS" = 0 ]
