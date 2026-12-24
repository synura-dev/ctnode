#!/usr/bin/env bash
# Build the stable channel, run every gate, then switch the user's daemon to it. See README.md.
# usage: promote.sh                              build, gates, switch
#        promote.sh --build-only | --dry-run     build and gates, write <candidate>/.verified; daemon and links untouched
#        promote.sh --switch-only [<candidate>]  switch to a verified build (default ~/.local/opt/ctnode/<HEAD>-stable)
# exit: 0 ok, 1 a gate or the switch failed (previous version restored) or the candidate is refused, 2 usage,
#       3 deferred (sandboxes exist)
# env: CARGO_SLOT (default tc-p1-c), PROMOTE_MAX_AGE (seconds a .verified stays valid, default 86400)
set -uo pipefail
SELF="$(readlink -f "$0")"
HERE="$(dirname "$SELF")"
ROOT="$(cd "$HERE/../.." && pwd)"

usage() { echo "usage: promote.sh [--build-only | --dry-run | --switch-only [<candidate dir>]]" >&2; exit 2; }
DRY=0 SWITCH_ONLY=0 CANDIDATE=''
case "${1:-}" in
  --dry-run | --build-only) DRY=1; [ $# = 1 ] || usage ;;
  --switch-only)
    SWITCH_ONLY=1
    [ $# -le 2 ] || usage
    if [ $# = 2 ]; then CANDIDATE=$(readlink -f -- "$2") && [ -n "$CANDIDATE" ] || usage; fi
    ;;
  "") [ $# = 0 ] || usage ;;
  *) usage ;;
esac
MAX_AGE="${PROMOTE_MAX_AGE:-86400}"
[[ $MAX_AGE =~ ^[0-9]+$ ]] || usage

# per-step ceilings; the whole run gets their sum. TERM reaches the EXIT trap, which restores the previous version
T_BUILD=900 T_COPY=120 T_TEST=1200 T_BUDGET=900 T_GATE=900 T_SMOKE=360 T_SWITCH=1500
if [ -z "${PROMOTE_INNER:-}" ]; then
  total=$((T_BUILD + T_COPY + 2 * T_TEST + T_BUDGET + T_GATE + T_SMOKE + T_SWITCH))
  PROMOTE_INNER=1 exec timeout -k 300 "$total" nice -n 10 ionice -c2 -n7 bash "$SELF" "$@"
fi

OPT="$HOME/.local/opt/ctnode"
LINKS="$HOME/.local/bin"
LOGDIR="$HOME/.cache/ctnode-promote"
UNIT=ctnode-daemon
SLOT="${CARGO_SLOT:-tc-p1-c}"
TS=$(date +%Y%m%dT%H%M%S)

# only symlinks are ever replaced; a real file in the way means this is not our layout: touch nothing
for l in "$LINKS/ctnode" "$LINKS/ctnode-app"; do
  [ -L "$l" ] || { echo "promote: $l is not a symlink: refusing" >&2; exit 1; }
done
if [ -e "$OPT/stable" ] && [ ! -L "$OPT/stable" ]; then
  echo "promote: $OPT/stable is not a symlink: refusing" >&2
  exit 1
fi
# raw link targets, restored verbatim on failure (empty RAW_STABLE = there was no stable link)
RAW_CTNODE=$(readlink "$LINKS/ctnode")
RAW_APP=$(readlink "$LINKS/ctnode-app")
RAW_STABLE=$(readlink "$OPT/stable")
mkdir -p "$OPT" "$LOGDIR"
LOG="$LOGDIR/$TS.log"
exec 8>"$LOGDIR/lock"
flock -n 8 || { echo "promote: another run holds $LOGDIR/lock" >&2; exit 1; }
# tee must outlive a group TERM, or the rollback dies of SIGPIPE on its first message
exec > >(trap '' INT TERM; exec tee -a "$LOG") 2>&1

cd "$ROOT" || exit 1
SHA=$(git -c safe.directory="$ROOT" -C "$ROOT" rev-parse --short HEAD) || exit 1
HEAD_FULL=$(git -c safe.directory="$ROOT" -C "$ROOT" rev-parse HEAD) || exit 1
DIR="$OPT/$SHA-stable"
PREV=$(dirname "$(readlink -f "$LINKS/ctnode")")
STEPS='{}' RESULT=failed SWITCHED=0 BYTES=0

say() { echo "promote: $*"; }

link() { # <target> <link>: atomic replace, symlinks only
  local p
  for p in "$2" "$2.new"; do
    [ -L "$p" ] || [ ! -e "$p" ] || { say "$p is not a symlink: refusing"; return 1; }
  done
  ln -sfn "$1" "$2.new" && mv -T "$2.new" "$2"
}

# what runs now: a unit file is restarted as is; a transient unit is rebuilt from what systemd reports
UNIT_FILE=0 UNIT_BIN='' UNIT_ARGS=() UNIT_PROPS=()
read_unit() {
  local show frag='' exec_line='' env='' k v argv
  show=$(timeout 30 systemctl --user show "$UNIT.service" -p FragmentPath,ExecStart,Environment,TasksMax,MemoryMax) || return 1
  while IFS='=' read -r k v; do
    case $k in
      FragmentPath) frag=$v ;;
      ExecStart) [ -z "$exec_line" ] || { say "$UNIT has several ExecStart"; return 1; }; exec_line=$v ;;
      Environment) env=$v ;;
      TasksMax | MemoryMax) [ -z "$v" ] || UNIT_PROPS+=(-p "$k=$v") ;;
    esac
  done <<<"$show"
  UNIT_BIN=$(sed -n 's/^{ path=\(.*\) ; argv\[\]=.*/\1/p' <<<"$exec_line")
  argv=$(sed -n 's/.* ; argv\[\]=\(.*\) ; ignore_errors=.*/\1/p' <<<"$exec_line")
  [ -n "$UNIT_BIN" ] && [ -n "$argv" ] || { say "cannot read ExecStart of $UNIT (is it running?)"; return 1; }
  if [ -n "$frag" ] && [[ $frag != */systemd/transient/* ]]; then
    UNIT_FILE=1
    [ "$UNIT_BIN" = "$OPT/stable/ctnode" ] || [ "$UNIT_BIN" = "$LINKS/ctnode" ] ||
      { say "$frag starts $UNIT_BIN, not $OPT/stable/ctnode or $LINKS/ctnode: fix the unit first"; return 1; }
    return 0
  fi
  read -ra UNIT_ARGS <<<"${argv#"$UNIT_BIN"}"
  # shortcut: quoted or escaped Environment values are refused, not parsed
  [[ $env != *[\"\'\\]* ]] || { say "$UNIT has a quoted Environment value: rebuild it by hand"; return 1; }
  for v in $env; do UNIT_PROPS+=("--setenv=$v"); done
}

restart_daemon() { # <binary> (ignored for a unit file, whose ExecStart goes through the links)
  if [ "$UNIT_FILE" = 1 ]; then
    timeout 90 systemctl --user restart "$UNIT.service"
    return
  fi
  timeout 60 systemctl --user stop "$UNIT.service" 2>/dev/null || true
  systemctl --user reset-failed "$UNIT.service" 2>/dev/null || true
  timeout 30 systemd-run --user -q --unit "$UNIT" "${UNIT_PROPS[@]}" "$1" "${UNIT_ARGS[@]}"
}

restore_links() {
  local rc=0
  link "$RAW_CTNODE" "$LINKS/ctnode" || rc=1
  link "$RAW_APP" "$LINKS/ctnode-app" || rc=1
  if [ -n "$RAW_STABLE" ]; then
    link "$RAW_STABLE" "$OPT/stable" || rc=1
  elif [ -L "$OPT/stable" ]; then
    rm -- "$OPT/stable" || rc=1
  fi
  return "$rc"
}

finish() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM PIPE # nothing may cut the rollback short
  if [ "$SWITCHED" = 1 ]; then
    say "restoring $PREV"
    if restore_links && restart_daemon "$UNIT_BIN"; then say "previous version running"; else
      say "ROLLBACK FAILED: check $OPT/stable and $UNIT"
    fi
    [ "$rc" != 0 ] || rc=1
  fi
  jq -nc --arg ts "$TS" --arg sha "$SHA" --argjson dry "$DRY" --arg result "$RESULT" --argjson rc "$rc" \
    --argjson bytes "$BYTES" --argjson steps "$STEPS" \
    '{ts:$ts,sha:$sha,dry_run:($dry==1),result:$result,rc:$rc,bytes:$bytes,steps:$steps}' >>"$LOGDIR/history.jsonl"
  say "$RESULT rc=$rc (log $LOG)"
  exit "$rc"
}
trap finish EXIT
trap 'exit 1' INT TERM

step() { # <name> <command...>
  local name=$1 t=$SECONDS rc
  shift
  say "== $name"
  "$@" </dev/null
  rc=$?
  STEPS=$(jq -c --arg n "$name" --argjson rc "$rc" --argjson s $((SECONDS - t)) '.[$n]={rc:$rc,secs:$s}' <<<"$STEPS")
  say "== $name rc=$rc ($((SECONDS - t))s)"
  [ "$rc" = 0 ] || exit 1
}

box_cargo() { # <timeout> <cargo args...>
  local t=$1
  shift
  timeout "$t" devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="/cargo/target/$SLOT" CTNODE_BUILD_SHA="$SHA" cargo "$@"
}

build() {
  local app max
  touch crates/*/src/lib.rs
  box_cargo "$T_BUILD" build --release --offline -p ctnode --no-default-features --features channel-stable || return 1
  mkdir -p "$DIR"
  timeout "$T_COPY" devbox cat "/cargo/target/$SLOT/release/ctnode" >"$DIR/ctnode.tmp" || return 1
  chmod 755 "$DIR/ctnode.tmp" && mv "$DIR/ctnode.tmp" "$DIR/ctnode" || return 1
  "$DIR/ctnode" --version | grep -F "(stable $SHA)" || return 1
  app="$(dirname "$(readlink -f "$LINKS/ctnode-app")")/ctnode-app"
  cp "$app" "$DIR/ctnode-app.tmp" && mv "$DIR/ctnode-app.tmp" "$DIR/ctnode-app" || return 1
  BYTES=$(stat -c %s "$DIR/ctnode")
  max=$(awk '$1=="bin_front_mcp_bytes" {print $3}' scripts/bench/small-hw/budget.toml)
  say "stable binary $BYTES bytes (ceiling $max)"
  [ "$BYTES" -le "$max" ]
}

is_dirty() { [ -n "$(git -c safe.directory="$ROOT" -C "$ROOT" status --porcelain --untracked-files=no)" ]; }

require_no_sandboxes() {
  local boxes
  boxes=$(timeout 60 "$LINKS/ctnode" sb ls) || { say "sb ls failed"; exit 1; }
  if ! jq -e '.ok.items == []' >/dev/null <<<"$boxes"; then
    RESULT=deferred
    say "deferred: sandboxes exist, nothing changed: $(jq -r '[.ok.items[]?.key] | join(" ")' <<<"$boxes")"
    exit 3
  fi
}

write_verified() { # only for a build of exactly the commit that is checked out
  local sum
  if is_dirty || [ "$(git -c safe.directory="$ROOT" -C "$ROOT" rev-parse HEAD)" != "$HEAD_FULL" ]; then
    say "tree is dirty or HEAD moved: no .verified, --switch-only will refuse this build"
    return 0
  fi
  sum=$(sha256sum <"$DIR/ctnode") || return 1
  jq -nc --arg sha "$HEAD_FULL" --arg sum "${sum%% *}" --argjson ts "$(date +%s)" --arg time "$(date -Is)" \
    --argjson steps "$STEPS" '{sha:$sha,ts:$ts,time:$time,sha256:$sum,steps:$steps}' >"$DIR/.verified.tmp" &&
    mv "$DIR/.verified.tmp" "$DIR/.verified"
}

refuse() { RESULT=refused; say "refusing $DIR: $*"; exit 1; }

check_verified() {
  local m="$DIR/.verified" sum
  [ -d "$DIR" ] && [ ! -L "$DIR" ] && [ "$(readlink -f "$DIR/..")" = "$(readlink -f "$OPT")" ] &&
    [[ ${DIR##*/} =~ ^[0-9a-f]{7,40}-stable$ ]] || refuse "not a <sha>-stable directory of $OPT"
  [ -f "$m" ] || refuse "no .verified (run --build-only)"
  [ -x "$DIR/ctnode" ] && [ -x "$DIR/ctnode-app" ] || refuse "binaries missing"
  jq -e --arg sha "$HEAD_FULL" '.sha == $sha' "$m" >/dev/null || refuse "verified for another commit than HEAD"
  sum=$(sha256sum <"$DIR/ctnode") || refuse "cannot hash the binary"
  jq -e --arg sum "${sum%% *}" '.sha256 == $sum' "$m" >/dev/null || refuse "sha256 of the binary differs"
  jq -e --argjson now "$(date +%s)" --argjson max "$MAX_AGE" '($now - .ts) as $age | $age >= -60 and $age < $max' \
    "$m" >/dev/null || refuse ".verified is older than ${MAX_AGE}s"
  jq -e '. as $m | all(("build","test_default","test_stable","budget","gate","smoke"); $m.steps[.].rc == 0)' \
    "$m" >/dev/null || refuse "a gate is missing from .verified"
}

if [ -n "$CANDIDATE" ]; then
  # the same directory spelled through $OPT, which the links and pruning use
  if [ "$(dirname "$CANDIDATE")" = "$(readlink -f "$OPT")" ]; then DIR="$OPT/${CANDIDATE##*/}"; else DIR=$CANDIDATE; fi
fi
if [ "$PREV" = "$(readlink -f "$DIR")" ]; then RESULT=already-stable; exit 0; fi

if [ "$SWITCH_ONLY" = 1 ]; then
  check_verified
  require_no_sandboxes
else
  # before the long build: a switch that would be deferred is not worth building for
  [ "$DRY" = 1 ] || require_no_sandboxes
  if is_dirty; then
    [ "$DRY" = 1 ] || { say "uncommitted changes: commit first"; exit 1; }
    say "warning: uncommitted changes; the binary says $SHA"
  fi
  rm -f -- "$DIR/.verified" # the build it vouched for is about to be overwritten

step build build
step test_default box_cargo "$T_TEST" test --offline -p ctnode -p ctcommon
step test_stable box_cargo "$T_TEST" test --offline -p ctnode -p ctcommon --no-default-features --features ctnode/channel-stable
step budget env CARGO_SLOT="$SLOT" BUDGET_SKIP_TESTS=1 timeout "$T_BUDGET" bash scripts/bench/small-hw/check-budget.sh --static
step gate env GATE_TIMEOUT="$T_GATE" bash scripts/bench/stability/gate.sh --quick --rounds 2 --bin "$DIR/ctnode"
step smoke timeout -k 60 "$((T_SMOKE - 60))" bash "$HERE/smoke-store.sh" --bin "$DIR/ctnode"

  write_verified || { say "cannot write .verified"; exit 1; }
  if [ "$DRY" = 1 ]; then RESULT=dry-run-passed; say "candidate: $DIR"; exit 0; fi
  require_no_sandboxes # one may have appeared during the build; --switch-only reuses this build
fi

# ---- switch ----

apps() { timeout 60 "$LINKS/ctnode-app" ls | awk 'NR>1 {print $1}' | sort; }
APPS_BEFORE=$(apps) || { say "app ls failed"; exit 1; }

SB="promote-$$"
sbx() { timeout 90 "$LINKS/ctnode" sb "$@"; }

live_smoke() {
  local i kg=kg.invalid/kg-builder:1 img
  img=$(jq -r '.image | select(test("/alpine:"))' "$HOME"/.local/share/ctnode/store/images/refs/*.json | head -1)
  [ -n "$img" ] || { echo "no alpine image in the store"; return 1; }
  for i in 1 2 3 4 5; do
    sbx create "$SB" --image "$img" && break
    [ "$i" = 5 ] && return 1
    sleep 2
  done
  sbx exec "$SB" -- true || return 1
  if jq -e --arg i "$kg" 'select(.image == $i)' "$HOME"/.local/share/ctnode/store/images/refs/*.json >/dev/null; then
    sbx create "$SB-kg" --image "$kg" && sbx rm "$SB-kg" || return 1
  fi
  sbx rm "$SB" || return 1
  [ "$(apps)" = "$APPS_BEFORE" ] || { echo "app list changed"; return 1; }
}

step unit read_unit

switch() {
  SWITCHED=1
  timeout 60 systemctl --user stop "$UNIT.service" || true
  link "$DIR" "$OPT/stable" && link "$OPT/stable/ctnode" "$LINKS/ctnode" &&
    link "$OPT/stable/ctnode-app" "$LINKS/ctnode-app" && restart_daemon "$OPT/stable/ctnode"
}

smoke_live() {
  live_smoke && return 0
  sbx rm "$SB" >/dev/null 2>&1
  sbx rm "$SB-kg" >/dev/null 2>&1
  return 1
}

# step runs in this shell, so SWITCHED survives and a failure rolls back through the EXIT trap
step switch switch
step live_smoke smoke_live
SWITCHED=0
RESULT=promoted
touch "$DIR/.promoted"

# keep the new version and the 2 promoted before it; only <sha>-stable directories are ever removed
keep=$(ls -1t "$OPT"/*-stable/.promoted 2>/dev/null | xargs -r -d '\n' -n1 dirname | grep -vxF "$DIR" | head -2)
for d in "$OPT"/*-stable; do
  [[ ${d##*/} =~ ^[0-9a-f]{7,40}-stable$ ]] && [ -d "$d" ] && [ ! -L "$d" ] || continue
  [ "$d" != "$DIR" ] && ! grep -qxF "$d" <<<"$keep" || continue
  say "removing old $d"
  rm -r -- "$d"
done
exit 0
