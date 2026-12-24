#!/usr/bin/env bash
# Build the stable channel, run every gate, then switch the user's daemon to it. See README.md.
# usage: promote.sh [--dry-run]     (--dry-run: build and gates only; daemon and links untouched)
# exit: 0 ok, 1 a gate or the switch failed (previous version restored), 2 usage, 3 deferred (sandboxes exist)
# env: CARGO_SLOT (default tc-p1-c)
set -uo pipefail
SELF="$(readlink -f "$0")"
HERE="$(dirname "$SELF")"
ROOT="$(cd "$HERE/../.." && pwd)"

DRY=0
case "${1:-}" in
  --dry-run) DRY=1 ;;
  "") ;;
  *) echo "usage: promote.sh [--dry-run]" >&2; exit 2 ;;
esac

# 45 min for the whole run; TERM reaches the EXIT trap, which restores the previous version
if [ -z "${PROMOTE_INNER:-}" ]; then
  PROMOTE_INNER=1 exec timeout -k 120 2700 nice -n 10 ionice -c2 -n7 bash "$SELF" "$@"
fi

OPT="$HOME/.local/opt/ctnode"
LINKS="$HOME/.local/bin"
LOGDIR="$HOME/.cache/ctnode-promote"
UNIT=ctnode-daemon
SLOT="${CARGO_SLOT:-tc-p1-c}"
TS=$(date +%Y%m%dT%H%M%S)
mkdir -p "$OPT" "$LOGDIR"
LOG="$LOGDIR/$TS.log"
exec 8>"$LOGDIR/lock"
flock -n 8 || { echo "promote: another run holds $LOGDIR/lock" >&2; exit 1; }
exec > >(tee -a "$LOG") 2>&1

cd "$ROOT" || exit 1
SHA=$(git -c safe.directory="$ROOT" -C "$ROOT" rev-parse --short HEAD) || exit 1
DIR="$OPT/$SHA-stable"
PREV=$(dirname "$(readlink -f "$LINKS/ctnode")")
STEPS='{}' RESULT=failed SWITCHED=0 BYTES=0

say() { echo "promote: $*"; }

link() { ln -sfn "$1" "$2.new" && mv -T "$2.new" "$2"; } # atomic replace

restart_daemon() {
  timeout 60 systemctl --user stop "$UNIT.service" 2>/dev/null || true
  systemctl --user reset-failed "$UNIT.service" 2>/dev/null || true
  timeout 30 systemd-run --user -q --unit "$UNIT" -p TasksMax=16384 "$OPT/stable/ctnode" serve --mode cli
}

finish() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "$SWITCHED" = 1 ]; then
    say "restoring $PREV"
    if link "$PREV" "$OPT/stable" && restart_daemon; then say "previous version running"; else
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
  box_cargo 900 build --release --offline -p ctnode --no-default-features --features channel-stable || return 1
  mkdir -p "$DIR"
  timeout 120 devbox cat "/cargo/target/$SLOT/release/ctnode" >"$DIR/ctnode.tmp" || return 1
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

if [ "$PREV" = "$DIR" ]; then RESULT=already-stable; exit 0; fi
if is_dirty; then
  [ "$DRY" = 1 ] || { say "uncommitted changes: commit first"; exit 1; }
  say "warning: uncommitted changes; the binary says $SHA"
fi

step build build
step test_default box_cargo 1200 test --offline -p ctnode -p ctcommon
step test_stable box_cargo 1200 test --offline -p ctnode -p ctcommon --no-default-features --features ctnode/channel-stable
step budget env CARGO_SLOT="$SLOT" BUDGET_SKIP_TESTS=1 timeout 900 bash scripts/bench/small-hw/check-budget.sh --static
step gate env GATE_TIMEOUT=900 bash scripts/bench/stability/gate.sh --quick --rounds 2 --bin "$DIR/ctnode"
step smoke timeout -k 60 300 bash "$HERE/smoke-store.sh" --bin "$DIR/ctnode"

if [ "$DRY" = 1 ]; then RESULT=dry-run-passed; say "candidate: $DIR"; exit 0; fi

# ---- switch ----
boxes=$(timeout 60 "$LINKS/ctnode" sb ls) || { say "sb ls failed: $boxes"; exit 1; }
if ! jq -e '.ok.items == []' >/dev/null <<<"$boxes"; then
  RESULT=deferred
  say "deferred: sandboxes exist, nothing changed: $(jq -r '[.ok.items[]? | "\(.key):\(.state)"] | join(" ")' <<<"$boxes")"
  exit 3
fi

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

switch() {
  SWITCHED=1
  timeout 60 systemctl --user stop "$UNIT.service" || true
  link "$DIR" "$OPT/stable" && link "$OPT/stable/ctnode" "$LINKS/ctnode" &&
    link "$OPT/stable/ctnode-app" "$LINKS/ctnode-app" && restart_daemon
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
