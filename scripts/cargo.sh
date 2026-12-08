#!/usr/bin/env bash
# Run cargo inside the devbox podman image (override: CTMGR_CARGO_IMG), passing through what integration tests need.
# Why: the host ~/.local/bin/cargo is a wrapper that drops env vars (CARGO_TARGET_DIR,
# CTMGR_IT_SOCKET) and does not mount the podman socket, so integration tests silently skip
# (and report "ok" in 0.00s). Use this script instead: `bash scripts/cargo.sh test ...`.
# Env: CARGO_TARGET_DIR (default ~/.cache/ctmgr-target/<key>: key = worktree dir name, `main` for the primary
# checkout; a new key is seeded from `main` minus incremental, then workspace crates are cleaned),
# CTMGR_IT_SOCKET (mounted if set), CT_SEED_ONLY=1 (exit after seeding, no podman run; for tests).
# Why per-worktree: cargo keys path packages by path relative to the workspace root, so worktrees sharing one
# target dir reuse each other's artifacts (mtime freshness) and give bogus errors/test results.
set -euo pipefail
# shellcheck source=limits.sh
. "$(dirname "$(readlink -f "$0")")/limits.sh"
WT="$(git rev-parse --show-toplevel)"
COMMON="$(git rev-parse --path-format=absolute --git-common-dir)"
ROOT="$WT"
[ "${COMMON##*/}" = ".git" ] && ROOT="${COMMON%/.git}"
BASE="$HOME/.cache/ctmgr-target"
if [ "$WT" = "$ROOT" ]; then KEY=main; else KEY="$(basename "$WT")"; fi
KEY="$(printf '%s' "$KEY" | tr -c 'A-Za-z0-9._-' '_')"
SEED=0
if [ -z "${CARGO_TARGET_DIR:-}" ]; then TD="$BASE/$KEY"; SEED=1; else TD="$CARGO_TARGET_DIR"; fi
CACHE="$HOME/docker-data/rust-anything/cargo"
mkdir -p "$CACHE"
EXTRA=()
# CTMGR_IT_NODE=1: run integration tests against the dedicated nested podman node (scripts/it-node.sh)
if [ -z "${CTMGR_IT_SOCKET:-}" ] && [ "${CTMGR_IT_NODE:-}" = 1 ]; then
  CTMGR_IT_SOCKET="$("$WT/scripts/it-node.sh" up)"
  export CTMGR_IT_SOCKET
fi
if [ -n "${CTMGR_IT_SOCKET:-}" ]; then
  EXTRA+=(-v "$CTMGR_IT_SOCKET:$CTMGR_IT_SOCKET")
fi
# pass through every CTMGR_IT_* env var
while IFS= read -r name; do
  EXTRA+=(-e "$name=${!name}")
done < <(compgen -e | grep '^CTMGR_IT_' || true)
run_cargo() {
  ct_capped podman run --rm --label project=hub --userns=keep-id -i </dev/null "${CT_PODMAN_LIMITS[@]}" \
    -e "CARGO_BUILD_JOBS=$CT_JOBS" -e "RUST_TEST_THREADS=$CT_TEST_THREADS" \
    -v "$ROOT:$ROOT" -w "$WT" -v "$CACHE:/cargo" -v "$TD:$TD" "${EXTRA[@]}" \
    -e HOME=/tmp/home -e CARGO_HOME=/cargo -e "CARGO_TARGET_DIR=$TD" \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    --tmpfs /tmp/home:mode=1777 \
    --entrypoint cargo "${CTMGR_CARGO_IMG:-localhost/devbox:1}" "$@"
}
# Seed a new per-worktree target dir from main's (deps warm, incremental skipped), then clean workspace crates.
seed_target() {
  mkdir -p "$BASE"
  exec 9>"$TD.lock"
  flock 9
  if [ "$KEY" = main ] && [ -d "$BASE/shared" ] && [ ! -e "$BASE/main" ]; then
    mv "$BASE/shared" "$BASE/main"
    echo "cargo.sh: migrated shared -> main"
  fi
  if [ ! -e "$TD" ]; then
    if [ "$KEY" != main ] && [ -d "$BASE/main" ]; then
      local t0=$SECONDS tmp="$TD.seed.$$" d k
      rm -rf "$tmp"
      if command -v rsync >/dev/null; then
        nice -n 10 ionice -c3 rsync -a --exclude debug/incremental --exclude release/incremental "$BASE/main/" "$tmp/"
      else
        nice -n 10 ionice -c3 cp -a "$BASE/main" "$tmp"
        rm -rf "$tmp/debug/incremental" "$tmp/release/incremental"
      fi
      mv "$tmp" "$TD"
      if [ "${CT_SEED_ONLY:-}" != 1 ]; then run_cargo clean -p ctcommon -p ctnode -p ctmgr; fi
      echo "cargo.sh: seeded $TD from main ($((SECONDS - t0))s)"
      # prune stale orphans: no matching <repo>/.worktrees/<key>, untouched 2+ days, never main
      while IFS= read -r d; do
        k="$(basename "$d")"
        if [ "$k" = main ] || [ "$k" = "$KEY" ] || [ -d "$ROOT/.worktrees/$k" ]; then continue; fi
        rm -rf "$d"
        echo "cargo.sh: pruned stale $d"
      done < <(find "$BASE" -mindepth 1 -maxdepth 1 -type d -mtime +2 2>/dev/null)
    else
      echo "cargo.sh: no $BASE/main to seed from; cold build (run once in the primary checkout to create it)"
    fi
  fi
  flock -u 9
  exec 9>&-
}
if [ "$SEED" = 1 ]; then seed_target; fi
mkdir -p "$TD"
if [ "${CT_SEED_ONLY:-}" = 1 ]; then exit 0; fi
run_cargo "$@"
