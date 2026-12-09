#!/usr/bin/env bash
# Run cargo in the podman image CTNODE_CARGO_IMG (required for container mode); unset: run host cargo with the same env + limits.
# Why: the host ~/.local/bin/cargo is a wrapper that drops env vars (CARGO_TARGET_DIR,
# CTNODE_IT_SOCKET) and does not mount the podman socket, so integration tests silently skip
# (and report "ok" in 0.00s). Use this script instead: `bash scripts/cargo.sh test ...`.
# Env: CARGO_TARGET_DIR (default ${CTNODE_TARGET_ROOT:-~/.cache/ctnode-target}/<key>: key = worktree dir name, `main` for the primary
# checkout; a new key is seeded from `main` minus incremental, then workspace crates are cleaned),
# CTNODE_IT_SOCKET (mounted if set), CT_SEED_ONLY=1 (exit after seeding, no podman run; for tests).
# Why per-worktree: cargo keys path packages by path relative to the workspace root, so worktrees sharing one
# target dir reuse each other's artifacts (mtime freshness) and give bogus errors/test results.
set -euo pipefail
. "$(dirname "$(readlink -f "$0")")/legacy-env.sh"
# shellcheck source=limits.sh
. "$(dirname "$(readlink -f "$0")")/limits.sh"
WT="$(git rev-parse --show-toplevel)"
COMMON="$(git rev-parse --path-format=absolute --git-common-dir)"
ROOT="$WT"
[ "${COMMON##*/}" = ".git" ] && ROOT="${COMMON%/.git}"
BASE="${CTNODE_TARGET_ROOT:-${CTNODE_IT_TARGET_ROOT:-$HOME/.cache/ctnode-target}}"
if [ "$WT" = "$ROOT" ]; then KEY=main; else KEY="$(basename "$WT")"; fi
KEY="$(printf '%s' "$KEY" | tr -c 'A-Za-z0-9._-' '_')"
SEED=0
if [ -z "${CARGO_TARGET_DIR:-}" ]; then TD="$BASE/$KEY"; SEED=1; else TD="$CARGO_TARGET_DIR"; fi
CACHE="${CTNODE_CARGO_CACHE:-$HOME/.cache/ctnode/cargo}"
mkdir -p "$CACHE"
EXTRA=()
# CTNODE_IT_NODE=1: run integration tests against the dedicated nested podman node (scripts/it-node.sh)
if [ -z "${CTNODE_IT_SOCKET:-}" ] && [ "${CTNODE_IT_NODE:-}" = 1 ]; then
  CTNODE_IT_SOCKET="$("$WT/scripts/it-node.sh" up)"
  export CTNODE_IT_SOCKET
fi
if [ -n "${CTNODE_IT_SOCKET:-}" ]; then
  EXTRA+=(-v "$CTNODE_IT_SOCKET:$CTNODE_IT_SOCKET")
fi
# pass through every CTNODE_IT_* env var
while IFS= read -r name; do
  EXTRA+=(-e "$name=${!name}")
done < <(compgen -e | grep '^CTNODE_IT_' || true)
run_cargo() {
  if [ -z "${CTNODE_CARGO_IMG:-}" ]; then
    # host mode (no image set): same env and limits, no podman socket mount
    # PATH cargo may be an env-dropping wrapper; when CTNODE_IT_* is set that would skip it_* tests yet report ok,
    # so use the real toolchain cargo (rustup which) or fail loudly.
    local cargo=cargo
    if [ -n "$(compgen -e | grep '^CTNODE_IT_' || true)" ]; then
      cargo="$(rustup which cargo 2>/dev/null || true)"
      if [ -z "$cargo" ] || [ ! -x "$cargo" ]; then
        echo "cargo.sh: CTNODE_IT_* is set but no real cargo found (rustup which cargo failed); install rustup or set CTNODE_CARGO_IMG=<image>" >&2
        return 1
      fi
    fi
    CARGO_HOME="$CACHE" CARGO_TARGET_DIR="$TD" CARGO_BUILD_JOBS="$CT_JOBS" RUST_TEST_THREADS="$CT_TEST_THREADS" ct_capped "$cargo" "$@"
    return
  fi
  ct_capped podman run --rm --userns=keep-id -i </dev/null "${CT_PODMAN_LIMITS[@]}" \
    -e "CARGO_BUILD_JOBS=$CT_JOBS" -e "RUST_TEST_THREADS=$CT_TEST_THREADS" \
    -v "$ROOT:$ROOT" -w "$WT" -v "$CACHE:/cargo" -v "$TD:$TD" "${EXTRA[@]}" \
    -e HOME=/tmp/home -e CARGO_HOME=/cargo -e "CARGO_TARGET_DIR=$TD" \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    --tmpfs /tmp/home:mode=1777 \
    --entrypoint cargo "$CTNODE_CARGO_IMG" "$@"
}
# Seed a new per-worktree target dir from main's (deps warm, incremental skipped), then clean workspace crates.
seed_target() {
  mkdir -p "$BASE"
  exec 9>"$TD.lock"
  flock 9
  if [ "$KEY" = main ] && [ -d "$BASE/shared" ] && [ ! -e "$BASE/main" ]; then
    mv "$BASE/shared" "$BASE/main"
    : > "$BASE/main/.ctnode-target"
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
      : > "$TD/.ctnode-target"
      if [ "${CT_SEED_ONLY:-}" != 1 ]; then run_cargo clean -p ctcommon -p ctnode; fi
      echo "cargo.sh: seeded $TD from main ($((SECONDS - t0))s)"
      # prune stale orphans: no matching <repo>/.worktrees/<key>, untouched 2+ days, never main
      while IFS= read -r d; do
        k="$(basename "$d")"
        # only dirs marked by cargo.sh (BASE is configurable: never rm -rf foreign dirs)
        if [ ! -e "$d/.ctnode-target" ] || [ "$k" = main ] || [ "$k" = "$KEY" ] || [ -d "$ROOT/.worktrees/$k" ]; then continue; fi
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
[ "$SEED" != 1 ] || : > "$TD/.ctnode-target"
if [ "${CT_SEED_ONLY:-}" = 1 ]; then exit 0; fi
run_cargo "$@"
