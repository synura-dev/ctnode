#!/usr/bin/env bash
# Test: cargo.sh seed prune removes only stale dirs marked .ctnode-target, never foreign dirs under CTNODE_TARGET_ROOT.
# Run from a git worktree (not the primary checkout) so a seed happens: bash scripts/test-cargo-prune.sh
set -euo pipefail
here="$(dirname "$(readlink -f "$0")")"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/main" "$T/foreign" "$T/stale"
: > "$T/stale/.ctnode-target"
touch -d '10 days ago' "$T/foreign" "$T/stale"
CT_SEED_ONLY=1 CTNODE_TARGET_ROOT="$T" CTNODE_CARGO_CACHE="$T/cache" bash "$here/cargo.sh"
[ -d "$T/foreign" ] || { echo "FAIL: foreign dir was removed"; exit 1; }
[ ! -e "$T/stale" ] || { echo "FAIL: marked stale dir not pruned"; exit 1; }
echo "PASS: foreign kept, marked stale pruned"
