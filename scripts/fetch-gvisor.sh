#!/usr/bin/env bash
# Fetch the gVisor tarball pinned in crates/node/gvisor.lock into a cache OUTSIDE the repo
# (default ${XDG_CACHE_HOME:-~/.cache}/ctnode/gvisor/<ver>/), verify sha512 against the upstream .sha512
# AND the pin, then print the path. Override cache with CT_GVISOR_CACHE. Never commit the tarball.
# Use it: CT_GVISOR_TARBALL=$(scripts/fetch-gvisor.sh) cargo build -p ctnode --features embed-gvisor
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="$ROOT/crates/node/gvisor.lock"
val() { sed -n "s/^$1 *= *\"\(.*\)\"/\1/p" "$LOCK" | head -1; }
VER="$(val version)"; PIN="$(val sha512 | tr A-F a-f)"
[ -n "$VER" ] && [ "${#PIN}" = 128 ] || { echo "bad gvisor.lock" >&2; exit 1; }
DIR="${CT_GVISOR_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/ctnode/gvisor}/$VER"
OUT="$DIR/gvisor.tar.zstd"
ok() { [ -f "$1" ] && [ "$(sha512sum "$1" | cut -d' ' -f1)" = "$PIN" ]; }
mkdir -p "$DIR"
if ok "$OUT"; then echo "$OUT"; exit 0; fi
BASE="https://storage.googleapis.com/gvisor/releases/release/$VER/x86_64"
TMP="$(mktemp -d "$DIR/.tmp.XXXXXX")"; trap 'rm -rf "$TMP"' EXIT
curl --proto "=https" --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 600 -fsSL -o "$TMP/gvisor.tar.zstd" "$BASE/gvisor.tar.zstd"
curl --proto "=https" --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 600 -fsSL -o "$TMP/gvisor.tar.zstd.sha512" "$BASE/gvisor.tar.zstd.sha512"
UP="$(cut -d' ' -f1 "$TMP/gvisor.tar.zstd.sha512")"
GOT="$(sha512sum "$TMP/gvisor.tar.zstd" | cut -d' ' -f1)"
[ "$GOT" = "$UP" ] || { echo "upstream sha512 mismatch" >&2; exit 1; }
[ "$GOT" = "$PIN" ] || { echo "download does not match pin in gvisor.lock (got $GOT)" >&2; exit 1; }
mv "$TMP/gvisor.tar.zstd" "$OUT"
echo "$OUT"
