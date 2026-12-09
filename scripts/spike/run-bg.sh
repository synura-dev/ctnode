#!/bin/bash
# Wrapper: capped run of daemon.sh; output to $OUT, marker $OUT.done when finished.
OUT=${OUT:-/tmp/s1-daemon.out}
BIN=${1:?path to ctnode binary}
systemd-run --user --scope -q -p CPUQuota=200% -p MemoryMax=4G timeout 400 bash "$(dirname "$0")/daemon.sh" "$BIN" > "$OUT" 2>&1
touch "$OUT.done"
