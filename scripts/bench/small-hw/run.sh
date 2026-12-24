#!/usr/bin/env bash
# usage: CTNODE_BIN=<ctnode> CTNODE_HOME=<template home> OUT=<new dir> run.sh [all|lat|ram|cpu]
set -euo pipefail
usage() {
  cat >&2 <<'EOF'
usage: CTNODE_BIN=<ctnode release binary> CTNODE_HOME=<template ctnode home> OUT=<new work dir> run.sh [all|lat|ram|cpu]
  CTNODE_HOME  read only, copied to $OUT/home; needs store/ with an alpine:3.22.8 image ref
  OUT          must not exist; use ext4 (not tmpfs, not NTFS); left in place afterwards
  optional     CPUS (latency only, >=1, default 1.0)  MODES ("direct proxy_allowlist none")  TRACE=1 (crun/pasta timings in $OUT/trace.log)
EOF
  exit 2
}
[ -n "${CTNODE_BIN:-}" ] && [ -n "${CTNODE_HOME:-}" ] && [ -n "${OUT:-}" ] || usage
[ -x "$CTNODE_BIN" ] && [ -d "$CTNODE_HOME/store" ] && [ ! -e "$OUT" ] || usage
exec timeout 1500 python3 -I "$(dirname "$(readlink -f "$0")")/bench.py" "${1:-all}"
