#!/usr/bin/env bash
# Usage: run.sh --mode bare|podman --runs N --out file.json
# Wrap the whole call in the shared GPU lock yourself: flock <lockfile> bash run.sh ...
# Env: MULTI_RUNS (default min(N,3)) repetitions of the 1/2/4-process load test; LOAD_SEC (10); LOAD_MEM (900);
#      GPUBENCH_IMAGE (localhost/gpubench:1).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE=bare RUNS=10 OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2;;
    --runs) RUNS="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    *) echo "unknown arg $1" >&2; exit 64;;
  esac
done
[ -n "$OUT" ] || { echo "--out required" >&2; exit 64; }
IMAGE="${GPUBENCH_IMAGE:-localhost/gpubench:1}"
LOAD_SEC="${LOAD_SEC:-10}" LOAD_MEM="${LOAD_MEM:-900}"
MULTI_RUNS="${MULTI_RUNS:-$(( RUNS < 3 ? RUNS : 3 ))}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT

# bench <args...>: run the benchmark once in the selected environment.
bench() {
  case "$MODE" in
    bare)   "$HERE/bin/gpubench" "$@";;
    podman) timeout 120 podman run --rm --device nvidia.com/gpu=all --cpus 2 --memory 4g "$IMAGE" "$@";;
    # ctnode) hook for the ctnode sandbox path (added by a later task)
    *) echo "mode $MODE not implemented" >&2; exit 64;;
  esac
}
now_ms() { echo $(( $(date +%s%N) / 1000000 )); }

: > "$T/main"; : > "$T/wall"; : > "$T/relaunch"
for i in $(seq 1 "$RUNS"); do
  s=$(now_ms); bench --init-only > /dev/null; e=$(now_ms); echo $((e - s)) >> "$T/wall"
  bench >> "$T/main"
done
# jit_relaunch: two consecutive fresh processes/containers on the same fixed PTX; keep the 2nd.
for i in $(seq 1 "$RUNS"); do
  bench --jit-only > /dev/null
  bench --jit-only >> "$T/relaunch"
done
# multi-tenant: K concurrent processes/containers, each holds LOAD_MEM MB and loops SGEMM.
for r in $(seq 1 "$MULTI_RUNS"); do
  for k in 1 2 4; do
    pids=()
    for j in $(seq 1 "$k"); do
      bench --load "$LOAD_SEC" --mem "$LOAD_MEM" > "$T/multi_${k}_${r}_${j}" 2>/dev/null &
      pids+=($!)
    done
    for p in "${pids[@]}"; do wait "$p" || true; done
  done
done

GPU="$(nvidia-smi --query-gpu=name,driver_version,persistence_mode --format=csv,noheader || true)"
python3 -I "$HERE/agg.py" "$T" "$MODE" "$RUNS" "$GPU" > "$OUT"
echo "wrote $OUT"
