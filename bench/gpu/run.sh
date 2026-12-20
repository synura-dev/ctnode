#!/usr/bin/env bash
# Usage: run.sh --mode bare|podman --runs N --out file.json [--only multi]  (--only multi: skip all but the multi-tenant phase)
# Wrap the whole call in the shared GPU lock yourself: flock <lockfile> bash run.sh ...
# Env: MULTI_RUNS (default min(N,3)) repetitions of the 1/2/4-process load test; LOAD_SEC (10); LOAD_MEM (900);
#      GPUBENCH_IMAGE (localhost/gpubench:1).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE=bare RUNS=10 OUT="" ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2;;
    --runs) RUNS="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --only) ONLY="$2"; shift 2;;
    *) echo "unknown arg $1" >&2; exit 64;;
  esac
done
[ -n "$OUT" ] || { echo "--out required" >&2; exit 64; }
IMAGE="${GPUBENCH_IMAGE:-localhost/comfyui:latest}"
LOAD_SEC="${LOAD_SEC:-10}" LOAD_MEM="${LOAD_MEM:-900}"
MULTI_RUNS="${MULTI_RUNS:-$(( RUNS < 3 ? RUNS : 3 ))}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT

# podman-opt / podman-opt-no-<jit_cache|lazy|admission>: podman flags equivalent to what the ctnode ext gpu
# generates (crates/node/src/gpu/spec.rs apply_gpu). JSON mode becomes ctnode / ctnode-no-<opt>.
# shortcut: keeper opt skipped, gnome-shell holds the GPU on this host.
OPT_JIT=0 OPT_LAZY=0 OPT_ADM=0 JSON_MODE="$MODE" NOTE=""
JIT_DEST=/var/cache/ctgpu-jit
case "$MODE" in
  podman-opt|podman-opt-no-*)
    OPT_JIT=1 OPT_LAZY=1 OPT_ADM=1; JSON_MODE=ctnode
    NOTE="podman flags equivalent to the ctnode ext gpu config"
    if [ "$MODE" != podman-opt ]; then
      off="${MODE#podman-opt-no-}"; off="${off//-/_}"
      case "$off" in
        jit_cache) OPT_JIT=0;; lazy) OPT_LAZY=0;; admission) OPT_ADM=0;;
        *) echo "unknown opt $off" >&2; exit 64;;
      esac
      JSON_MODE="ctnode-no-${off//_/-}"
    fi
    MODE_BASE=podman;;
  *) MODE_BASE="$MODE";;
esac
JIT_VOL="ctgpu-bench-jit-$JSON_MODE"
# opt_flags <mem_mb>: extra podman flags for the ctnode-equivalent modes
opt_flags() {
  [ "$JSON_MODE" = podman ] && return 0
  [ -n "$NOTE" ] || return 0
  printf '%s\n' --runtime crun --label ct.gpu=nvidia.com/gpu=0 --label "ct.gpu.mem=$1" --label ct.isolation.reduced=gpu
  [ "$OPT_LAZY" = 1 ] && printf '%s\n' -e CUDA_MODULE_LOADING=LAZY
  if [ "$OPT_JIT" = 1 ]; then
    printf '%s\n' -e "CUDA_CACHE_PATH=$JIT_DEST" -e CUDA_CACHE_MAXSIZE=1073741824 -v "$JIT_VOL:$JIT_DEST:rw"
  fi
  return 0
}
# admit <mem_mb> <reserved_mb>: ctnode rule, refuse when min(free-256, total-256-reserved) < mem + CTX_OVERHEAD.
# <reserved_mb> already includes CTX_OVERHEAD per running sandbox (caller adds mem + overhead). CTX_OVERHEAD = policy
# ctx_overhead_mb default (192, measured 130 MiB rounded up to 64).
CTX_OVERHEAD="${CTX_OVERHEAD:-192}"
admit() {
  local total free
  IFS=', ' read -r total free < <(nvidia-smi --query-gpu=memory.total,memory.free --format=csv,noheader,nounits)
  local a=$((free - 256)) b=$((total - 256 - $2))
  [ $((a < b ? a : b)) -ge $(($1 + CTX_OVERHEAD)) ]
}

# bench <args...>: run the benchmark once in the selected environment.
SP=/usr/local/lib/python3.11/site-packages/nvidia
LLP="$SP/cuda_nvrtc/lib:$SP/cublas/lib:$SP/cuda_runtime/lib:$SP/nvjitlink/lib"
# wait_load: bounded wait (40 x 30s) until 1-min load < 2, else abort (no noisy measurement)
wait_load() {
  for _ in $(seq 1 40); do
    awk '{exit !($1 < 2)}' /proc/loadavg && return 0
    sleep 30
  done
  echo "load average stayed >= 2: $(cat /proc/loadavg); aborting" >&2; exit 3
}
bench() {
  local mem=512 extra=()
  [ "${1:-}" = --load ] && mem="$LOAD_MEM"
  mapfile -t extra < <(opt_flags "$mem")
  case "$MODE_BASE" in
    # bare: host has no torch; native C++ binary (gpubench.cu) only when built into bin/
    bare)   [ -x "$HERE/bin/gpubench" ] || { echo "bare: no bin/gpubench (host has no torch)" >&2; exit 64; }
            "$HERE/bin/gpubench" "$@";;
    podman) timeout 300 podman run --rm --device nvidia.com/gpu=0 --cpus 2 --memory 6g "${extra[@]}" \
              -e "LD_LIBRARY_PATH=$LLP" -v "$HERE:/b:ro" --entrypoint python3 "$IMAGE" /b/gpubench.py "$@";;
    # ctnode) hook for the ctnode sandbox path (added by a later task)
    *) echo "mode $MODE not implemented" >&2; exit 64;;
  esac
}
now_ms() { echo $(( $(date +%s%N) / 1000000 )); }

wait_load
# real cache miss on first measurement: drop only this script's own JIT volume
[ "$OPT_JIT" = 1 ] && [ "$ONLY" != multi ] && podman volume rm -f "$JIT_VOL" > /dev/null 2>&1 || true
: > "$T/rejects"
step() { echo "step=$1 run=$2 t=$(date +%T)" >&2; }
: > "$T/main"; : > "$T/wall"; : > "$T/relaunch"
for i in $(seq 1 "$([ "$ONLY" = multi ] && echo 0 || echo "$RUNS")"); do
  step init_wall_main "$i"
  s=$(now_ms); bench --init-only > /dev/null; e=$(now_ms); echo $((e - s)) >> "$T/wall"
  bench >> "$T/main"
done
# jit_relaunch: two consecutive fresh processes/containers on the same fixed PTX; keep the 2nd.
for i in $(seq 1 "$([ "$ONLY" = multi ] && echo 0 || echo "$RUNS")"); do
  step jit_relaunch "$i"
  bench --jit-only > /dev/null
  bench --jit-only >> "$T/relaunch"
done
# multi-tenant: K concurrent processes/containers, each holds LOAD_MEM MB and loops SGEMM.
for r in $(seq 1 "$MULTI_RUNS"); do
  for k in 1 2 4; do
    step multi_k"$k" "$r"
    pids=() reserved=0
    for j in $(seq 1 "$k"); do
      if [ "$OPT_ADM" = 1 ] && ! admit "$LOAD_MEM" "$reserved"; then
        echo "$r" >> "$T/rejects"; continue
      fi
      reserved=$((reserved + LOAD_MEM + CTX_OVERHEAD))
      bench --load "$LOAD_SEC" --mem "$LOAD_MEM" > "$T/multi_${k}_${r}_${j}" 2>/dev/null &
      pids+=($!)
    done
    for p in "${pids[@]}"; do wait "$p" || true; done
  done
done

GPU="$(nvidia-smi --query-gpu=name,driver_version,persistence_mode --format=csv,noheader || true)"
python3 -I "$HERE/agg.py" "$T" "$JSON_MODE" "$RUNS" "$GPU" "$NOTE" > "$OUT"
echo "wrote $OUT"
