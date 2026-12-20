#!/usr/bin/env bash
# run.sh --mode cpu|bare|podman --out <file> [--best <file>]
# Bao khoa chung ngoai ham: flock <scratch>/gpu.lock bash run.sh ...  (GPU_LOCK da cho vao shell goi)
set -euo pipefail
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT="${EXT_LLM_BIN:-$(git -C "$D" rev-parse --git-common-dir)/../exts/ext-llm-runtime/bin}"
MODEL="${MODEL:-$D/models/model.gguf}"
IMG="${IMG:-localhost/ctnode-bench-llama:b13537}"
RUNS="${RUNS:-5}"
MODE=""; OUT=""; BEST=""
while [ $# -gt 0 ]; do case "$1" in
  --mode) MODE="$2"; shift 2;; --out) OUT="$2"; shift 2;; --best) BEST="$2"; shift 2;; *) echo "arg?: $1" >&2; exit 2;; esac; done
[ -n "$MODE" ] && [ -n "$OUT" ] || { echo "dung: run.sh --mode cpu|bare|podman --out f" >&2; exit 2; }
MODEL="$(readlink -f "$MODEL")"
T="${TMPDIR:-/tmp}/llbench.$$"; mkdir -p "$T"; trap 'rm -rf "$T"' EXIT
load="$(awk '{print int($1)}' /proc/loadavg)"
[ "$load" -lt 2 ] || { echo "load>=2, bo qua" >&2; exit 3; }

# $@ = lenh llama-bench (da gom moi doi so dau); ghi JSON vao $T/b.json, load_ms vao $T/load
measure() {
  local ngl="$1"; shift
  local -a loadcmd=("$@"); local ls=""
  for i in 1 2 3; do
    s=$(date +%s%N); "${loadcmd[@]}" -m "$MODEL" -ngl "$ngl" -p 1 -n 0 -r 1 -o json >/dev/null 2>&1 || true
    e=$(date +%s%N); ls="$ls$(( (e-s)/1000000 )),"
  done
  echo "$ls" > "$T/load"
}

case "$MODE" in
  cpu)
    BIN=(env LD_LIBRARY_PATH="$EXT" "$EXT/llama-bench")
    measure 0 taskset -c 0-3 "${BIN[@]}" -t 4
    taskset -c 0-3 "${BIN[@]}" -t 4 -m "$MODEL" -ngl 0 -p 512 -n 128 -r "$RUNS" -o json > "$T/b.json" 2>"$T/err";;
  bare)
    BIN=(env LD_LIBRARY_PATH="$D/bin/lib:/usr/lib/x86_64-linux-gnu" "$D/bin/llama-bench")
    [ -x "$D/bin/llama-bench" ] || { echo "thieu bin/llama-bench (chay: run.sh --extract)" >&2; exit 4; }
    measure 99 "${BIN[@]}" -t 4
    "${BIN[@]}" -t 4 -m "$MODEL" -ngl 99 -p 512 -n 128 -r "$RUNS" -o json > "$T/b.json" 2>"$T/err";;
  podman)
    P=(podman run --rm --device nvidia.com/gpu=all --cpus 4 --memory 6g -v "$MODEL":/m/model.gguf:ro)
    ls=""; for i in 1 2 3; do
      s=$(date +%s%N); "${P[@]}" "$IMG" -t 4 -m /m/model.gguf -ngl 99 -p 1 -n 0 -r 1 -o json >/dev/null 2>&1 || true
      e=$(date +%s%N); ls="$ls$(( (e-s)/1000000 )),"; done; echo "$ls" > "$T/load"
    if [ -n "$BEST" ]; then
      "${P[@]}" "$IMG" -t 4 -m /m/model.gguf -ngl 99 -p 512 -n 128 -r 3 -fa 0,1 -b 256,512 -ub 128,256 -o json > "$T/sw.json" 2>"$T/err"
    fi
    "${P[@]}" "$IMG" -t 4 -m /m/model.gguf -ngl 99 -p 512 -n 128 -r "$RUNS" -o json > "$T/b.json" 2>"$T/err";;
  extract)  # copy binary + lib tu image ra host bin/
    c=$(podman create "$IMG"); mkdir -p "$D/bin"; podman cp "$c":/app/. "$D/bin/"; podman rm "$c" >/dev/null; exit 0;;
  *) echo "mode?" >&2; exit 2;;
esac
mkdir -p "$(dirname "$OUT")"
python3 -I "$D/parse.py" "$MODE" "$T/b.json" "$(cat "$T/load")" "$OUT"
if [ "$MODE" = podman ] && [ -n "$BEST" ]; then
  python3 -I "$D/parse.py" sweep "$T/sw.json" "" "$T/sweep-result.json" "$BEST"
fi
echo "ok -> $OUT"
