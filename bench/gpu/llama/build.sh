#!/usr/bin/env bash
# Build image CUDA llama.cpp (tag ghim trong Containerfile). Goi: flock <scratch>/gpu.lock bash build.sh
# podman build khong co --cpus: dung quota 4 CPU.
set -euo pipefail
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
podman pull docker.io/nvidia/cuda:12.6.3-devel-ubuntu22.04   # ~3.5GB, mang cham thi keo dai
timeout 1500 podman build --cpu-period 100000 --cpu-quota 400000 --memory 8g \
  -t localhost/ctnode-bench-llama:b13537 -f "$D/Containerfile" "$D"
bash "$D/run.sh" --mode extract --out /dev/null   # copy bin/ cho mode bare
