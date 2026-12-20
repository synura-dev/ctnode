#!/usr/bin/env bash
# Build localhost/cuda-mini:12.6. Wrap with the shared GPU lock.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
timeout 2400 podman build --cpu-quota 400000 --memory 8g -f "$HERE/Containerfile.cudamini" -t localhost/cuda-mini:12.6 "$HERE"
