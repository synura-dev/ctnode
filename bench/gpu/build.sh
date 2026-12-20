#!/usr/bin/env bash
# Build image localhost/gpubench:1 and copy the static binary to bench/gpu/bin/.
# Wrap with the shared GPU lock: flock <lockfile> bash build.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$HERE/bin"
timeout 1500 podman build --cpus 4 --memory 8g -f "$HERE/Containerfile.gpubench" -t localhost/gpubench:1 "$HERE"
id=$(podman create localhost/gpubench:1)
podman cp "$id:/usr/local/bin/gpubench" "$HERE/bin/gpubench"
podman rm "$id" > /dev/null
ldd "$HERE/bin/gpubench"
