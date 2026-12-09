#!/usr/bin/env bash
# Dedicated nested-podman "test node" for ctnode integration tests.
# Why: the shared host rootless podman also serves live tunnels and its AppArmor `pasta`
# profile breaks removal of the last container on a bridge/--internal network.
# Usage: scripts/it-node.sh up|down [--purge]|status|sock
#   up      idempotent: start container ctnode-it-node, podman API socket on the host at sock path
#   sock    print the host path of the podman socket (use as CTNODE_IT_SOCKET)
#   down    remove the container (named volume ctnode-it-store kept unless --purge)
# Node uses netns=bridge (it-node.containers.conf) because host AppArmor `pasta` profile
# confines nested pasta (Ubuntu 26.04).
# log_driver=k8s-file because the node has no journald. After changing the conf run `down && up`.
# v1 server IT (it_ct, it_mcp, server it_podman pasta) fails in the node until P1 T6.
# scripts/cargo.sh uses it automatically when CTNODE_IT_NODE=1 and CTNODE_IT_SOCKET is unset.
set -euo pipefail
. "$(dirname "$(readlink -f "$0")")/legacy-env.sh"
# never pass the heavy-slot lock fd (scripts/limits.sh) to long-lived containers/conmon
[ -z "${_CT_SLOT_FD:-}" ] || exec {_CT_SLOT_FD}>&-
NAME="${CTNODE_IT_NODE_CT:-ctnode-it-node}"
VOL="${CTNODE_IT_STORE:-ctnode-it-store}"
# pinned per docs/superpowers/specs/2026-12-01-p0-spike-findings.md
IMAGE='quay.io/podman/stable:v6.2@sha256:6b1443fc387afc450e43a69dfec2f7f87803a8188820468ec5491534599f1fbb'
# hard bounds of the nested node (override via env; applied at `up`, `down && up` to change)
CPUS="${CT_IT_CPUS:-2}" MEM="${CT_IT_MEM:-4g}" PIDS="${CT_IT_PIDS:-4096}"
TEST_IMAGES=(docker.io/library/alpine:3.22.8)
DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/ctnode-it"
SOCK="$DIR/podman.sock"
# tests bind-mount work dirs under CARGO_TARGET_DIR (default ~/.cache/ctnode-target/<worktree-name>, main for primary): the node must see the same host path
TGT="${CTNODE_TARGET_ROOT:-${CTNODE_IT_TARGET_ROOT:-$HOME/.cache/ctnode-target}}" # same var as cargo.sh; IT_ one is fallback
P() { timeout "${PT:-120}" podman "$@"; }

running() { [ "$(P inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || true)" = true ]; }

case "${1:-}" in
sock) echo "$SOCK" ;;
status)
  if running; then echo "up $SOCK"; else echo down; exit 1; fi ;;
up)
  mkdir -p "$TGT"
  if running && [ -S "$SOCK" ] && P inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$NAME" | grep -qF "$TGT "; then echo "$SOCK"; exit 0; fi
  P rm -f "$NAME" >/dev/null 2>&1 || true
  mkdir -p "$DIR"; rm -f "$SOCK"
  PT=600 P run -d --name "$NAME" --label ct.it.infra=1 --cpus "$CPUS" --memory "$MEM" --memory-swap "$MEM" --pids-limit "$PIDS" --privileged --device /dev/fuse \
    --security-opt label=disable -v "$VOL:/var/lib/containers" -v "$DIR:/run/itsock" -v "$TGT:$TGT" \
    -v "$(dirname "$(readlink -f "$0")")/it-node.containers.conf:/etc/containers/containers.conf.d/50-ctnode.conf:ro" \
    "$IMAGE" podman system service --time=0 unix:///run/itsock/podman.sock >/dev/null
  for _ in $(seq 1 60); do [ -S "$SOCK" ] && break; sleep 0.5; done
  [ -S "$SOCK" ] || { echo "it-node: socket not created" >&2; exit 1; }
  for img in "${TEST_IMAGES[@]}"; do
    PT=600 P exec "$NAME" podman image exists "$img" 2>/dev/null || PT=600 P exec "$NAME" podman pull -q "$img" >/dev/null
  done
  echo "$SOCK" ;;
down)
  P rm -f -t 2 "$NAME" >/dev/null 2>&1 || true
  rm -f "$SOCK"
  if [ "${2:-}" = "--purge" ]; then P volume rm -f "$VOL" >/dev/null; fi ;;
*) echo "usage: $0 up|down [--purge]|status|sock" >&2; exit 2 ;;
esac
