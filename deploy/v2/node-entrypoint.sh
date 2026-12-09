#!/bin/sh
# Node container entrypoint: podman API socket inside, then `ctnode join|run`, or standalone `serve` (default without args and creds).
# Creds persist in the volume (/var/lib/containers/ctnode): once joined, restarts use them and ignore the token.
# The token may come from env CTNODE_TOKEN instead of argv.
set -eu
STATE=/var/lib/containers/ctnode
SOCK=/run/podman/podman.sock
TOPOLOGY="${CTNODE_TOPOLOGY:-nested}"
mkdir -p /run/podman "$STATE"
# cgroup v2 "no internal processes": controllers can be enabled in the root of this container's cgroup ns only when
# it holds no process. Move root pids into a leaf (/init), then enable the controllers podman needs for sandboxes.
# Idempotent; on failure only warn (the gVisor probe reads the same root and fails closed). CG overrides the mount (tests).
cgroup_delegate() {
  cg="${CG:-/sys/fs/cgroup}"
  [ -f "$cg/cgroup.controllers" ] || { echo "node: cgroup v2 not found at $cg (gvisor probe will refuse)" >&2; return 0; }
  have=" $(cat "$cg/cgroup.subtree_control" 2>/dev/null || true) "
  avail=" $(cat "$cg/cgroup.controllers" 2>/dev/null || true) "
  need=""
  for c in cpu cpuset io memory pids; do
    case "$avail" in *" $c "*) ;; *) continue ;; esac
    case "$have" in *" $c "*) ;; *) need="$need +$c" ;; esac
  done
  [ -n "$need" ] || return 0
  mkdir -p "$cg/init" 2>/dev/null || echo "node: cannot create $cg/init" >&2
  # pids can fork meanwhile: repeat (max 5 rounds) until the root holds no process, then enable
  n=0
  while [ "$n" -lt 5 ]; do
    procs=$(cat "$cg/cgroup.procs" 2>/dev/null || true)
    [ -n "$procs" ] || break
    for p in $procs; do echo "$p" > "$cg/init/cgroup.procs" 2>/dev/null || true; done
    n=$((n + 1))
  done
  echo "$need" > "$cg/cgroup.subtree_control" 2>/dev/null \
    || echo "node: could not enable cgroup controllers ($need ) at $cg; gvisor probe will refuse" >&2
  return 0
}
# `podman restart` of this container keeps /run/podman: a stale socket file would satisfy `[ -S ]` at once. Remove it first,
# then wait (bounded, 30 s) until the NEW service answers on it.
start_podman() {
  rm -f "$SOCK"
  podman system service --time=0 "unix://$SOCK" &
  i=0
  while [ "$i" -lt 60 ]; do
    if [ -S "$SOCK" ] && podman --url "unix://$SOCK" info >/dev/null 2>&1; then return 0; fi
    i=$((i + 1)); sleep 0.5
  done
  return 1
}
wait_host_podman() {
  i=0
  while [ "$i" -lt 60 ]; do
    if [ -S "$SOCK" ]; then return 0; fi
    i=$((i + 1)); sleep 0.5
  done
  return 1
}
case "$TOPOLOGY" in
nested)
  cgroup_delegate
  # register gVisor runtime; on failure keep going (until G5 the node does not yet report gvisor-err; sandboxes just fail to start under ct-runsc)
  ctnode gvisor install --state "$STATE" || echo "node: gvisor install failed (node continues; gvisor-err reporting arrives with G5)" >&2
  start_podman || { echo "node: podman socket not ready" >&2; exit 1; }
  ;;
sibling)
  # Sibling topology: host Podman owns ct-runsc and its socket is bind-mounted at $SOCK.
  wait_host_podman || { echo "node: host podman socket not found at $SOCK" >&2; exit 1; }
  ;;
*)
  echo "node: invalid CTNODE_TOPOLOGY=$TOPOLOGY (expected nested or sibling)" >&2
  exit 2
  ;;
esac
# No args: `run` if already joined (creds), else standalone `serve`. CTNODE_STATE (set in the image) lets
# `podman exec <ct> ctnode sb ls` find STATE without flags.
if [ "$#" -eq 0 ]; then
  if [ -s "$STATE/creds.json" ]; then set -- run; else echo "node: no creds, starting standalone serve" >&2; set -- serve; fi
fi
cmd="$1"; shift
if [ "$cmd" = join ] && [ -s "$STATE/creds.json" ]; then cmd=run; set --; fi
case "$cmd" in
join)
  if [ -n "${CTNODE_TOKEN:-}" ]; then
    case " $* " in *" --token "*) ;; *) set -- "$@" --token "$CTNODE_TOKEN" ;; esac
  fi
  exec ctnode join --state "$STATE" --sock "$SOCK" "$@" ;;
serve) exec ctnode serve --state "$STATE" --sock "$SOCK" "$@" ;;
run) exec ctnode run --state "$STATE" --sock "$SOCK" "$@" ;;
*) exec "$cmd" "$@" ;;
esac
