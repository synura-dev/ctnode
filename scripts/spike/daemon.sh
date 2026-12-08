#!/bin/bash
# S1 cold start + RSS + created files for A1 (host-native) and A2 (Quadlet container, --topology sibling).
# Usage: daemon.sh <ctnode-binary>. All names prefixed s1-; cleaned on exit. Run under systemd-run --user --scope caps.
BIN=$(readlink -f "$1")
IMG=docker.io/library/alpine:latest
BASE=localhost/sandbox-node:latest
HAD=$(podman image exists $IMG && echo 1)
timeout 120 podman pull -q $IMG >/dev/null 2>&1
SOCK=/run/user/1000/podman/podman.sock
S=/tmp/s1-spike; rm -rf $S; mkdir -p $S/a1-state $S/a2-state
printf "[pkg_cache]\ndir = \"/state/pkg/c\"\n" > $S/recipe.toml; printf "[pkg_cache]\ndir = \"$S/a1-state/pkg/c\"\n" > $S/recipe-a1.toml
now(){ date +%s.%N; }
cleanup(){
  [ -n "$A1PID" ] && kill "$A1PID" 2>/dev/null
  systemctl --user stop s1-node.service 2>/dev/null
  rm -f ~/.config/containers/systemd/s1-node.container; systemctl --user daemon-reload
  podman ps -a --format '{{.Names}}' | grep '^s1-' | xargs -r podman rm -f >/dev/null 2>&1
  [ -z "$HAD" ] && podman rmi $IMG >/dev/null 2>&1; rm -rf $S
}
trap cleanup EXIT

echo "=== A1 host-native ==="
BEFORE=$(find ~/.config ~/.local/share/containers/storage/volumes /run/user/1000 -maxdepth 2 2>/dev/null | sort)
T0=$(now)
CTNODE_ALLOW_CRUN=1 "$BIN" serve --mode cli --state $S/a1-state --recipe $S/recipe-a1.toml --sock $SOCK > $S/a1.log 2>&1 &
A1PID=$!
for i in $(seq 1 100); do [ -S $S/a1-state/cli/ctnode.sock ] && break; sleep 0.1; done
T1=$(now); echo "daemon_ready_s=$(echo "$T1 - $T0" | bc)"; ls -la $S/a1-state
timeout 90 "$BIN" sb --state $S/a1-state --recipe $S/recipe-a1.toml --sock $SOCK create s1-sb --image $IMG 2>&1 | tail -3
timeout 60 "$BIN" sb --state $S/a1-state --recipe $S/recipe-a1.toml --sock $SOCK exec s1-sb echo hello 2>&1 | tail -3
T2=$(now); echo "a1_cold_start_s(launch->first exec output)=$(echo "$T2 - $T0" | bc)"
grep -E "VmRSS|VmHWM" /proc/$A1PID/status
echo "-- a1 log tail"; tail -5 $S/a1.log
echo "-- a1 files (state dir)"; find $S/a1-state | head -20
echo "-- a1 podman objects"; podman ps -a --format '{{.Names}} {{.Labels}}' | grep -i s1- | cut -c1-120
timeout 30 "$BIN" sb --state $S/a1-state --recipe $S/recipe-a1.toml --sock $SOCK rm s1-sb 2>&1 | tail -1
kill $A1PID; wait $A1PID 2>/dev/null; A1PID=

echo "=== A2 Quadlet sibling ==="
mkdir -p ~/.config/containers/systemd
printf '[Unit]\nDescription=S1 spike ctnode sibling\n[Container]\nContainerName=s1-node\nImage=%s\nEntrypoint=/ctnode\nExec=serve --mode cli --topology sibling --state /state --host-state-dir %s/a2-state --recipe /recipe.toml --sock /run/podman.sock\nEnvironment=CTNODE_ALLOW_CRUN=1\nVolume=%s:/ctnode:ro\nVolume=%s/a2-state:/state:Z\nVolume=%s/recipe.toml:/recipe.toml:ro\nVolume=%s:/run/podman.sock\nSecurityLabelDisable=true\n[Service]\nRestart=no\n' "$BASE" $S "$BIN" $S $S $SOCK > ~/.config/containers/systemd/s1-node.container
systemctl --user daemon-reload
echo "-- generated unit"; systemctl --user cat s1-node.service 2>&1 | head -30
T0=$(now)
systemctl --user start s1-node.service 2>&1 | tail -3
for i in $(seq 1 100); do [ -S $S/a2-state/cli/ctnode.sock ] && break; sleep 0.1; done
T1=$(now); echo "daemon_ready_s=$(echo "$T1 - $T0" | bc)"; ls -la $S/a2-state
timeout 90 podman exec s1-node /ctnode sb --state /state --recipe /recipe.toml --sock /run/podman.sock create s1-sb2 --image $IMG 2>&1 | tail -3
timeout 60 podman exec s1-node /ctnode sb --state /state --recipe /recipe.toml --sock /run/podman.sock exec s1-sb2 echo hello 2>&1 | tail -3
T2=$(now); echo "a2_cold_start_s(unit start->first exec output)=$(echo "$T2 - $T0" | bc)"
P=$(podman inspect s1-node --format '{{.State.Pid}}'); echo "ctnode-in-container host pid=$P"
grep -E "VmRSS|VmHWM" /proc/$P/status
podman stats --no-stream --format '{{.Name}} mem={{.MemUsage}}' s1-node
echo "-- a2 log tail"; journalctl --user -u s1-node.service --no-pager -n 6 2>&1 | cut -c1-200
echo "-- a2 sibling sandbox on host"; podman ps -a --format '{{.Names}}' | grep s1-
echo "-- a2 volumes"; podman volume ls --format '{{.Name}}' | grep s1- || echo none
