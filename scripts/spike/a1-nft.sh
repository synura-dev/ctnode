#!/bin/bash
# S1 A1: apply ctnode nft INPUT guard inside the rootless-podman netns? Everything s1- prefixed, cleaned at end.
IMG=localhost/sandbox-node:latest
T="timeout 60"
cleanup(){ podman rm -f s1-c >/dev/null 2>&1; podman network rm -f s1-net >/dev/null 2>&1; rm -f /tmp/s1-rules.nft; }
trap cleanup EXIT
echo "## id"; id -u; sysctl -n user.max_user_namespaces 2>&1
$T podman network create s1-net
BR=$(podman network inspect s1-net --format '{{.NetworkInterface}}'); echo "bridge=$BR"
$T podman run -d --name s1-c --network s1-net --entrypoint sleep $IMG 600
echo "## rootless netns: ruleset before"
$T podman unshare --rootless-netns nft list ruleset 2>&1 | head -20
echo "## ip addr in netns"
$T podman unshare --rootless-netns ip -br addr 2>&1 | head
GW=$(podman network inspect s1-net --format '{{(index .Subnets 0).Gateway}}'); echo gw=$GW
echo "## container -> gw before rule"
$T podman exec s1-c sh -c "timeout 4 bash -c \"echo >/dev/tcp/$GW/53 && echo CONNECT_OK\" || echo CONNECT_BLOCKED" 2>&1 | tail -3
printf 'table inet s1ctnode {\n  chain input {\n    type filter hook input priority 0; policy accept;\n    ct state established,related accept\n    iifname "%s" drop\n  }\n}\n' "$BR" > /tmp/s1-rules.nft
echo "## apply rules in rootless netns"
$T podman unshare --rootless-netns nft -f /tmp/s1-rules.nft; echo "exit=$?"
$T podman unshare --rootless-netns nft list table inet s1ctnode 2>&1
echo "## container -> gw after rule"
$T podman exec s1-c sh -c "timeout 4 bash -c \"echo >/dev/tcp/$GW/53 && echo CONNECT_OK\" || echo CONNECT_BLOCKED" 2>&1 | tail -3
echo "## host-side nft unprivileged"
$T nft list ruleset 2>&1 | head -3
echo "## caps inside rootless netns"
$T podman unshare --rootless-netns sh -c 'grep Cap /proc/self/status' 2>&1
$T podman unshare --rootless-netns nft delete table inet s1ctnode
