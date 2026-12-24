# shellcheck shell=bash
# Shared by gate.sh and bench-vs-podman.sh (sourced). Own temp root under ~/.cache, own systemd units,
# own ports; never touches the user's daemon or store. Only /proc/<pid>/status is read, never argv/env.

IMG=docker.io/library/alpine:3.22.8
REF_KEY=$(printf %s registry-1.docker.io/library/alpine:3.22.8 | sha256sum | cut -c1-64)
TS=$(date +%y%m%d%H%M%S)-$$
UID_N=$(id -u)

now_ms() { local t=${EPOCHREALTIME/[.,]/}; echo $((t / 1000)); }

mktroot() { # sets ROOT
  ROOT="$HOME/.cache/ctnode-gate-$TS"
  mkdir -m 700 "$ROOT"
}

# rebuild an alpine store offline from the local podman image (save never pulls)
build_store() { # <home>
  local home=$1 tmp="$ROOT/img" layers="" l h
  mkdir -p "$home/store/blobs/sha256" "$home/store/images/refs" "$tmp"
  timeout 120 podman save -q -o "$tmp/img.tar" "$IMG"
  timeout 120 tar -xf "$tmp/img.tar" -C "$tmp"
  for l in $(jq -r '.[0].Layers[]' "$tmp/manifest.json"); do
    h=$(sha256sum "$tmp/$l" | cut -c1-64)
    cp "$tmp/$l" "$home/store/blobs/sha256/$h"
    layers+="${layers:+,}\"$h\""
  done
  rm -r "$tmp"
  echo '{"version": 3}' >"$home/layout.json"
  cat >"$home/store/images/refs/$REF_KEY.json" <<EOF
{"image":"$IMG","manifest_digest":"sha256:$(printf '%064d' 0)","layers":[$layers],"config":{"env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"cmd":["/bin/sh"],"entrypoint":[],"working_dir":"/"}}
EOF
}

# A "node" is <dir>/{home,state,recipe.toml,policy.toml} plus one transient unit.
node_init() { # <name> <proxy_port> <cache_port>
  local d="$ROOT/$1"
  mkdir -p "$d/state"
  chmod 700 "$d" "$d/state"
  build_store "$d/home"
  printf 'proxy_port = %s\n[pkg_cache]\nport = %s\n' "$2" "$3" >"$d/recipe.toml"
  : >"$d/policy.toml"
  chmod 600 "$d/recipe.toml" "$d/policy.toml"
}

unit_of() { echo "ctnode-gate-$TS-$1"; }

ct() { # <name> <ctnode args...>
  local d="$ROOT/$1"
  shift
  CTNODE_HOME="$d/home" timeout 60 "$CTNODE_BIN" "$@" --state "$d/state" \
    --recipe "$d/recipe.toml" --policy "$d/policy.toml" --driver crun
}

# `sb <sub> [opts] NAME -- argv`: global options must precede a trailing argv
sb() { # <node> <sub> <args...>
  local n=$1 sub=$2
  shift 2
  local d="$ROOT/$n"
  CTNODE_HOME="$d/home" timeout "${SB_T:-60}" "$CTNODE_BIN" sb --state "$d/state" \
    --recipe "$d/recipe.toml" --policy "$d/policy.toml" --driver crun "$sub" "$@"
}

rpc() { # <node> <json>; exit 0 iff the daemon answered ok
  timeout 90 python3 -I "$HERE/rpc.py" "$ROOT/$1/state/cli/ctnode.sock" "$2"
}

node_start() { # <name> [extra systemd-run options...]
  local n=$1 d="$ROOT/$1" u i
  shift
  u=$(unit_of "$n")
  systemctl --user reset-failed "$u.service" 2>/dev/null || true
  timeout 30 systemd-run --user -q --unit "$u" -p TasksMax=16384 -p MemoryMax=2G -p CPUQuota=200% \
    -p Nice=10 -p "StandardOutput=append:$d/daemon.log" -p "StandardError=append:$d/daemon.log" \
    --setenv=CTNODE_HOME="$d/home" "$@" -- "$CTNODE_BIN" serve --mode cli --driver crun \
    --state "$d/state" --recipe "$d/recipe.toml" --policy "$d/policy.toml" || return 1
  for i in $(seq 1 50); do
    rpc "$n" '{"op":"find","key":"l-nothing"}' >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  return 1
}

node_stop() { # <name> [stop|kill]
  local u
  u=$(unit_of "$1").service
  if [ "${2:-stop}" = kill ]; then
    timeout 30 systemctl --user kill -s KILL "$u" 2>/dev/null || true
    sleep 1
  fi
  timeout 60 systemctl --user stop "$u" 2>/dev/null || true
  systemctl --user reset-failed "$u" 2>/dev/null || true
}

unit_cg() { # <name> -> cgroup dir of the daemon unit ("" if not running)
  local c
  c=$(systemctl --user show -P ControlGroup "$(unit_of "$1").service" 2>/dev/null)
  [ -n "$c" ] && [ -d "/sys/fs/cgroup$c" ] && echo "/sys/fs/cgroup$c"
}

cg_pids() { # <cgroup dir> (recursive)
  [ -d "${1:-}" ] && find "$1" -name cgroup.procs -exec cat {} + 2>/dev/null
}

comm_of() { awk '/^Name:/{print $2; exit}' "/proc/$1/status" 2>/dev/null; }
rss_of() { awk '/^VmRSS:/{print $2; f=1; exit} END{if(!f) print 0}' "/proc/$1/status" 2>/dev/null || echo 0; }

# sandbox cgroups sit beside the daemon unit; match on our per-run name prefix
box_dirs() { # <name prefix>
  find "/sys/fs/cgroup/user.slice/user-$UID_N.slice/user@$UID_N.service" -maxdepth 4 -type d -name "l-$1*" 2>/dev/null
}

listening() { # <port> -> 0 when something listens on it
  [ -n "$(ss -Hltn "sport = :$1")" ]
}

free_root() { # remove our temp root (holds sub-uid files)
  case "${ROOT:-}" in
    "$HOME"/.cache/ctnode-gate-[0-9]*) timeout 60 podman unshare rm -r "$ROOT" || echo "cleanup: could not remove $ROOT" >&2 ;;
  esac
}

# kill whatever is left in our own sandbox cgroups (only names carrying this run's prefix)
kill_boxes() { # <name prefix>
  local d
  for d in $(box_dirs "$1"); do
    echo 1 >"$d/cgroup.kill" 2>/dev/null || true
  done
}
