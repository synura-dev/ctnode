#!/usr/bin/env bash
# Switch/rollback paths of promote.sh in a throw-away HOME and repo: devbox, systemctl, systemd-run and the
# gates are stubs. Nothing of the real user (daemon, links, store) is touched.
# usage: test-promote.sh [promote.sh]
set -uo pipefail
PROMOTE=$(readlink -f "${1:-$(dirname "$(readlink -f "$0")")/promote.sh}")
TMP=$(mktemp -d) FAILS=0
trap 'rm -r -f -- "$TMP"' EXIT

stub() { # <path> (body on stdin)
  mkdir -p "$(dirname "$1")"
  { echo '#!/usr/bin/env bash'; cat; } >"$1"
  chmod +x "$1"
}

setup() { # <scenario>: $T/{home,repo,bin,state}; old daemon "running" as a transient unit
  T="$TMP/$1"
  H="$T/home" S="$T/state" OPT="$T/home/.local/opt/ctnode"
  mkdir -p "$S" "$H/.local/bin" "$OPT/old" "$H/.local/share/ctnode/store/images/refs" "$H/dbg"
  echo '{"image":"x.invalid/alpine:3"}' >"$H/.local/share/ctnode/store/images/refs/a.json"

  local r="$T/repo"
  mkdir -p "$r/scripts/release" "$r/scripts/bench/small-hw" "$r/scripts/bench/stability" "$r/crates/a/src"
  cp "$PROMOTE" "$r/scripts/release/promote.sh"
  : >"$r/crates/a/src/lib.rs"
  echo 'bin_front_mcp_bytes = 1000000' >"$r/scripts/bench/small-hw/budget.toml"
  for f in scripts/release/smoke-store.sh scripts/bench/small-hw/check-budget.sh scripts/bench/stability/gate.sh; do
    echo 'exit 0' >"$r/$f"
  done
  git -C "$r" init -q && git -C "$r" add . && git -C "$r" -c user.name=t -c user.email=t@t commit -qm t
  SHA=$(git -C "$r" rev-parse --short HEAD)

  # the CLI, old and new: `sb create` hangs when $S/hang-smoke exists, fails when $S/fail-smoke exists
  stub "$T/cli" <<EOF
case "\$1 \${2:-}" in
  "--version ") echo "ctnode 0 (stable $SHA)" ;;
  "sb ls") echo '{"ok":{"items":[]}}' ;;
  "sb create")
    [ ! -e "$S/fail-smoke" ] || exit 1
    if [ -e "$S/hang-smoke" ]; then : >"$S/reached"; sleep 8; fi ;;
esac
EOF
  cp "$T/cli" "$OPT/old/ctnode"
  stub "$OPT/old/ctnode-app" <<<'echo NAME'
  ln -s "$OPT/old/ctnode" "$H/.local/bin/ctnode"
  ln -s ../opt/ctnode/old/ctnode-app "$H/.local/bin/ctnode-app" # relative: must come back verbatim
  ln -s "$H/dbg/gov" "$H/.local/bin/ctnode-power-governor"

  stub "$T/bin/devbox" <<EOF
case "\$1" in cat) cat "$T/cli" ;; esac
EOF
  # state/unit = what \`show\` prints; state/daemon = command line of the running daemon
  cat >"$S/unit" <<EOF
FragmentPath=/run/user/1/systemd/transient/ctnode-daemon.service
ExecStart={ path=$OPT/old/ctnode ; argv[]=$OPT/old/ctnode serve --mode cli --x=1 ; ignore_errors=no ; pid=1 ; status=0/0 }
Environment=A=1 B=2
TasksMax=123
MemoryMax=456
EOF
  echo "$OPT/old/ctnode serve --mode cli --x=1" >"$S/daemon"
  stub "$T/bin/systemctl" <<EOF
case "\$2" in
  show) cat "$S/unit" ;;
  stop)
    rm -f "$S/daemon"
    if [ -e "$S/hang-stop" ]; then rm "$S/hang-stop"; : >"$S/reached"; sleep 3; fi ;;
  restart) echo "restart \$(readlink -f "$H/.local/bin/ctnode")" >"$S/daemon" ;;
esac
exit 0
EOF
  stub "$T/bin/systemd-run" <<EOF
printf '%s\n' "\$*" >>"$S/runs"
while [[ \$1 == -* ]]; do case \$1 in -p | --unit) shift 2 ;; *) shift ;; esac; done
echo "\$*" >"$S/daemon"
EOF
}

promote() { env -u PROMOTE_INNER HOME="$H" PATH="$T/bin:$PATH" bash "$T/repo/scripts/release/promote.sh" >"$T/out" 2>&1; }

term_when_reached() { # run promote, TERM it (as the outer `timeout` does: whole group) once a stub says so
  env -u PROMOTE_INNER HOME="$H" PATH="$T/bin:$PATH" bash "$T/repo/scripts/release/promote.sh" >"$T/out" 2>&1 &
  local pid=$! i
  for i in $(seq 300); do
    [ -e "$S/reached" ] && break
    sleep 0.1
  done
  [ -e "$S/reached" ] || echo "    never reached the switch"
  kill -TERM "$pid" 2>/dev/null
  wait "$pid"
  RC=$?
  sleep 1
}

check() { # <what> <got> <want>
  if [ "$2" = "$3" ]; then return 0; fi
  echo "FAIL  $NAME: $1: got '$2', want '$3'"
  FAILS=$((FAILS + 1)) BAD=1
}
scenario() { NAME=$1 BAD=0; setup "$1"; }
done_() { if [ "$BAD" = 0 ]; then echo "ok    $NAME"; else tail -5 "$T/out" | sed 's/^/    | /'; fi; }

old_state() { # links and daemon exactly as before
  check ctnode "$(readlink "$H/.local/bin/ctnode")" "$OPT/old/ctnode"
  check ctnode-app "$(readlink "$H/.local/bin/ctnode-app")" ../opt/ctnode/old/ctnode-app
  check stable "$(readlink "$OPT/stable")" ""
  check governor "$(readlink "$H/.local/bin/ctnode-power-governor")" "$H/dbg/gov"
  check daemon "$(cat "$S/daemon" 2>/dev/null)" "$OPT/old/ctnode serve --mode cli --x=1"
}

scenario ok
promote
check rc $? 0
check ctnode "$(readlink "$H/.local/bin/ctnode")" "$OPT/stable/ctnode"
check stable "$(readlink "$OPT/stable")" "$OPT/$SHA-stable"
check governor "$(readlink "$H/.local/bin/ctnode-power-governor")" "$H/dbg/gov"
check systemd-run "$(cat "$S/runs")" \
  "--user -q --unit ctnode-daemon -p TasksMax=123 -p MemoryMax=456 --setenv=A=1 --setenv=B=2 $OPT/stable/ctnode serve --mode cli --x=1"
done_

scenario term-in-switch
: >"$S/hang-stop"
term_when_reached
check "rc nonzero" "$((RC != 0))" 1
old_state
done_

scenario term-in-live-smoke
: >"$S/hang-smoke"
term_when_reached
check "rc nonzero" "$((RC != 0))" 1
old_state
done_

scenario failed-live-smoke
: >"$S/fail-smoke"
promote
check rc $? 1
old_state
done_

scenario real-file-not-symlink
rm "$H/.local/bin/ctnode" && cp "$T/cli" "$H/.local/bin/ctnode"
promote
check "rc nonzero" "$(($? != 0))" 1
check "still a file" "$([ -f "$H/.local/bin/ctnode" ] && [ ! -L "$H/.local/bin/ctnode" ] && echo y)" y
check "no switch" "$(cat "$S/runs" 2>/dev/null)" ""
check "no stable" "$(readlink "$OPT/stable")" ""
done_

scenario unit-file
sed -i "s|^FragmentPath=.*|FragmentPath=$H/.config/systemd/user/ctnode-daemon.service|; s|path=$OPT/old/ctnode ; argv\[\]=$OPT/old/ctnode|path=$H/.local/bin/ctnode ; argv[]=$H/.local/bin/ctnode|" "$S/unit"
promote
check rc $? 0
check "no systemd-run" "$(cat "$S/runs" 2>/dev/null)" ""
check daemon "$(cat "$S/daemon")" "restart $OPT/$SHA-stable/ctnode"
done_

scenario unit-file-elsewhere
sed -i "s|^FragmentPath=.*|FragmentPath=$H/.config/systemd/user/ctnode-daemon.service|" "$S/unit"
promote
check rc $? 1
old_state
done_

echo "test-promote: $FAILS failure(s)"
[ "$FAILS" = 0 ]
