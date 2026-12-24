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
  for f in scripts/bench/small-hw/check-budget.sh scripts/bench/stability/gate.sh; do
    echo 'exit 0' >"$r/$f"
  done
  # $S/late-box: a sandbox appears while the gates run
  echo "[ ! -e '$S/late-box' ] || : >'$S/boxes'" >"$r/scripts/release/smoke-store.sh"
  git -C "$r" init -q && git -C "$r" add . && git -C "$r" -c user.name=t -c user.email=t@t commit -qm t
  SHA=$(git -C "$r" rev-parse --short HEAD)

  # the CLI, old and new: `sb create` hangs when $S/hang-smoke exists, fails when $S/fail-smoke exists
  stub "$T/cli" <<EOF
case "\$1 \${2:-}" in
  "--version ") echo "ctnode 0 (stable $SHA)" ;;
  "sb ls")
    if [ -e "$S/boxes" ]; then echo '{"ok":{"items":[{"key":"box-one","state":"running"}]}}'
    else echo '{"ok":{"items":[]}}'; fi ;;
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
: >"$S/built"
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

promote() { env -u PROMOTE_INNER HOME="$H" PATH="$T/bin:$PATH" bash "$T/repo/scripts/release/promote.sh" "$@" >"$T/out" 2>&1; }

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

scenario sandboxes-before-build
: >"$S/boxes"
promote
check rc $? 3
check "nothing built" "$([ -e "$S/built" ] && echo built)" ""
check "names only" "$(grep -o 'nothing changed: .*' "$T/out")" "nothing changed: box-one"
old_state
done_

scenario build-only
: >"$S/boxes"
promote --build-only
check rc $? 0
check marker "$(jq -r .sha "$OPT/$SHA-stable/.verified")" "$(git -C "$T/repo" rev-parse HEAD)"
check "marker sha256" "$(jq -r .sha256 "$OPT/$SHA-stable/.verified")" "$(sha256sum <"$T/cli" | cut -d' ' -f1)"
old_state
done_

scenario late-sandbox-then-switch-only
: >"$S/late-box"
promote
check rc $? 3
old_state
rm -f "$S/boxes" "$S/built"
promote --switch-only
check "rc switch-only" $? 0
check "no rebuild" "$([ -e "$S/built" ] && echo built)" ""
check ctnode "$(readlink "$H/.local/bin/ctnode")" "$OPT/stable/ctnode"
check stable "$(readlink "$OPT/stable")" "$OPT/$SHA-stable"
done_

scenario switch-only-explicit-dir
promote --build-only
promote --switch-only "$OPT/$SHA-stable"
check rc $? 0
check stable "$(readlink "$OPT/stable")" "$OPT/$SHA-stable"
done_

scenario switch-only-sandboxes
promote --build-only
: >"$S/boxes"
promote --switch-only
check rc $? 3
old_state
done_

refused() { # <scenario> <shell that spoils the verified candidate> <message>
  scenario "$1"
  promote --build-only
  local c="$OPT/$SHA-stable"
  eval "$2"
  promote --switch-only
  check rc $? 1
  check reason "$(grep -c -- "refusing .*$3" "$T/out")" 1
  old_state
  done_
}
edit() { jq -c "$1" "$c/.verified" >"$c/.new" && mv "$c/.new" "$c/.verified"; }
refused no-marker 'rm "$c/.verified"' 'no .verified'
refused wrong-commit 'edit ".sha=\"0000\""' 'another commit'
refused wrong-sha256 'echo "# x" >>"$c/ctnode"' 'sha256'
refused expired 'edit ".ts -= 86401"' 'older than'
refused missing-gate 'edit "del(.steps.gate)"' 'gate is missing'

scenario dirty-build-only
echo x >>"$T/repo/crates/a/src/lib.rs"
promote --build-only
check rc $? 0
check "no marker" "$([ -e "$OPT/$SHA-stable/.verified" ] && echo y)" ""
done_

echo "test-promote: $FAILS failure(s)"
[ "$FAILS" = 0 ]
