#!/usr/bin/env bash
# Core budget gate. Ceilings live in budget.toml; numbers may only go down.
# usage: check-budget.sh --static                 (no daemon; release builds in devbox, offline; before each merge)
#        check-budget.sh --dynamic <results.txt>  (output of run.sh; weekly / per release)
# env: CARGO_SLOT (default tc-p1-a), BUDGET (default budget.toml next to this script),
#      BUDGET_SKIP_TESTS=1 (--static: the caller already ran both test feature sets)
set -euo pipefail
HERE="$(dirname "$(readlink -f "$0")")"
ROOT="$(cd "$HERE/../../.." && pwd)"
BUDGET="${BUDGET:-$HERE/budget.toml}"
SLOT="${CARGO_SLOT:-tc-p1-a}"
fail=0

usage() { echo "usage: check-budget.sh --static | --dynamic <results.txt>" >&2; exit 2; }

ceiling() { # section key
  awk -v s="[$1]" -v k="$2" '/^\[/{on=($1==s); next} on && $1==k && $2=="=" {print $3; exit}' "$BUDGET"
}

judge() { # section key value
  local max
  max="$(ceiling "$1" "$2")"
  if [ -z "$max" ]; then echo "info  $2 = $3 (no ceiling)"; return; fi
  if [ -z "$3" ]; then echo "FAIL  $2: no measurement"; fail=1; return; fi
  awk -v k="$2" -v v="$3" -v m="$max" 'BEGIN {
    if (v+0 > m+0) { printf "FAIL  %s = %s > ceiling %s\n", k, v, m; exit 1 }
    printf "ok    %s = %s (ceiling %s)\n", k, v, m
    # hint only for a drop clearly larger than the margin of that kind of metric; counts are exact
    slack = 1
    if (k ~ /_bytes$|^loc_/) slack = m * 0.06
    if (k ~ /rss/) slack = m * 0.10
    if (k ~ /_ms_/) slack = m * 0.30
    if (k ~ /cpu/) slack = m * 0.50
    if (m - v >= slack) printf "hint  lower the ceiling of %s towards %s\n", k, v
  }' || fail=1
}

cargo_box() {
  (cd "$ROOT" && timeout 900 devbox env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="/cargo/target/$SLOT" cargo "$@")
}

# prints "code test" line counts; test = tests files/dirs, or everything from a column-0 #[cfg(test)] inline mod
loc() {
  find "$ROOT/crates/node/src" -name '*.rs' -print0 | xargs -0 awk '
    FNR==1 { t = (FILENAME ~ /(\/tests\/|\/tests\.rs$|_tests?\.rs$)/); held = 0 }
    held { held = 0; if ($0 ~ /^(pub(\(crate\))? )?mod [a-z0-9_]+ *\{/) { t = 1; test++; code-- } }
    /^#\[cfg\(test\)\]/ { held = 1 }
    { if (t) test++; else code++ }
    END { print code, test }'
}

count() { # extended regex
  { grep -rhoE "$1" "$ROOT"/crates/*/src || true; } | wc -l
}

static() {
  local bin="${CARGO_HOST_DIR:-$HOME/docker-data/devbox/cargo}/target/$SLOT/release/ctnode"
  cargo_box build --release --offline -p ctnode >&2
  judge static bin_default_bytes "$(stat -c %s "$bin")"
  cargo_box build --release --offline -p ctnode --no-default-features --features front-mcp >&2
  judge static bin_front_mcp_bytes "$(stat -c %s "$bin")"
  local code test dups
  read -r code test < <(loc)
  judge static loc_code "$code"
  judge static loc_test "$test"
  judge static shortcut_count "$(count 'shortcut:')"
  judge static allow_dead_code_count "$(count 'allow\([^)]*dead_code')"
  # crates resolved in more than one version (normal deps of ctnode)
  dups="$(cargo_box tree --offline -p ctnode -e normal --prefix none |
    awk '$2 ~ /^v/ && !seen[$1" "$2]++ { n[$1]++ } END { d=0; for (c in n) if (n[c]>1) d++; print d }')"
  judge static dup_crates "$dups"
  [ "${BUDGET_SKIP_TESTS:-}" = 1 ] || tests
}

# both feature sets, so cfg(not(feature)) tests cannot rot unnoticed
tests() {
  cargo_box test --offline -p ctnode -p ctcommon >&2 || { echo "FAIL  tests: default features"; fail=1; }
  cargo_box test --offline -p ctnode -p ctcommon --no-default-features --features ctnode/channel-stable >&2 ||
    { echo "FAIL  tests: stable features"; fail=1; }
}

dynamic() {
  local key
  [ -r "$1" ] || usage
  while read -r key; do
    judge dynamic "$key" "$(awk -v k="$key" '$1==k {v=$2} END {print v}' "$1")"
  done < <(awk '/^\[/{on=($1=="[dynamic]"); next} on && $2=="=" {print $1}' "$BUDGET")
}

case "${1:-}" in
  --static) static ;;
  --dynamic) [ -n "${2:-}" ] || usage; dynamic "$2" ;;
  *) usage ;;
esac
exit "$fail"
