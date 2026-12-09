#!/usr/bin/env bash
# Hard upper resource bounds for every test/build/e2e run (sourced by the other scripts). Needs no root.
# Each value has a default and an env override; all are printed once per top-level run.
#   CT_JOBS=6 cargo build jobs   CT_TEST_THREADS=2 test threads   CT_CPU_QUOTA=600% (systemd CPUQuota / podman --cpus)
#   CT_MEM_MAX=6G (RAM cap, swap 0)   CT_TASKS_MAX=2048   CT_IO_WEIGHT=low (low=10, default=100, or 1..10000)
#   Load guard (PSI, not loadavg: throttled runnable threads inflate loadavg):
#   CT_LOAD_GUARD=1 (0 disables)  CT_LOAD_WAIT=300 (s)  CT_PSI_CPU_MAX=40 (cpu some avg10)  CT_PSI_IO_MAX=30 (io some avg10)
#   CT_PSI_DIR=/proc/pressure (tests: dir with fake `cpu` and `io` files)
#   Heavy slots: CT_MAX_HEAVY=1 concurrent capped runs per host (flock in $XDG_RUNTIME_DIR), CT_SLOT_WAIT=1800 s to wait
# ct_capped <cmd...>: runs under `systemd-run --user --scope` limits + nice 10 + ionice idle; falls back to
# nice/ionice + ulimit -v when the user manager is not usable. Podman containers also get explicit
# --cpus/--memory/--pids-limit/--cpu-shares via CT_PODMAN_LIMITS (rootless podman puts containers in their own scope, outside ours).
CT_JOBS="${CT_JOBS:-6}" CT_TEST_THREADS="${CT_TEST_THREADS:-2}" CT_CPU_QUOTA="${CT_CPU_QUOTA:-600%}"
CT_MEM_MAX="${CT_MEM_MAX:-6G}" CT_TASKS_MAX="${CT_TASKS_MAX:-2048}" CT_IO_WEIGHT="${CT_IO_WEIGHT:-low}"
CT_LOAD_GUARD="${CT_LOAD_GUARD:-1}" CT_LOAD_WAIT="${CT_LOAD_WAIT:-300}" CT_PSI_DIR="${CT_PSI_DIR:-/proc/pressure}"
CT_PSI_CPU_MAX="${CT_PSI_CPU_MAX:-40}" CT_PSI_IO_MAX="${CT_PSI_IO_MAX:-30}"
CT_CPUS="$(awk -v q="${CT_CPU_QUOTA%\%}" 'BEGIN{printf "%.2f", q/100}')"
case "$CT_IO_WEIGHT" in low) CT_IO_W=10 ;; default) CT_IO_W=100 ;; *) CT_IO_W="$CT_IO_WEIGHT" ;; esac
export CT_JOBS CT_TEST_THREADS CT_CPU_QUOTA CT_MEM_MAX CT_TASKS_MAX CT_IO_WEIGHT CT_LOAD_GUARD CT_LOAD_WAIT CT_PSI_DIR CT_PSI_CPU_MAX CT_PSI_IO_MAX
# flags for `podman run` (cargo container); low cpu weight so the desktop wins under contention
# shellcheck disable=SC2034 # used by the sourcing scripts
CT_PODMAN_LIMITS=(--cpus "$CT_CPUS" --cpu-shares 64 --memory "$CT_MEM_MAX" --memory-swap "$CT_MEM_MAX" --pids-limit "$CT_TASKS_MAX")

_ct_kb() { # 8G / 512M / 100K / bytes -> KiB
  local v="${1%[bB]}" n u
  n="${v%[kKmMgG]}" u="${v#"$n"}"
  case "$u" in k|K) echo "$n" ;; m|M) echo $((n * 1024)) ;; g|G) echo $((n * 1048576)) ;; *) echo $((n / 1024)) ;; esac
}

ct_scope_ok() {
  if [ -z "${_CT_SCOPE_OK:-}" ]; then
    if command -v systemd-run >/dev/null 2>&1 && timeout 20 systemd-run --user --scope --quiet true >/dev/null 2>&1; then _CT_SCOPE_OK=1; else _CT_SCOPE_OK=0; fi
  fi
  [ "$_CT_SCOPE_OK" = 1 ]
}

_ct_psi() { # _ct_psi cpu|io -> "some" avg10 (0 when the file is missing)
  sed -n 's/^some .*avg10=\([0-9.]*\).*/\1/p' "$CT_PSI_DIR/$1" 2>/dev/null | head -1 | grep . || echo 0
}

ct_load_guard() {
  [ "$CT_LOAD_GUARD" != 0 ] || return 0
  local c i waited=0
  while :; do
    c="$(_ct_psi cpu)" i="$(_ct_psi io)"
    awk -v c="$c" -v i="$i" -v cm="$CT_PSI_CPU_MAX" -v im="$CT_PSI_IO_MAX" 'BEGIN{exit !(c <= cm && i <= im)}' && return 0
    if [ "$waited" -ge "$CT_LOAD_WAIT" ]; then
      echo "limits: ABORT: PSI cpu avg10=$c (max $CT_PSI_CPU_MAX) io avg10=$i (max $CT_PSI_IO_MAX) after waiting ${CT_LOAD_WAIT}s (CT_LOAD_GUARD=0 to skip)" >&2
      return 1
    fi
    echo "limits: pressure high: cpu avg10=$c (max $CT_PSI_CPU_MAX) io avg10=$i (max $CT_PSI_IO_MAX), waiting (${waited}/${CT_LOAD_WAIT}s)" >&2
    sleep "${CT_LOAD_POLL:-5}"; waited=$((waited + ${CT_LOAD_POLL:-5}))
  done
}

ct_limits_banner() {
  [ -z "${_CT_BANNER:-}" ] || return 0
  export _CT_BANNER=1
  echo "limits: jobs=$CT_JOBS test_threads=$CT_TEST_THREADS cpu=$CT_CPU_QUOTA mem=$CT_MEM_MAX swap=0 tasks=$CT_TASKS_MAX io=$CT_IO_WEIGHT psi_guard=$CT_LOAD_GUARD(cpu<=$CT_PSI_CPU_MAX io<=$CT_PSI_IO_MAX wait ${CT_LOAD_WAIT}s)" >&2
}

# Host-wide heavy-run slots: at most CT_MAX_HEAVY (default 1) capped runs at once, across all worktrees/sessions.
# The lock fd lives as long as the calling script; nested scripts (e2e -> build-images) see _CT_SLOT_HELD and skip.
CT_MAX_HEAVY="${CT_MAX_HEAVY:-1}" CT_SLOT_WAIT="${CT_SLOT_WAIT:-1800}"
ct_slot_acquire() {
  [ -z "${_CT_SLOT_HELD:-}" ] || return 0
  # CTNODE_HEAVY_LOCK overrides the lock path (default is shared by every ctnode checkout on the host)
  local dir="${XDG_RUNTIME_DIR:-/tmp}" i f waited=0
  while :; do
    for ((i = 0; i < CT_MAX_HEAVY; i++)); do
      f="${CTNODE_HEAVY_LOCK:-$dir/ctnode-heavy.lock}"; [ "$CT_MAX_HEAVY" -le 1 ] || f="$f.$i"
      exec {_CT_SLOT_FD}>"$f"
      if flock -n "$_CT_SLOT_FD"; then export _CT_SLOT_HELD="$f" _CT_SLOT_FD; echo "limits: heavy slot acquired ($f)" >&2; return 0; fi
      exec {_CT_SLOT_FD}>&-
    done
    if [ "$waited" -ge "$CT_SLOT_WAIT" ]; then
      echo "limits: ABORT: no heavy slot after ${CT_SLOT_WAIT}s (another heavy run holds $dir/ctnode-heavy.lock*; CT_MAX_HEAVY=$CT_MAX_HEAVY, CT_SLOT_WAIT to extend)" >&2
      return 1
    fi
    [ "$waited" != 0 ] || echo "limits: waiting for heavy slot (another heavy run is active; max $CT_MAX_HEAVY, wait up to ${CT_SLOT_WAIT}s)" >&2
    sleep "${CT_SLOT_POLL:-2}"; waited=$((waited + ${CT_SLOT_POLL:-2}))
  done
}

ct_capped() {
  ct_limits_banner
  ct_slot_acquire || return 1
  : "${_CT_SLOT_FD:=99}" # children never inherit the lock fd (a long-lived conmon would pin the slot)
  ct_load_guard || return 1
  if ct_scope_ok; then
    nice -n 10 ionice -c3 systemd-run --user --scope --quiet -p "CPUQuota=$CT_CPU_QUOTA" -p "MemoryMax=$CT_MEM_MAX" \
      -p MemorySwapMax=0 -p "TasksMax=$CT_TASKS_MAX" -p "IOWeight=$CT_IO_W" "$@" {_CT_SLOT_FD}>&-
  else
    [ -n "${_CT_WARNED:-}" ] || { echo "limits: WARNING systemd-run --user unusable; fallback nice/ionice + ulimit -v (no CPU/pids cap)" >&2; export _CT_WARNED=1; }
    ( ulimit -v "$(_ct_kb "$CT_MEM_MAX")"; exec nice -n 10 ionice -c3 "$@" {_CT_SLOT_FD}>&- )
  fi
}
