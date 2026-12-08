#!/usr/bin/env bash
# Sourced by cargo.sh / it-node.sh. Deprecated CTMGR_* env vars still work for one version: copied to CTNODE_* with a warning.
while IFS= read -r _old; do
  _new="CTNODE_${_old#CTMGR_}"
  if [ -z "${!_new+x}" ]; then
    echo "warning: $_old is deprecated, use $_new (CTMGR_* is read for one more version)" >&2
    export "$_new=${!_old}"
  fi
done < <(compgen -e | grep '^CTMGR_' || true)
unset _old _new
