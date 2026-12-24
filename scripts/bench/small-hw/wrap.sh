#!/usr/bin/env bash
# Timing shim, symlinked as crun / pasta by bench.py when TRACE=1. Logs "epoch name verb phase" to $TRACE_LOG.
n=${0##*/}
verb=-
for a in "$@"; do case $a in create|start|state|delete|kill|exec) verb=$a; break;; esac; done
echo "$EPOCHREALTIME $n $verb begin" >>"$TRACE_LOG"
"/usr/bin/$n" "$@"
rc=$?
echo "$EPOCHREALTIME $n $verb end" >>"$TRACE_LOG"
exit $rc
