#!/bin/sh
set -u
RUNS=${RUNS:-3}
LOAD=${LOAD:-$(sh scripts/cpus.sh)}
ITEST=${ITEST:-build/itest}
BIN=${BIN:-build/logagent}
OUT=tools/perf/data/itest-loaded
mkdir -p "$OUT"

pids=""
i=0
while [ "$i" -lt "$LOAD" ]; do
    sh -c 'while :; do :; done' &
    pids="$pids $!"
    i=$((i + 1))
done
# shellcheck disable=SC2086
trap 'kill $pids 2>/dev/null; wait $pids 2>/dev/null' EXIT
trap 'exit 130' INT TERM

r=1
bad=0
while [ "$r" -le "$RUNS" ]; do
    start=$(date +%s)
    "$ITEST" "$BIN" "$@" > "$OUT/run-$r.out" 2>&1 || bad=$((bad + 1))
    echo "run $r: $(tail -1 "$OUT/run-$r.out") in $(($(date +%s) - start))s"
    grep ' FAIL ' "$OUT/run-$r.out" | sort -u | cut -c1-200
    r=$((r + 1))
done
exit "$bad"
