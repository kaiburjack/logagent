#!/bin/sh
# The integration suite RUNS times with LOAD busy loops beside it, in the
# builder: what a contended CI runner does to the cases with timing in them.
# A case that fails here and passes alone is waiting on a clock where it
# should be waiting on the agent.
#
#   scripts/devpod.sh run 'RUNS=3 sh tools/perf/itest-loaded.sh'
#   scripts/devpod.sh run 'RUNS=5 LOAD=12 sh tools/perf/itest-loaded.sh "k8s"'
#
# LOAD is the number of busy loops (default: the processors there are to run
# on, so the suite gets about half of them). ITEST and BIN name the runner
# and the agent. Arguments go to the runner: a substring of the case names.
# Each run's output is kept in tools/perf/data/itest-loaded/.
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
# Waited for as well as stopped: the builder's first process collects nobody,
# and a loop this script left behind would hold a process id until the pod
# is restarted.
# shellcheck disable=SC2086 # the ids are words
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
