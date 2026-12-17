#!/bin/sh
# Runs the integration tests many times on fewer processors than the machine
# has, as a CI runner does, and counts the failed cases by name. A case that
# fails one pass in twenty here makes a CI run fail every few days.
#
#   sh tools/perf/drills/flakedrill.sh [RUNS] [CPUS]
#
# Runs RUNS passes (default 10) of `make itest`. Each pass is pinned with
# taskset to the first CPUS processors (default 4, as on a GitHub runner).
# test_cpus() sizes the job count from that number. ASAN=1 in the
# environment runs the sanitizer build. LOGAGENT_ITEST_JOBS sets the job
# count directly, to run more cases per processor than CI ever does. Logs go
# to tools/perf/data/flakedrill/.
set -u

runs=${1:-10}
cpus=${2:-4}
set --
label=cpus$cpus
if [ -n "${ASAN:-}" ]; then
    set -- ASAN=1
    label=$label-asan
fi
if [ -n "${LOGAGENT_ITEST_JOBS:-}" ]; then
    label=$label-jobs$LOGAGENT_ITEST_JOBS
fi
dir=tools/perf/data/flakedrill/$label
mkdir -p "$dir"
rm -f "$dir"/run-*.log

failed=0
i=1
while [ "$i" -le "$runs" ]; do
    log=$dir/run-$i.log
    start=$(date +%s)
    if taskset -c "0-$((cpus - 1))" make --no-print-directory "$@" itest > "$log" 2>&1; then
        verdict=ok
    else
        verdict=FAIL
        failed=$((failed + 1))
    fi
    echo "$verdict  $label pass $i  $(($(date +%s) - start))s  $(grep -E 'checks, [0-9]+ failures' "$log" | tail -1)"
    i=$((i + 1))
done

echo "$label: $failed of $runs passes failed"
grep -h -E '^  FAIL ' "$dir"/run-*.log | sed -E 's/ \(.*//' | sort | uniq -c | sort -rn
