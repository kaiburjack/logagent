#!/bin/sh
# flakedrill.sh -- the integration tests run again and again on fewer
# processors than the machine has, the way a CI runner runs them, and the
# cases that failed counted by name. A case that fails one pass in twenty
# here is a red CI run every few days there.
#
#   sh tools/perf/drills/flakedrill.sh [RUNS] [CPUS]
#
# RUNS passes (default 10) of `make itest`, each pinned with taskset to the
# first CPUS processors (default 4, a GitHub runner's), which test_cpus()
# sizes the job count from. ASAN=1 in the environment runs the sanitizer
# build; LOGAGENT_ITEST_JOBS sets the job count outright, for more cases to
# a processor than CI ever runs. Logs go to tools/perf/data/flakedrill/.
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
