#!/bin/sh
# Pod churn, end to end: pods appear, log a little, and are deleted, over and
# over -- the pattern a CI namespace or a cronjob-heavy node produces. What
# this measures is whether anything the agent keeps grows with the *history*
# of pods rather than with the number that exist right now.
#
#   scripts/devpod.sh run "sh scripts/churndrill.sh"
#   scripts/devpod.sh run "WM=true sh scripts/churndrill.sh"  # workload metrics on
#
# Reading the table: `blocks` (logagent_alloc_blocks_live), `heap` (bytes in
# use) and `rss` must be flat across generations once the first one has paid
# the fixed costs; `files` must return to zero between generations, or sources
# are not being reaped; `positions` must stay one generation's size, or the
# checkpoint is keeping the dead; `series` is the exposition line count.
#
# With WM=false everything is flat. With WM=true, `blocks`, `heap` and
# `series` climb by one workload's worth of series per generation -- that is
# the documented cost of enrich.workload_metrics on a churny node (series are
# never retired; the table caps at 4096 and says so), not a leak: label
# values are interned, so the climb is series structs in a static table, and
# it stops at the cap.
set -e
ulimit -n 4096 2>/dev/null || true
R=/tmp/churndrill
G=${G:-8}     # generations
P=${P:-6}     # pods per generation
L=${L:-30}    # lines per pod
WM=${WM:-false}
rm -rf $R; mkdir -p $R/pods

cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: beginning
  rotated_linger: 300ms
enrich:
  workload_metrics: $WM
sinks:
  - { name: out, type: stdout, path: /dev/null }
routes:
  - { match: {}, sinks: [out] }
YAML

./build/logagent -c $R/config.yaml -p $R/positions -a 127.0.0.1:19631 -l warn \
    >/dev/null 2>$R/err &
PID=$!
trap 'kill -TERM $PID 2>/dev/null' EXIT
sleep 1

m() { wget -qO- http://127.0.0.1:19631/metrics 2>/dev/null; }

sample() {
    blocks=$(m | awk '$1 ~ /^logagent_alloc_blocks_live/ { print $2 }')
    heap=$(m | grep '^logagent_heap_bytes{' | grep -F 'state="in_use"' | awk '{ print $2 }')
    files=$(m | awk '$1 ~ /^logagent_files_open/ { print $2 }')
    series=$(m | grep -c '^logagent_' || true)
    rss=$(awk '/^VmRSS/ { print $2 }' /proc/$PID/status)
    pos=$(wc -c < $R/positions 2>/dev/null || echo 0)
    printf '%4s %8s %10s %9s %6s %7s %10s\n' "$1" "$blocks" "$heap" "$rss" "$files" "$series" "$pos"
}

printf '%4s %8s %10s %9s %6s %7s %10s\n' gen blocks heap rss_kb files series positions
total=0
g=0
while [ $g -lt $G ]; do
    g=$((g + 1))
    i=0
    while [ $i -lt $P ]; do
        i=$((i + 1))
        d=$R/pods/churn_gen${g}-pod${i}_$(printf '%04d%04d-0000-0000-0000-000000000000' $g $i)/app
        mkdir -p "$d"
        j=0
        while [ $j -lt $L ]; do
            j=$((j + 1))
            printf '2026-08-27T10:00:00.000000000Z stdout F pod %d of generation %d says line %d\n' \
                "$i" "$g" "$j" >> "$d/0.log"
        done
    done
    total=$((total + P * L))

    waited=0
    while [ $waited -lt 300 ]; do
        read_so_far=$(m | awk '/^logagent_lines_read_total/ { s += $2 } END { printf "%d", s + 0 }')
        [ "${read_so_far:-0}" -ge "$total" ] && break
        sleep 0.2
        waited=$((waited + 1))
    done

    rm -rf $R/pods/churn_gen${g}-*
    sleep 0.4 # retire, linger, reap: just past the 300ms linger

    if [ $g -eq 1 ] || [ $((g % 2)) -eq 0 ]; then
        sample $g
    fi
done

sleep 2
sample end
