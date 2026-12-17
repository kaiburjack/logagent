#!/bin/sh
# Compares logagent with another node agent that does the same work, on every
# node over the same SECS seconds. The other agent is Fluent Bit
# (deploy/dev/fluentbit-agent.yaml), or with OTHER=otel the OpenTelemetry
# Collector (deploy/dev/otel-agent.yaml). Reports processor time from
# schedstat, wakeups, resident and peak memory, and the lines each agent read
# in the window.
#   sh tools/perf/live/compare.sh [secs]
#   OTHER=otel sh tools/perf/live/compare.sh [secs]
# Runs on the workstation. Reads each kind node container's /proc through
# podman, and each agent's own counters through a port-forward.
SECS=${1:-60}
OTHER=${OTHER:-fluentbit}
case $OTHER in
  fluentbit) OTHER_NAME=fluent-bit OTHER_PROC=fluent-bit OTHER_NS=fluentbit-agent OTHER_PORT=2020
             OTHER_PATH=/api/v1/metrics/prometheus OTHER_PAT='^fluentbit_input_records_total[{]name="tail[.]0"' ;;
  otel)      OTHER_NAME=otelcol-contrib OTHER_PROC=otelcol-contrib OTHER_NS=otel-agent OTHER_PORT=8888
             OTHER_PATH=/metrics OTHER_PAT='^otelcol_receiver_accepted_log_records' ;;
  *) echo "OTHER is fluentbit or otel" >&2; exit 2 ;;
esac
NODES="logagent-control-plane logagent-worker logagent-worker2 logagent-worker3 logagent-worker4 logagent-worker5"
W=$(mktemp -d)
K="kubectl --context kind-logagent"

# Sums over all threads. logagent has one thread and the others have several,
# and /proc/<pid>/schedstat counts only the first thread.
sample() { # node pid -> "sched vol rssKB hwmKB"
  [ -n "$2" ] || { echo "0 0 0 0"; return; }
  podman exec $1 sh -c "s=\$(cat /proc/$2/task/*/schedstat | awk '{s += \$1} END {printf \"%d\", s}'); v=\$(cat /proc/$2/task/*/status | awk '/^voluntary_ctxt_switches/{s += \$2} END {printf \"%d\", s}'); r=\$(awk '/^VmRSS/{print \$2}' /proc/$2/status); h=\$(awk '/^VmHWM/{print \$2}' /proc/$2/status); echo \$s \$v \$r \$h"
}

# Sums the lines read by all agents of one kind: logagent's own counter, or
# the other agent's input count. Uses one port-forward per pod, one pod at a
# time.
lines() { # kind -> total
  total=0
  if [ "$1" = logagent ]; then
    pods=$($K -n logagent-dev get pods -o name | grep -v control-plane)
    ns=logagent-dev port=9550 path=/metrics pat='^logagent_lines_read_total'
  else
    pods=$($K -n $OTHER_NS get pods -o name)
    ns=$OTHER_NS port=$OTHER_PORT path=$OTHER_PATH pat=$OTHER_PAT
  fi
  for p in $pods; do
    $K -n $ns port-forward $p 19990:$port >/dev/null 2>&1 &
    pf=$!
    i=0
    until curl -s -o /dev/null localhost:19990$path || [ $i -gt 50 ]; do i=$((i + 1)); done
    # The value is the field after the labels. Fluent Bit writes a timestamp
    # after the value, so the last field would be the timestamp.
    n=$(curl -s localhost:19990$path | awk -v p="$pat" '$0 ~ p {sub(/^[^ ]*[}] /, ""); s += $1} END {printf "%d", s}')
    kill $pf 2>/dev/null; wait $pf 2>/dev/null
    total=$((total + ${n:-0}))
  done
  echo $total
}

for n in $NODES; do
  podman exec $n sh -c 'for p in $(pgrep -x logagent); do tr "\0" " " < /proc/$p/cmdline | grep -q control-plane || echo $p; done' > $W/la.$n 2>/dev/null
  podman exec $n sh -c "pgrep -x $OTHER_PROC" > $W/oc.$n 2>/dev/null
done
la0=$(lines logagent); oc0=$(lines other)
for n in $NODES; do
  # shellcheck disable=SC2046 # PID lists, split on purpose
  sample $n $(cat $W/la.$n) > $W/la.a.$n
  # shellcheck disable=SC2046 # PID lists, split on purpose
  sample $n $(cat $W/oc.$n) > $W/oc.a.$n
done
t0=$(date +%s)
while [ $(($(date +%s) - t0)) -lt $SECS ]; do sleep 1; done
for n in $NODES; do
  # shellcheck disable=SC2046 # PID lists, split on purpose
  sample $n $(cat $W/la.$n) > $W/la.b.$n
  # shellcheck disable=SC2046 # PID lists, split on purpose
  sample $n $(cat $W/oc.$n) > $W/oc.b.$n
done
la1=$(lines logagent); oc1=$(lines other)

printf "%-24s %32s   %32s\n" "" "logagent" "$OTHER_NAME"
printf "%-24s %8s %8s %7s %7s   %8s %8s %7s %7s\n" "node" "cpu us/s" "wakeup/s" "rss MB" "hwm MB" \
  "cpu us/s" "wakeup/s" "rss MB" "hwm MB"
for n in $NODES; do
  paste -d' ' $W/la.a.$n $W/la.b.$n $W/oc.a.$n $W/oc.b.$n | awk -v n=$n -v t=$SECS '{
    printf "%-24s %8d %8d %7.1f %7.1f   %8d %8d %7.1f %7.1f\n", n,
      ($5 - $1) / t / 1000, ($6 - $2) / t, $7 / 1024, $8 / 1024,
      ($13 - $9) / t / 1000, ($14 - $10) / t, $15 / 1024, $16 / 1024 }'
done | tee $W/rows
awk '{for (i = 2; i <= 9; i++) s[i] += $i}
     END {printf "%-24s %8d %8d %7.1f %7.1f   %8d %8d %7.1f %7.1f\n", "all nodes",
          s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9]}' $W/rows
echo "lines read in the window: logagent $((la1 - la0)), $OTHER_NAME $((oc1 - oc0))"
rm -rf $W
