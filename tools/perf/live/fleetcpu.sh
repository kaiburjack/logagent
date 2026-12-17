#!/bin/sh
# Measures every dev-fleet agent (not the control plane) over SECS seconds:
# processor time from schedstat, wakeups, minor page faults, reads, writes and
# memory.
#   sh tools/perf/live/fleetcpu.sh [secs]
# Runs on the workstation. Reads each kind node container's /proc through
# podman.
SECS=${1:-60}
NODES="logagent-control-plane logagent-worker logagent-worker2 logagent-worker3 logagent-worker4 logagent-worker5"
W=$(mktemp -d)
sample() { # node pid -> "sched vol invol minflt rss hwm syscr syscw"
  podman exec $1 sh -c "s=\$(awk '{print \$1}' /proc/$2/schedstat); f=\$(awk '{print \$10}' /proc/$2/stat); v=\$(awk '/^voluntary_ctxt_switches/{print \$2}' /proc/$2/status); nv=\$(awk '/^nonvoluntary_ctxt_switches/{print \$2}' /proc/$2/status); r=\$(awk '/^VmRSS/{print \$2}' /proc/$2/status); h=\$(awk '/^VmHWM/{print \$2}' /proc/$2/status); cr=\$(awk '/^syscr/{print \$2}' /proc/$2/io); cw=\$(awk '/^syscw/{print \$2}' /proc/$2/io); echo \$s \$v \$nv \$f \$r \$h \$cr \$cw"
}
for n in $NODES; do
  podman exec $n sh -c 'for p in $(pgrep -x logagent); do tr "\0" " " < /proc/$p/cmdline | grep -q control-plane || echo $p; done' > $W/pid.$n 2>/dev/null
done
# shellcheck disable=SC2046 # PID lists, split on purpose
for n in $NODES; do sample $n $(cat $W/pid.$n) > $W/a.$n; done
sleep $SECS
for n in $NODES; do
  # shellcheck disable=SC2046
  sample $n $(cat $W/pid.$n) > $W/b.$n
  paste -d' ' $W/a.$n $W/b.$n | awk -v n=$n -v t=$SECS '{
    printf "%-24s cpu_us/s=%5d wakeups/s=%3d faults/s=%4d reads/s=%3d writes/s=%3d rssKB=%5d hwmKB=%5d\n",
      n, ($9 - $1) / t / 1000, ($10 - $2) / t, ($12 - $4) / t, ($15 - $7) / t, ($16 - $8) / t, $13, $14 }'
done
rm -rf $W
