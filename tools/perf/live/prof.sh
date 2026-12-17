#!/bin/sh
# Runs a command in the privileged profiling container, in the podman VM's PID
# namespace, so that perf, strace and bpftrace see every process of the kind
# cluster. That includes the dev fleet's agents and the builder's replica:
#   sh tools/perf/live/prof.sh 'perf record -F 9999 -p <pid> -o /out/x.perf -- sleep 30'
# /out is /tmp/prof in the VM. The VM has no hardware counters. cpu-clock
# sampling works, and call graphs need a frame-pointer build (see README.md).
# To find the node of a pid, read NODE_NAME in /proc/<pid>/environ.
exec podman run --rm --privileged --pid=host --net=host \
  -v /sys/kernel/debug:/sys/kernel/debug -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /sys/fs/cgroup:/sys/fs/cgroup -v /tmp/prof:/out \
  localhost/logagent-prof:41 sh -c "$*"
