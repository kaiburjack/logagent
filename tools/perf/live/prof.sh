#!/bin/sh
exec podman run --rm --privileged --pid=host --net=host \
  -v /sys/kernel/debug:/sys/kernel/debug -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /sys/fs/cgroup:/sys/fs/cgroup -v /tmp/prof:/out \
  localhost/logagent-prof:41 sh -c "$*"
