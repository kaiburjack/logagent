#!/bin/sh
# Checks the alert rules and runs tools/perf/rules-test.yaml against them,
# with promtool from the Prometheus image: no promtool is needed here, only
# a container engine.
#   sh tools/perf/rules-test.sh
#   CONTAINER_ENGINE=docker sh tools/perf/rules-test.sh
cd "$(dirname "$0")/../.." || exit 1
engine=${CONTAINER_ENGINE:-podman}
image=${PROMETHEUS_IMAGE:-docker.io/prom/prometheus:latest}
exec "$engine" run --rm --entrypoint sh -v "$PWD:/repo:ro" "$image" -c '
    promtool check rules /repo/charts/logagent/files/prometheus-rules.yaml &&
    promtool test rules /repo/tools/perf/rules-test.yaml'
