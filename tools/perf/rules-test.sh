#!/bin/sh
cd "$(dirname "$0")/../.." || exit 1
engine=${CONTAINER_ENGINE:-podman}
image=${PROMETHEUS_IMAGE:-docker.io/prom/prometheus:latest}
mkdir -p tools/perf/data || exit 1
python3 tools/perf/dashboard-test.py "$@" > tools/perf/data/dashboard-test.yaml || exit 1
python3 scripts/metrics-doc.py --queries > tools/perf/data/dashboard-queries.yaml || exit 1
exec "$engine" run --rm --entrypoint sh -v "$PWD:/repo:ro" "$image" -c '
    promtool check rules /repo/charts/logagent/files/prometheus-rules.yaml \
        /repo/tools/perf/data/dashboard-queries.yaml &&
    promtool test rules /repo/tools/perf/rules-test.yaml /repo/tools/perf/rules-text.yaml \
        /repo/tools/perf/data/dashboard-test.yaml'
