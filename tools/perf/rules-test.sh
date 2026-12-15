#!/bin/sh
# Checks the alert rules and runs three tests against them, with promtool from
# the Prometheus image: no promtool is needed here, only a container engine
# and python3.
#   - tools/perf/rules-test.yaml: what the rules do with series made up for
#     the purpose;
#   - tools/perf/rules-text.yaml: what each alert says, for each cause it can
#     name (written by tools/perf/rules-text.py);
#   - what tools/perf/dashboard-test.py writes: that each number of the
#     operations dashboard leaves green when the alerts it stands for fire,
#     and at no other time;
#   - every query of both dashboards, which scripts/metrics-doc.py --queries
#     writes as recording rules: that each is PromQL promtool can read.
#   sh tools/perf/rules-test.sh
#   CONTAINER_ENGINE=docker sh tools/perf/rules-test.sh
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
