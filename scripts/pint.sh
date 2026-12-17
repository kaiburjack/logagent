#!/bin/sh
# Runs pint on the chart's alert rules, with .pint.hcl. The pint version is
# the one pinned in tools/images.Dockerfile.
#
#   scripts/pint.sh
#   CONTAINER_ENGINE=podman scripts/pint.sh
#   scripts/pint.sh --live http://host.containers.internal:9090
#
# Without --live, pint runs only the checks that need no server. CI runs this
# mode. With --live, pint also queries the Prometheus at that address. That
# Prometheus must scrape a fleet and be reachable from inside the container.
# pint then checks that each series a rule reads exists, and whether it is a
# counter or a gauge. The result depends on what that fleet has seen so far,
# so this mode is for a person to review, not a pass/fail check.
#
# tools/perf/rules-test.sh tests how the rules behave on made-up series.
set -e
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-docker}
image=$(sed -nE 's/^FROM ([^ ]+) AS pint$/\1/p' tools/images.Dockerfile)
[ -n "$image" ] || {
    echo "pint.sh: tools/images.Dockerfile names no pint image" >&2
    exit 2
}
rules=charts/logagent/files/prometheus-rules.yaml
work=$(mktemp -d "${TMPDIR:-/tmp}/pint.XXXXXX")
trap 'rm -rf "$work"' EXIT
cp .pint.hcl "$work/pint.hcl"
offline=--offline
if [ "${1:-}" = --live ]; then
    [ -n "${2:-}" ] || {
        echo "usage: scripts/pint.sh [--live URL]" >&2
        exit 2
    }
    printf '\nprometheus "live" {\n  uri     = "%s"\n  timeout = "60s"\n}\n' "$2" >> "$work/pint.hcl"
    offline=
fi
# shellcheck disable=SC2086 # $offline is one flag or none
"$engine" run --rm -v "$PWD:/src:ro" -v "$work:/etc/pint:ro" -w /src "$image" \
    pint --no-color --config /etc/pint/pint.hcl $offline lint "$rules"
