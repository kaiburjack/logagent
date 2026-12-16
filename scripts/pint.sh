#!/bin/sh
# pint over the chart's alert rules, at the version tools/images.Dockerfile
# pins, with .pint.hcl:
#
#   scripts/pint.sh
#   CONTAINER_ENGINE=podman scripts/pint.sh
#   scripts/pint.sh --live http://host.containers.internal:9090
#
# Without --live it runs the checks that need no server, which is what CI
# runs. With it, pint also asks the Prometheus at that address -- one that
# scrapes a fleet, reached from inside the container -- whether each series a
# rule reads exists and whether it is a counter or a gauge. What it then says
# of a series depends on what that fleet has met, so it is a look for a
# person, not a gate.
#
# What the rules do with made-up series is tools/perf/rules-test.sh's to say.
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
