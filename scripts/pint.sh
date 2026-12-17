#!/bin/sh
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
# shellcheck disable=SC2086
"$engine" run --rm -v "$PWD:/src:ro" -v "$work:/etc/pint:ro" -w /src "$image" \
    pint --no-color --config /etc/pint/pint.hcl $offline lint "$rules"
