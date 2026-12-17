#!/bin/sh
set -e
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-docker}
image=$(sed -nE 's/^FROM ([^ ]+) AS semgrep$/\1/p' tools/images.Dockerfile)
[ -n "$image" ] || {
    echo "semgrep.sh: tools/images.Dockerfile names no semgrep image" >&2
    exit 2
}
exec "$engine" run --rm -v "$PWD:/src:ro" -w /src \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
    "$image" semgrep scan --metrics=off --disable-version-check --error \
    --max-target-bytes 5000000 \
    --config p/security-audit --config p/owasp-top-ten --config p/command-injection \
    --config p/c --config p/python --config p/github-actions --config p/dockerfile \
    --config r/bash.curl.security.curl-pipe-bash.curl-pipe-bash \
    --config r/bash.lang.security.ifs-tampering.ifs-tampering \
    --exclude-rule c.lang.security.double-free.double-free "$@"
