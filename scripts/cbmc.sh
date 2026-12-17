#!/bin/sh
set -e
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-docker}
image=$(sed -nE 's/^FROM ([^ ]+) AS cbmc$/\1/p' tools/images.Dockerfile)
[ -n "$image" ] || {
    echo "cbmc.sh: tools/images.Dockerfile names no cbmc image" >&2
    exit 2
}
work=$(mktemp -d "${TMPDIR:-/tmp}/cbmc.XXXXXX")
trap 'rm -rf "$work"' EXIT
python3 tests/cbmc/dialect.py "$work/src" src/*.c src/*.h
mkdir -p "$work/proofs/must-fail"
cp tests/cbmc/*.c tests/cbmc/run.sh "$work/proofs/"
cp tests/cbmc/must-fail/*.c "$work/proofs/must-fail/"
chmod -R a+rX "$work"
if [ $# -eq 0 ]; then
    # shellcheck disable=SC2046
    set -- $(cd "$work/proofs" && ls ./*.c must-fail/*.c)
fi
"$engine" run --rm --platform linux/amd64 --memory "${CBMC_MEMORY:-8g}" \
    -e CBMC_TIMEOUT="${CBMC_TIMEOUT:-1800}" -v "$work:/w:ro" -w /w/proofs "$image" sh run.sh "$@"
