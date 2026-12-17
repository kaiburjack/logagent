#!/bin/sh
# Runs the bounded proofs in tests/cbmc/, with the CBMC version that
# tools/images.Dockerfile pins:
#
#   scripts/cbmc.sh                    every proof
#   scripts/cbmc.sh cri_parse.c        only the named proofs
#   CONTAINER_ENGINE=podman scripts/cbmc.sh
#
# A proof is a small program that calls one function of src/ with every
# possible input up to a given size. CBMC checks all inputs at once, not
# chosen samples. It either shows that no such input reads or writes outside
# an object, overflows, or violates the proof's assertions, or it prints an
# input that does. Tests and fuzzers cannot prove this. The proof holds only
# up to the size it names. tests/cbmc/README.md lists what is proved and what
# is not.
#
# CBMC's parser does not support a few constructs that these sources use, so
# CBMC reads a copy rewritten by tests/cbmc/dialect.py. tests/cbmc/must-fail/
# holds false claims. The run fails if CBMC does not refute one of them.
#
# The image is built for amd64 only. On other hosts the container engine
# emulates it, several times slower. A proof that has no result after
# CBMC_TIMEOUT seconds (1800) fails, and the container is limited to
# CBMC_MEMORY (8g). A proof that exceeds either limit must be made smaller.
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
    # shellcheck disable=SC2046 # one word a proof: their names have no spaces
    set -- $(cd "$work/proofs" && ls ./*.c must-fail/*.c)
fi
"$engine" run --rm --platform linux/amd64 --memory "${CBMC_MEMORY:-8g}" \
    -e CBMC_TIMEOUT="${CBMC_TIMEOUT:-1800}" -v "$work:/w:ro" -w /w/proofs "$image" sh run.sh "$@"
