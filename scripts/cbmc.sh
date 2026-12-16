#!/bin/sh
# The bounded proofs of tests/cbmc/, with CBMC at the version
# tools/images.Dockerfile pins:
#
#   scripts/cbmc.sh                    every proof
#   scripts/cbmc.sh cri_parse.c        the ones named
#   CONTAINER_ENGINE=podman scripts/cbmc.sh
#
# A proof is a small program that calls one function of src/ with every
# input up to a size -- the bytes are not chosen, they are all of them at
# once -- and CBMC either shows that no such input reads or writes outside
# an object, overflows, or breaks what the proof asserts, or prints the
# input that does. That is a statement a test and a fuzzer cannot make; it
# holds up to the size the proof names and no further, and tests/cbmc/README.md
# lists what is proved and what is not.
#
# CBMC's parser is a few constructs short of the C these sources are
# written in, so it reads a copy rewritten by tests/cbmc/dialect.py.
# tests/cbmc/must-fail/ holds claims that are false; a run in which one of
# them is not refuted fails.
#
# The image is built for amd64 only; elsewhere the container engine runs it
# emulated, several times slower. A proof that has no answer after
# CBMC_TIMEOUT seconds (1800) has failed, and the container may hold
# CBMC_MEMORY (8g) and no more: a proof that outgrows either is one to make
# smaller, not one to wait for.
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
