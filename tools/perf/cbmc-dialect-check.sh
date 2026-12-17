#!/bin/sh
# tests/cbmc/dialect.py rewrites the sources so that CBMC's parser can read
# them, so a proof is a proof of the rewritten text. This script checks that
# the rewritten text means the same as the original. It copies the tree,
# rewrites src/ in the copy, builds it with the project's own compiler (which
# accepts both the older and the newer spellings), and runs the whole unit
# suite on it. Run it in the builder:
#
#   scripts/devpod.sh run 'cd /work && sh tools/perf/cbmc-dialect-check.sh'
#
# The build is without TLS, because the modules the proofs cover do not use
# it, and the vendored TLS library is most of a build. Warnings are off,
# because the rewritten text is not written to pass them. Examples are two
# constants of two unnamed enums compared, and an octal number in the old
# spelling. What matters is what the suites compute. DIALECT names another
# rewriter. That is how this check is tested with a rewriter that changes a
# meaning.
set -e
cd "$(dirname "$0")/../.."
copy=${TMPDIR:-/tmp}/cbmc-dialect-check
rm -rf "$copy"
mkdir -p "$copy"
tar --exclude=./build --exclude='./build-*' --exclude=./.git --exclude=./tools/perf/data \
    -cf - . | (cd "$copy" && tar xf -)
python3 "${DIALECT:-tests/cbmc/dialect.py}" "$copy/src" src/*.c src/*.h
rewritten=$(cd "$copy" && for f in src/*.c src/*.h; do cmp -s "$f" "$OLDPWD/$f" || echo "$f"; done | wc -l)
[ "$rewritten" -gt 0 ] || {
    echo "cbmc-dialect-check: nothing was rewritten" >&2
    exit 1
}
cd "$copy"
jobs=$(sh scripts/cpus.sh)
make -j"$jobs" TLS=0 WARNINGS=-w build-notls/unit_tests > build.log 2>&1 || {
    grep -E ' error: ' build.log | head -20
    echo "cbmc-dialect-check: the rewritten sources do not build" >&2
    exit 1
}
make TLS=0 WARNINGS=-w test > test.log 2>&1 || {
    grep -E '^  FAIL|checks, [0-9]+ failures' test.log | head -20
    echo "cbmc-dialect-check: the unit suite fails on the rewritten sources" >&2
    exit 1
}
echo "cbmc-dialect-check: $rewritten files rewritten, $(grep -E 'checks, [0-9]+ failures' test.log | tail -1)"
cd / && rm -rf "$copy"
