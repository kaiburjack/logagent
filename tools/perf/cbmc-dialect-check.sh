#!/bin/sh
# tests/cbmc/dialect.py rewrites the sources for CBMC's parser, and a proof
# is then a proof of the rewritten text. This is the check that the rewritten
# text means what the original does: a copy of the tree with src/ rewritten
# in place, built by the project's own compiler -- which reads the older
# spellings as well as the newer -- and the whole unit suite run on it. In
# the builder:
#
#   scripts/devpod.sh run 'cd /work && sh tools/perf/cbmc-dialect-check.sh'
#
# Without TLS: the modules the proofs are about do not use it, and the
# vendored TLS library is most of a build. The warnings are off, since the
# rewritten text is not written to satisfy them (two constants of two
# unnamed enumerations compared, an octal number spelled the old way); what
# the suites compute is the point. DIALECT names another rewriter, which is
# how this check is shown one that changes a meaning.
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
