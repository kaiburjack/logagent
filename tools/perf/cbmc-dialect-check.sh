#!/bin/sh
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
