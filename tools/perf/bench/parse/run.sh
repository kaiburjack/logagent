#!/bin/sh
set -e
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/../../../.." && pwd)
SRC=${1:-$ROOT/src}; TAG=${2:-tree}; ARCH=${3:-arm64}
W=$ROOT/tools/perf/data/work; mkdir -p "$W"
U=$(sh "$D/../pure-util.sh" "$SRC")
cached=
if grep -q parse_line_cached "$SRC/parse.h"; then cached=-DCACHED; fi
clang -std=c2y -O3 $cached -arch "$ARCH" -I"$SRC" -o "$W/parse-bench.$TAG.$ARCH" "$D/bench.c" "$SRC/json.c" "$SRC/parse.c" \
    "$SRC/record.c" "$U" "$D/stubs.c" -w
B=$W/parse-bench.$TAG.$ARCH
measure() {
    { /usr/bin/time -l "$B" "$1" "$2" >/dev/null; } 2>&1 |
        awk '/instructions retired/{ins=$1} /cycles elapsed/{cyc=$1}
             END {if (!ins || !cyc) exit 1; print ins, cyc}'
}
base=$(measure 0 0) || { echo "No hardware counters from /usr/bin/time -l" >&2; exit 1; }
for i in 0 1 2 3 4; do
    t=$(measure "$i" 200000)
    printf "%s %s line %d: %6d instructions %6d cycles\n" "$TAG" "$ARCH" "$i" \
        "$(( (${t% *} - ${base% *}) / 200000 ))" "$(( (${t#* } - ${base#* }) / 200000 ))"
done
