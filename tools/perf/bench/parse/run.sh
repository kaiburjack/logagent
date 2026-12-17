#!/bin/sh
# Counts the instructions per parse_line for the five line shapes in bench.c,
# natively on the macOS workstation (instructions retired, from
# /usr/bin/time -l):
#   sh tools/perf/bench/parse/run.sh [src dir] [tag] [arm64|x86_64]
# src dir defaults to the tree. tools/perf/bench/oldsrc.sh <rev> creates one
# for an older revision. x86_64 runs under Rosetta, which counts translated
# code, so compare x86_64 counts only with each other.
set -e
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/../../../.." && pwd)
SRC=${1:-$ROOT/src}; TAG=${2:-tree}; ARCH=${3:-arm64}
W=$ROOT/tools/perf/data/work; mkdir -p $W
U=$(sh $D/../pure-util.sh "$SRC")
clang -std=c2y -O3 -arch $ARCH -I"$SRC" -o $W/parse-bench.$TAG.$ARCH $D/bench.c "$SRC/json.c" "$SRC/parse.c" \
    "$SRC/record.c" "$U" $D/stubs.c -w
B=$W/parse-bench.$TAG.$ARCH
base=$( { /usr/bin/time -l $B 0 0 >/dev/null; } 2>&1 | awk '/instructions retired/{print $1}')
for i in 0 1 2 3 4; do
    t=$( { /usr/bin/time -l $B $i 200000 >/dev/null; } 2>&1 | awk '/instructions retired/{print $1}')
    printf "%s %s line %d: %6d instructions\n" "$TAG" "$ARCH" $i $(( (t - base) / 200000 ))
done
