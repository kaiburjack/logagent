#!/bin/sh
set -e
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/../../../.." && pwd)
SRC=${1:-$ROOT/src}; TAG=${2:-tree}; ARCH=${3:-arm64}
W=$ROOT/tools/perf/data/work; mkdir -p $W
U=$(sh $D/../pure-util.sh "$SRC")
B=$W/redact-bench.$TAG.$ARCH
clang -std=c2y -O3 -arch $ARCH -I"$SRC" -o $B $D/rbench.c "$SRC/redact.c" "$U" -w
base=$( { /usr/bin/time -l $B 0 0 >/dev/null; } 2>&1 | awk '/instructions retired/{print $1}')
for m in 0 1 3 4 5 6; do
    t=$( { /usr/bin/time -l $B $m 200000 >/dev/null; } 2>&1 | awk '/instructions retired/{print $1}')
    printf "%s %s mode %d: %6d instructions\n" "$TAG" "$ARCH" $m $(( (t - base) / 200000 ))
done
