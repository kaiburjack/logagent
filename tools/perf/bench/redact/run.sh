#!/bin/sh
# Counts the instructions of the pipeline's masking of allocdrill's JSON line,
# with the GKE manifest's keys and shapes, and of its parts. Runs natively on
# the macOS workstation:
#   sh tools/perf/bench/redact/run.sh [src dir] [tag] [arm64|x86_64]
# Modes: 0 the whole line (message and two fields), 1 redact_may_mask on
# "200", 3 redact_may_mask on the 22-byte message, 4 the scalar
# redact_may_mask_by on it, 5 redact_may_mask on a 22-byte text of digits,
# 6 redact_may_mask on a 41-byte text.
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
