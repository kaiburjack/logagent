#!/bin/sh
# util.c without its last section -- the statx birth-time code, the only part
# that does not build on macOS -- followed by mono.c, the clock util.c reads,
# for the benches and fuzzers that build pure modules on the workstation:
#   sh tools/perf/bench/pure-util.sh [src dir]  -> prints the file
set -e
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
SRC=${1:-$ROOT/src}
OUT=$ROOT/tools/perf/data/work/util_pure-$(echo "$SRC" | cksum | cut -d' ' -f1).c
mkdir -p "$(dirname "$OUT")"
cut=$(grep -n -- '-- identity --' "$SRC/util.c" | head -1 | cut -d: -f1)
head -n $((cut - 1)) "$SRC/util.c" > "$OUT"
# A tree from before the clock had a file of its own has it in util.c.
[ -f "$SRC/mono.c" ] && cat "$SRC/mono.c" >> "$OUT"
echo "$OUT"
