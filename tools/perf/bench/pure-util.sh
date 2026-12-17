#!/bin/sh
# Writes a copy of util.c without its last section, followed by mono.c (the
# clock that util.c reads). The last section is the statx birth-time code, the
# only part that does not build on macOS. The benches and fuzzers that build
# pure modules on the workstation compile this file:
#   sh tools/perf/bench/pure-util.sh [src dir]  -> prints the file's path
set -e
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
SRC=${1:-$ROOT/src}
OUT=$ROOT/tools/perf/data/work/util_pure-$(echo "$SRC" | cksum | cut -d' ' -f1).c
mkdir -p "$(dirname "$OUT")"
cut=$(grep -n -- '-- identity --' "$SRC/util.c" | head -1 | cut -d: -f1)
# macOS has no EUCLEAN or EREMOTEIO, which util.c's errno switch names. The
# copy defines them with their Linux values.
{
    printf '#include <errno.h>\n'
    printf '#ifndef EUCLEAN\n#define EUCLEAN 117\n#endif\n'
    printf '#ifndef EREMOTEIO\n#define EREMOTEIO 121\n#endif\n'
    head -n $((cut - 1)) "$SRC/util.c"
} > "$OUT"
# Older trees have no mono.c, because their clock is part of util.c.
[ -f "$SRC/mono.c" ] && cat "$SRC/mono.c" >> "$OUT"
echo "$OUT"
