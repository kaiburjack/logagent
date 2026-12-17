#!/bin/sh
set -e
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
SRC=${1:-$ROOT/src}
OUT=$ROOT/tools/perf/data/work/util_pure-$(echo "$SRC" | cksum | cut -d' ' -f1).c
mkdir -p "$(dirname "$OUT")"
cut=$(grep -n -- '-- identity --' "$SRC/util.c" | head -1 | cut -d: -f1)
{
    printf '#include <errno.h>\n'
    printf '#ifndef EUCLEAN\n#define EUCLEAN 117\n#endif\n'
    printf '#ifndef EREMOTEIO\n#define EREMOTEIO 121\n#endif\n'
    head -n $((cut - 1)) "$SRC/util.c"
} > "$OUT"
[ -f "$SRC/mono.c" ] && cat "$SRC/mono.c" >> "$OUT"
echo "$OUT"
