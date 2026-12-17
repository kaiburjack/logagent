#!/bin/sh
set -e
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
SRC=${1:-$ROOT/src}
OUT=${2:-$ROOT/tools/perf/data/work/util_pure-$(echo "$SRC" | cksum | cut -d' ' -f1).c}
mkdir -p "$(dirname "$OUT")"
{
    printf '#include <errno.h>\n'
    printf '#ifndef EUCLEAN\n#define EUCLEAN 117\n#endif\n'
    printf '#ifndef EREMOTEIO\n#define EREMOTEIO 121\n#endif\n'
    sed '/^static uint64_t birth_of(/,$d' "$SRC/util.c"
} > "$OUT"
[ -f "$SRC/mono.c" ] && cat "$SRC/mono.c" >> "$OUT"
echo "$OUT"
