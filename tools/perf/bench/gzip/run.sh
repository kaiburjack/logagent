#!/bin/sh
set -e
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
SRC=${1:-$ROOT/src}
ROUNDS=${2:-40}
EXTRA=${3:-}
OUT=$ROOT/tools/perf/data/work/gzbench-$(echo "$SRC $EXTRA" | cksum | cut -d' ' -f1)
U=$(sh "$ROOT/tools/perf/bench/pure-util.sh" "$SRC")
grep -q gzip_stream_begin "$SRC/deflate.h" && EXTRA="$EXTRA -DBENCH_HAVE_STREAM"
grep -q snappy_stream_begin "$SRC/snappy.h" && EXTRA="$EXTRA -DBENCH_HAVE_SNAPPY_STREAM"
grep -q "int gzip_compress" "$SRC/deflate.h" && EXTRA="$EXTRA -DBENCH_HAVE_ONESHOT"
${CC:-clang} -D_GNU_SOURCE -std=c2y -O3 -g -I"$SRC" $EXTRA -o "$OUT" \
    "$ROOT/tools/perf/bench/gzip/bench.c" \
    "$SRC/deflate.c" "$SRC/snappy.c" "$SRC/lz4.c" "$U"
"$OUT" "$ROUNDS" "$ROOT"/tools/perf/data/bodies/*
