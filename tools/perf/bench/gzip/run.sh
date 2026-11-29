#!/bin/sh
# gzip_compress natively on the bodies in tools/perf/data/bodies (workstation).
#   sh tools/perf/bench/gzip/run.sh [src dir] [rounds] [extra cflags]
# A src dir of an older revision comes from tools/perf/bench/oldsrc.sh; extra
# cflags can set deflate.c's tunables (-DDF_MAX_CHAIN=4 ...). Runs in the
# builder too (scripts/devpod.sh run 'sh tools/perf/bench/gzip/run.sh'), whose
# compiler is the one that ships -- judge a change of code there.
# BENCH_SNAPPY=1 times the snappy encoder on the same bodies instead, BENCH_LZ4=1
# the lz4 one; BENCH_STREAM=1 the gzip or lz4 stream, fed as the OTLP sink
# feeds it.
set -e
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
SRC=${1:-$ROOT/src}
ROUNDS=${2:-40}
EXTRA=${3:-}
OUT=$ROOT/tools/perf/data/work/gzbench-$(echo "$SRC $EXTRA" | cksum | cut -d' ' -f1)
U=$(sh "$ROOT/tools/perf/bench/pure-util.sh" "$SRC")
grep -q gzip_stream_begin "$SRC/deflate.h" && EXTRA="$EXTRA -DBENCH_HAVE_STREAM"
grep -q snappy_stream_begin "$SRC/snappy.h" && EXTRA="$EXTRA -DBENCH_HAVE_SNAPPY_STREAM"
${CC:-clang} -D_GNU_SOURCE -std=c2y -O3 -g -I"$SRC" $EXTRA -o "$OUT" \
    "$ROOT/tools/perf/bench/gzip/bench.c" \
    "$SRC/deflate.c" "$SRC/snappy.c" "$SRC/lz4.c" "$U"
"$OUT" "$ROUNDS" "$ROOT"/tools/perf/data/bodies/*
