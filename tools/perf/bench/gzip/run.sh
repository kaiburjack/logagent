#!/bin/sh
# Benchmarks the gzip compressor natively on the bodies in tools/perf/data/bodies.
# Runs on the workstation.
#   sh tools/perf/bench/gzip/run.sh [src dir] [rounds] [extra cflags]
# tools/perf/bench/oldsrc.sh creates a src dir for an older revision. Extra
# cflags can set deflate.c's tunables (-DDF_MAX_CHAIN=4 ...). The script also
# runs in the builder (scripts/devpod.sh run 'sh tools/perf/bench/gzip/run.sh'),
# which has the compiler of the release build. Judge a code change there.
# BENCH_SNAPPY=1 times the snappy encoder on the same bodies instead, and
# BENCH_LZ4=1 the lz4 encoder. Each body goes to the stream in one piece, or
# in one call on an older tree with one-shot compressors. BENCH_STREAM=1 feeds
# the stream 16 KB at a time, the way the OTLP sink feeds it.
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
