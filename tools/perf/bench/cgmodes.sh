#!/bin/sh
# Instructions the compressors take on the captured bodies, under callgrind,
# one line per way of calling them: gzip and lz4 in one call, and as the
# OTLP sink's streams where the tree has them (in the builder).
#   sh tools/perf/bench/cgmodes.sh [src dir]
ulimit -n 4096
SRC=${1:-src}
U=$(sh tools/perf/bench/pure-util.sh "$SRC")
X=""
grep -q gzip_stream_begin "$SRC/deflate.h" && X=-DBENCH_HAVE_STREAM
OUT=/tmp/cgmodes-$(echo "$SRC" | cksum | cut -d' ' -f1)
clang -D_GNU_SOURCE -std=c2y -O3 -g -I"$SRC" $X -o $OUT tools/perf/bench/gzip/bench.c \
    "$SRC/deflate.c" "$SRC/snappy.c" "$SRC/lz4.c" "$U" || exit 1
B=tools/perf/data/bodies
for mode in gzip lz4 gzip-stream lz4-stream; do
    case $mode in *stream) [ -n "$X" ] || continue ;; esac
    env $(case $mode in lz4*) echo BENCH_LZ4=1 ;; esac) $(case $mode in *stream) echo BENCH_STREAM=1 ;; esac) \
        valgrind --tool=callgrind --dump-instr=yes --callgrind-out-file=$OUT.$mode.cg $OUT 1 $B/* > $OUT.$mode.txt 2>/dev/null
    printf "%-12s %12s instructions  %s\n" $mode "$(awk '/^totals:/{print $2}' $OUT.$mode.cg)" \
        "$(awk '$1 == "all" {print $4, $5}' $OUT.$mode.txt)"
done
