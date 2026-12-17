#!/bin/sh
# Counts the instructions that the compressors take on the captured bodies,
# under callgrind. Prints one line per way of calling them: gzip, lz4 and
# snappy in one call, and as the sinks' streams where the tree has them. Runs
# in the builder.
#   sh tools/perf/bench/cgmodes.sh [src dir]
ulimit -n 4096
SRC=${1:-src}
U=$(sh tools/perf/bench/pure-util.sh "$SRC")
X=""
grep -q gzip_stream_begin "$SRC/deflate.h" && X=-DBENCH_HAVE_STREAM
grep -q snappy_stream_begin "$SRC/snappy.h" && X="$X -DBENCH_HAVE_SNAPPY_STREAM"
OUT=/tmp/cgmodes-$(echo "$SRC" | cksum | cut -d' ' -f1)
clang -D_GNU_SOURCE -std=c2y -O3 -g -I"$SRC" $X -o $OUT tools/perf/bench/gzip/bench.c \
    "$SRC/deflate.c" "$SRC/snappy.c" "$SRC/lz4.c" "$U" || exit 1
B=tools/perf/data/bodies
for mode in gzip lz4 snappy gzip-stream lz4-stream snappy-stream; do
    case $mode in snappy-stream) echo "$X" | grep -q SNAPPY || continue ;; *stream) [ -n "$X" ] || continue ;; esac
    # shellcheck disable=SC2046 # the variables to set, or none, split on purpose
    env $(case $mode in lz4*) echo BENCH_LZ4=1 ;; snappy*) echo BENCH_SNAPPY=1 ;; esac) \
        $(case $mode in *stream) echo BENCH_STREAM=1 ;; esac) \
        valgrind --tool=callgrind --dump-instr=yes --callgrind-out-file=$OUT.$mode.cg $OUT 1 $B/* > $OUT.$mode.txt 2>/dev/null
    printf "%-12s %12s instructions  %s\n" $mode "$(awk '/^totals:/{print $2}' $OUT.$mode.cg)" \
        "$(awk '$1 == "all" {print $4, $5}' $OUT.$mode.txt)"
done
