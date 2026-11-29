#!/bin/sh
# The lz4 compressor on three captured OTLP bodies under callgrind, by source
# line (in the builder):   sh tools/perf/bench/lz4/cg.sh [src dir]
ulimit -n 4096
SRC=${1:-src}
U=$(sh tools/perf/bench/pure-util.sh "$SRC")
clang -D_GNU_SOURCE -std=c2y -O3 -g -I"$SRC" -o /tmp/lzb tools/perf/bench/gzip/bench.c \
    "$SRC/deflate.c" "$SRC/snappy.c" "$SRC/lz4.c" "$U"
B=tools/perf/data/bodies
BENCH_LZ4=1 valgrind --tool=callgrind --dump-instr=yes --callgrind-out-file=/tmp/lzb.cg \
    /tmp/lzb 3 $B/mixotlp1.pb $B/mixotlp3.pb $B/otlp1.pb > /dev/null 2>&1
python3 tools/perf/callgrind/fnlines.py /tmp/lzb.cg /tmp/lzb lz4_compress 30 | cut -c1-170
