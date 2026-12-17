#!/bin/sh
# Prints the callgrind self cost per function for one line shape. Runs in the
# builder.
# usage: sh tools/perf/bench/parse/cg.sh <tag> <dir with json.c/parse.c and their headers> <line>
# The directory is src for the tree. tools/perf/bench/oldsrc.sh <rev> creates
# a directory with an older revision's sources.
ulimit -n 4096
tag=$1; jdir=$2; line=${3:-0}
clang -std=c2y -D_GNU_SOURCE -O3 -g -I$jdir -Isrc -o /tmp/jb.$tag tools/perf/bench/parse/bench.c \
    $jdir/json.c $jdir/parse.c src/record.c src/util.c src/mono.c tools/perf/bench/parse/stubs.c \
    -w || exit 1
valgrind --tool=callgrind --dump-instr=yes --callgrind-out-file=/tmp/jb.$tag.out /tmp/jb.$tag $line 20000 >/dev/null 2>&1
nm -n /tmp/jb.$tag > /tmp/jb.$tag.nm
python3 tools/perf/callgrind/instr.py /tmp/jb.$tag.out /tmp/jb.$tag.nm 25 | awk -v n=20000 'NR==1{print; next} {printf "%s %8.1f/line %s\n", $1, $2/n, $3}'
