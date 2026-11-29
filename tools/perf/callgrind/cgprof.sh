#!/bin/sh
# usage: sh tools/perf/callgrind/cgprof.sh <unstripped bin> <tag> [drill env...]
B=$1; tag=$2
BIN=$B sh tools/perf/callgrind/cg.sh $tag --dump-instr=yes
/usr/lib/llvm-24/bin/llvm-nm -n $B > /tmp/nm.$tag.txt 2>/dev/null || nm -n $B > /tmp/nm.$tag.txt
python3 tools/perf/callgrind/instr.py /tmp/cg.$tag.out /tmp/nm.$tag.txt 70 > /tmp/prof.$tag.txt
head -75 /tmp/prof.$tag.txt
