#!/bin/sh
# usage: sh tools/perf/callgrind/ddprof.sh <unstripped static bin> <tag>   (env passes through to devdrill)
B=$1; tag=$2
PROF="valgrind --tool=callgrind --dump-instr=yes --callgrind-out-file=/tmp/dd.$tag.out" BIN=$B sh tools/perf/replica/devdrill.sh
pkill -x logagent 2>/dev/null; sleep 2
/usr/lib/llvm-24/bin/llvm-nm -n $B > /tmp/nm.$tag.txt 2>/dev/null
python3 tools/perf/callgrind/instr.py /tmp/dd.$tag.out /tmp/nm.$tag.txt 90 > /tmp/ddprof.$tag.txt
grep -E "^(summary|totals):" /tmp/dd.$tag.out
head -95 /tmp/ddprof.$tag.txt
