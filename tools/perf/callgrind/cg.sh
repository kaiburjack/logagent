#!/bin/sh
# scripts/allocdrill.sh under callgrind, in the builder; prints the instruction total.
# usage: BIN=... FORMAT=json SINK=gcp SHAPE=gke TLS=1 sh tools/perf/callgrind/cg.sh tag [extra callgrind flags]
# Output: /tmp/cg.<tag>.out (callgrind) and /tmp/cg.<tag>.txt (the drill).
ulimit -n 4096
tag=$1; shift
out=/tmp/cg.$tag.out
PROF="valgrind --tool=callgrind --callgrind-out-file=$out $*" LINES=${LINES:-25000} sh scripts/allocdrill.sh > /tmp/cg.$tag.txt 2>&1
# Whatever of this run is left: its valgrind by the output file only it names.
# Not by "callgrind", which the command that started this script holds too --
# the path to it does -- and pkill would end that shell along with the rest.
pkill -f -- "--callgrind-out-file=$out" 2>/dev/null || true
sleep 3
echo "$tag $(grep -E '^(summary|totals):' $out | head -1) $(grep -E 'lines read|sent so far' /tmp/cg.$tag.txt | tr -s ' ' | tr '\n' ' ')"
