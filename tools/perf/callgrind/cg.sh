#!/bin/sh
# Runs scripts/allocdrill.sh under callgrind in the builder, and prints the
# instruction total.
# usage: BIN=... FORMAT=json SINK=gcp SHAPE=gke TLS=1 sh tools/perf/callgrind/cg.sh tag [extra callgrind flags]
# Output: /tmp/cg.<tag>.out (callgrind) and /tmp/cg.<tag>.txt (drill output).
ulimit -n 4096
tag=$1; shift
out=/tmp/cg.$tag.out
PROF="valgrind --tool=callgrind --callgrind-out-file=$out $*" LINES=${LINES:-25000} sh scripts/allocdrill.sh > /tmp/cg.$tag.txt 2>&1
# Kill any process left from this run. Match its valgrind by the output
# file, which only this run names. Do not match "callgrind", because the command
# that started this script contains that word too (in the path to this
# script), and pkill would kill that shell as well.
pkill -f -- "--callgrind-out-file=$out" 2>/dev/null || true
sleep 3
echo "$tag $(grep -E '^(summary|totals):' $out | head -1) $(grep -E 'lines read|sent so far' /tmp/cg.$tag.txt | tr -s ' ' | tr '\n' ' ')"
