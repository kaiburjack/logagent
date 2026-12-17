#!/bin/sh
ulimit -n 4096
tag=$1; shift
out=/tmp/cg.$tag.out
PROF="valgrind --tool=callgrind --callgrind-out-file=$out $*" LINES=${LINES:-25000} sh scripts/allocdrill.sh > /tmp/cg.$tag.txt 2>&1
pkill -f -- "--callgrind-out-file=$out" 2>/dev/null || true
sleep 3
echo "$tag $(grep -E '^(summary|totals):' $out | head -1) $(grep -E 'lines read|sent so far' /tmp/cg.$tag.txt | tr -s ' ' | tr '\n' ' ')"
