#!/bin/sh
B=$1; tag=$2
SINKS=${3:-loki es otlp}
FORMATS=${4:-json spring}
for f in $FORMATS; do
  for s in $SINKS; do
    t=$tag-$f-$s
    if [ -n "$PROFILE" ]; then
      BIN=$B FORMAT=$f SINK=$s SHAPE=gke sh tools/perf/callgrind/cg.sh $t --dump-instr=yes
      /usr/lib/llvm-24/bin/llvm-nm -n $B > /tmp/nm.$t.txt 2>/dev/null || nm -n $B > /tmp/nm.$t.txt
      python3 tools/perf/callgrind/instr.py /tmp/cg.$t.out /tmp/nm.$t.txt 70 > /tmp/prof.$t.txt
    else
      BIN=$B FORMAT=$f SINK=$s SHAPE=gke sh tools/perf/callgrind/cg.sh $t
    fi
  done
done
