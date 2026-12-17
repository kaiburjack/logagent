#!/bin/sh
# Runs the production parse and masking settings (SHAPE=gke) under
# callgrind, with both corpora, to Loki, Elasticsearch and OTLP. Prints the
# totals. With PROFILE=1 it also writes the self cost per function by
# address, which needs an unstripped binary. Run it in the builder.
# usage: [PROFILE=1] sh tools/perf/callgrind/cgsinks.sh <bin> <tag> [sinks] [formats]
# Output: /tmp/cg.<tag>-<format>-<sink>.{out,txt}, /tmp/prof.<tag>-<format>-<sink>.txt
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
