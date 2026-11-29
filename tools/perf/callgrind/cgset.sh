#!/bin/sh
# Runs the four production-shaped workloads for one binary.
B=$1; tag=$2
for f in json spring; do
  BIN=$B FORMAT=$f SINK=gcp SHAPE=gke TLS=1 sh tools/perf/callgrind/cg.sh $tag-$f-gketls
  BIN=$B FORMAT=$f SINK=gcp SHAPE=gke sh tools/perf/callgrind/cg.sh $tag-$f-gke
done
