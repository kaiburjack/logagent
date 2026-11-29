#!/bin/sh
# The two tables in scripts/allocdrill.sh's header, for one binary.
B=${1:-./build/arm64/logagent}
for f in json spring; do
  BIN=$B FORMAT=$f SINK=gcp sh tools/perf/callgrind/cg.sh t-$f-gcp-bare
  BIN=$B FORMAT=$f SINK=gcp SHAPE=gke sh tools/perf/callgrind/cg.sh t-$f-gcp-gke
  BIN=$B FORMAT=$f SINK=gcp SHAPE=gke TLS=1 sh tools/perf/callgrind/cg.sh t-$f-gcp-gketls
  BIN=$B FORMAT=$f SINK=loki sh tools/perf/callgrind/cg.sh t-$f-loki-bare
  BIN=$B FORMAT=$f SINK=otlp sh tools/perf/callgrind/cg.sh t-$f-otlp-bare
  BIN=$B FORMAT=$f SINK=es sh tools/perf/callgrind/cg.sh t-$f-es-bare
done
