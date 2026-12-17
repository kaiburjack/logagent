#!/bin/sh
# Compares the working tree with an earlier run of this script, on every
# production shape. Builds the tree as an unstripped static musl binary. Runs
# the eight SHAPE=gke allocdrill shapes (json and spring lines to Cloud
# Logging over TLS, Loki, Elasticsearch and OTLP) and the dev-node replica
# under callgrind with --dump-instr=yes. Prints each total next to the base
# run's total. The first run of a round is its own base. In the builder:
#   sh tools/perf/callgrind/cgab.sh base         # before the change
#   sh tools/perf/callgrind/cgab.sh v1 [base]    # after it
# The binary is kept as tools/perf/data/hot/<tag>.muslg, and the profiles
# as /tmp/cg.<tag>-<format>-<sink>.out and /tmp/dd.<tag>.out. cgabdiff.sh
# compares two runs function by function.
set -u
cd "$(dirname "$0")/../../.." || exit 1
[ $# -ge 1 ] || { echo "usage: $0 <tag> [base tag]" >&2; exit 2; }
tag=$1
base=${2:-base}
mkdir -p tools/perf/data/hot
make -B -j"$(sh scripts/cpus.sh)" static-arm64 BUILD=build-muslg RELEASE_OPT="-O3 -g -flto=thin" \
    CROSS_LDFLAGS="-static-pie -fuse-ld=lld -rtlib=libgcc --unwindlib=none" \
    > /tmp/cgab-build.log 2>&1 || { tail -20 /tmp/cgab-build.log; exit 1; }
B=tools/perf/data/hot/$tag.muslg
cp build-muslg/arm64/logagent "$B" || exit 1

for f in json spring; do
    BIN=$B FORMAT=$f SINK=gcp SHAPE=gke TLS=1 \
        sh tools/perf/callgrind/cg.sh "$tag-$f-gcp" --dump-instr=yes > /dev/null
    for s in loki es otlp; do
        BIN=$B FORMAT=$f SINK=$s SHAPE=gke \
            sh tools/perf/callgrind/cg.sh "$tag-$f-$s" --dump-instr=yes > /dev/null
    done
done
sh tools/perf/callgrind/ddprof.sh "$B" "$tag" > "/tmp/ddprof.$tag.summary" 2>&1

total() { grep -E '^(summary|totals):' "$1" 2>/dev/null | head -1 | awk '{print $2}'; }
row() { # name base-profile tag-profile
    a=$(total "$2")
    b=$(total "$3")
    printf '%-12s %14s %14s %8s\n' "$1" "${a:-?}" "${b:-?}" \
        "$(awk -v a="${a:-0}" -v b="${b:-0}" 'BEGIN { if (a > 0 && b > 0) printf "%+.2f%%", (b - a) * 100 / a; else print "-" }')"
}
printf '%-12s %14s %14s %8s\n' shape "$base" "$tag" change
for f in json spring; do
    for s in gcp loki es otlp; do
        row "$f-$s" "/tmp/cg.$base-$f-$s.out" "/tmp/cg.$tag-$f-$s.out"
    done
done
row replica "/tmp/dd.$base.out" "/tmp/dd.$tag.out"
# Print the lines read, because a shape that did not read all its lines is
# not a valid measurement.
for t in "$base" "$tag"; do
    echo "$t: $(grep -hE 'lines read' "/tmp/cg.$t-json-loki.txt" 2>/dev/null | head -1)"
done
