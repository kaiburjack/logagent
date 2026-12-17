#!/bin/sh
# Extracts the sources of an older revision, for a bench or the differential
# fuzzer to compare against:
#   sh tools/perf/bench/oldsrc.sh <rev>   -> prints the directory
# The directory is tools/perf/data/work/src-<short sha of rev>. It holds every
# file of src/ as it was at <rev>.
set -e
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
REV=${1:-HEAD}
SHA=$(git -C "$ROOT" rev-parse --short "$REV")
OUT=$ROOT/tools/perf/data/work/src-$SHA
if [ ! -d "$OUT" ]; then
    mkdir -p "$OUT"
    git -C "$ROOT" archive "$SHA" src | tar -x -C "$OUT" --strip-components=1
fi
echo "$OUT"
