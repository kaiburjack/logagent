#!/bin/sh
# Builds the differential fuzzer for a revision and runs it with four workers:
#   sh tools/perf/bench/parse-diff/run.sh [rev] [arm64|x86_64] [seconds]
# On a mismatch the fuzzer prints MISMATCH, aborts, and leaves crash-* files in
# the work directory.
set -e
D=$(cd "$(dirname "$0")" && pwd)
REV=${1:-HEAD}; ARCH=${2:-arm64}; SECS=${3:-240}
F=$(sh $D/build.sh "$REV" "$ARCH")
W=$(dirname "$F"); mkdir -p $W/corpus $W/seeds
python3 $D/seeds.py $W/seeds $W/json.dict
cd $W && ./fdiff -dict=json.dict -max_len=600 -workers=4 -jobs=4 -max_total_time=$SECS corpus seeds \
    > fuzz.log 2>&1 || true
grep -hE "MISMATCH|ERROR: |^Done" fuzz.log fuzz-*.log 2>/dev/null | sort | uniq -c
