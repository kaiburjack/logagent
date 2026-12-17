#!/bin/sh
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
