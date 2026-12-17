#!/bin/sh
# Compares the self cost per function of two cgab.sh runs on one shape, and
# lists the functions whose cost changed most. It reads the profiles those
# runs left, and runs nothing again. In the builder:
#   sh tools/perf/callgrind/cgabdiff.sh <tag a> <tag b> <shape> [n]
# where shape is json-loki, spring-gcp, ... or replica. LTO suffixes are
# removed from the names, so each function is one row, whichever copy of it
# ran.
set -u
cd "$(dirname "$0")/../../.." || exit 1
[ $# -ge 3 ] || { echo "usage: $0 <tag a> <tag b> <shape> [n]" >&2; exit 2; }
a=$1 b=$2 shape=$3 n=${4:-25}
NM=$(command -v llvm-nm || ls /usr/lib/llvm-*/bin/llvm-nm 2>/dev/null | tail -1)

for t in "$a" "$b"; do
    if [ "$shape" = replica ]; then out=/tmp/dd.$t.out; else out=/tmp/cg.$t-$shape.out; fi
    [ -f "$out" ] || { echo "$0: no $out -- run cgab.sh $t first" >&2; exit 1; }
    "$NM" -n "tools/perf/data/hot/$t.muslg" > "/tmp/cgabdiff.nm.$t" || exit 1
    python3 tools/perf/callgrind/instr.py "$out" "/tmp/cgabdiff.nm.$t" 1000 > "/tmp/cgabdiff.$t" || exit 1
done

python3 - "$a" "$b" "$n" <<'PY'
import re
import sys

a, b, n = sys.argv[1], sys.argv[2], int(sys.argv[3])


def load(tag):
    cost = {}
    with open(f"/tmp/cgabdiff.{tag}") as f:
        for line in f:
            m = re.match(r"\s*[\d.]+%\s+(\d+)\s+(\S+)", line)
            if m:
                name = re.sub(r"\.llvm\.\d+", "", m.group(2))
                cost[name] = cost.get(name, 0) + int(m.group(1))
    return cost


A, B = load(a), load(b)
rows = sorted(set(A) | set(B), key=lambda k: -abs(B.get(k, 0) - A.get(k, 0)))
print(f"{'function':40s} {a:>12s} {b:>12s} {'change':>11s}")
for k in rows[:n]:
    print(f"{k:40s} {A.get(k, 0):12d} {B.get(k, 0):12d} {B.get(k, 0) - A.get(k, 0):+11d}")
PY
