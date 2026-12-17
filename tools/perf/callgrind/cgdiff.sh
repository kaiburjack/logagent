#!/bin/sh
# Compares the self cost per function of two unstripped binaries on one
# allocdrill shape, and lists the functions whose cost changed most. Run it
# in the builder.
# usage: FORMAT=json SINK=loki SHAPE=gke sh tools/perf/callgrind/cgdiff.sh <bin a> <bin b> [n]
A=$1; B=$2; N=${3:-20}
for x in a b; do
  if [ $x = a ]; then bin=$A; else bin=$B; fi
  BIN=$bin sh tools/perf/callgrind/cg.sh diff-$x --dump-instr=yes > /dev/null
  /usr/lib/llvm-24/bin/llvm-nm -n $bin > /tmp/nm.diff-$x.txt
  python3 tools/perf/callgrind/instr.py /tmp/cg.diff-$x.out /tmp/nm.diff-$x.txt 100000 > /tmp/prof.diff-$x.txt
done
python3 - "$N" <<'PY'
import sys, re
def load(p):
    d = {}
    for l in open(p):
        f = l.split()
        if len(f) == 3 and f[0].endswith('%'):
            d[re.sub(r'\.llvm\.\d+$', '', f[2])] = d.get(re.sub(r'\.llvm\.\d+$', '', f[2]), 0) + int(f[1])
    return d
a, b = load('/tmp/prof.diff-a.txt'), load('/tmp/prof.diff-b.txt')
ta, tb = sum(a.values()), sum(b.values())
print('total %d -> %d %+d (%+.2f%%)' % (ta, tb, tb - ta, 100.0 * (tb - ta) / ta))
for k in sorted(set(a) | set(b), key=lambda k: -abs(b.get(k, 0) - a.get(k, 0)))[:int(sys.argv[1])]:
    print('%-44s %12d %12d %+10d' % (k, a.get(k, 0), b.get(k, 0), b.get(k, 0) - a.get(k, 0)))
PY
