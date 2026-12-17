#!/usr/bin/env python3
"""Compares the self cost per function of two ddprof/instr.py profiles, and
lists the functions whose cost changed most.
   python3 tools/perf/callgrind/profdiff.py <prof a> <prof b> [n]"""
import re, sys

def load(p):
    d = {}
    for l in open(p):
        f = l.split()
        if len(f) == 3 and f[0].endswith("%"):
            k = re.sub(r"\.llvm\.\d+$", "", f[2])
            d[k] = d.get(k, 0) + int(f[1])
    return d

a, b = load(sys.argv[1]), load(sys.argv[2])
n = int(sys.argv[3]) if len(sys.argv) > 3 else 20
print("%12d %12d %+11d  %s" % (sum(a.values()), sum(b.values()), sum(b.values()) - sum(a.values()), "(listed)"))
for k in sorted(set(a) | set(b), key=lambda k: -abs(b.get(k, 0) - a.get(k, 0)))[:n]:
    print("%12d %12d %+11d  %s" % (a.get(k, 0), b.get(k, 0), b.get(k, 0) - a.get(k, 0), k))
