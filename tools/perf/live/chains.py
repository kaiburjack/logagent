#!/usr/bin/env python3
"""Resolves the function names in the call chains of a perf recording of a
static binary. perf in the profiling container cannot do this, because the
binary is in the builder's filesystem, not the profiler's.

    perf script -i x.perf -F ip > chains.txt              (profiling container)
    python3 tools/perf/live/chains.py chains.txt BIN LOAD [DEPTH]   (builder)

LOAD is the address where the binary's first byte was mapped. Compute it
from `perf script --show-mmap-events`: the text mapping's address minus its
file offset, plus that segment's p_offset - p_vaddr (readelf -lW). DEPTH
(default 4) is the number of frames shown per chain. Prints the leaf function
of each sample, then the chains up to DEPTH frames, sorted by the number of
samples in each. For a page-fault recording, this shows which code touched
memory for the first time.
"""
import collections
import json
import subprocess
import sys


def main():
    path, binary, load = sys.argv[1], sys.argv[2], int(sys.argv[3], 16)
    depth = int(sys.argv[4]) if len(sys.argv) > 4 else 4
    chains, cur = [], []
    for line in open(path):
        s = line.strip()
        if not s:
            if cur:
                chains.append(cur)
            cur = []
            continue
        a = int(s.split()[0], 16)
        if a:
            cur.append(a)
    if cur:
        chains.append(cur)

    addrs = sorted({a for c in chains for a in c[: depth + 2] if a >= load})
    query = "".join("0x%x\n" % (a - load) for a in addrs)
    out = subprocess.run(
        ["llvm-symbolizer", "--obj=" + binary, "--functions=linkage", "--no-inlines",
         "--output-style=JSON"],
        input=query, capture_output=True, text=True, check=True).stdout
    names = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        for e in json.loads(line) if line.startswith("[") else [json.loads(line)]:
            a = int(e["Address"], 16) + load
            sym = e.get("Symbol") or [{}]
            fn = sym[0].get("FunctionName", "")
            names[a] = fn if fn and fn != "??" else "0x%x" % (a - load)

    def name(a):
        return names.get(a, "kernel/vdso")

    n = len(chains)
    leaf = collections.Counter(name(c[0]) for c in chains)
    print("%d samples\n\nleaf function" % n)
    for fn, k in leaf.most_common(20):
        print("  %5.1f%%  %s" % (100.0 * k / n, fn))
    whole = collections.Counter(" <- ".join(name(a) for a in c[:depth]) for c in chains)
    print("\nchains, %d deep" % depth)
    for ch, k in whole.most_common(25):
        print("  %5.1f%%  %s" % (100.0 * k / n, ch))


main()
