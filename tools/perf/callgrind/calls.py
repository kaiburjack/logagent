#!/usr/bin/env python3
"""Prints how many times each function was called, from a callgrind out file,
for the function names that match a pattern. For example, match the
allocator's functions to see what is allocated again on every export. Needs
a profile of an unstripped binary, because a stripped binary's functions are
only addresses.
   python3 tools/perf/callgrind/calls.py <callgrind.out> [regex]"""
import re, sys

names, calls = {}, {}
pat = re.compile(sys.argv[2] if len(sys.argv) > 2 else r".")
cfn = None
with open(sys.argv[1], errors="replace") as f:
    for line in f:
        m = re.match(r"(c?fn)=\((\d+)\)(?: (.*))?", line)
        if m:
            kind, ident, name = m.groups()
            if name:
                names[ident] = name.strip()
            if kind == "cfn":
                cfn = names.get(ident, ident)
            continue
        m = re.match(r"calls=(\d+)", line)
        if m and cfn is not None:
            calls[cfn] = calls.get(cfn, 0) + int(m.group(1))
            cfn = None
for name, n in sorted(calls.items(), key=lambda kv: -kv[1]):
    if pat.search(name):
        print(f"{n:10d}  {name}")
