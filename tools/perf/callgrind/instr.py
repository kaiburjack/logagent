#!/usr/bin/env python3
# Prints the self cost per function from a callgrind --dump-instr=yes file.
# Each instruction address is mapped to a symbol with `nm -n` output.
# usage: instr.py cg.out nm.txt [topN]
import sys, bisect, collections
cg, nmf = sys.argv[1], sys.argv[2]
top = int(sys.argv[3]) if len(sys.argv) > 3 else 60
costs = collections.Counter()
total = 0
addr = 0; line = 0
skip_next = False
def parse_pos(tok, prev, is_addr):
    if tok == '*': return prev
    if tok[0] in '+-':
        return prev + int(tok, 10) if not tok[1:].startswith('0x') else prev + int(tok, 16)
    return int(tok, 16) if tok.startswith('0x') else int(tok, 10)
with open(cg) as f:
    for raw in f:
        s = raw.strip()
        if not s: continue
        c = s[0]
        if c.isdigit() or c in '+-*' :
            parts = s.split()
            if len(parts) < 2: continue
            addr = parse_pos(parts[0], addr, True)
            if len(parts) >= 3:
                line = parse_pos(parts[1], line, False)
                ir = int(parts[2])
            else:
                ir = int(parts[1])
            if skip_next:
                skip_next = False
                continue
            costs[addr] += ir
            total += ir
        elif s.startswith('calls='):
            skip_next = True
syms = []
for l in open(nmf):
    p = l.split()
    if len(p) >= 3 and p[1] in 'tTwW':
        syms.append((int(p[0], 16), p[2]))
syms.sort()
starts = [a for a, _ in syms]
byfn = collections.Counter()
for a, ir in costs.items():
    i = bisect.bisect_right(starts, a) - 1
    name = syms[i][1] if i >= 0 else '?'
    byfn[name] += ir
print('total self', total)
for name, ir in byfn.most_common(top):
    print('%6.2f%% %12d %s' % (100.0 * ir / total, ir, name))
