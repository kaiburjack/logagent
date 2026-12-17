#!/usr/bin/env python3
# Prints the top-level allocation sites of a massif snapshot, with the call
# chain that identifies each one.
# usage: massif_top.py massif.out [snapshot-index|peak|median]
import sys, re
lines = open(sys.argv[1]).read().split('\n')
snaps = []; cur = None
for l in lines:
    if l.startswith('snapshot='): cur = {'n': int(l.split('=')[1]), 'heap': 0, 'tree': []}; snaps.append(cur)
    elif cur is not None and l.startswith('mem_heap_B='): cur['heap'] = int(l.split('=')[1])
    elif cur is not None and l.startswith('heap_tree='): cur['kind'] = l.split('=')[1]
    elif cur is not None and (l.startswith(' ') or l.startswith('n')) and 'heap_tree' not in l:
        cur['tree'].append(l)
which = sys.argv[2] if len(sys.argv) > 2 else 'peak'
detailed = [s for s in snaps if s.get('kind') in ('detailed', 'peak')]
if which == 'peak': s = max(detailed, key=lambda s: s['heap'])
elif which == 'median': s = sorted(detailed, key=lambda s: s['heap'])[len(detailed) // 2]
else: s = [x for x in snaps if x['n'] == int(which)][0]
print('snapshot', s['n'], 'heap', s['heap'])
# Tree lines look like "nN: bytes 0xADDR: fn (file:line)", indented one space
# per depth level.
def parse(l):
    m = re.match(r'^( *)n(\d+): (\d+) (.*)$', l)
    return (len(m.group(1)), int(m.group(3)), m.group(4)) if m else None
nodes = [parse(l) for l in s['tree']]
nodes = [n for n in nodes if n]
# For each depth-1 node, follow the first child at each level, up to six
# levels down, and use that chain as the node's name.
out = []
for i, (d, b, txt) in enumerate(nodes):
    if d != 1: continue
    chain = [txt]
    j = i + 1; want = 2
    while j < len(nodes) and nodes[j][0] >= 2 and len(chain) < 7:
        if nodes[j][0] == want:
            chain.append(nodes[j][2]); want += 1
        j += 1
    names = []
    for c in chain:
        m = re.search(r': (\S+) \(([^)]*)\)', c)
        names.append((m.group(1) + '@' + m.group(2).split('/')[-1]) if m else c[:60])
    out.append((b, ' <- '.join(n for n in names if 'UnknownInlinedFun' not in n)))
for b, n in sorted(out, reverse=True)[:25]:
    print('%9d  %s' % (b, n[:230]))
