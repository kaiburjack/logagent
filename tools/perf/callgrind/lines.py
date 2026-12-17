#!/usr/bin/env python3
# Prints the self cost by source line from a callgrind file whose positions
# are "instr line".
# usage: lines.py cg.out [file-substring] [topN] [function-substring]
import sys, collections, re
cg = sys.argv[1]; want = sys.argv[2] if len(sys.argv) > 2 else ''; top = int(sys.argv[3]) if len(sys.argv) > 3 else 40
fwant = sys.argv[4] if len(sys.argv) > 4 else ''
fnames = {}; cur_fn = ''
names = {}  # id -> name, for compressed fl/fi/fe names
cur_file = ''; addr = 0; line = 0; skip = False
cost = collections.Counter(); total = 0
def parse_pos(tok, prev):
    if tok == '*': return prev
    if tok[0] in '+-': return prev + int(tok, 10)
    return int(tok, 16) if tok.startswith('0x') else int(tok, 10)
def setname(rest):
    m = re.match(r'\((\d+)\)\s*(.*)', rest)
    if m:
        i, n = m.group(1), m.group(2)
        if n: names[i] = n
        return names.get(i, '?')
    return rest
for raw in open(cg):
    s = raw.rstrip('\n')
    if not s: continue
    c = s[0]
    if c.isdigit() or c in '+-*':
        p = s.split()
        if len(p) < 3: continue
        addr = parse_pos(p[0], addr); line = parse_pos(p[1], line); ir = int(p[2])
        if skip: skip = False; continue
        total += ir
        if want in cur_file and fwant in cur_fn: cost[(cur_file, line)] += ir
    elif s.startswith(('fl=', 'fi=', 'fe=')):
        cur_file = setname(s[3:])
    elif s.startswith('fn='):
        m = re.match(r'\((\d+)\)\s*(.*)', s[3:])
        if m:
            if m.group(2): fnames[m.group(1)] = m.group(2)
            cur_fn = fnames.get(m.group(1), '?')
        else:
            cur_fn = s[3:]
    elif s.startswith('calls='):
        skip = True
    elif s.startswith(('cfi=', 'cfl=')):
        setname(s[4:])
print('total', total)
srcs = {}
for (f, l), ir in cost.most_common(top):
    txt = ''
    try:
        if f not in srcs: srcs[f] = open(f).read().split('\n')
        txt = srcs[f][l - 1].strip()[:90]
    except Exception: pass
    print('%5.2f%% %11d %s:%d  %s' % (100.0 * ir / total, ir, f.split('/')[-1], l, txt))
