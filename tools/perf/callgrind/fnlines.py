#!/usr/bin/env python3
# Prints the self cost of one function by source line. It maps costs by
# instruction address, so that code LTO inlined into the function is counted
# at the line where it ran. callgrind's own line records follow its function
# names, which inlining confuses. Each line is shown with the chain of inlined
# calls that leads to it.
# usage: fnlines.py <callgrind.out from --dump-instr=yes> <unstripped binary> <function> [top] [per]
#   per: divide the counts by this number (the log lines in the run) to get a
#        cost per log line
import sys, subprocess, re, collections, shutil
cg, binary, fn = sys.argv[1], sys.argv[2], sys.argv[3]
top = int(sys.argv[4]) if len(sys.argv) > 4 else 40
per = float(sys.argv[5]) if len(sys.argv) > 5 else 0
tool = lambda n: shutil.which('llvm-' + n) or '/usr/lib/llvm-24/bin/llvm-' + n

costs = collections.Counter(); addr = 0; skip = False; total = 0
def pos(tok, prev):
    if tok == '*': return prev
    if tok[0] in '+-': return prev + int(tok, 10)
    return int(tok, 16) if tok.startswith('0x') else int(tok)
for raw in open(cg):
    s = raw.strip()
    if not s: continue
    if s[0].isdigit() or s[0] in '+-*':
        p = s.split()
        if len(p) < 2: continue
        addr = pos(p[0], addr)
        if skip: skip = False; continue
        c = int(p[-1]) if len(p) >= 3 else int(p[1])
        costs[addr] += c; total += c
    elif s.startswith('calls='): skip = True

# Find the function's address range in the symbol table. The range runs from
# the function's address to the next symbol's address.
syms = []
for line in subprocess.run([tool('nm'), '-n', binary], capture_output=True, text=True).stdout.splitlines():
    p = line.split()
    if len(p) == 3 and p[1] in 'tTwW':
        syms.append((int(p[0], 16), p[2]))
lo = hi = None
for i, (a, n) in enumerate(syms):
    if n == fn or n.startswith(fn + '.'):
        lo = a; hi = syms[i + 1][0] if i + 1 < len(syms) else a + 1 << 20
        break
if lo is None:
    sys.exit('no symbol ' + fn)
mine = {a: c for a, c in costs.items() if lo <= a < hi and c}
fn_total = sum(mine.values())

# Get the inline chain of every address, innermost first.
addrs = sorted(mine)
out = subprocess.run([tool('symbolizer'), '--inlining', '--obj=' + binary, '--relativenames'],
                     input='\n'.join('0x%x' % a for a in addrs) + '\n', capture_output=True, text=True).stdout
chains = out.split('\n\n')
by = collections.Counter()
for a, ch in zip(addrs, chains):
    frames = [l for l in ch.strip().splitlines()]
    # The output comes in pairs of lines: function name, then file:line:col.
    fr = [(frames[i], frames[i + 1].rsplit(':', 1)[0]) for i in range(0, len(frames) - 1, 2)]
    if not fr:
        by[('?', '')] += mine[a]; continue
    leaf = fr[0][1]
    via = ' < '.join(f for f, _ in fr[1:]) if len(fr) > 1 else ''
    by[(leaf, via)] += mine[a]
scale = per or 1
print('total %d  %s %d (%.2f%%)%s' % (total, fn, fn_total, 100.0 * fn_total / total,
      ', %.1f a line' % (fn_total / per) if per else ''))
src_cache = {}
def text(fl):
    f, _, ln = fl.rpartition(':')
    try:
        if f not in src_cache:
            src_cache[f] = open(f).read().splitlines()
        return src_cache[f][int(ln) - 1].strip()[:70]
    except Exception:
        return ''
for (fl, via), c in by.most_common(top):
    print('%6.2f%% %10.1f  %-22s %-70s %s' % (100.0 * c / fn_total, c / scale, re.sub(r'^.*/', '', fl), text(fl), ('< ' + via) if via else ''))
