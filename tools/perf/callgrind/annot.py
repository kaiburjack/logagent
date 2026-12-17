#!/usr/bin/env python3
# Prints the disassembly of one function, with each instruction's callgrind
# count divided by the number of iterations.
# usage: annot.py <callgrind.out> <binary> <function> <iterations>
import sys, subprocess, re, collections
cg, binary, fn, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
costs = collections.Counter(); addr = 0; skip = False
def pos(tok, prev):
    if tok == '*': return prev
    if tok[0] in '+-': return prev + (int(tok[1:], 16) if tok[1:].startswith('0x') else int(tok[1:])) * (1 if tok[0] == '+' else -1)
    return int(tok, 16) if tok.startswith('0x') else int(tok)
for raw in open(cg):
    s = raw.strip()
    if not s: continue
    if s[0].isdigit() or s[0] in '+-*':
        p = s.split()
        if len(p) < 2: continue
        addr = pos(p[0], addr)
        if skip: skip = False; continue
        costs[addr] += int(p[-1]) if len(p) >= 3 else int(p[1])
    elif s.startswith('calls='): skip = True
dis = subprocess.run(['llvm-objdump', '-d', '--no-show-raw-insn', '--disassemble-symbols=' + fn, binary],
                     capture_output=True, text=True).stdout
for line in dis.splitlines():
    m = re.match(r'\s*([0-9a-f]+):\s+(.*)', line)
    if not m: continue
    a = int(m.group(1), 16); c = costs.get(a, 0)
    print('%7.2f  %s' % (c / n, m.group(2)))
