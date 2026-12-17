import argparse
import os
import re
import signal
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
OUT = os.path.join(ROOT, 'tools', 'perf', 'data', 'mutate')

OPS = [
    ('lt-le', r'(?<![<>=!-])<(?![<=])', '<='),
    ('le-lt', r'<=', '<'),
    ('gt-ge', r'(?<![<>=!-])>(?![>=])', '>='),
    ('ge-gt', r'>=', '>'),
    ('eq-ne', r'==', '!='),
    ('ne-eq', r'!=', '=='),
    ('and-or', r'&&', '||'),
    ('or-and', r'\|\|', '&&'),
    ('not', r'!(?!=)', ''),
    ('true', r'\btrue\b', 'false'),
    ('false', r'\bfalse\b', 'true'),
    ('zero', r'(?<![\w.])0(?![\w.])', '1'),
    ('one', r'(?<![\w.])1(?![\w.])', '0'),
    ('add-sub', r'\+=', '-='),
    ('sub-add', r'-=', '+='),
    ('plus1', r'\+ 1\b', '- 1'),
    ('minus1', r'- 1\b', '+ 1'),
]
CALL_LINE = re.compile(r'^(\s*)[A-Za-z_][\w.>-]*\s*\(.*\);\s*$')
NOT_A_CALL = re.compile(r'^\s*(return|if|while|for|switch|case|sizeof|else)\b')


def code_part(line):
    mask = [True] * len(line)
    i, quote = 0, None
    while i < len(line):
        c = line[i]
        if quote:
            mask[i] = False
            if c == '\\':
                if i + 1 < len(line):
                    mask[i + 1] = False
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in '"\'':
            quote = c
            mask[i] = False
        elif line.startswith('//', i) or line.startswith('/*', i):
            for j in range(i, len(line)):
                mask[j] = False
            break
        i += 1
    return mask


def functions(src, names):
    lines = src.split('\n')
    found = {}
    for name in names:
        pat = re.compile(r'^[A-Za-z_].*\b' + re.escape(name) + r'\s*\(')
        for i, l in enumerate(lines):
            if pat.match(l) and not l.rstrip().endswith(';'):
                j = i
                while j < len(lines) and lines[j] != '{':
                    j += 1
                k = j
                while k < len(lines) and lines[k] != '}':
                    k += 1
                found[name] = (j + 2, k)
                break
        else:
            sys.exit(f'mutate: no function {name}')
    return found


def comment_lines(lines):
    inside, out = False, set()
    for n, l in enumerate(lines, 1):
        s = l.strip()
        if inside or s.startswith('/*') or s.startswith('*'):
            out.add(n)
        if s.startswith('/*') and '*/' not in s:
            inside = True
        elif inside and '*/' in s:
            inside = False
    return out


def mutants(lines, ranges, only):
    skip = comment_lines(lines)
    for first, last in ranges:
        for n in range(first, last + 1):
            if n in skip:
                continue
            line = lines[n - 1]
            if not line.strip() or line.lstrip().startswith(('#', '//')):
                continue
            mask = code_part(line)
            for name, pat, rep in OPS:
                if only and name not in only:
                    continue
                for m in re.finditer(pat, line):
                    if not all(mask[m.start():m.end()] or [True]):
                        continue
                    yield n, name, line[:m.start()] + rep + line[m.end():]
            if (not only or 'drop-call' in only) and CALL_LINE.match(line) and \
                    not NOT_A_CALL.match(line) and '=' not in line.split('(')[0]:
                yield n, 'drop-call', CALL_LINE.match(line).group(1) + ';'


def lcov_unrun(paths, file):
    counted, ran = set(), set()
    for path in paths:
        cur = None
        with open(path) as f:
            for raw in f:
                l = raw.strip()
                if l.startswith('SF:'):
                    cur = l[3:].endswith('/' + file) or l[3:] == file
                elif cur and l.startswith('DA:'):
                    n, c = l[3:].split(',')[:2]
                    counted.add(int(n))
                    if int(c):
                        ran.add(int(n))
    return counted - ran


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--file', required=True)
    ap.add_argument('--fn', action='append', default=[])
    ap.add_argument('--lines', action='append', default=[])
    ap.add_argument('--test', required=True, help='shell command; exit 0 means the mutant survived')
    ap.add_argument('--build', default='make -j$(sh scripts/cpus.sh) BUILD=build-mutate '
                    'CFLAGS="-O1 -g" build-mutate/logagent build-mutate/unit_tests')
    ap.add_argument('--lcov', action='append', default=[],
                    help='a coverage export; again for more (tools/perf/data/coverage/lcov/)')
    ap.add_argument('--max', type=int, default=0)
    ap.add_argument('--only', default='')
    ap.add_argument('--timeout', type=int, default=900)
    ap.add_argument('--list', action='store_true', help='print the mutants, build nothing')
    a = ap.parse_args()
    os.chdir(ROOT)

    path = a.file
    original = open(path).read()
    lines = original.split('\n')
    ranges = list(functions(original, a.fn).values())
    for r in a.lines:
        lo, hi = r.split('-')
        ranges.append((int(lo), int(hi)))
    if not ranges:
        sys.exit('mutate: name a --fn or --lines')
    only = {o for o in a.only.split(',') if o}
    unrun = lcov_unrun(a.lcov, os.path.basename(path)) if a.lcov else set()
    if a.list:
        for n, op, new in mutants(lines, ranges, only):
            print(f'{path}:{n} {op}{" (unrun)" if n in unrun else ""}: {new.strip()}')
        return

    def restore(*_):
        with open(path, 'w') as f:
            f.write(original)
        if _:
            sys.exit(130)
    signal.signal(signal.SIGINT, restore)
    signal.signal(signal.SIGTERM, restore)

    os.makedirs(OUT, exist_ok=True)
    tag = os.path.basename(path).replace('.c', '') + ('-' + '-'.join(a.fn) if a.fn else '')
    report = open(os.path.join(OUT, tag + '.txt'), 'w')

    if subprocess.run(a.build, shell=True, capture_output=True).returncode != 0:
        sys.exit('mutate: the unmutated tree does not build')
    if subprocess.run(a.test, shell=True, capture_output=True, timeout=a.timeout).returncode != 0:
        sys.exit('mutate: the test fails on the unmutated tree')

    counts = {'killed': 0, 'survived': 0, 'stillborn': 0, 'unrun': 0}
    try:
        for i, (n, op, new) in enumerate(mutants(lines, ranges, only)):
            if a.max and i >= a.max:
                break
            if n in unrun:
                counts['unrun'] += 1
                continue
            mutated = lines[:]
            mutated[n - 1] = new
            with open(path, 'w') as f:
                f.write('\n'.join(mutated))
            t0 = time.time()
            if subprocess.run(a.build, shell=True, capture_output=True).returncode != 0:
                counts['stillborn'] += 1
                continue
            try:
                passed = subprocess.run(a.test, shell=True, capture_output=True,
                                        timeout=a.timeout).returncode == 0
            except subprocess.TimeoutExpired:
                passed = False
            took = time.time() - t0
            if passed:
                counts['survived'] += 1
                msg = (f'SURVIVED {path}:{n} {op}\n  - {lines[n - 1].strip()}\n'
                       f'  + {new.strip()}\n')
                report.write(msg)
                report.flush()
                print(msg, end='', flush=True)
            else:
                counts['killed'] += 1
                print(f'caught   {path}:{n} {op} ({took:.0f}s)', flush=True)
    finally:
        restore()
        subprocess.run(a.build, shell=True, capture_output=True)
    summary = ', '.join(f'{v} {k}' for k, v in counts.items())
    report.write(summary + '\n')
    print(summary)


if __name__ == '__main__':
    main()
