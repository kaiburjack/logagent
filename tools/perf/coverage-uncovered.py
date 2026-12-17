"""Lists what no test ran, per file of src/, from llvm-cov's lcov exports.

    python3 -I tools/perf/coverage-uncovered.py [--summary] a.info [b.info ...]

Each export comes from one binary: the agent, the unit tests, or a fuzz
target. This script merges them line by line. A line that any of them ran
counts as run. The binaries are exported one at a time, not read by one
llvm-cov run, because a fuzz target builds the same sources with other
defines. Given both, llvm-cov sees the function's shape differ between them,
reports it as mismatched, and counts it as never run.

With --summary, prints a table of lines, functions and branches run per file
of src/, least covered first, and the total. Otherwise prints each file, from
the least covered to the most: the functions no test entered, then the line
ranges no test ran inside the entered functions, under the function each
range is in. Only lines that llvm-cov counts are listed. Blank lines and
braces are not counted, so a range may span lines that were never counted.
See tools/perf/coverage.sh.
"""
import bisect
import sys


def merge(paths):
    files = {}
    for path in paths:
        rec = None
        with open(path) as f:
            for raw in f:
                line = raw.rstrip('\n')
                if line.startswith('SF:'):
                    name = line[3:]
                    if '/src/' not in name and not name.startswith('src/'):
                        rec = None
                        continue
                    name = name[name.rfind('src/'):]
                    rec = files.setdefault(name, {'fn': {}, 'fnda': {}, 'da': {}, 'br': {}})
                elif rec is None or line == 'end_of_record':
                    continue
                elif line.startswith('FN:'):
                    at, fn = line[3:].split(',', 1)
                    fn = fn[fn.rfind(':') + 1:]  # drop the file prefix of a static's name
                    rec['fn'].setdefault(fn, int(at.split(',')[0]))
                elif line.startswith('FNDA:'):
                    count, fn = line[5:].split(',', 1)
                    fn = fn[fn.rfind(':') + 1:]
                    rec['fnda'][fn] = rec['fnda'].get(fn, 0) + int(count)
                elif line.startswith('DA:'):
                    at, count = line[3:].split(',')[:2]
                    rec['da'][int(at)] = rec['da'].get(int(at), 0) + int(count)
                elif line.startswith('BRDA:'):
                    at, block, branch, taken = line[5:].split(',')
                    key = (int(at), block, branch)
                    n = 0 if taken == '-' else int(taken)
                    rec['br'][key] = rec['br'].get(key, 0) + n
    return files


def ranges(lines):
    out = []
    for n in lines:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return [f'{a}' if a == b else f'{a}-{b}' for a, b in out]


def pct(hit, found):
    return f'{hit / found:7.2%}' if found else '      -'


def main():
    args = sys.argv[1:]
    summary = args[:1] == ['--summary']
    files = merge(args[1:] if summary else args)

    rows = []
    for name, rec in files.items():
        found, hit = len(rec['da']), sum(1 for c in rec['da'].values() if c)
        fns = sorted((at, fn) for fn, at in rec['fn'].items())
        never = {fn for _, fn in fns if rec['fnda'].get(fn, 0) == 0}
        brs, brhit = len(rec['br']), sum(1 for c in rec['br'].values() if c)
        rows.append((hit / found if found else 1.0, name, found, hit, fns, never, brs, brhit, rec))
    rows.sort()

    if summary:
        print(f'{"file":<24} {"lines":>13} {"":>7} {"functions":>11} {"":>7} {"branches":>13} {"":>7}')
        tot = [0] * 6
        for share, name, found, hit, fns, never, brs, brhit, _ in rows:
            fh = len(fns) - len(never)
            print(f'{name:<24} {hit:>6}/{found:<6} {pct(hit, found)} {fh:>5}/{len(fns):<5} '
                  f'{pct(fh, len(fns))} {brhit:>6}/{brs:<6} {pct(brhit, brs)}')
            for i, v in enumerate((hit, found, fh, len(fns), brhit, brs)):
                tot[i] += v
        print(f'{"TOTAL":<24} {tot[0]:>6}/{tot[1]:<6} {pct(tot[0], tot[1])} {tot[2]:>5}/{tot[3]:<5} '
              f'{pct(tot[2], tot[3])} {tot[4]:>6}/{tot[5]:<6} {pct(tot[4], tot[5])}')
        return

    for share, name, found, hit, fns, never, brs, brhit, rec in rows:
        starts = [at for at, _ in fns]
        unrun = {}
        for n in sorted(ln for ln, c in rec['da'].items() if c == 0):
            i = bisect.bisect_right(starts, n) - 1
            fn = fns[i][1] if i >= 0 else '(file scope)'
            if fn not in never:
                unrun.setdefault(fn, []).append(n)
        print(f'{name}: {hit}/{found} lines ({share:.1%}), '
              f'{len(fns) - len(never)}/{len(fns)} functions')
        if never:
            print('  never entered: ' + ', '.join(f'{fn} ({at})' for at, fn in fns if fn in never))
        for fn in sorted(unrun, key=lambda f: unrun[f][0]):
            print(f'  {fn}: {", ".join(ranges(unrun[fn]))}')
        print()


if __name__ == '__main__':
    main()
