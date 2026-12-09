"""What no test ran, per file of src/, from llvm-cov's lcov export.

    python3 -I tools/perf/coverage-uncovered.py tools/perf/data/coverage/lcov.info

Files from least to most covered. For each: the functions no test entered,
then the lines no test ran inside the functions one did, as ranges, each
under the function it is in. A line is one llvm-cov counted (DA); a blank
or a brace is not, so a range may span lines that were never counts. See
tools/perf/coverage.sh.
"""
import bisect
import sys


def records(path):
    rec = None
    with open(path) as f:
        for raw in f:
            line = raw.rstrip('\n')
            if line.startswith('SF:'):
                rec = {'file': line[3:], 'fn': [], 'fnda': {}, 'da': {}}
            elif line == 'end_of_record':
                if rec:
                    yield rec
                rec = None
            elif rec is None:
                continue
            elif line.startswith('FN:'):
                at, name = line[3:].split(',', 1)
                rec['fn'].append((int(at.split(',')[0]), name))
            elif line.startswith('FNDA:'):
                count, name = line[5:].split(',', 1)
                rec['fnda'][name] = rec['fnda'].get(name, 0) + int(count)
            elif line.startswith('DA:'):
                at, count = line[3:].split(',')[:2]
                rec['da'][int(at)] = rec['da'].get(int(at), 0) + int(count)


def ranges(lines):
    out = []
    for n in lines:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return [f'{a}' if a == b else f'{a}-{b}' for a, b in out]


def main():
    per_file = []
    for rec in records(sys.argv[1]):
        if '/src/' not in rec['file'] and not rec['file'].startswith('src/'):
            continue
        name = rec['file'][rec['file'].rfind('src/'):]
        fns = sorted(rec['fn'])
        starts = [a for a, _ in fns]
        never = {n for _, n in fns if rec['fnda'].get(n, 0) == 0}
        found = len(rec['da'])
        hit = sum(1 for c in rec['da'].values() if c)
        unrun = {}
        for n in sorted(ln for ln, c in rec['da'].items() if c == 0):
            i = bisect.bisect_right(starts, n) - 1
            fn = fns[i][1] if i >= 0 else '(file scope)'
            if fn in never:
                continue
            unrun.setdefault(fn, []).append(n)
        per_file.append((hit / found if found else 1.0, name, found, hit, fns, never, unrun))

    for share, name, found, hit, fns, never, unrun in sorted(per_file):
        print(f'{name}: {hit}/{found} lines ({share:.1%}), '
              f'{len(fns) - len(never)}/{len(fns)} functions')
        if never:
            listed = ', '.join(f'{n} ({a})' for a, n in fns if n in never)
            print(f'  never entered: {listed}')
        for fn in sorted(unrun, key=lambda f: unrun[f][0]):
            print(f'  {fn}: {", ".join(ranges(unrun[fn]))}')
        print()


if __name__ == '__main__':
    main()
