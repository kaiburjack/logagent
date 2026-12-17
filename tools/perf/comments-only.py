#!/usr/bin/env python3
"""Checks that an edit changed comments and nothing else.

    tools/perf/comments-only.py [--base REV] [FILE...]

For each file (default: every .c/.h under src/ and tests/ that differs from
REV, HEAD by default) it compares the file at REV with the working copy and
prints any difference outside comments; the exit status is then 1.

- C (.c, .h): compares tokens. Comments and whitespace are not tokens; the
  end of a preprocessor directive is.
- Python (.py): compares the syntax trees, with docstrings blanked.
- Anything else (shell, YAML, Makefile, Containerfile, Helm templates):
  compares the lines with `#` comments and Helm `{{/* */}}` comments removed,
  ignoring blank lines and trailing whitespace. A `#` starts a comment at the
  start of a line or after whitespace, outside quotes; a `#!` first line is
  kept. Text in YAML block scalars that starts with `#` counts as a comment.

It also refuses new lines over 100 columns and trailing whitespace, and prints
how many comment lines each file had before and after.
"""
import argparse
import os
import ast
import io
import re
import subprocess
import sys
import tokenize


def tokens(src, name):
    out = []
    i, n = 0, len(src)
    line_start = True
    directive = False
    while i < n:
        c = src[i]
        if c == '\\' and src.startswith('\\\n', i):
            i += 2
            continue
        if c == '\n':
            if directive:
                out.append('<end of directive>')
                directive = False
            line_start = True
            i += 1
            continue
        if c in ' \t\r\f\v':
            i += 1
            continue
        if src.startswith('/*', i):
            j = src.find('*/', i + 2)
            if j < 0:
                raise ValueError(f'{name}: unterminated comment')
            i = j + 2
            continue
        if src.startswith('//', i):
            j = src.find('\n', i)
            i = n if j < 0 else j
            continue
        if c == '#' and line_start:
            directive = True
            line_start = False
            out.append('#')
            i += 1
            continue
        line_start = False
        if c in '"\'':
            j = i + 1
            while j < n and src[j] != c:
                if src[j] == '\n':
                    raise ValueError(f'{name}: unterminated literal at offset {i}')
                j += 2 if src[j] == '\\' else 1
            out.append(src[i:j + 1])
            i = j + 1
            continue
        if c.isalnum() or c == '_':
            j = i
            while j < n and (src[j].isalnum() or src[j] == '_'):
                j += 1
            out.append(src[i:j])
            i = j
            continue
        out.append(c)
        i += 1
    return out


def comment_lines(src):
    count = 0
    block = False
    for line in src.split('\n'):
        t = line.strip()
        if block:
            count += 1
            block = '*/' not in t
        elif t.startswith('/*'):
            count += 1
            block = '*/' not in t
        elif t.startswith('//'):
            count += 1
    return count


HELM_COMMENT = re.compile(r'\{\{-?\s*/\*.*?\*/\s*-?\}\}', re.S)


def strip_hash(line):
    """The line without its `#` comment, and whether it had one."""
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == '\\' and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in '\'"' and (i == 0 or not line[i - 1].isalnum()):
            quote = c
        elif c == '#' and (i == 0 or line[i - 1] in ' \t'):
            return line[:i].rstrip(), True
        i += 1
    return line.rstrip(), False


def is_make(path):
    return os.path.basename(path) in ('Makefile', 'GNUmakefile') or path.endswith('.mk')


def text_code(src, make=False):
    """The lines that are not comments, for a file that comments with `#`.

    In a Makefile, a recipe line `@# ...` is a comment too. make passes it to
    the shell, which ignores it, and make prints nothing for it.
    """
    out = []
    src = HELM_COMMENT.sub('', src)
    for no, line in enumerate(src.split('\n')):
        if no == 0 and line.startswith('#!'):
            out.append(line.rstrip())
            continue
        if make and line.startswith('\t@#') and '$' not in line:
            continue
        code, _ = strip_hash(line)
        if code.strip():
            out.append(code)
    return out


def text_comment_lines(src, make=False):
    count = len(re.findall(r'/\*', ''.join(HELM_COMMENT.findall(src))))
    for no, line in enumerate(src.split('\n')):
        if no == 0 and line.startswith('#!'):
            continue
        if make and line.startswith('\t@#') and '$' not in line:
            count += 1
            continue
        if strip_hash(line)[1]:
            count += 1
    return count


def py_code(src, name):
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        raise ValueError(f'{name}: {e}')
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                body[0].value.value = ''
    return [ast.dump(tree)]


def py_comment_lines(src):
    count = 0
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT:
                count += 1
    except (tokenize.TokenError, SyntaxError):
        pass
    try:
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                body = node.body
                if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                        and isinstance(body[0].value.value, str):
                    count += body[0].end_lineno - body[0].lineno + 1
    except SyntaxError:
        pass
    return count


def kind_of(path):
    if path.endswith(('.c', '.h')):
        return 'c'
    if path.endswith('.py'):
        return 'py'
    return 'text'


def code_of(src, path):
    k = kind_of(path)
    if k == 'c':
        return tokens(src, path)
    if k == 'py':
        return py_code(src, path)
    return text_code(src, is_make(path))


def comments_of(src, path):
    k = kind_of(path)
    if k == 'c':
        return comment_lines(src)
    if k == 'py':
        return py_comment_lines(src)
    return text_comment_lines(src, is_make(path))


def at(rev, path):
    r = subprocess.run(['git', 'show', f'{rev}:{path}'], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='HEAD')
    ap.add_argument('files', nargs='*')
    a = ap.parse_args()
    files = a.files or [
        f for f in subprocess.check_output(
            ['git', 'diff', '--name-only', a.base, '--', 'src', 'tests'], text=True).split()
        if f.endswith(('.c', '.h'))]
    bad = 0
    before_total = after_total = 0
    for f in files:
        old = at(a.base, f)
        try:
            new = open(f, encoding='utf-8').read()
        except FileNotFoundError:
            print(f'{f}: deleted')
            bad += 1
            continue
        if old is None:
            print(f'{f}: not in {a.base}')
            bad += 1
            continue
        try:
            to, tn = code_of(old, f), code_of(new, f)
        except ValueError as e:
            print(e)
            bad += 1
            continue
        if to != tn:
            k = next((k for k in range(min(len(to), len(tn))) if to[k] != tn[k]),
                     min(len(to), len(tn)))
            kind = kind_of(f)
            if kind == 'c':
                print(f'{f}: code differs at token {k}: '
                      f'{" ".join(to[max(0, k - 8):k + 8])!r} -> '
                      f'{" ".join(tn[max(0, k - 8):k + 8])!r}')
            elif kind == 'py':
                x, y = to[0], tn[0]
                d = next((d for d in range(min(len(x), len(y))) if x[d] != y[d]), min(len(x), len(y)))
                print(f'{f}: code differs outside comments and docstrings: '
                      f'{x[max(0, d - 60):d + 60]!r} -> {y[max(0, d - 60):d + 60]!r}')
            else:
                print(f'{f}: code line {k + 1} (not counting comments) differs: '
                      f'{to[k] if k < len(to) else "<end>"!r} -> {tn[k] if k < len(tn) else "<end>"!r}')
            bad += 1
        had = set(old.split('\n'))
        for no, line in enumerate(new.split('\n'), 1):
            if len(line) > 100 and line not in had:
                print(f'{f}:{no}: {len(line)} columns')
                bad += 1
            if line != line.rstrip():
                print(f'{f}:{no}: trailing whitespace')
                bad += 1
        if not new.endswith('\n'):
            print(f'{f}: no newline at the end')
            bad += 1
        cb, ca = comments_of(old, f), comments_of(new, f)
        before_total += cb
        after_total += ca
        print(f'{f}: comment lines {cb} -> {ca}, file lines '
              f'{old.count(chr(10))} -> {new.count(chr(10))}')
    print(f'total comment lines {before_total} -> {after_total}')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
