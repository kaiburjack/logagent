#!/usr/bin/env python3
import os
import re
import sys

INTEGER = re.compile(
    r'^(?:(?:unsigned|signed|long|short|int|char)(?:\s+(?:unsigned|signed|long|short|int|char))*'
    r'|size_t|ssize_t|ptrdiff_t|off_t|uintptr_t|intptr_t|uintmax_t|intmax_t'
    r'|u?int(?:8|16|32|64)_t|u?int_(?:fast|least)(?:8|16|32|64)_t)$')
HEAD = re.compile(r'\b(?:(static)\s+)?constexpr\s+')
DECLARATOR = re.compile(r'\s*([A-Za-z_][\w \t]*?)\s*\b([A-Za-z_]\w*)\s*(\[[^=;]*\])?\s*=')
OCTAL = re.compile(r"\b0[oO]([0-7][0-7']*)")
GNU = re.compile(r'\[\[gnu::([^\]\n]*)\]\]')
LABEL = re.compile(r'^(\s*(?:case\b[^?;{}]*|default|[A-Za-z_]\w*)\s*:)(\s*)$')


def initializer_end(text, at):
    depth = 0
    i = at
    while i < len(text):
        c = text[i]
        if c in '"\'':
            i += 1
            while i < len(text) and text[i] != c:
                i += 2 if text[i] == '\\' else 1
        elif c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
        elif c == ';' and depth == 0:
            return i
        i += 1
    return -1


def constexprs(text):
    out = []
    at = 0
    while True:
        m = HEAD.search(text, at)
        if not m:
            break
        d = DECLARATOR.match(text, m.end())
        end = initializer_end(text, d.end()) if d else -1
        if not d or end < 0:
            out.append(text[at:m.end()])
            at = m.end()
            continue
        kind, name, array = d.group(1), d.group(2), d.group(3)
        init = text[d.end():end]
        out.append(text[at:m.start()])
        if array is None and INTEGER.match(' '.join(kind.split())):
            out.append('enum : %s { %s = (%s) }; static_assert(_Generic((%s), %s: 1, default: 0));' %
                       (kind, name, init.strip('\n ') if '\n' not in init else init, name, kind))
        else:
            static = 'static ' if m.group(1) else ''
            out.append('%sconst %s %s%s =%s;' % (static, kind, name, array or '', init))
        at = end + 1
    out.append(text[at:])
    return ''.join(out)


def translate(text):
    text = constexprs(text)
    text = OCTAL.sub(r'0\1', text)
    text = text.replace('typeof_unqual', 'typeof')
    text = GNU.sub(r'__attribute__((\1))', text)
    lines = text.split('\n')
    for i, line in enumerate(lines):
        m = LABEL.match(line)
        if m and not line.lstrip().startswith(('//', '*', '/*')):
            lines[i] = m.group(1) + ';' + m.group(2)
    return '\n'.join(lines)


def main():
    if len(sys.argv) < 3:
        sys.exit('usage: tests/cbmc/dialect.py OUT FILE...')
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for path in sys.argv[2:]:
        with open(path, encoding='utf-8', errors='surrogateescape') as f:
            text = f.read()
        new = translate(text)
        if new.count('\n') != text.count('\n'):
            sys.exit('dialect.py: %s: the line count changed' % path)
        with open(os.path.join(out, os.path.basename(path)), 'w', encoding='utf-8',
                  errors='surrogateescape') as f:
            f.write(new)


if __name__ == '__main__':
    main()
