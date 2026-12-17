#!/usr/bin/env python3
"""Rewrites the sources for a parser that knows C17 and only part of C23.

    tests/cbmc/dialect.py OUT FILE...

CBMC reads most of the C23 that these sources use (bool, nullptr, auto,
attributes, static_assert, an enum with a type, digit separators, empty
braces), but not all of it. Each FILE is copied to OUT under its own name,
with the rest rewritten line for line, so that a line number in a proof's
report is the same line in src/:

  static constexpr T N = E;   for an integer T:  enum : T { N = (E) };
                              The constant keeps its type, because the
                              constants of an enum with a fixed type have
                              that type. CBMC does not treat a const object
                              as a constant, so it cannot size an array. A
                              static assertion that N has type T follows on
                              the same line, so a compiler that reads the
                              copy rejects it if N gets another type.
  constexpr of any other      const
  type, or an array
  0o17                        017
  label:                      label:;   C23 allows a declaration right after
                              a label, older standards only a statement
  typeof_unqual(x)            typeof(x)
  [[gnu::packed]]             __attribute__((packed)), and the same for
                              every attribute in the gnu namespace. CBMC
                              drops them in double brackets, and a packed
                              struct or a vector type would then be proved
                              with a different layout than it has

_Countof is defined on the command line instead, as the division it stands
for (tests/cbmc/run.sh). The parser rejects anything that is not rewritten.
That is intended: a proof checks the code as written, or it does not run.

tools/perf/cbmc-dialect-check.sh checks that the rewritten sources mean the
same as the originals. It builds them with the project's compiler, which
checks the static assertions, and runs the unit suite on the result.
"""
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
    """Returns the index of the ';' that ends the declaration whose
    initializer starts at `at`: the first ';' outside literals and brackets.
    Returns -1 if there is none."""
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
            # Not a declaration this script handles. Leave it unchanged, so
            # that the parser rejects it.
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
        sys.exit(__doc__)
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
