#!/usr/bin/env python3
"""The sources, written for a parser that stops at C17 plus a few of C23.

    tests/cbmc/dialect.py OUT FILE...

CBMC reads most of what these sources use of C23 -- bool, nullptr, auto,
attributes, static_assert, an enum with a type, digit separators, empty
braces -- and not the rest. Each FILE is copied to OUT under its own name
with that rest rewritten, line for line, so that a line number in a proof's
report is the line in src/:

  static constexpr T N = E;   for an integer T:  enum : T { N = (E) };
                              A constant with its type, as before: an
                              enumeration constant of an enum with a type has
                              that type, where a const object is no constant
                              to this parser and cannot size an array. A
                              static assertion that N is a T follows on the
                              same line, so that whichever compiler reads
                              the copy refuses it if it types N otherwise.
  constexpr of any other      const
  type, or an array
  0o17                        017
  label:                      label:;   a declaration may follow a label in
                              C23 and only a statement before it
  typeof_unqual(x)            typeof(x)
  [[gnu::packed]]             __attribute__((packed)), and so for each
                              attribute of the gnu namespace: read in the
                              double brackets they are dropped, and a packed
                              struct or a vector type would then be proved
                              of with another layout than it has

_Countof is given on the command line instead, as the division it stands
for (scripts/cbmc.sh). What is not rewritten is refused by the parser, which
is the intent: a proof is of the code as written or it is not run at all.

That the rewritten sources mean what the originals do is not taken on
trust either: tools/perf/cbmc-dialect-check.sh builds them with the
project's compiler, which checks those assertions, and runs the unit suite
on the result.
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
    """The index of the ';' that ends the declaration whose initializer
    starts at `at`: the first one outside a literal and outside brackets."""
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
            # Not a declaration this knows: left as it is, for the parser
            # to refuse.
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
