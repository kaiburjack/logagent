#!/usr/bin/env python3
"""Attributes an lld link map's bytes to where they came from.

usage: mapsizes.py MAP [TOP]   (a map from -Wl,-Map=FILE; see README.md)

Groups every input section by its origin -- one of our modules, mbedTLS (TLS
or crypto), nghttp2, musl, libgcc, the linker itself -- and by the output
section it landed in (.text, .rodata, .eh_frame, ...), then prints a table of
the groups and the TOP largest of our own modules and of the libraries'
objects.
"""
import collections
import re
import sys

path = sys.argv[1]
top = int(sys.argv[2]) if len(sys.argv) > 2 else 25

LINE = re.compile(r"^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s(.*)$")
SECTIONS = (".text", ".rodata", ".eh_frame", ".eh_frame_hdr", ".rela.dyn",
            ".data.rel.ro", ".data")


def origin(f):
    """(group, object) for an input file path as lld prints it."""
    if f.startswith("<internal>"):
        return "linker", "<internal>"
    m = re.search(r"/(lib[a-z0-9_]+)\.a\(([^)]+)\)$", f)
    if m:
        lib, obj = m.groups()
        return ("musl" if lib == "libc" else lib), obj
    if "/mbedtls/tf-psa-crypto/" in f:
        return "mbedtls-crypto", f.rsplit("/", 1)[-1]
    if "/mbedtls/" in f:
        return "mbedtls-tls", f.rsplit("/", 1)[-1]
    if "/nghttp2/" in f:
        return "nghttp2", f.rsplit("/", 1)[-1]
    if f.endswith(".o") and "/" in f:
        return "logagent", f.rsplit("/", 1)[-1]
    return "other", f


by_group = collections.defaultdict(lambda: collections.Counter())
by_obj = collections.defaultdict(lambda: collections.Counter())
out = None
for line in open(path, encoding="utf-8", errors="replace"):
    m = LINE.match(line)
    if not m:
        continue
    size = int(m.group(3), 16)
    rest = m.group(5)
    if ":(" in rest:
        if out is None:
            continue
        f = rest.strip().rsplit(":(", 1)[0]
        group, obj = origin(f)
        by_group[group][out] += size
        by_obj[(group, obj)][out] += size
    elif rest.lstrip().startswith(".") and rest == rest.lstrip():
        out = rest.strip()
    # anything else is a symbol line, already counted in its section

def norm(sec):
    for s in SECTIONS:
        if sec == s or sec.startswith(s + "."):
            return s
    return sec

cols = list(SECTIONS)
print(f"{'origin':<16}" + "".join(f"{c:>14}" for c in cols) + f"{'all':>11}")
totals = collections.Counter()
for g, c in sorted(by_group.items(), key=lambda kv: -sum(kv[1].values())):
    merged = collections.Counter()
    for sec, n in c.items():
        merged[norm(sec)] += n
    totals.update(merged)
    print(f"{g:<16}" + "".join(f"{merged.get(s, 0):>14,}" for s in cols)
          + f"{sum(merged.values()):>11,}")
print(f"{'total':<16}" + "".join(f"{totals.get(s, 0):>14,}" for s in cols)
      + f"{sum(totals.values()):>11,}")

for want in ("logagent", None):
    print()
    print("largest " + ("of our modules" if want else "library objects")
          + " (.text + .rodata + .data.rel.ro):")
    rows = []
    for (g, obj), c in by_obj.items():
        if (want and g != want) or (not want and g in ("logagent", "linker")):
            continue
        n = sum(v for s, v in c.items() if norm(s) in (".text", ".rodata", ".data.rel.ro"))
        rows.append((n, g, obj))
    for n, g, obj in sorted(rows, reverse=True)[:top]:
        print(f"  {n:>9,}  {g:<15} {obj}")
