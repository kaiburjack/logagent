#!/usr/bin/env python3
"""Splits a captured OTLP request the way the OTLP sink splits a group, so
that the cost of the split can be measured on the same records. The records of
each ResourceLogs are moved into new ResourceLogs that each repeat the
Resource and the Scope. A new one starts once the records reach `piece` bytes.
   python3 tools/perf/bench/repiece.py <request.pb> <piece bytes> > out.pb"""
import sys

def varint(b, i):
    v = s = 0
    while True:
        c = b[i]; i += 1
        v |= (c & 0x7F) << s; s += 7
        if c < 0x80:
            return v, i

def put_varint(v):
    out = bytearray()
    while v >= 0x80:
        out.append(v & 0x7F | 0x80); v >>= 7
    out.append(v)
    return bytes(out)

def fields(b):
    i = 0
    while i < len(b):
        tag, i = varint(b, i)
        assert tag & 7 == 2, "only length-delimited fields are expected here"
        n, i = varint(b, i)
        yield tag >> 3, b[i:i + n]
        i += n

def field(num, payload):
    return put_varint(num << 3 | 2) + put_varint(len(payload)) + payload

req = open(sys.argv[1], "rb").read()
piece = int(sys.argv[2])
out = bytearray()
for num, rl in fields(req):
    assert num == 1
    resource = scope = None
    records = []
    for f, v in fields(rl):
        if f == 1:
            resource = v
        elif f == 2:
            for g, w in fields(v):
                if g == 1:
                    scope = w
                elif g == 2:
                    records.append(field(2, w))
    run = bytearray()
    def flush():
        sl = field(1, scope) + bytes(run)
        out.extend(field(1, field(1, resource) + field(2, sl)))
        run.clear()
    for r in records:
        run.extend(r)
        if len(run) >= piece:
            flush()
    if run:
        flush()
sys.stdout.buffer.write(out)
