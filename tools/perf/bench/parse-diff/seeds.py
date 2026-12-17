#!/usr/bin/env python3
# Writes seeds and a token dictionary for the differential parse fuzzer:
#   seeds.py <seed dir> <dictionary file>
import os, sys
out, dic = sys.argv[1], sys.argv[2]
seeds = [
    '{"level":"info","msg":"line 1234 container 56","response_code":200,"duration":12}',
    '{"severity":"INFO","time":"2026-08-23T10:00:00.123456789Z","caller":"server/handler.go:142","message":"request completed","status":200,"latency_ms":12.5}',
    '{"asctime": "2026-08-23 10:00:00,123", "levelname": "INFO", "name": "app.worker", "message": "processed", "taskName": null}',
    '{"level":"info","ts":1756000000.123,"msg":"handled","http":{"method":"POST","status":201},"tags":["a","b"]}',
    '{"level":"error","msg":"failed: \\"q\\" C:\\\\t","stack":"l1\\nl2\\tat"}',
    '{}', '{"a":1}', '{"ab":"x"}', '{"a":"0123456789abcde"}', '{"a":"0123456789abcdef"}',
    '{"a":"\\u00e9\\ud83d\\ude00"}', '{"t":-0}', '{"ts":12345678901234567890}', '{"ts":"1756000000"}',
    '{"a":true,"b":false,"c":null}', '  {"a":1}  ', '{"a":1,}', '{"a" :1 , "b": [1,2,{"c":{}}]}',
    '{"x":"\x00"}', '{"lvl":30,"msg":"m","msg":"n","time":0}',
    '{"level":"warn","level":"error","log":"x","ts":1756000000000}', '{"a":1e5,"b":-1.5E-3,"c":0.1}',
    '{"\\u0000ey":1}',
]
os.makedirs(out, exist_ok=True)
for i, s in enumerate(seeds):
    for flags in (0, 2, 4, 32, 40):
        open(os.path.join(out, 's%02d_%02d' % (i, flags)), 'wb').write(bytes([flags, 3, 7, 0x5a, 0x33]) + s.encode('latin-1'))
toks = ['"{"', '"}"', '":"', '","', '"["', '"]"', '"\\""', '"\\\\"', '"\\\\u"', '"true"', '"false"',
        '"null"', '"level"', '"msg"', '"message"', '"time"', '"ts"', '"severity"', '"@timestamp"',
        '"log"', '"lvl"', '"timestamp"', '"1756000000"', '"2026-08-23T10:00:00Z"', '"\\\\n"',
        '"0123456789abcdef"']
open(dic, 'w').write('\n'.join(toks) + '\n')
