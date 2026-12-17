#!/bin/sh
# Checks that the real lz4 decodes what src/lz4.c writes, byte for byte,
# from the stream fed in one piece and in many. The inputs are every captured
# body in tools/perf/data/bodies and generated inputs at the edges of the
# format. Runs on the workstation and needs the lz4 command.
#   sh tools/perf/bench/lz4/interop.sh [src dir]
set -e
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
SRC=${1:-$ROOT/src}
W=$ROOT/tools/perf/data/work/lz4interop
rm -rf "$W" && mkdir -p "$W/in" "$W/out"
U=$(sh "$ROOT/tools/perf/bench/pure-util.sh" "$SRC")
${CC:-clang} -D_GNU_SOURCE -std=c2y -O2 -I"$SRC" -o "$W/frames" \
    "$ROOT/tools/perf/bench/lz4/frames.c" "$SRC/lz4.c" "$U"
cp "$ROOT"/tools/perf/data/bodies/* "$W/in/"
python3 - "$W/in" <<'PY'
import os, random, sys
d = sys.argv[1]; r = random.Random(7)
for n in list(range(0, 80)) + [255, 256, 269, 270, 4095, 65535, 65536, 65537, 70000]:
    open(f"{d}/gen-{n}", "wb").write(bytes(r.choice(b"abcab") for _ in range(n)))
open(f"{d}/noise", "wb").write(bytes(r.getrandbits(8) for _ in range(200000)))
open(f"{d}/run", "wb").write(b"z" * 100000)
far = bytearray(r.getrandbits(8) for _ in range(70000)); far[65635:65699] = far[100:164]
open(f"{d}/far", "wb").write(bytes(far))
big = bytearray()
while len(big) < 9 * 1024 * 1024 + 123:
    big += b"upstream http://logdemo:8080/ok answered %d in %dms\n" % (r.randint(200, 504), r.randint(0, 50))
open(f"{d}/big", "wb").write(bytes(big))
PY
"$W/frames" "$W/out" "$W"/in/*
bad=0; n=0
for f in "$W"/in/*; do
    for kind in "" .s; do
        name=$(basename "$f")$kind; n=$((n + 1))
        if ! lz4 -q -t "$W/out/$name.lz4" 2>/dev/null || ! lz4 -q -d -c "$W/out/$name.lz4" | cmp -s - "$f"; then
            echo "MISMATCH $name"; bad=$((bad + 1))
        fi
    done
done
echo "lz4 decoded $((n - bad)) of $n frames to their input"
[ $bad -eq 0 ]
