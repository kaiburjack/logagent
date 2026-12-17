#!/bin/sh
# Checks that the real gzip decodes what src/deflate.c writes, byte for byte,
# from the stream fed in one piece and in many, and prints what each input
# compresses to. The inputs are every captured body in tools/perf/data/bodies
# and generated inputs larger than the stream's window. Runs on the
# workstation.
#   sh tools/perf/bench/gzip/interop.sh [src dir]
set -e
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
SRC=${1:-$ROOT/src}
W=$ROOT/tools/perf/data/work/gzinterop
rm -rf "$W" && mkdir -p "$W/in" "$W/out"
U=$(sh "$ROOT/tools/perf/bench/pure-util.sh" "$SRC")
${CC:-clang} -D_GNU_SOURCE -std=c2y -O2 -I"$SRC" -o "$W/members" \
    "$ROOT/tools/perf/bench/gzip/members.c" "$SRC/deflate.c" "$U"
cp "$ROOT"/tools/perf/data/bodies/* "$W/in/"
python3 - "$W/in" <<'PY'
import random, sys
d = sys.argv[1]; r = random.Random(7)
for n in list(range(0, 40)) + [257, 258, 259, 32767, 32768, 32769, 98303, 98304, 98305]:
    open(f"{d}/gen-{n}", "wb").write(bytes(r.choice(b"abcab") for _ in range(n)))
open(f"{d}/noise", "wb").write(bytes(r.getrandbits(8) for _ in range(300000)))
open(f"{d}/run", "wb").write(b"z" * 300000)
big = bytearray()
while len(big) < 5 * 1024 * 1024 + 123:
    big += b"upstream http://logdemo:8080/ok answered %d in %dms\n" % (r.randint(200, 504), r.randint(0, 50))
open(f"{d}/big", "wb").write(bytes(big))
PY
"$W/members" "$W/out" "$W"/in/* | grep -v '^gen-'
bad=0; n=0
for f in "$W"/in/*; do
    for kind in "" .s; do
        name=$(basename "$f")$kind; n=$((n + 1))
        if ! gzip -t "$W/out/$name.gz" 2>/dev/null || ! gzip -dc "$W/out/$name.gz" | cmp -s - "$f"; then
            echo "MISMATCH $name"; bad=$((bad + 1))
        fi
    done
done
echo "gzip decoded $((n - bad)) of $n members to their input"
[ $bad -eq 0 ]
