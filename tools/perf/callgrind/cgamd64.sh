#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
[ $# -ge 3 ] || { echo "usage: $0 <amd64 toolchain image> <binary a> <binary b> [format-sink...]" >&2; exit 2; }
image=$1 a=$2 b=$3
shift 3
[ $# -gt 0 ] || set -- json-gcp json-loki json-es json-otlp spring-gcp spring-loki spring-es spring-otlp
out=tools/perf/data/cgamd64
mkdir -p "$out"

for side in a b; do
    [ $side = a ] && bin=$a || bin=$b
    for shape in "$@"; do
        tls=
        [ "${shape#*-}" = gcp ] && tls=1
        podman run --rm --platform linux/amd64 --ulimit nofile=4096:4096 -v "$PWD:/src" -w /src \
            -e FORMAT="${shape%-*}" -e SINK="${shape#*-}" -e SHAPE=gke -e TLS=$tls -e BIN="$bin" \
            -e LINES="${LINES:-4000}" -e POLL=20 -e SETTLE="${SETTLE:-120}" \
            -e PROF="valgrind --tool=callgrind --callgrind-out-file=$out/$shape.$side.out" \
            "$image" sh scripts/allocdrill.sh > "$out/$shape.$side.txt" 2>&1 &
    done
    wait
done

total() { awk '/^(summary|totals):/ { print $2; exit }' "$out/$1.out"; }
sent() { awk '/^sent so far/ { print $4 }' "$out/$1.txt"; }
printf '%-12s %14s %14s %8s %17s\n' shape a b change 'records a/b'
for shape in "$@"; do
    printf '%-12s %14s %14s %8s %17s\n' "$shape" "$(total "$shape.a")" "$(total "$shape.b")" \
        "$(awk -v a="$(total "$shape.a")" -v b="$(total "$shape.b")" \
            -v m="$(sent "$shape.a")" -v n="$(sent "$shape.b")" \
            'BEGIN { if (m == n && m > 0) printf "%+.2f%%", (b - a) * 100 / a; else print "unequal" }')" \
        "$(sent "$shape.a")/$(sent "$shape.b")"
done
