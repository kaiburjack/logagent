#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."

FILTER=${1:-}
JOBS=$(sh scripts/cpus.sh)
CLANG=$(ls /usr/lib/llvm-*/bin/clang 2>/dev/null | sort -V | tail -1)
[ -n "$CLANG" ] || { echo "coverage.sh: no clang under /usr/lib/llvm-*" >&2; exit 1; }
LLVM=$(dirname "$CLANG")
B=build-cov
P=$PWD/$B/profiles
OUT=tools/perf/data/coverage
COV="-fprofile-instr-generate -fcoverage-mapping -fprofile-continuous"

LOG=tools/perf/data/coverage-build.log
mkdir -p tools/perf/data
FLAGS="CC=$CLANG CFLAGS=-O1 -g $COV LDFLAGS=$COV FUZZ=fuzzer"
[ "$(cat "$B/.flags" 2>/dev/null)" = "$FLAGS" ] || rm -rf "$B"
mkdir -p "$B"
make -j"$JOBS" BUILD="$B" CC="$CLANG" CFLAGS="-O1 -g $COV" \
    LDFLAGS="$COV" "$B/logagent" "$B/unit_tests" > "$LOG" 2>&1 || { tail -20 "$LOG"; exit 1; }
echo "$FLAGS" > "$B/.flags"
make -j"$JOBS" BUILD="$B" FUZZ_SAN_LIB="-fsanitize=fuzzer-no-link $COV" \
    FUZZ_SAN_BIN="-fsanitize=fuzzer $COV" fuzz-build >> "$LOG" 2>&1 || { tail -20 "$LOG"; exit 1; }
make -j"$JOBS" build/itest >> "$LOG" 2>&1 || { tail -20 "$LOG"; exit 1; }

rm -rf "$P" "$OUT"
mkdir -p "$P" "$OUT"

echo "coverage: the unit suite"
LLVM_PROFILE_FILE="$P/unit-%c%4m.profraw" "$B/unit_tests" > "$OUT/unit.log" 2>&1 ||
    echo "coverage: the unit suite failed; see $OUT/unit.log (counted all the same)"
echo "coverage: the fuzz targets' corpora"
for f in "$B"/fuzz/fuzz_*; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    name=${f##*/fuzz_}
    dirs=
    for d in tests/fuzz/regressions/$name tests/fuzz/corpus/$name; do
        [ -d "$d" ] && dirs="$dirs $d"
    done
    [ -n "$dirs" ] || continue
    LLVM_PROFILE_FILE="$P/fuzz-$name-%c%2m.profraw" "$f" -runs=0 -print_funcs=0 $dirs \
        >> "$OUT/fuzz.log" 2>&1 || echo "coverage: fuzz_$name failed its replay; see $OUT/fuzz.log"
done
echo "coverage: the integration suite${FILTER:+ ($FILTER)}"
LLVM_PROFILE_FILE="$P/agent-%c%8m.profraw" build/itest "$B/logagent" $FILTER > "$OUT/itest.log" 2>&1 ||
    echo "coverage: the integration suite failed; see $OUT/itest.log (counted all the same)"

"$LLVM/llvm-profdata" merge -sparse "$P"/*.profraw -o "$B/coverage.profdata"
IGNORE='(third_party|tests)/'
mkdir -p "$OUT/lcov"
for f in "$B/logagent" "$B/unit_tests" "$B"/fuzz/fuzz_*; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    "$LLVM/llvm-cov" export "$f" -instr-profile="$B/coverage.profdata" \
        -ignore-filename-regex="$IGNORE" -format=lcov > "$OUT/lcov/${f##*/}.info"
done
python3 -I tools/perf/coverage-uncovered.py --summary "$OUT"/lcov/*.info > "$OUT/summary.txt"
python3 -I tools/perf/coverage-uncovered.py "$OUT"/lcov/*.info > "$OUT/uncovered.txt"
"$LLVM/llvm-cov" show "$B/logagent" -object "$B/unit_tests" \
    -instr-profile="$B/coverage.profdata" -ignore-filename-regex="$IGNORE" \
    -format=html -output-dir="$OUT/html" > /dev/null 2>&1

tail -1 "$OUT/summary.txt"
echo "coverage: $OUT/summary.txt, $OUT/uncovered.txt, $OUT/html/index.html"
