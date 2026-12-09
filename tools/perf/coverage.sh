#!/bin/sh
# Which lines of src/ the tests run (builder).
#
#   scripts/devpod.sh run 'sh tools/perf/coverage.sh [itest filter]'
#
# clang's source-based coverage over the unit suite, the fuzz targets' replay
# of their corpora (what `make fuzz-regress` replays) and the integration
# suite: the unit tests and fuzz targets built instrumented, and the
# integration harness, built as usual, driving an instrumented agent.
# Continuous mode (%c): every agent and control plane a scenario starts maps
# its counters onto a file as it starts -- before the sandbox, which then has
# nothing to allow -- so they are counted as they run, and a process stopped
# with SIGKILL, as most control planes in the suite are, is counted all the
# same. The files are a pool every process of a binary shares (%Nm) rather
# than one per process.
#
# Out, in tools/perf/data/coverage/:
#   summary.txt    lines, functions and branches run, per file of src/
#                  and in all
#   uncovered.txt  per file, the functions no test entered and the lines no
#                  test ran inside the ones it did
#   lcov/          one export per binary -- the agent, the unit tests, each
#                  fuzz target -- which tools/perf/drills/mutate.py reads
#                  for the lines no test runs
#   html/          the annotated sources, as the agent and the unit tests
#                  run them
#   unit.log, fuzz.log, itest.log   what each run said
#
# A line that is run is not a line that is checked: what a test asserts is
# the other half, and tools/perf/drills/mutate-*.sh are for that.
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
# make sees a changed source, not a changed flag: objects built with others
# would be linked in as they are.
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
# One export per binary, merged line by line (coverage-uncovered.py): the fuzz
# targets build the same sources with other defines, and one llvm-cov given
# them all calls those functions mismatched and counts them as never run.
mkdir -p "$OUT/lcov"
for f in "$B/logagent" "$B/unit_tests" "$B"/fuzz/fuzz_*; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    "$LLVM/llvm-cov" export "$f" -instr-profile="$B/coverage.profdata" \
        -ignore-filename-regex="$IGNORE" -format=lcov > "$OUT/lcov/${f##*/}.info"
done
python3 -I tools/perf/coverage-uncovered.py --summary "$OUT"/lcov/*.info > "$OUT/summary.txt"
python3 -I tools/perf/coverage-uncovered.py "$OUT"/lcov/*.info > "$OUT/uncovered.txt"
# The annotated sources from the agent and the unit tests, which agree.
"$LLVM/llvm-cov" show "$B/logagent" -object "$B/unit_tests" \
    -instr-profile="$B/coverage.profdata" -ignore-filename-regex="$IGNORE" \
    -format=html -output-dir="$OUT/html" > /dev/null 2>&1

tail -1 "$OUT/summary.txt"
echo "coverage: $OUT/summary.txt, $OUT/uncovered.txt, $OUT/html/index.html"
