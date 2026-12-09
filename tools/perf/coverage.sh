#!/bin/sh
# Which lines of src/ the tests run (builder).
#
#   scripts/devpod.sh run 'sh tools/perf/coverage.sh [itest filter]'
#
# clang's source-based coverage over the unit suite and the integration suite:
# the unit tests built instrumented, and the integration harness, built as
# usual, driving an instrumented agent. Continuous mode (%c): every agent and
# control plane a scenario starts maps its counters onto a file as it starts
# -- before the sandbox, which then has nothing to allow -- so they are
# counted as they run, and a process stopped with SIGKILL, as most control
# planes in the suite are, is counted all the same. The files are a pool
# every process of a binary shares (%Nm) rather than one per process.
#
# Out, in tools/perf/data/coverage/:
#   summary.txt    llvm-cov's table: regions, functions, lines and branches
#                  per file of src/
#   uncovered.txt  per file, the functions no test entered and the lines no
#                  test ran inside the ones it did
#   html/          the annotated sources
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
FLAGS="CC=$CLANG CFLAGS=-O1 -g $COV LDFLAGS=$COV"
# make sees a changed source, not a changed flag: objects built with others
# would be linked in as they are.
[ "$(cat "$B/.flags" 2>/dev/null)" = "$FLAGS" ] || rm -rf "$B"
mkdir -p "$B"
make -j"$JOBS" BUILD="$B" CC="$CLANG" CFLAGS="-O1 -g $COV" \
    LDFLAGS="$COV" "$B/logagent" "$B/unit_tests" > "$LOG" 2>&1 || { tail -20 "$LOG"; exit 1; }
echo "$FLAGS" > "$B/.flags"
make -j"$JOBS" build/itest >> "$LOG" 2>&1 || { tail -20 "$LOG"; exit 1; }

rm -rf "$P" "$OUT"
mkdir -p "$P" "$OUT"

echo "coverage: the unit suite"
LLVM_PROFILE_FILE="$P/unit-%c%4m.profraw" "$B/unit_tests" > "$OUT/unit.log" 2>&1 ||
    echo "coverage: the unit suite failed; see $OUT/unit.log (counted all the same)"
echo "coverage: the integration suite${FILTER:+ ($FILTER)}"
LLVM_PROFILE_FILE="$P/agent-%c%8m.profraw" build/itest "$B/logagent" $FILTER > "$OUT/itest.log" 2>&1 ||
    echo "coverage: the integration suite failed; see $OUT/itest.log (counted all the same)"

"$LLVM/llvm-profdata" merge -sparse "$P"/*.profraw -o "$B/coverage.profdata"
IGNORE='(third_party|tests)/'
"$LLVM/llvm-cov" report "$B/logagent" -object "$B/unit_tests" \
    -instr-profile="$B/coverage.profdata" -ignore-filename-regex="$IGNORE" > "$OUT/summary.txt"
"$LLVM/llvm-cov" show "$B/logagent" -object "$B/unit_tests" \
    -instr-profile="$B/coverage.profdata" -ignore-filename-regex="$IGNORE" \
    -format=html -output-dir="$OUT/html" > /dev/null
"$LLVM/llvm-cov" export "$B/logagent" -object "$B/unit_tests" \
    -instr-profile="$B/coverage.profdata" -ignore-filename-regex="$IGNORE" \
    -format=lcov > "$OUT/lcov.info"
python3 -I tools/perf/coverage-uncovered.py "$OUT/lcov.info" > "$OUT/uncovered.txt"

tail -1 "$OUT/summary.txt"
echo "coverage: $OUT/summary.txt, $OUT/uncovered.txt, $OUT/html/index.html"
