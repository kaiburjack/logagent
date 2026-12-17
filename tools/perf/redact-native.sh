#!/bin/sh
# Builds and runs the redaction unit suite natively on a macOS workstation,
# with Homebrew clang, ASan and UBSan. It compiles src/redact.c, src/mono.c,
# the pure part of src/util.c (everything before its identity section, which
# uses statx), the harness and tests/unit/test_redact.c. Nothing is written
# into the tree. OUT is a scratch directory.
#   sh tools/perf/redact-native.sh OUT
set -eu
out=${1:?usage: redact-native.sh OUT}
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out"
line=$(grep -n -- '-- identity --' "$root/src/util.c" | cut -d: -f1)
head -n $((line - 1)) "$root/src/util.c" > "$out/util_pure.c"
printf '#include "test.h"\nvoid suite_redact(void);\nint main(void) { suite_redact(); return test_report(); }\n' > "$out/main.c"
clang -std=c2y -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined \
    -I"$root/src" -I"$root/tests" -D_GNU_SOURCE \
    "$root/src/redact.c" "$root/src/mono.c" "$out/util_pure.c" "$root/tests/harness.c" \
    "$root/tests/unit/test_redact.c" "$out/main.c" -o "$out/redact_tests"
"$out/redact_tests"
