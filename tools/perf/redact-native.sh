#!/bin/sh
set -eu
out=${1:?usage: redact-native.sh OUT}
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out"
util=$(sh "$root/tools/perf/bench/pure-util.sh" "$root/src" "$out/util_pure.c")
if grep -q 'statx' "$util"; then
    echo "native utility code still depends on Linux statx" >&2
    exit 1
fi
printf '#include "test.h"\nvoid suite_redact(void);\nint main(void) { suite_redact(); return test_report(); }\n' > "$out/main.c"
clang -std=c2y -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined \
    -I"$root/src" -I"$root/tests" -D_GNU_SOURCE \
    "$root/src/redact.c" "$root/src/text.c" "$root/src/parse.c" "$root/src/json.c" \
    "$root/src/record.c" "$root/tools/perf/bench/parse/stubs.c" "$util" "$root/tests/harness.c" \
    "$root/tests/unit/test_redact.c" "$out/main.c" -o "$out/redact_tests"
"$out/redact_tests"
