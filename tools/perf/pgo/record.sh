#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."

arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
work=$(mktemp -d)
job=

finish() {
    if [ -n "$job" ]; then
        kill -- "-$job" 2>/dev/null || :
        wait "$job" 2>/dev/null || :
    fi
    rm -rf "$work"
}

run() {
    setsid "$@" &
    job=$!
    rc=0
    wait "$job" || rc=$?
    job=
    return "$rc"
}

trap finish EXIT
trap 'exit 143' TERM INT

run make -B -j"$(sh scripts/cpus.sh)" "static-$arch" PGO=record BUILD=build-pgo > "$work/build.log" 2>&1 || {
    tail -20 "$work/build.log"
    exit 1
}
run python3 tools/perf/pgo/train.py "build-pgo/$arch/logagent" "$work/raw"
mkdir -p src/pgo
llvm-profdata merge -sparse -o "src/pgo/$arch.profdata" "$work"/raw/*.profraw
echo "src/pgo/$arch.profdata: $(llvm-profdata show "src/pgo/$arch.profdata" | sed -n 's/^Total functions: //p') functions"
