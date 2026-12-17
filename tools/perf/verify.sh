#!/bin/sh
# Runs every check a change must pass before it is pushed. Run it in the
# builder:
#   scripts/devpod.sh run 'sh tools/perf/verify.sh'
# Every job of .github/workflows/ci.yml that runs in a container has a pass
# here, so that a push is green before it is made. Two other checks run
# elsewhere. The chart job's lint is scripts/chart-lint.sh, run on a machine
# with helm when the chart changed. The Lint workflow is tools/perf/lint.sh,
# run on the workstation.
# The script prints one line per pass. The full output of each pass is in
# /tmp/v-<pass>.log. The exit status is non-zero if any pass failed. The
# passes run one after another, because the integration runs share port
# ranges.
cd "$(dirname "$0")/../.." || exit 1
ulimit -n 4096 2>/dev/null || true

failed=""
pass() {
    name=$1
    shift
    "$@" > "/tmp/v-$name.log" 2>&1
    rc=$?
    [ "$rc" -eq 0 ] || failed="$failed $name"
    echo "$name: exit $rc $(grep -E 'checks, [0-9]+ failures|fuzz-regress: clean| error:|warning:|FAIL' \
        "/tmp/v-$name.log" | grep -v 'jobserver' | tail -4 | tr '\n' ' ')"
}

jobs=$(sh scripts/cpus.sh)
pass build    make -j"$jobs" build/logagent build/unit_tests build/itest static-arm64
# The release image builds each architecture on a machine of the other one.
pass cross    make -j"$jobs" static-amd64
# Checks the hardening of the three binaries. The self-test runs first, to
# show that the check catches a binary that lacks each property.
pass hardening sh -c 'sh tools/perf/hardening-selftest.sh && sh scripts/hardening-check.sh build/amd64/logagent build/arm64/logagent build/logagent'
pass fuzz-build make -j"$jobs" fuzz-build
pass unit     make test
pass smoke    sh tests/smoke.sh ./build/logagent
pass valgrind make valgrind
pass leakdrill make leakdrill
pass asan     make ASAN=1 test
pass tsan     make TSAN=1 test
pass notls    sh -c "make -j$jobs TLS=0 && make TLS=0 test"
pass noh2     make -j"$jobs" test-noh2
pass dialect  sh tools/perf/cbmc-dialect-check.sh
pass arm64    make test-arm64
pass amd64    make test-amd64
pass analyze  make analyze
pass fuzz     make fuzz-regress
pass fuzz-run make fuzz FUZZ_SECONDS=10
pass itest    ./build/itest build/logagent
pass itest-musl ./build/itest build/arm64/logagent
pass itest-asan make -j"$jobs" ASAN=1 itest
pass itest-tsan make -j"$jobs" TSAN=1 itest

if [ -n "$failed" ]; then
    echo "verify: failed:$failed"
    exit 1
fi
echo "verify: every pass succeeded"
