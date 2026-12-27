#!/bin/sh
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

arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
jobs=$(sh scripts/cpus.sh)
rm -rf build/arm64 build/amd64
pass build    make -j"$jobs" build/logagent build/unit_tests build/itest
pass static-arm64 make -j"$jobs" static-arm64
pass static-amd64 make -j"$jobs" static-amd64
pass hardening sh -c 'sh tools/perf/hardening-selftest.sh && sh scripts/hardening-check.sh build/amd64/logagent build/arm64/logagent build/logagent'
pass fuzz-build make -j"$jobs" fuzz-build
pass unit     make test
pass drill    python3 tools/perf/drills/test_loki_cpu.py
pass native   sh tools/perf/redact-native.sh build/redact-native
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
pass itest-musl ./build/itest "build/$arch/logagent"
pass itest-asan make -j"$jobs" ASAN=1 itest
pass itest-tsan make -j"$jobs" TSAN=1 itest

for a in arm64 amd64; do
    stale=$(grep 'hash mismatch' "/tmp/v-static-$a.log" | sort -u | wc -l)
    [ "$stale" -eq 0 ] || echo "profile: $stale functions no longer fit src/pgo/$a.profdata (docs/development.md)"
done

if [ -n "$failed" ]; then
    echo "verify: failed:$failed"
    exit 1
fi
echo "verify: every pass succeeded"
