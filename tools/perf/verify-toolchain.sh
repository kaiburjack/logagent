#!/bin/sh
# Runs everything CI's C jobs run, in the builder, after the toolchain image
# changed:
#   scripts/devpod.sh run 'sh tools/perf/verify-toolchain.sh'
# Starts with a clean build, because the compiler is new and nothing old may
# be reused. Then runs each step and prints its time and result, and ends
# with a summary line. It does not stop at a failure. Every step runs, so one
# failure does not hide another.
cd "$(dirname "$0")/../.." || exit 1
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
jobs=$(sh scripts/cpus.sh)
fail=0
step() {
  s=$(date +%s)
  if "$@" > "/tmp/verify-step.log" 2>&1; then r=ok; else r=FAIL; fail=1; tail -30 /tmp/verify-step.log; fi
  printf '%-5s %4ss  %s\n' "$r" "$(( $(date +%s) - s ))" "$*"
}
rm -rf build/analyze build/fuzz build-asan
make clean >/dev/null 2>&1
step make -j"$jobs" -B
step make test
step make itest
step sh tests/smoke.sh ./build/logagent
step make -j"$jobs" "static-$arch" "test-$arch"
step ./build/itest "build/$arch/logagent"
step make -j"$jobs" static-amd64 static-arm64
step make -j"$jobs" ASAN=1 build-asan/logagent build-asan/unit_tests build-asan/itest
step make ASAN=1 test
step make ASAN=1 itest
step make analyze
step make valgrind
step make leakdrill
step make -j"$jobs" TLS=0
step make TLS=0 test
step make -j"$jobs" test-noh2
step make -j"$jobs" fuzz-build
step make fuzz-regress
step make fuzz FUZZ_SECONDS=10
[ $fail -eq 0 ] && echo "verify-toolchain: all passed" || echo "verify-toolchain: FAILURES above"
exit $fail
