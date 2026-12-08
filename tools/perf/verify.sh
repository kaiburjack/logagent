#!/bin/sh
# Everything a performance change is held to before it is committed, in the
# builder:
#   scripts/devpod.sh run 'sh tools/perf/verify.sh'
# One line per pass; each pass's whole output is in /tmp/v-<pass>.log. The
# passes run one after another: the two integration runs share port ranges.
cd "$(dirname "$0")/../.." || exit 1
ulimit -n 4096 2>/dev/null || true

pass() {
    name=$1
    shift
    "$@" > /tmp/v-$name.log 2>&1
    rc=$?
    echo "$name: exit $rc $(grep -E 'checks, [0-9]+ failures|fuzz-regress: clean| error:|warning:|FAIL' \
        /tmp/v-$name.log | grep -v 'jobserver' | tail -4 | tr '\n' ' ')"
}

pass build    make -j"$(sh scripts/cpus.sh)" build/logagent build/unit_tests build/itest static-arm64
pass unit     make test
pass asan     make ASAN=1 test
pass arm64    make test-arm64
pass amd64    make test-amd64
pass analyze  make analyze
pass fuzz     make fuzz-regress
pass itest    ./build/itest build/logagent
pass itest-musl ./build/itest build/arm64/logagent
