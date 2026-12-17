#!/bin/sh
# Runs mutate.py on the verdict code of every sink and of the transports
# below them. The verdict decides what a sink does with a response: send
# again, drop and count, or hold. This is the decision that can lose or
# duplicate records, and the integration scenarios check it. Run it in the
# builder from a separate worktree, because mutate.py changes the sources in
# place:
#   git worktree add --detach tools/perf/data/work/mutate HEAD
#   scripts/devpod.sh run 'cd tools/perf/data/work/mutate &&
#       sh tools/perf/drills/mutate-verdicts.sh /work/tools/perf/data/coverage/lcov'
# The argument is a coverage export directory (tools/perf/coverage.sh). Lines
# that it shows as never run are skipped. Survivors are written to
# tools/perf/data/mutate/ in the worktree.
# Keep LOGAGENT_ITEST_JOBS modest. The scenarios are timing-sensitive, and a
# failure caused by a lack of CPU would count a mutant as caught when it was
# not.
set -u
cd "$(dirname "$0")/../../.." || exit 1
LCOV=${1:-}
JOBS=${LOGAGENT_ITEST_JOBS:-12}
make -j"$(sh scripts/cpus.sh)" build/itest > /dev/null 2>&1 || { echo "mutate: no build/itest"; exit 1; }

cov() {
    [ -n "$LCOV" ] && echo "--lcov $LCOV/logagent.info --lcov $LCOV/unit_tests.info"
}
run() { # file filter fn...
    file=$1 filter=$2
    shift 2
    fns=
    for f in "$@"; do fns="$fns --fn $f"; done
    echo "== $file:$* ($filter)"
    # shellcheck disable=SC2046,SC2086
    python3 tools/perf/drills/mutate.py --file "$file" $fns $(cov) \
        --test "build-mutate/unit_tests > /dev/null 2>&1 && LOGAGENT_ITEST_JOBS=$JOBS build/itest build-mutate/logagent '$filter' > /dev/null 2>&1"
}

run src/sink_loki.c loki loki_done rejection_hint
run src/sink_otlp.c otlp otlp_http_done otlp_grpc_done settle_batch settle_unread
run src/sink_gcp.c 'cloud logging' gcp_done grpc_done
run src/sink_es.c 'es ' es_done
run src/grpc.c grpc on_h2_done status_from_http
run src/h2.c grpc finish on_data_chunk settle_if_closed on_stream_close
