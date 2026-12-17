#!/bin/sh
set -u
cd "$(dirname "$0")/../../.." || exit 1
LCOV=${1:-}
JOBS=${LOGAGENT_ITEST_JOBS:-12}
make -j"$(sh scripts/cpus.sh)" build/itest > /dev/null 2>&1 || { echo "mutate: no build/itest"; exit 1; }

cov() {
    [ -n "$LCOV" ] && echo "--lcov $LCOV/logagent.info --lcov $LCOV/unit_tests.info"
}
run() {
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
run src/grpc.c grpc answer status_from_http finish on_data_chunk settle_if_closed on_stream_close
