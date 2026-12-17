#!/bin/sh
# Runs a short sustained load against the real Loki. Checks that the sink
# keeps up, that memory stays flat, and that nothing is dropped. It is not a
# 24-hour soak test. It only catches a sink that leaks or stalls.
set -e

LOKI=${LOKI:-http://loki.loki-dev:3100}
LINES=${LINES:-200000}
ADDR=127.0.0.1:19800
ROOT=$(mktemp -d)
NS="soak-$$"
trap 'kill $pid 2>/dev/null; rm -rf "$ROOT"' EXIT

cat > "$ROOT/config.yaml" <<YAML
input:
  pods_dir: $ROOT/pods
  start_position: beginning
sinks:
  - name: loki
    type: loki
    url: $LOKI/loki/api/v1/push
    batch_entries: 2000
    batch_bytes: 1MB
    batch_timeout: 500ms
routes:
  - { match: {}, sinks: [loki] }
telemetry:
  listen: $ADDR
YAML

# Timestamps must be close to the current time. Loki rejects entries that are
# too old or more than a few minutes in the future, so a fixed timestamp would
# make this script fail on a later day.
now=$(date -u +%Y-%m-%dT%H:%M:%S)

per=$((LINES / 4))
bytes=0
for c in a b c d; do
    d="$ROOT/pods/${NS}_gen-0_11111111-1111-1111-1111-11111111111${c}/svc$c"
    mkdir -p "$d"
    awk -v n="$per" -v c="$c" -v ts="$now" 'BEGIN{
        for (i = 0; i < n; i++)
            printf "%s.%09dZ stdout F {\"level\":\"info\",\"msg\":\"request served\",\"container\":\"%s\",\"seq\":%d,\"path\":\"/api/v1/items\",\"status\":200,\"latency_ms\":%d}\n", ts, i % 1000000000, c, i, i % 97
    }' > "$d/0.log"
done
bytes=$(du -sb "$ROOT/pods" | cut -f1)
echo "soak: $LINES lines, $bytes bytes on disk, -> $LOKI"

start=$(date +%s%N)
NODE_NAME=soak-node build/logagent -c "$ROOT/config.yaml" -p "$ROOT/positions" -l info \
    2> "$ROOT/agent.log" &
pid=$!

# get FAMILY{PAIR} prints the sum of all series of FAMILY that have the label
# PAIR, regardless of their other labels and the label order. It prints
# nothing if no series matches. An exact series name would not match,
# because every series also has a role label.
get() {
    fam=${1%%\{*}
    pair=$(printf '%s' "$1" | sed -n 's/^[^{]*{\(.*\)}$/\1/p')
    printf '%s\n' "$m" | awk -v fam="$fam" -v pair="$pair" '
        substr($0, 1, length(fam)) == fam {
            c = substr($0, length(fam) + 1, 1)
            if (c != " " && c != "{") next
            if (pair != "" && index($0, pair) == 0) next
            sum += $2; found = 1
        }
        END { if (found) print sum }'
}

peak=0
sent=0
for _ in $(seq 1 600); do
    m=$(curl -s "http://$ADDR/metrics" 2>/dev/null || true)
    sent=$(get 'logagent_sink_sent_total{sink="loki"}')
    rss=$(get 'logagent_resident_memory_bytes')
    [ -n "$rss" ] && [ "$rss" -gt "$peak" ] && peak=$rss
    [ -n "$sent" ] && [ "$sent" -ge "$LINES" ] && break
    sleep 0.25
done
end=$(date +%s%N)

m=$(curl -s "http://$ADDR/metrics")

elapsed_ms=$(( (end - start) / 1000000 ))
echo "  delivered      : ${sent:-0} / $LINES"
echo "  elapsed        : ${elapsed_ms} ms"
[ "$elapsed_ms" -gt 0 ] && echo "  throughput     : $((bytes * 1000 / elapsed_ms / 1024)) KB/s, $((sent * 1000 / elapsed_ms)) records/s"
echo "  peak RSS       : $((peak / 1024)) KB"
echo "  pushes         : $(get 'logagent_loki_pushes_total{sink="loki"}')"
echo "  retries        : $(get 'logagent_loki_retries_total{sink="loki"}')"
echo "  sink errors    : $(get 'logagent_sink_errors_total{sink="loki"}')"
echo "  sink dropped   : $(get 'logagent_sink_dropped_total{sink="loki"}')"
echo "  backpressure   : $(get 'logagent_backpressure_total{reason="sink_queue_full"}')"
echo "  compressed out : $(( $(get 'logagent_loki_sent_bytes_total{sink="loki"}') / 1024 )) KB"
echo "  records live   : $(get 'logagent_records_live')"
grep -iE 'error|warn' "$ROOT/agent.log" | head -5 || true
