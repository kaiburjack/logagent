#!/bin/sh
# Runs a local replica of one dev-fleet node (logagent-worker4). It uses the
# dev config, the LogConfig document the control plane pushed, and the node's
# real pod list, served by a stand-in apiserver. It writes real gateway lines
# at RATE per second, and one line for every other container every QUIET
# seconds.
#   sh tools/perf/replica/devdrill.sh                  # schedstat CPU over SECS
#   PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/dd.out' sh tools/perf/replica/devdrill.sh
# COMPRESSION sets the compression of the Elasticsearch and OTLP sinks
# (default gzip). OTLP_COMPRESSION sets only the OTLP sink's, for example lz4,
# which Elasticsearch does not accept.
# DRAIN=secs waits for every sink to finish after the writing stops (see the
# end of this script). Together with the stub's OUTAGE=from:for, this makes an
# outage drill.
set -e
ulimit -n 4096 2>/dev/null || true
D=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$D/../../.." && pwd)
DATA=$ROOT/tools/perf/data/replica  # filled from the kind cluster by snapshot.sh
BIN=${BIN:-./build/logagent}
RATE=${RATE:-1800}
SECS=${SECS:-30}
QUIET=${QUIET:-3}
WARM=${WARM:-5}
STUB_PORT=${STUB_PORT:-19731}
API_PORT=${API_PORT:-19733}
TPORT=${TPORT:-19735}
CORPUS=${CORPUS:-$DATA/gateway.log}
EXTRA=${EXTRA:-}
R=/tmp/devdrill
pkill -f "$R/config.yaml" 2>/dev/null || true
pkill -f "gcp-stub.py $STUB_PORT" 2>/dev/null || true
pkill -f "cpstub.py $API_PORT" 2>/dev/null || true
pkill -f "$D/writer.py" 2>/dev/null || true
sleep 1
rm -rf $R; mkdir -p $R/pods
QUIETLOGS=""
BUSY=""
for spec in $(python3 -c "
import json
for p in json.load(open('$DATA/pods.json'))['items']:
    m=p['metadata']
    for c in p['spec']['containers']:
        print('%s_%s_%s/%s' % (m['namespace'], m['name'], m['uid'], c['name']))
"); do
  mkdir -p $R/pods/$spec; : > $R/pods/$spec/0.log
  case $spec in demo_gateway-*) BUSY=$R/pods/$spec/0.log ;; *) QUIETLOGS="$QUIETLOGS $R/pods/$spec/0.log" ;; esac
done
echo drill-token > $R/token
cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: end
checkpoint:
  path: $R/positions
  interval: 5s
enrich:
  workload_metrics: true
  kubernetes:
    enabled: true
    resync: 10m
    source: control_plane
    control_plane:
      endpoint: 127.0.0.1:$API_PORT
      token_file: $R/token
parse:
  json:
    enabled: true
  text:
    default: logfmt
    rules:
      - { match: { container: istio-proxy }, mode: istio }
  multiline:
    default: auto
    flush_timeout: 1s
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks:
  - name: loki
    type: loki
    url: http://127.0.0.1:$STUB_PORT/loki/api/v1/push
    batch_entries: 10000
    batch_bytes: 8MB
    batch_timeout: 500ms
    labels: [app, container]
    label_fields: [response_code]
  - name: es
    type: elasticsearch
    url: http://127.0.0.1:$STUB_PORT
    compression: ${COMPRESSION:-gzip}
    index: "logs-k8s-%{namespace}"
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
    label_fields: [response_code]
  - name: gcp
    type: cloud_logging
    transport: rest
    project: the-project-test-372213
    cluster: kind-logagent
    location: europe-west3
    metadata_endpoint: gcp-metadata.logagent-dev:80
    label_fields: [response_code]
    batch_entries: 200
    batch_timeout: 2s
  - name: otlp
    type: otlp
    url: http://127.0.0.1:$STUB_PORT
    compression: ${OTLP_COMPRESSION:-${COMPRESSION:-gzip}}
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
    resource_attributes:
      deployment.environment: dev
$EXTRA
routes:
  - { match: { namespace: probes }, sinks: [loki, gcp, es, otlp] }
  - { match: {}, sinks: [loki, es, otlp] }
telemetry:
  listen: 127.0.0.1:$TPORT
  log_level: ${LOGLEVEL:-warn}
YAML
python3 "$ROOT/scripts/gcp-stub.py" $STUB_PORT >/dev/null 2>&1 &
STUB_PID=$!
python3 $D/cpstub.py $API_PORT $DATA/pods.json $DATA/positions.logconfig >/dev/null 2>&1 &
API_PID=$!
trap 'kill $STUB_PID $API_PID 2>/dev/null || true' EXIT INT TERM
sleep 1
NODE_NAME=logagent-worker4 $PROF $BIN -c $R/config.yaml >/dev/null 2>$R/err &
PID=$!
sleep 2
python3 $D/writer.py "$CORPUS" $BUSY $RATE $((SECS + WARM + 3)) $QUIET $QUIETLOGS &
WRITER=$!
sleep $WARM
metrics() { wget -qO- http://127.0.0.1:$TPORT/metrics 2>/dev/null > $R/m.txt || true; }
sum() { awk -v f="$1" '$0 ~ "^" f {s += $NF} END {printf "%d", s + 0}' $R/m.txt; }
snap() {
  metrics
  echo "$(awk '/^voluntary_ctxt/{print $2}' /proc/$PID/status) $(awk '/^syscr/{print $2}' /proc/$PID/io) $(sum logagent_lines_read_total) $(awk '{print $1}' /proc/$PID/schedstat) $(sum logagent_sink_sent_total) $(awk '{print $10}' /proc/$PID/stat)"
}
before=$(snap); sleep $SECS; after=$(snap)
RSS=$(awk '/^VmRSS/{print $2}' /proc/$PID/status); HWM=$(awk '/^VmHWM/{print $2}' /proc/$PID/status)
echo "$before $after" | awk -v secs=$SECS -v rss=$RSS -v hwm=$HWM '{
    lines = $9 - $3; on_ms = ($10 - $4) / 1e6; wakes = $7 - $1; sent = $11 - $5
    printf "lines %7.0f/s  cpu %6.2f ms/s  %5.2f us/line  wakeups %4.0f/s (%3.0f us each)  reads %4.0f/s  sent %7.0f/s  rss %d kB hwm %d kB  faults %4.0f/s\n", lines/secs, on_ms/secs, on_ms*1000/(lines>0?lines:1), wakes/secs, on_ms*1000/(wakes>0?wakes:1), ($8-$2)/secs, sent/secs, rss, hwm, ($12-$6)/secs
}'
kill $WRITER 2>/dev/null || true
wait $WRITER 2>/dev/null || true
awk '/^logagent_otlp_sent_bytes_total/ {b += $NF} /^logagent_sink_sent_total\{.*sink="otlp"/ {n += $NF}
     END {if (n) printf "otlp %.1f bytes/record over %d records\n", b / n, n}' $R/m.txt
awk '/^logagent_es_sent_bytes_total/ {b += $NF} /^logagent_sink_sent_total\{.*sink="es"/ {n += $NF}
     END {if (n) printf "es %.1f bytes/record over %d records\n", b / n, n}' $R/m.txt
grep -E "^logagent_(sink_dropped|sink_errors)" $R/m.txt | awk '$NF>0' | head -5
# DRAIN=secs: after the writing stops, wait up to that many seconds until
# every sink has finished all records it was given (sent plus dropped equals
# submitted). Then print the counts of each sink. An outage drill
# (OUTAGE=from:for, read by the stub) passes if everything was delivered and
# nothing was dropped.
settled() {
  metrics
  awk '/^logagent_sink_submitted_total\{/ {match($0, /sink="[^"]*"/); s[substr($0, RSTART+6, RLENGTH-7)] += $NF}
       /^logagent_sink_sent_total\{/ {match($0, /sink="[^"]*"/); d[substr($0, RSTART+6, RLENGTH-7)] += $NF}
       /^logagent_sink_dropped_total\{/ {match($0, /sink="[^"]*"/); x[substr($0, RSTART+6, RLENGTH-7)] += $NF}
       END {left = 0; for (k in s) {left += s[k] - d[k] - x[k]; if (v) printf "%-5s submitted %d sent %d dropped %d\n", k, s[k], d[k], x[k]}
            if (!v) print left}' v=$1 $R/m.txt
}
if [ -n "${DRAIN:-}" ]; then
  t=0
  while [ "$(settled)" != 0 ] && [ $t -lt $DRAIN ]; do sleep 1; t=$((t + 1)); done
  echo "settled after ${t}s of $DRAIN:"
  settled 1
fi
kill -TERM $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
# Print sanitizer errors, if this was a sanitizer build.
grep -E "ERROR: (Address|Leak|Undefined)Sanitizer|runtime error:" $R/err 2>/dev/null | head -5
