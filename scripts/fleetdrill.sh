#!/bin/sh
set -e
ulimit -n 4096 2>/dev/null || true
CORPUS=${1:?usage: sh scripts/fleetdrill.sh <a file of CRI lines>}
BIN=${BIN:-./build/logagent}
N=${N:-4}
COPIES=${COPIES:-3}
RATE=${RATE:-}
SECS=${SECS:-30}
SINKS=${SINKS:-"loki es otlp"}
REDACT=${REDACT:-1}
TEXT=${TEXT:-auto}
COMPRESSION=${COMPRESSION:-gzip}
READ_INTERVAL=${READ_INTERVAL:-}
STUB_PORT=${STUB_PORT:-19721}
R=/tmp/fleetdrill

pkill -f "$R/config.yaml" 2>/dev/null || true
pkill -f "gcp-stub.py $STUB_PORT" 2>/dev/null || true
pkill -f "$R/writer.py" 2>/dev/null || true
sleep 1
rm -rf $R; mkdir -p $R/pods

if [ -n "$RATE" ]; then
  LOG=$R/pods/demo_gateway-1_00000001-0000-0000-0000-000000000000/gateway/0.log
  mkdir -p "$(dirname $LOG)"; : > $LOG
  cat > $R/writer.py <<'PY'
import os, sys, time
corpus, log, rate, secs = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
lines = [l + b'\n' for l in open(corpus, 'rb').read().split(b'\n') if l]
fd = os.open(log, os.O_WRONLY | os.O_APPEND)
start, n = time.monotonic(), 0
while True:
    now = time.monotonic() - start
    if now >= secs:
        break
    while n < int(now * rate):
        os.write(fd, lines[n % len(lines)])
        n += 1
    time.sleep(0.0005)
PY
else
  i=0
  while [ $i -lt $N ]; do
    i=$((i+1))
    d=$R/pods/demo_gateway-${i}_$(printf '%08d-0000-0000-0000-000000000000' $i)/gateway
    mkdir -p "$d"
    c=0; while [ $c -lt $COPIES ]; do cat "$CORPUS" >> "$d/0.log"; c=$((c+1)); done
  done
  TOTAL=$(cat $R/pods/*/gateway/0.log | wc -l)
fi

{
cat <<YAML
input:
  pods_dir: $R/pods
  start_position: $([ -n "$RATE" ] && echo end || echo beginning)
$([ -n "$READ_INTERVAL" ] && echo "  read_interval: $READ_INTERVAL")
enrich:
  workload_metrics: true
parse:
  json:
    enabled: true
  text:
    default: $TEXT
    rules:
      - { match: { container: istio-proxy }, mode: istio }
  multiline:
    default: auto
    flush_timeout: 1s
YAML
[ "$REDACT" = 1 ] && cat <<YAML
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
YAML
echo "sinks:"
for s in $SINKS; do
  case $s in
  loki) cat <<YAML
  - name: loki
    type: loki
    url: http://127.0.0.1:$STUB_PORT/loki/api/v1/push
    batch_entries: 10000
    batch_bytes: 8MB
    batch_timeout: 500ms
    labels: [app, container]
    label_fields: [response_code]
YAML
  ;;
  es) cat <<YAML
  - name: es
    type: elasticsearch
    url: http://127.0.0.1:$STUB_PORT
    compression: $COMPRESSION
    index: "logs-k8s-%{namespace}"
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
    label_fields: [response_code]
YAML
  ;;
  otlp) cat <<YAML
  - name: otlp
    type: otlp
    url: http://127.0.0.1:$STUB_PORT
    compression: $COMPRESSION
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
    resource_attributes:
      deployment.environment: dev
YAML
  ;;
  esac
done
echo "routes:"
echo "  - { match: {}, sinks: [$(echo $SINKS | tr ' ' ',')] }"
} > $R/config.yaml

python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT &
STUB_PID=$!
trap 'kill $STUB_PID 2>/dev/null || true' EXIT INT TERM
sleep 1

$PROF $BIN -c $R/config.yaml -p $R/positions -a 127.0.0.1:19623 -l warn >/dev/null 2>$R/err &
PID=$!
metrics() { wget -qO- http://127.0.0.1:19623/metrics 2>/dev/null > $R/m.txt || true; }
sum() { awk -v f="$1" '$0 ~ "^" f {s += $NF} END {printf "%d", s + 0}' $R/m.txt; }

if [ -n "$RATE" ]; then
  sleep 2
  python3 $R/writer.py "$CORPUS" $LOG $RATE $((SECS + 6)) &
  WRITER=$!
  sleep 3
  snap() {
    metrics
    echo "$(awk '{print $14, $15}' /proc/$PID/stat) $(awk '/^voluntary_ctxt/{print $2}' /proc/$PID/status)" \
         "$(awk '/^syscr/{print $2}' /proc/$PID/io) $(sum logagent_lines_read_total) $(awk '{print $1}' /proc/$PID/schedstat)"
  }
  before=$(snap); sleep $SECS; after=$(snap)
  echo "$before $after" | awk -v secs=$SECS '{
      lines = $11 - $5; on_ms = ($12 - $6) / 1e6; wakes = $9 - $3
      printf "lines read          %10.0f a second\n", lines / secs
      printf "processor           %10.2f thousandths of a core\n", on_ms / secs
      printf "                    %10.2f microseconds a line\n", on_ms * 1000 / lines
      printf "wakeups             %10.0f a second, %.0f microseconds each\n", wakes / secs, on_ms * 1000 / wakes
      printf "read calls          %10.0f a second\n", ($10 - $4) / secs
  }'
  kill $WRITER 2>/dev/null || true
  wait $WRITER 2>/dev/null || true
else
  waited=0; last=-1
  while [ $waited -lt 900 ]; do
    metrics
    sent=$(sum logagent_sink_sent_total)
    [ "$(sum logagent_lines_read_total)" -ge "$TOTAL" ] && [ "$(sum logagent_sink_queue_records)" = 0 ] &&
        [ "$sent" = "$last" ] && [ "$sent" -gt 0 ] && break
    last=$sent
    kill -0 $PID 2>/dev/null || { echo "the agent exited: $(tail -2 $R/err)" >&2; exit 1; }
    sleep 1; waited=$((waited+1))
  done
  sleep 1
  metrics
  printf 'lines read          %10d  of %d\n' "$(sum logagent_lines_read_total)" "$TOTAL"
  for s in $SINKS; do
    printf 'sent to %-11s %10d\n' "$s" "$(sum "logagent_sink_sent_total.*sink=\"$s\"")"
  done
  printf 'dropped             %10d\n' "$(sum logagent_sink_dropped_total)"
  printf 'parsed as text      %10d   fields lifted %d, masked %d\n' "$(sum logagent_text_parsed_total)" \
      "$(sum logagent_fields_lifted_total)" "$(sum logagent_redactions_total)"
  awk '{printf "processor           %10d ms in user, %d in the kernel\n", $14 * 10, $15 * 10}' /proc/$PID/stat
fi
kill -TERM $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
