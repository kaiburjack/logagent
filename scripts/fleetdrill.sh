#!/bin/sh
# Measures the cost of a log line with the development fleet's settings, using
# a real container's lines.
#
#   scripts/devpod.sh run "sh scripts/fleetdrill.sh build/corpus/gateway.log"
#   scripts/devpod.sh run "RATE=3500 sh scripts/fleetdrill.sh build/corpus/gateway.log"
#   scripts/devpod.sh run "PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/f.out' \
#       BIN=./build/arm64/logagent sh scripts/fleetdrill.sh build/corpus/gateway.log"
#
# allocdrill.sh and trickledrill.sh generate their own lines and send them to
# one sink. This drill reads a log as a container wrote it, as CRI lines
# copied from a node. It uses the settings of deploy/dev/agent.yaml: format
# and multi-line detection, thirteen keys and five shapes to mask, a field as
# a Loki stream label, and every line sent to Loki, Elasticsearch and OTLP at
# once. gcp-stub.py serves all three. This drill measures costs that only real
# lines have: an application timestamp in its own time zone, a URL in every
# message, and four lifted fields that are the same in every line.
#
# Copy a log from a node of the kind cluster with
#
#   podman exec logagent-worker4 sh -c \
#       'tail -c 14000000 /var/log/pods/demo_gateway-*/gateway/*.log' | tail -n +2 \
#       > build/corpus/gateway.log
#
# The log is not in the repository, because it is real application output.
#
# The drill has two modes.
#
# Without RATE, it reads a backlog: the log, repeated COPIES times, in each of
# N containers, read from the beginning. Two runs read the same bytes, so use
# this mode under callgrind. SINKS, REDACT=0 and COMPRESSION=none remove parts
# of the path, and the differences show what each part costs. Instructions
# per line on the gateway of deploy/dev/demo (Spring Boot, 206 bytes a line),
# static arm64 binary:
#
#   reading and parsing    3,340      Loki             1,950
#   masking                2,260      Elasticsearch    4,920
#                                     OTLP             3,480     15,940 in all
#
# With RATE, it models a running node. The script writes one container's log
# at RATE lines a second, one write() per line, and the agent reads the lines
# as they arrive. It then prints the agent's CPU time, as counted by the
# scheduler, and how often the agent woke up. On such a node, these numbers
# matter more than the instruction count. The same lines cost 1.1
# microseconds each when read as a backlog, and twice that when read as they
# are written. A wakeup costs twenty-five microseconds before the first line
# is processed. Lines read a few at a time also run with caches that other
# processes have filled in the meantime. CPU use at 3,500 lines a second, in
# thousandths of a core, for each input.read_interval:
#
#   20ms   7.6        50ms   6.5        100ms   5.3        200ms   5.5
#
# This is why the default is 100ms. READ_INTERVAL sets another value.
set -e
ulimit -n 4096 2>/dev/null || true
CORPUS=${1:?usage: sh scripts/fleetdrill.sh <a file of CRI lines>}
BIN=${BIN:-./build/logagent}
N=${N:-4}                   # containers, for a backlog
COPIES=${COPIES:-3}         # copies of the log in each container
RATE=${RATE:-}              # lines a second, read as written instead of as a backlog
SECS=${SECS:-30}            # duration in seconds, with RATE
SINKS=${SINKS:-"loki es otlp"}
REDACT=${REDACT:-1}         # 0: no masking
TEXT=${TEXT:-auto}          # parse.text.default
COMPRESSION=${COMPRESSION:-gzip} # for es and otlp
READ_INTERVAL=${READ_INTERVAL:-} # input.read_interval, unset uses the agent's default
STUB_PORT=${STUB_PORT:-19721}
R=/tmp/fleetdrill

# Kill leftovers by config path and stub port, not by program name, because
# the binary under test may have any name, and under valgrind the process is
# valgrind.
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
  sleep 3 # skip the startup
  # snap prints: user and kernel ticks, wakeups, read calls, lines read, and
  # CPU nanoseconds.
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
  # Waits until every line is read and the sinks have stopped sending. The
  # script cannot wait for a record count, because multi-line joining makes
  # fewer records than lines.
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
