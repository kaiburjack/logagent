#!/bin/sh
set -e
ulimit -n 4096 2>/dev/null || true
R=/tmp/allocdrill
N=${N:-16}
LINES=${LINES:-4000}
FORMAT=${FORMAT:-json}
SINK=${SINK:-loki}
EXTRA=${EXTRA:-}
COMPRESSION=${COMPRESSION:-}
STUB_PORT=${STUB_PORT:-19701}
SHAPE=${SHAPE:-}
TLS=${TLS:-}
BIN=${BIN:-./build/logagent}

rm -rf $R; mkdir -p $R/pods
i=0
while [ $i -lt $N ]; do
  i=$((i+1))
  d=$R/pods/ns${i}_pod${i}_$(printf '%08d-0000-0000-0000-000000000000' $i)/app
  mkdir -p "$d"
  if [ "$FORMAT" = logfmt ]; then
    awk -v n="$LINES" -v c="$i" 'BEGIN{
      for (j = 1; j <= n; j++)
        printf "2026-08-23T10:00:00.000000000Z stdout F level=info ts=2026-08-23T10:00:00.000000000Z caller=flush.go:224 msg=\"completed chunk %d\" tenant=%d shards=12 duration=31.2ms success=true\n", j, c
    }' > "$d/0.log"
  elif [ "$FORMAT" = spring ]; then
    awk -v n="$LINES" -v c="$i" 'BEGIN{
      for (j = 1; j <= n; j++)
        printf "2026-08-23T10:00:00.000000000Z stdout F 2026-08-23 10:00:00.000  INFO 1 --- [http-nio-8080-exec-4] c.e.demo.OrderController                : Completed order %d for customer %d in 3ms\n", j, c
    }' > "$d/0.log"
  else
    awk -v n="$LINES" -v c="$i" 'BEGIN{
      for (j = 1; j <= n; j++)
        printf "2026-08-23T10:00:00.000000000Z stdout F {\"level\":\"info\",\"msg\":\"line %d container %d\",\"response_code\":200,\"duration\":12}\n", j, c
    }' > "$d/0.log"
  fi
done
TOTAL=$((N * LINES))

cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: beginning
  read_chunk: 16KB
  inflight_per_file: 8192
enrich:
  workload_metrics: true
$(if [ "$SHAPE" = gke ]; then cat <<GKE
parse:
  json: { enabled: true, max_fields: 128 }
  text: { default: auto }
  multiline: { default: auto, flush_timeout: 1s }
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
GKE
else cat <<BARE
parse:
  text:
    default: $([ "$FORMAT" = spring ] && echo spring || echo logfmt)
BARE
fi)
buffer:
  max_bytes: 16MB
sinks:
$(if [ "$SINK" = gcp ]; then cat <<GCP
  - name: gcp
    type: cloud_logging
$(if [ -n "$TLS" ]; then cat <<SECURE
    url: "https://127.0.0.1:$((STUB_PORT + 1))/v2/entries:write"
    ca_file: $R/cert.pem
SECURE
else cat <<CLEAR
    url: "http://127.0.0.1:$STUB_PORT/v2/entries:write"
CLEAR
fi)
    metadata_endpoint: "127.0.0.1:$STUB_PORT"
    queue_records: 200000
    queue_bytes: 16MB
    batch_entries: 1000
    batch_timeout: 500ms
GCP
elif [ "$SINK" = es ]; then cat <<ES
  - name: es
    type: elasticsearch
    url: "http://127.0.0.1:$STUB_PORT"
    index: "logs-k8s-%{namespace}"
    compression: ${COMPRESSION:-gzip}
    queue_records: 200000
    queue_bytes: 16MB
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
ES
elif [ "$SINK" = otlp ]; then cat <<OTLP
  - name: otlp
    type: otlp
    url: "http://127.0.0.1:$STUB_PORT"
    compression: ${COMPRESSION:-gzip}
    queue_records: 200000
    queue_bytes: 16MB
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
OTLP
else cat <<LOKI
  - name: loki
    type: loki
    url: ${LOKI_URL:-http://127.0.0.1:$STUB_PORT/loki/api/v1/push}
    queue_records: 200000
    queue_bytes: 16MB
    batch_bytes: 8MB
    batch_entries: 100000
    batch_timeout: 500ms
LOKI
fi)
$EXTRA
routes:
  - { match: {}, sinks: [$SINK] }
YAML

if [ -n "$TLS" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout $R/key.pem -out $R/cert.pem -days 2 -subj "/CN=127.0.0.1" \
      -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
  python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT $R/cert.pem $R/key.pem &
else
  python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT &
fi
STUB_PID=$!
trap 'kill $STUB_PID 2>/dev/null || true' EXIT INT TERM
waited=0
until wget -qO- "http://127.0.0.1:$STUB_PORT/computeMetadata/v1/project/project-id" >/dev/null 2>&1; do
  waited=$((waited + 1))
  [ $waited -gt 50 ] && { echo "gcp stub did not come up" >&2; exit 1; }
  sleep 0.1
done

$PROF $BIN -c $R/config.yaml -p $R/positions -a 127.0.0.1:19621 -l warn \
    >/dev/null 2>$R/err &
PID=$!

waited=0
while [ $waited -lt 600 ]; do
  read_so_far=$(wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null |
      awk '/^logagent_lines_read_total/{s+=$2} END{printf "%d", s+0}')
  [ "$read_so_far" -ge "$TOTAL" ] && break
  kill -0 $PID 2>/dev/null || { echo "the agent exited: $(tail -2 $R/err)" >&2; exit 1; }
  sleep "${POLL:-1}"
  waited=$((waited + 1))
done
sleep "${SETTLE:-2}"

CPU=$(awk '{print ($14+$15)/'"$(getconf CLK_TCK)"'}' /proc/$PID/stat)
RSS=$(awk '/^VmRSS/{print $2}' /proc/$PID/status)
wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null > $R/m.txt
python3 - "$CPU" "$RSS" "$TOTAL" <<'PY'
import sys
m = {}
for line in open('/tmp/allocdrill/m.txt'):
    if line.startswith('#'):
        continue
    k, _, v = line.rpartition(' ')
    try:
        m[k.strip()] = float(v)
    except ValueError:
        pass
lines = sum(v for k, v in m.items() if k.startswith('logagent_lines_read_total'))
alloc = sum(v for k, v in m.items()
            if k.startswith('logagent_alloc_calls_total') and 'kind="allocate"' in k)
want  = float(sys.argv[3])
print('lines read        %12.0f  of %.0f%s' % (lines, want, '' if lines >= want else '   INCOMPLETE'))
print('allocations       %12.0f' % alloc)
print('allocations/line  %12.3f' % (alloc / lines if lines else 0))
print('cpu seconds       %12s' % sys.argv[1])
print('rss kB            %12s' % sys.argv[2])
sent    = sum(v for k, v in m.items() if k.startswith('logagent_sink_sent_total'))
dropped = sum(v for k, v in m.items() if k.startswith('logagent_sink_dropped_total'))
print('sent so far       %12.0f   dropped %.0f%s' % (sent, dropped, '   DROPPED' if dropped else ''))
wire = sum(v for k, v in m.items()
           if k.startswith('logagent_es_sent_bytes_total') or
              k.startswith('logagent_otlp_sent_bytes_total'))
if wire:
    print('wire bytes        %12.0f   %.1f a record' % (wire, wire / sent if sent else 0))
PY
kill -TERM $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
