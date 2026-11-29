#!/bin/sh
# GKE-shaped memory: 110 containers with a 500-line backlog each, the manifest's parse/redact/metrics,
# Cloud Logging over TLS (stub), batches_in_flight 4; RSS at peak and after REST seconds of quiet.
ulimit -n 4096
BIN=${BIN:-./build/logagent}; N=${N:-110}; LINES=${LINES:-500}; REST=${REST:-25}; PORT=${PORT:-19751}
R=/tmp/gkemem; pkill -f "$R/config.yaml" 2>/dev/null; pkill -f "gcp-stub.py $PORT" 2>/dev/null; sleep 1; rm -rf $R; mkdir -p $R/pods
i=0; while [ $i -lt $N ]; do i=$((i+1)); d=$R/pods/ns$i\_pod$i\_$(printf '%08d-0000-0000-0000-000000000000' $i)/app; mkdir -p $d
  awk -v n=$LINES -v c=$i 'BEGIN{for (j = 1; j <= n; j++) printf "2026-08-23T10:00:00.000000000Z stdout F {\"level\":\"info\",\"msg\":\"line %d container %d\",\"response_code\":200,\"duration\":12}\n", j, c}' > $d/0.log; done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $R/key.pem -out $R/cert.pem -days 2 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
cat > $R/config.yaml <<YAML
input: { pods_dir: $R/pods, start_position: beginning }
enrich: { workload_metrics: true }
parse:
  json: { enabled: true, max_fields: 128 }
  text: { default: auto }
  multiline: { default: auto, flush_timeout: 1s }
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks:
  - name: gcp
    type: cloud_logging
    url: "https://127.0.0.1:$((PORT + 1))/v2/entries:write"
    ca_file: $R/cert.pem
    metadata_endpoint: "127.0.0.1:$PORT"
    batches_in_flight: 4
routes:
  - { match: {}, sinks: [gcp] }
telemetry: { listen: 127.0.0.1:$((PORT + 10)), log_level: warn }
YAML
python3 scripts/gcp-stub.py $PORT $R/cert.pem $R/key.pem >/dev/null 2>&1 & STUB=$!
sleep 1
$PROF $BIN -c $R/config.yaml -p $R/positions >/dev/null 2>$R/err & PID=$!
want=$((N * LINES)); waited=0
while [ $waited -lt 600 ]; do
  got=$(wget -qO- http://127.0.0.1:$((PORT + 10))/metrics 2>/dev/null | awk '/^logagent_sink_sent_total/{s+=$2} END{printf "%d", s+0}')
  [ "${got:-0}" -ge $want ] && break; sleep 1; waited=$((waited+1)); done
HWM=$(awk '/^VmHWM/{print $2}' /proc/$PID/status)
sleep $REST
M=http://127.0.0.1:$((PORT + 10))/metrics
BYTES=$(wget -qO- $M 2>/dev/null | wc -c)
snap() { echo "$(awk '{print $1}' /proc/$PID/schedstat) $(awk '{print $10}' /proc/$PID/stat)"; }
a=$(snap); i=0; while [ $i -lt ${SCRAPES:-50} ]; do wget -qO /dev/null $M 2>/dev/null; i=$((i + 1)); done; b=$(snap)
RSS=$(awk '/^VmRSS/{print $2}' /proc/$PID/status); HWM=$(awk '/^VmHWM/{print $2}' /proc/$PID/status)
echo "$a $b" | awk -v n=${SCRAPES:-50} -v bytes=$BYTES -v rss=$RSS -v hwm=$HWM '{ printf "body %d bytes: %.0f us and %.0f faults a scrape; rss %d kB hwm %d kB after\n", bytes, ($3 - $1) / 1e3 / n, ($4 - $2) / n, rss, hwm }'
kill $PID; wait $PID 2>/dev/null; kill $STUB
