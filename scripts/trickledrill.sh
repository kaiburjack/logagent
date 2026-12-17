#!/bin/sh
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}
FILES=${FILES:-10}
RATE=${RATE:-20}
SECS=${SECS:-20}
BURST=${BURST:-1}
SETTLE=${SETTLE:-4}
READ_INTERVAL=${READ_INTERVAL:-}
SINK=${SINK:-gcp}
COMPRESSION=${COMPRESSION:-}
STUB_PORT=${STUB_PORT:-19701}
R=/tmp/trickledrill

pkill -x logagent 2>/dev/null || true
rm -rf $R; mkdir -p $R/pods

cat > $R/writer.py <<'PY'
import os, sys, time
root, k, rate, secs, burst = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5])
fds = []
for i in range(1, k + 1):
    d = "%s/ns%d_pod%d_%08d-0000-0000-0000-000000000000/app" % (root, i % 7, i, i)
    os.makedirs(d, exist_ok=True)
    fds.append(os.open(d + "/0.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644))
n, beat, start = 0, 0, time.monotonic()
while time.monotonic() - start < secs:
    for i, fd in enumerate(fds):
        text = b""
        for _ in range(burst):
            n += 1
            text += ('2026-08-23T10:00:00.%09dZ stdout F {"level":"info","msg":"line %d container %d",'
                     '"response_code":200,"duration":12}\n' % (n % 1000000000, n, i + 1)).encode()
        os.write(fd, text)
    beat += 1
    wait = start + beat * burst / rate - time.monotonic()
    if wait > 0:
        time.sleep(wait)
PY
python3 $R/writer.py $R/pods $FILES 1 0.01 1

python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT &
STUB_PID=$!
trap 'kill $STUB_PID 2>/dev/null || true' EXIT INT TERM
sleep 1

cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: end
$([ -n "$READ_INTERVAL" ] && echo "  read_interval: $READ_INTERVAL")
enrich:
  workload_metrics: true
parse:
  json: { enabled: true, max_fields: 128 }
  text: { default: auto }
  multiline: { default: auto, flush_timeout: 1s }
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks:
$(if [ "$SINK" = loki ]; then cat <<LOKI
  - name: loki
    type: loki
    url: "http://127.0.0.1:$STUB_PORT/loki/api/v1/push"
LOKI
elif [ "$SINK" = es ]; then cat <<ES
  - name: es
    type: elasticsearch
    url: "http://127.0.0.1:$STUB_PORT"
    index: "logs-k8s-%{namespace}"
    compression: ${COMPRESSION:-gzip}
ES
elif [ "$SINK" = otlp ]; then cat <<OTLP
  - name: otlp
    type: otlp
    url: "http://127.0.0.1:$STUB_PORT"
    compression: ${COMPRESSION:-gzip}
OTLP
else cat <<GCP
  - name: gcp
    type: cloud_logging
    url: "http://127.0.0.1:$STUB_PORT/v2/entries:write"
    metadata_endpoint: "127.0.0.1:$STUB_PORT"
GCP
fi)
routes:
  - { match: {}, sinks: [$SINK] }
YAML

$PROF $BIN -c $R/config.yaml -p $R/positions -a 127.0.0.1:19621 -l warn >/dev/null 2>$R/err &
PID=$!
sleep $SETTLE

counters() {
    echo "$(awk '/^voluntary_ctxt/{print $2}' /proc/$PID/status)" \
         "$(awk '/^syscr/{print $2}' /proc/$PID/io)" \
         "$(wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null |
              awk '/^logagent_lines_read_total/{s+=$2} END{printf "%d", s+0}')" \
         "$(wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null |
              awk '/^logagent_sink_sent_total/{s+=$2} END{printf "%d", s+0}')" \
         "$(awk '{print $1}' /proc/$PID/schedstat)"
}
before=$(counters)
python3 $R/writer.py $R/pods $FILES $RATE $SECS $BURST
sleep 3
after=$(counters)

echo "$before $after" | awk -v k=$FILES -v rate=$RATE -v burst=$BURST '{
    lines = $8 - $3; sent = $9 - $4; wakes = $6 - $1; on_us = ($10 - $5) / 1000
    printf "files %d, %g lines/s each, %d to a write\n", k, rate, burst
    printf "lines read        %10d\n", lines
    printf "lines delivered   %10d\n", sent
    if (lines) {
        printf "wakeups/line      %10.2f\n", wakes / lines
        printf "read calls/line   %10.2f\n", ($7 - $2) / lines
        printf "cpu us/line       %10.2f\n", on_us / lines
    }
    if (wakes)
        printf "cpu us/wakeup     %10.1f\n", on_us / wakes
}'

kill $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
