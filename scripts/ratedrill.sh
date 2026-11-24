#!/bin/sh
# Whether the agent keeps up with containers that log fast, and by how much
# it does not when it does not.
#
#   scripts/devpod.sh run "make static-arm64 && BIN=./build/arm64/logagent RATE=20000 sh scripts/ratedrill.sh"
#   scripts/devpod.sh run "RATE=50000 DELAY_MS=50 sh scripts/ratedrill.sh"
#   scripts/devpod.sh run "RATE=50000 FILES=10 DELAY_MS=50 sh scripts/ratedrill.sh"
#
# FILES containers are written RATE lines a second between them for SECS
# seconds, a write() to a line and paced by the millisecond, while the agent
# runs the parse and redact settings of deploy/gke/agent.yaml against the
# Cloud Logging stub -- which answers each write after DELAY_MS. Once a second
# the agent's own counters are read: lines read, lines delivered. What is
# printed at the end is how many lines it was behind at worst, how long after
# the writing stopped everything had been delivered, and whether anything was
# dropped, which nothing should ever be: an agent that cannot keep up stops
# reading, and the file it is not reading is the buffer.
#
# The round trip is the whole of it. A sink has one request in flight, a
# request carries at most a batch, and a file can have no more lines
# unacknowledged than input.inflight_per_file, so the most that is delivered
# in a second is
#
#     min(batch_entries, inflight_per_file for one container) / round trip
#
# and DELAY_MS is the only way to see that here, where the stub is on the
# loopback and answers in a fraction of a millisecond. One container, the
# defaults, static binary, lines a second delivered:
#
#   DELAY_MS=0     60,000 written and 60,000 delivered
#   DELAY_MS=20    44,200
#   DELAY_MS=50    19,000
#   DELAY_MS=100    9,800
#
# EXTRA is YAML for the sink and INPUT for the input section, so that a
# setting can be tried against the same writing:
#
#   INPUT='  inflight_per_file: 256' RATE=20000 DELAY_MS=50 sh scripts/ratedrill.sh
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}
RATE=${RATE:-20000}  # lines a second, all containers together
SECS=${SECS:-15}
FILES=${FILES:-1}
DELAY_MS=${DELAY_MS:-0}
STUB_PORT=${STUB_PORT:-19701}
R=/tmp/ratedrill

pkill -x logagent 2>/dev/null || true
rm -rf $R; mkdir -p $R/pods

cat > $R/writer.py <<'PY'
import os, sys, time
root, k, rate, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
fds = []
for i in range(1, k + 1):
    d = "%s/ns%d_pod%d_%08d-0000-0000-0000-000000000000/app" % (root, i % 7, i, i)
    os.makedirs(d, exist_ok=True)
    fds.append(os.open(d + "/0.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644))
tail = b'","response_code":200,"duration":12,"path":"/api/v1/items/42","user":"u-8812701"}\n'
n, start = 0, time.monotonic()
while True:
    now = time.monotonic() - start
    if now >= secs:
        break
    due = int(now * rate)
    while n < due:
        os.write(fds[n % k], b'2026-08-23T10:00:00.%09dZ stdout F {"level":"info","msg":"request %d handled'
                 % (n % 1000000000, n) + tail)
        n += 1
    time.sleep(0.001)
print(n)
PY
python3 $R/writer.py $R/pods $FILES 1 0.01 >/dev/null   # the files, with next to nothing in them

DELAY_MS=$DELAY_MS python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT &
STUB_PID=$!
trap 'kill $STUB_PID 2>/dev/null || true' EXIT INT TERM
sleep 1

cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: end
$INPUT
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
  - name: gcp
    type: cloud_logging
    url: "http://127.0.0.1:$STUB_PORT/v2/entries:write"
    metadata_endpoint: "127.0.0.1:$STUB_PORT"
$EXTRA
routes:
  - { match: {}, sinks: [gcp] }
YAML

$BIN -c $R/config.yaml -p $R/positions -a 127.0.0.1:19621 -l warn >/dev/null 2>$R/err &
PID=$!
sleep 3

metric() {
    wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null |
        awk -v p="$1" 'index($0, p) == 1 { s += $NF } END { printf "%d", s + 0 }'
}

python3 $R/writer.py $R/pods $FILES $RATE $SECS > $R/written &
t=0; behind=0; peak=0; at_stop_read=0; at_stop_sent=0
while [ $t -lt $((SECS + 120)) ]; do
    sleep 1; t=$((t + 1))
    sent=$(metric logagent_sink_sent_total)
    rss=$(awk '/^VmRSS/{print $2}' /proc/$PID/status 2>/dev/null || echo 0)
    [ "${rss:-0}" -gt $peak ] && peak=$rss
    if [ $t -le $SECS ]; then
        lag=$((RATE * t - sent)); [ $lag -gt $behind ] && behind=$lag
        at_stop_read=$(metric logagent_lines_read_total); at_stop_sent=$sent
    else
        total=$(cat $R/written 2>/dev/null || true)
        [ -n "$total" ] && [ "$sent" -ge "$total" ] && break
    fi
done
total=$(cat $R/written)

echo "containers            $FILES"
echo "written               $total lines in ${SECS}s"
echo "sink answers after    ${DELAY_MS}ms"
echo "read when it stopped  $at_stop_read"
echo "delivered by then     $at_stop_sent  ($((at_stop_sent / SECS)) a second)"
echo "furthest behind       $behind lines"
echo "all delivered         $((t - SECS))s after the writing stopped"
echo "dropped               $(metric logagent_sink_dropped_total)"
echo "peak rss kB           $peak"

kill $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
