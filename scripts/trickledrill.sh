#!/bin/sh
# Measures the cost of a line when lines arrive as they do on a real node:
# one at a time, from one container and then from another.
#
#   scripts/devpod.sh run "make static-arm64 && BIN=./build/arm64/logagent sh scripts/trickledrill.sh"
#   scripts/devpod.sh run "FILES=110 RATE=2 sh scripts/trickledrill.sh"
#   scripts/devpod.sh run "FILES=1 RATE=200 BURST=20 sh scripts/trickledrill.sh"
#
# allocdrill.sh reads a backlog: hundreds of lines from one file, then
# hundreds from the next. An agent does that when it catches up, but not in
# normal operation. On a running node, containers write a line here and a
# line there. The agent wakes up for each one and reads one line from one
# file, and the next line comes from another container. The agent caches
# state for the current file, such as which metric series counts its lines
# and how its entries start in a sink's request. That state does not help the
# next line, and the whole cost of one pass of the event loop falls on one
# line.
#
# The drill writes RATE lines a second to each of FILES containers for SECS
# seconds. Each line is one write(), as a container runtime does it. All files
# are written at the same moment, so every pass of the agent reads one line
# from each of the FILES files. BURST sets how many lines go into one write,
# which turns the lines back into runs. The agent uses the parse and redact
# settings of deploy/gke/agent.yaml and sends to the stub. The sink is Cloud
# Logging by default, or Loki, Elasticsearch or OTLP with SINK=loki, es or
# otlp. Each sink keeps its default settings, so a batch is sent on its timer
# with the few records from one or two rounds.
#
# The drill prints counts, which do not depend on the machine: wakeups and
# read() calls per line, from the kernel's own counters. To count
# instructions, run it twice under callgrind and subtract. Run once as below,
# and once with RATE=0.05. The second run starts the same agent and idles for
# the same time, but reads almost nothing:
#
#   PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/t.out' SETTLE=25 sh scripts/trickledrill.sh
#   PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/i.out' SETTLE=25 RATE=0.05 sh scripts/trickledrill.sh
#
# Current results for the static binary with READ_INTERVAL=0, which reads
# every line as soon as it is written, in instructions per line:
#   - 8,800 with 10 or 110 files taking turns.
#   - 7,800 for one file written one line at a time.
#   - 6,500 for the same lines read in runs. This matches allocdrill's
#     SHAPE=gke column.
# A line costs 1.2 read() calls when ten files take turns, and 2 when a
# single file is read one line at a time.
#
# The other sinks, with ten files taking turns and READ_INTERVAL=0, in
# instructions per line: Loki 8,200, OTLP 8,500, and Elasticsearch 12,500.
# Elasticsearch costs the most because its document is the largest of the
# four, and each small batch is gzipped separately.
#
# input.read_interval reduces this cost and is on by default. When a file is
# written continuously, the agent reads it once per interval. At the default
# 100ms, a container writing 2,000 lines a second costs 0.01 wakeups per line
# instead of 0.99, and 6,100 instructions instead of 7,600. FILES=1 RATE=4
# writes a line every quarter of a second. That is not continuous writing, so
# its cost does not change.
#
# The largest difference is in processor time: 1.1 microseconds per line
# instead of 18.7 for that container. A wakeup costs about 25 microseconds
# before the agent looks at a line, and a short run of lines is processed
# with caches that other work has filled. The printed time is the
# scheduler's count of nanoseconds on a processor (/proc/<pid>/schedstat),
# not the utime and stime ticks. Those ticks cannot time a process that runs
# for about a hundred microseconds at a time. This time depends on the
# machine, while the counts above it do not.
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}
FILES=${FILES:-10}   # containers
RATE=${RATE:-20}     # lines per second, per container
SECS=${SECS:-20}
BURST=${BURST:-1}    # lines per write()
SETTLE=${SETTLE:-4}  # seconds for the agent to start; more under valgrind
READ_INTERVAL=${READ_INTERVAL:-} # input.read_interval; unset is the agent's default, 0 is off
SINK=${SINK:-gcp}    # gcp | loki | es | otlp: the sink the lines go to
COMPRESSION=${COMPRESSION:-} # none | gzip, for es and otlp; unset is gzip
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
python3 $R/writer.py $R/pods $FILES 1 0.01 1   # creates the files, one line each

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
