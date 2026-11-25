#!/bin/sh
# What a line costs when lines arrive the way they do on a node: one at a
# time, from one container and then another.
#
#   scripts/devpod.sh run "make static-arm64 && BIN=./build/arm64/logagent sh scripts/trickledrill.sh"
#   scripts/devpod.sh run "FILES=110 RATE=2 sh scripts/trickledrill.sh"
#   scripts/devpod.sh run "FILES=1 RATE=200 BURST=20 sh scripts/trickledrill.sh"
#
# allocdrill.sh reads a backlog: hundreds of lines from one file, then
# hundreds from the next. That is how an agent catches up and it is not how
# it spends its day. A running node writes a line here and a line there, and
# the agent wakes for each, reads one line from one file, and the next line
# is some other container's. Everything remembered about "the file in hand"
# -- which metric series its lines are counted in, how its entries begin in a
# sink's request -- is of no use to the next line, and whatever a pass of the
# event loop costs, it costs for that one line.
#
# FILES containers are each written RATE lines a second for SECS seconds, a
# write() per line as a container runtime does it, all of them on the same
# beat: so every pass of the agent reads one line from each of FILES files.
# BURST lines in one write turn that back into runs. The agent runs the
# parse and redact settings of deploy/gke/agent.yaml against the stub, as the
# Cloud Logging sink or, with SINK=loki, es or otlp, as one of the others --
# each with its own defaults, so a batch closes on its timer with the few
# records a beat or two brought.
#
# What it prints is counts, which do not depend on the machine: wakeups and
# read() calls per line, from the kernel's own counters. For instructions,
# run it under callgrind twice and subtract -- once as below and once with
# RATE=0.05, which is the same agent starting, idling for as long, and
# reading next to nothing:
#
#   PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/t.out' SETTLE=25 sh scripts/trickledrill.sh
#   PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/i.out' SETTLE=25 RATE=0.05 sh scripts/trickledrill.sh
#
# At present, static binary, with READ_INTERVAL=0 -- every line read as it
# lands -- in instructions a line: 8,800 with ten files or a hundred and ten
# taking turns, 7,800 for one file a line at a time, and 6,500 for the same
# lines read in runs, which is allocdrill's SHAPE=gke column. A line costs 1.2
# read() calls when ten files take turns and 2 when a single file is read a
# line at a time.
#
# The other sinks, ten files taking turns, READ_INTERVAL=0, in instructions a
# line: Loki 8,200, OTLP 8,500, and Elasticsearch 12,500 -- its document is
# the largest of the four, and each small batch is gzipped on its own.
#
# input.read_interval is what the agent does about it, and is on by default:
# writing that goes on is read once an interval. At the default 100ms a
# container writing 2,000 lines a second costs 0.01 wakeups a line instead of
# 0.99 and 6,100 instructions instead of 7,600; FILES=1 RATE=4, a line every
# quarter of a second, is not steady writing and costs what it did.
#
# And processor time, which is where the difference really is: 1.1
# microseconds a line instead of 18.7 for that container. A wakeup costs some
# twenty-five microseconds before a line has been looked at, and the lines of
# a short run are processed on caches something else has filled. The time
# printed is the scheduler's count of nanoseconds on a processor
# (/proc/<pid>/schedstat) rather than the ticks of utime and stime, which
# cannot time a process that runs for a hundred microseconds at a go; it is
# this machine's time, and the counts above it are any machine's.
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}
FILES=${FILES:-10}   # containers
RATE=${RATE:-20}     # lines a second, each
SECS=${SECS:-20}
BURST=${BURST:-1}    # lines per write()
SETTLE=${SETTLE:-4}  # seconds for the agent to start; more under valgrind
READ_INTERVAL=${READ_INTERVAL:-} # input.read_interval; unset is the agent's default, 0 is off
SINK=${SINK:-gcp}    # gcp | loki | es | otlp -- which sink the lines go to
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
python3 $R/writer.py $R/pods $FILES 1 0.01 1   # the files, with a line in each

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
