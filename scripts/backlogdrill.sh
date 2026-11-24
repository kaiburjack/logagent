#!/bin/sh
# What the agent holds while it is *behind*: N container logs already on disk,
# read from the beginning as fast as the sink will take them.
#
#   scripts/devpod.sh run "sh scripts/backlogdrill.sh"
#   scripts/devpod.sh run "N=100 CHUNK=256KB sh scripts/backlogdrill.sh"
#   scripts/devpod.sh run "N=100 SINK=null sh scripts/backlogdrill.sh"
#
# memdrill.sh measures the other state -- containers writing steadily into a
# sink that keeps up -- and the two answer different questions. Nothing is
# queued in that one, so nothing is held; the numbers that decide a memory
# request come from this one, because an OOM kill happens while the agent is
# catching up after a sink outage or a restart, not while it is idling.
#
# Peak RSS is VmHWM, the kernel's own high-water mark, so no polling can miss
# it. Throughput is lines per CPU-second rather than per wall-second: a sink
# waiting on the network must not read as the agent being slow. The read count
# is out of /proc/PID/io, because reading less per call means reading more
# often and that is the other half of every trade made here.
set -e
ulimit -n 8192 2>/dev/null || true

N=${N:-100}
TOTAL=${TOTAL:-1600000}   # lines across all files, so the work is fixed
CHUNK=${CHUNK:-}          # input.read_chunk; empty means the default
INFLIGHT=${INFLIGHT:-}
MAXREC=${MAXREC:-}        # buffer.max_records
BATCH_E=${BATCH_E:-}      # a loki sink's batch_entries
BATCH_B=${BATCH_B:-}      # ... and batch_bytes
SINK=${SINK:-loki}        # "null" writes to /dev/null and never refuses
LOKI=${LOKI:-http://loki.loki-dev:3100}
ADDR=127.0.0.1:19771
# Which binary. The default is the dev build; build/arm64/logagent (or amd64)
# is what the image ships, and it links musl rather than glibc -- a different
# allocator, and on this workload not a small difference.
BIN=${BIN:-./build/logagent}

LINES=$((TOTAL / N))
R=$(mktemp -d)
trap 'kill $PID 2>/dev/null; rm -rf "$R"' EXIT
mkdir -p "$R/pods"

i=0
while [ $i -lt $N ]; do
    i=$((i+1))
    d=$R/pods/ns${i}_pod${i}_$(printf '%08d-0000-0000-0000-000000000000' $i)/app
    mkdir -p "$d"
    awk -v n="$LINES" -v c="$i" 'BEGIN{
        for (j = 0; j < n; j++)
            printf "2026-08-23T10:00:00.%09dZ stdout F {\"level\":\"info\",\"msg\":\"request served\",\"container\":%d,\"seq\":%d,\"path\":\"/api/v1/items\",\"status\":200,\"latency_ms\":%d}\n", j % 1000000000, c, j, j % 97
    }' > "$d/0.log"
done

{
  echo "input:"
  echo "  pods_dir: $R/pods"
  echo "  start_position: beginning"
  [ -n "$CHUNK" ]    && echo "  read_chunk: $CHUNK"
  [ -n "$INFLIGHT" ] && echo "  inflight_per_file: $INFLIGHT"
  if [ -n "$MAXREC" ]; then
      echo "buffer:"
      echo "  max_records: $MAXREC"
  fi
  echo "sinks:"
  if [ "$SINK" = "null" ]; then
      echo "  - { name: out, type: stdout, path: /dev/null }"
  else
      echo "  - name: out"
      echo "    type: loki"
      echo "    url: \"$LOKI/loki/api/v1/push\""
      [ -n "$BATCH_E" ] && echo "    batch_entries: $BATCH_E"
      [ -n "$BATCH_B" ] && echo "    batch_bytes: $BATCH_B"
  fi
  echo "routes:"
  echo "  - { match: {}, sinks: [out] }"
} > "$R/config.yaml"

NODE_NAME=backlogdrill $BIN -c "$R/config.yaml" -p "$R/positions" -a $ADDR -l warn \
    >/dev/null 2>"$R/err" &
PID=$!

deadline=$(( $(date +%s) + 180 ))
sent=0
while [ "$(date +%s)" -lt $deadline ]; do
    m=$(wget -qO- http://$ADDR/metrics 2>/dev/null || true)
    sent=$(printf '%s\n' "$m" | awk '/^logagent_sink_sent_total/{s+=$2} END{printf "%d", s+0}')
    [ "$sent" -ge "$TOTAL" ] && break
done

pushes=$(printf '%s\n' "$m" | awk '/^logagent_loki_pushes_total/{s+=$2} END{printf "%d", s+0}')
hwm=$(awk '/^VmHWM/{print $2}' /proc/$PID/status)
ticks=$(awk '{print $14 + $15}' /proc/$PID/stat)
reads=$(awk -F': ' '/^syscr/{print $2}' /proc/$PID/io 2>/dev/null || echo 0)
rchar=$(awk -F': ' '/^rchar/{print $2}' /proc/$PID/io 2>/dev/null || echo 0)
hz=$(getconf CLK_TCK)

awk -v n="$N" -v c="${CHUNK:-default}" -v hwm="$hwm" -v t="$ticks" -v hz="$hz" \
    -v sent="$sent" -v tot="$TOTAL" -v reads="$reads" -v rchar="$rchar" -v pushes="$pushes" \
  'BEGIN{
     cpu = t / hz;
     printf "files=%-4s read_chunk=%-8s peak RSS=%7.2f MB  %9d lines/CPU-s  reads=%-7d  read=%.1f MB  delivered=%d/%d",
            n, c, hwm/1024, (cpu > 0 ? sent/cpu : 0), reads, rchar/1048576, sent, tot;
     # How full the batches were: a queue that cannot hold one caps them.
     if (pushes > 0)
         printf "  pushes=%d of %d", pushes, sent / pushes;
     printf "\n";
   }'
