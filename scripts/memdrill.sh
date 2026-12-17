#!/bin/sh
# Measures the agent's resident memory under sustained load, with the setup
# the cluster runs: the Loki sink with an 8 MB batch, forty containers, and
# workload metrics on.
#
#   scripts/devpod.sh run "sh scripts/memdrill.sh"
#   scripts/devpod.sh run "POSTWAIT=75 sh scripts/memdrill.sh"   # after a trim
#
# The drill gives two different numbers:
#   - By default it reads memory three seconds after the load stops. This is
#     the peak. A memory request must cover it, and an OOM kill is judged
#     against it.
#   - POSTWAIT=75 gives the resting value. By then the sinks have freed their
#     batch buffers (after five seconds with nothing to send). The files have
#     freed their rings and the tailer its read buffer (after two checkpoint
#     intervals with nothing in flight). The once-a-minute malloc_trim has
#     also run.
#
# records_live_bytes is zero at both readings, so the memory still resident
# is not held by records.
#
# The agent respects MALLOC_MMAP_THRESHOLD_: main.c does not change glibc's
# setting when this variable is set. Use it to compare the agent's pinned
# threshold with glibc's default.
#
# The resting number can be fully broken down, and most of it comes from this
# drill's own configuration. Of 4.9 MB:
#   - ~2.4 MB is text and libraries.
#   - ~2.2 MB is the ring of the 200,000-record queue. It is one allocation,
#     and every page of it is touched once the queue has wrapped around. By
#     default a queue holds one batch, 1,001 records with the default
#     batch_entries, which is far smaller.
#   - ~0.3 MB is heap: the structs of forty files, and the sinks' and the
#     configuration's data.
# The batch buffers, the rings and the read buffer are not included. The
# peak is 5.4 MB.
#
# The image ships the static musl build. Set BIN= to run it:
#
#   scripts/devpod.sh run "BIN=./build/arm64/logagent sh scripts/memdrill.sh"
#
# It uses less memory than the glibc build here: 2.8 MB at rest instead of
# 4.9, and 2.9 MB at the peak instead of 5.4. Most of the difference is the
# mapped libc and its loader, which a FROM scratch image does not have. With
# the default queue and batch sizes, 110 containers and the Cloud Logging
# sink, it rests at 1.4 MB, of which 0.8 MB is the binary itself.
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}   # the image ships build/arm64/logagent
R=/tmp/loaddrill
N=${N:-40}
rm -rf $R; mkdir -p $R/pods
i=0
while [ $i -lt $N ]; do
  i=$((i+1))
  d=$R/pods/ns${i}_pod${i}_$(printf '%08d-0000-0000-0000-000000000000' $i)/app
  mkdir -p "$d"; : > "$d/0.log"
done
cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: beginning
  read_chunk: 16KB
  inflight_per_file: 8192
enrich:
  workload_metrics: true
buffer:
  max_bytes: 16MB
sinks:
  - name: loki
    type: loki
    url: http://loki.loki-dev:3100/loki/api/v1/push
    queue_records: 200000
    queue_bytes: 16MB
    batch_bytes: 8MB
    batch_entries: 100000
    batch_timeout: 500ms
routes:
  - { match: {}, sinks: [loki] }
YAML

$PROF $BIN -c $R/config.yaml -p $R/positions -a 127.0.0.1:19621 -l warn \
    >/dev/null 2>$R/err &
PID=$!
# Sustained load: every container writes steadily for 25 seconds.
end=$(( $(date +%s) + 25 ))
while [ "$(date +%s)" -lt $end ]; do
  i=0
  while [ $i -lt $N ]; do
    i=$((i+1))
    d=$R/pods/ns${i}_pod${i}_$(printf '%08d-0000-0000-0000-000000000000' $i)/app
    j=0
    while [ $j -lt 25 ]; do
      j=$((j+1))
      printf '2026-08-23T10:00:00.000000000Z stdout F {"level":"info","msg":"line %d container %d","response_code":200,"duration":12}\n' "$j" "$i" >> "$d/0.log"
    done
  done
done
sleep ${POSTWAIT:-3}
if [ -z "$PROF" ]; then
  awk '/^[0-9a-f]+-[0-9a-f]+ /{n=$6; if(n=="")n="[anon-mmap]"} /^Rss:/{r[n]+=$2} END{for(k in r) if(r[k]>64) printf "%9d kB  %s\n", r[k], k}' /proc/$PID/smaps | sort -rn | head -8
  awk '/^VmRSS/{printf "%9s kB  TOTAL\n", $2}' /proc/$PID/status
  wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null | awk '
    /^logagent_records_live_bytes[ {]|^logagent_records_live[ {]|^logagent_sink_queue_bytes|^logagent_files_open[ {]/{printf "  %-40s %s\n", $1, $2}'
fi
kill -TERM $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
