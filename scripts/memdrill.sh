#!/bin/sh
# Resident memory of an agent under sustained load, in the shape the cluster
# actually runs: the Loki sink, its 8 MB batch, forty containers, workload
# metrics on.
#
#   scripts/devpod.sh run "sh scripts/memdrill.sh"
#   scripts/devpod.sh run "POSTWAIT=75 sh scripts/memdrill.sh"   # after a trim
#
# Two numbers matter and they answer different questions. The default reading,
# three seconds after the load stops, is the *peak* -- what a memory request
# has to cover and what an OOM kill would be measured against. POSTWAIT=75 is
# the resting value, after the sinks have returned their batch buffers (five
# seconds with nothing to send), the files have given back their rings and the
# tailer its read buffer (two checkpoint intervals with nothing in flight) and
# the minute-ly malloc_trim has run.
#
# records_live_bytes is zero at both readings: what is resident afterwards is
# not records.
#
# MALLOC_MMAP_THRESHOLD_ is honoured (main.c leaves glibc's tunable alone when
# it is set), which is how the pinned threshold is measured against its
# absence.
#
# The resting number itemizes completely, and most of it is this drill's own
# configuration: of 4.9 MB, ~2.4 MB is text and libraries, ~2.2 MB is the
# 200,000-record queue's ring -- one allocation, touched all the way round
# once the queue has turned over, and far past the 2,048 a deployment has by
# default -- and ~0.3 MB is heap: forty files' structs, and what the sinks
# and the configuration keep. The batch buffers, the rings and the read buffer
# are not in it. The peak is 5.4 MB.
#
# The static musl build is the one the image ships, and BIN= runs it:
#
#   scripts/devpod.sh run "BIN=./build/arm64/logagent sh scripts/memdrill.sh"
#
# It reads lower than the glibc build here, 2.8 MB resting against 4.9 and
# 2.9 at the peak against 5.4, most of the difference being a mapped libc and
# its loader that a FROM scratch image does not have. With the default queue
# and batch sizes, a hundred and ten containers and the Cloud Logging sink it
# rests at 1.4 MB, of which 0.8 is the binary itself.
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}   # build/arm64/logagent is what the image ships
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
# Sustained load: every container writing steadily for 25 seconds.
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
