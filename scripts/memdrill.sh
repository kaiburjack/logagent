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
# the resting value, after the minute-ly malloc_trim has run.
#
# The gap between them is allocator retention rather than anything the agent is
# holding: records_live_bytes is zero at both readings.
#
# MALLOC_MMAP_THRESHOLD_ is honoured (main.c leaves glibc's tunable alone when
# it is set), which is how the pinned threshold is measured against its
# absence.
#
# The resting number itemizes completely: ~2.2 MB of text and libraries,
# ~2.8 MB of mmap'd batch-buffer remainder (glibc serves the 8 MB batches
# from mmap; the 2x-of-last-batch decay is what it shrinks to), and ~3.4 MB
# of heap that is 40 sources' recurring working set -- the in-flight ring at
# this drill's 8192 depth, the pending cap, the structs. Nothing in it is
# waste; each piece is floor, configuration, or working set that a burst
# would immediately re-grow.
#
# The static musl build is the one the image ships, and BIN= runs it:
#
#   scripts/devpod.sh run "BIN=./build/arm64/logagent sh scripts/memdrill.sh"
#
# It reads lower than the glibc build here, 3.1 MB against 5.5, most of the
# difference being a mapped libc and its loader that a FROM scratch image does
# not have. mallocng used to read far higher than glibc under this drill --
# it does not return large spans in the pattern the agent had then -- and what
# changed is that the agent stopped making the bursts: a read is sized to what
# can be emitted, so there are no chunk-sized remainders to allocate and free.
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
