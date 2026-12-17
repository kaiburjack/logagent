#!/bin/sh
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}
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
