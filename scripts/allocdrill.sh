#!/bin/sh
# Measures allocations per log line over a fixed corpus.
#
#   scripts/devpod.sh run "sh scripts/allocdrill.sh"
#   scripts/devpod.sh run "PROF='valgrind --tool=dhat --dhat-out-file=/tmp/dhat.json' sh scripts/allocdrill.sh"
#   scripts/devpod.sh run "PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/cg.out' sh scripts/allocdrill.sh"
#
# The script writes the corpus before the agent starts, and the agent runs
# until it has read all of it. So two runs process exactly the same bytes, and
# a difference of a few percent is measurable. memdrill.sh writes for a fixed
# time instead, and two of its runs differ by more than the effect being
# measured. Runs of this drill repeat to about 1% on CPU and 0.5% on RSS.
#
# Results for this agent:
#
#   The agent makes 1.0 allocations per line. 99.6% of all allocations come
#   from record_new, which allocates one block per log line, 133 bytes on
#   average. The block holds the header, the message and the lifted fields.
#   All other allocations happen at startup or once per file.
#
#   The allocator uses about 6% of the agent's instructions, about 405
#   instructions per allocate-and-free pair. So a change that allocates less
#   can save at most 6%.
#
# This is why there is no record pool. A pool that keeps freed blocks in size
# classes is easy to write and removes 60% of allocations. But at 405
# instructions each, that saves under 3% of instructions, and neither CPU
# seconds nor RSS change beyond the noise. RSS does not drop either, because
# the blocks the pool keeps are blocks glibc would have kept anyway. A
# proposed change should show one of these results on this drill: less RSS at
# the same CPU, or less CPU at the same RSS.
#
# Where the time goes on the JSON corpus, from callgrind self costs: JSON
# parsing ~21% (about half in the value walk, half in the string scan), snappy
# 7%, lifting fields out of the parsed object 6%, memcpy 5%, the arena 3%,
# memchr 3%. Each number comes from
#
#   PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/cg.out' sh scripts/allocdrill.sh
#   callgrind_annotate /tmp/cg.out
#
# Use the whole-program total from that output to judge any change that
# claims to make the agent cheaper. Count instructions, not seconds, because
# this machine runs a dev cluster next to the drill and CPU time varies by
# several percent between runs. That is more than most changes save. Set BIN
# to compare a variant build with the default one. Build the variant with
# CFLAGS='-O3 -g' if the per-function numbers matter, because LTO merges
# functions and then the attribution is wrong.
#
# Choose the binary to measure. build/logagent is linked against glibc. The
# image ships build/arm64/logagent or build/amd64/logagent, which are linked
# statically against musl. About a tenth of the agent's instructions run in
# the C library, and the two libraries differ. glibc's string functions are
# hand-written assembly. musl's memchr, memcmp and strlen are C that works a
# word or a byte at a time, and its memmove copies a byte at a time when the
# source and destination are not aligned alike. A cost inside one of these
# functions does not show in the default build but is real in the shipped
# one. That is why the hot paths use mem_find and mem_eq instead of the
# library functions. Measure the shipped binary as well:
#
#   make static-arm64 && BIN=./build/arm64/logagent sh scripts/allocdrill.sh
#
# Choose the configuration. The default is the bare pipeline: one parser, no
# masking, and the sink without TLS. deploy/gke/agent.yaml does more, and two
# settings make the drill match it:
#
#   SHAPE=gke   the manifest's parse and redact settings: JSON lifting,
#               automatic text format and multi-line detection, thirteen keys
#               and five shapes to mask
#   TLS=1       with SINK=gcp, sends entries:write over TLS, as in production
#
# SINK is loki, gcp, es or otlp. COMPRESSION=none sends es and otlp
# uncompressed. EXTRA adds lines to the sink's YAML.
#
# These settings matter because they account for most of the cost. Per
# 400,000 lines to Cloud Logging (LINES=25000), static binary, in millions of
# instructions:
#
#                      bare    SHAPE=gke    SHAPE=gke TLS=1
#   FORMAT=json        2120       2564           4009
#   FORMAT=spring      2024       3006           4742
#
# TLS is a third of the last column. Nearly all of that is the library's
# AES-GCM, which works a byte at a time, so only sending fewer bytes reduces
# it. Masking is a tenth of the last column for JSON and a sixth for Spring
# Boot lines. A change that claims to make the fleet cheaper should show it in
# the last column. Its totals repeat to about 1%, and the first column's
# totals to 0.1%.
#
# Choose the sink. Bare pipeline, per 400,000 lines, static binary, in
# millions of instructions. Elasticsearch and OTLP use gzip, which is a third
# of the Elasticsearch figure and a seventh of the OTLP figure:
#
#                      loki     gcp    otlp      es
#   FORMAT=json        1827    2120    2145    2692
#   FORMAT=spring      1689    2024    2243    2843
#
# Consider how the lines arrive. This drill reads a backlog: hundreds of
# lines from one file before the next. On a running node, containers write
# one line at a time to different files. A line that is the only one in its
# read pass, and comes from a different file than the line before, costs a
# third more than the tables above show. trickledrill.sh measures that case.
#
# The static binary is stripped. To get function names, build a second one
# next to it with
#   make static-arm64 BUILD=build-muslg RELEASE_OPT='-O3 -g -flto=thin' \
#       CROSS_LDFLAGS='-static-pie -fuse-ld=lld -rtlib=libgcc --unwindlib=none'
# and add --dump-instr=yes to the callgrind command. Cost per instruction
# address, matched against `nm -n`, gives attribution that inlining cannot
# confuse.
set -e
ulimit -n 4096 2>/dev/null || true
R=/tmp/allocdrill
N=${N:-16}           # containers
LINES=${LINES:-4000} # lines per container
FORMAT=${FORMAT:-json} # json | logfmt | spring: the parser the corpus tests
SINK=${SINK:-loki}     # loki | gcp | es | otlp: the encoder the delivery path tests
EXTRA=${EXTRA:-}       # more lines of the sink's YAML, e.g. '    batches_in_flight: 4'
COMPRESSION=${COMPRESSION:-} # none | gzip, for es and otlp. Default gzip, as in the fleet.
STUB_PORT=${STUB_PORT:-19701}
SHAPE=${SHAPE:-}       # gke: the manifest's parse and redact settings, not the bare pipeline
TLS=${TLS:-}           # 1: with SINK=gcp, the write endpoint uses TLS
# Set BIN to measure a variant build against the default one, for example an
# -O2 or no-LTO binary whose callgrind attribution is readable.
BIN=${BIN:-./build/logagent}

rm -rf $R; mkdir -p $R/pods
i=0
while [ $i -lt $N ]; do
  i=$((i+1))
  d=$R/pods/ns${i}_pod${i}_$(printf '%08d-0000-0000-0000-000000000000' $i)/app
  mkdir -p "$d"
  if [ "$FORMAT" = logfmt ]; then
    # The format Grafana's own components write: a level, a ts= with a time
    # zone that the parser uses as the timestamp, a quoted message, and a few
    # plain key=value pairs.
    awk -v n="$LINES" -v c="$i" 'BEGIN{
      for (j = 1; j <= n; j++)
        printf "2026-08-23T10:00:00.000000000Z stdout F level=info ts=2026-08-23T10:00:00.000000000Z caller=flush.go:224 msg=\"completed chunk %d\" tenant=%d shards=12 duration=31.2ms success=true\n", j, c
    }' > "$d/0.log"
  elif [ "$FORMAT" = spring ]; then
    # Spring Boot's default console pattern: local date and time, padded
    # level, pid, thread in brackets, abbreviated logger name, and free text.
    awk -v n="$LINES" -v c="$i" 'BEGIN{
      for (j = 1; j <= n; j++)
        printf "2026-08-23T10:00:00.000000000Z stdout F 2026-08-23 10:00:00.000  INFO 1 --- [http-nio-8080-exec-4] c.e.demo.OrderController                : Completed order %d for customer %d in 3ms\n", j, c
    }' > "$d/0.log"
  else
    awk -v n="$LINES" -v c="$i" 'BEGIN{
      for (j = 1; j <= n; j++)
        printf "2026-08-23T10:00:00.000000000Z stdout F {\"level\":\"info\",\"msg\":\"line %d container %d\",\"response_code\":200,\"duration\":12}\n", j, c
    }' > "$d/0.log"
  fi
done
TOTAL=$((N * LINES))

cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: beginning
  read_chunk: 16KB
  inflight_per_file: 8192
enrich:
  workload_metrics: true
# The text parser setting has no effect on the JSON corpus, because a line
# that parses as JSON never reaches the text parser. For the text corpora it
# makes the agent parse the lines instead of sending them unparsed.
$(if [ "$SHAPE" = gke ]; then cat <<GKE
parse:
  json: { enabled: true, max_fields: 128 }
  text: { default: auto }
  multiline: { default: auto, flush_timeout: 1s }
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
GKE
else cat <<BARE
parse:
  text:
    default: $([ "$FORMAT" = spring ] && echo spring || echo logfmt)
BARE
fi)
buffer:
  max_bytes: 16MB
sinks:
$(if [ "$SINK" = gcp ]; then cat <<GCP
  - name: gcp
    type: cloud_logging
$(if [ -n "$TLS" ]; then cat <<SECURE
    url: "https://127.0.0.1:$((STUB_PORT + 1))/v2/entries:write"
    ca_file: $R/cert.pem
SECURE
else cat <<CLEAR
    url: "http://127.0.0.1:$STUB_PORT/v2/entries:write"
CLEAR
fi)
    metadata_endpoint: "127.0.0.1:$STUB_PORT"
    queue_records: 200000
    queue_bytes: 16MB
    batch_entries: 1000
    batch_timeout: 500ms
GCP
elif [ "$SINK" = es ]; then cat <<ES
  - name: es
    type: elasticsearch
    url: "http://127.0.0.1:$STUB_PORT"
    index: "logs-k8s-%{namespace}"
    compression: ${COMPRESSION:-gzip}
    queue_records: 200000
    queue_bytes: 16MB
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
ES
elif [ "$SINK" = otlp ]; then cat <<OTLP
  - name: otlp
    type: otlp
    url: "http://127.0.0.1:$STUB_PORT"
    compression: ${COMPRESSION:-gzip}
    queue_records: 200000
    queue_bytes: 16MB
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 500ms
OTLP
else cat <<LOKI
  - name: loki
    type: loki
    url: ${LOKI_URL:-http://127.0.0.1:$STUB_PORT/loki/api/v1/push}
    queue_records: 200000
    queue_bytes: 16MB
    batch_bytes: 8MB
    batch_entries: 100000
    batch_timeout: 500ms
LOKI
fi)
$EXTRA
routes:
  - { match: {}, sinks: [$SINK] }
YAML

# The Cloud Logging sink calls two Google endpoints, so the drill runs a stub
# for them. One process serves the metadata values, a token, and an
# entries:write that always accepts. Nothing is billed and nothing leaves the
# machine, because the drill measures the encoder, not the API. The same
# process also serves the other sinks, each in its own protocol. It accepts
# every request immediately, so that two runs send the same requests and
# only the agent differs between them. The sink settings match the
# development fleet: gzip for Elasticsearch and OTLP, and snappy for Loki,
# where it is the only option. LOKI_URL points the Loki sink at a real Loki.
if [ -n "$TLS" ]; then
  # Creates a certificate for this run, and the sink is configured to trust
  # it as its CA. The handshake and record encryption are real, and the
  # verified chain is one certificate long.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout $R/key.pem -out $R/cert.pem -days 2 -subj "/CN=127.0.0.1" \
      -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
  python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT $R/cert.pem $R/key.pem &
else
  python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT &
fi
STUB_PID=$!
trap 'kill $STUB_PID 2>/dev/null || true' EXIT INT TERM
waited=0
until wget -qO- "http://127.0.0.1:$STUB_PORT/computeMetadata/v1/project/project-id" >/dev/null 2>&1; do
  waited=$((waited + 1))
  [ $waited -gt 50 ] && { echo "gcp stub did not come up" >&2; exit 1; }
  sleep 0.1
done

$PROF $BIN -c $R/config.yaml -p $R/positions -a 127.0.0.1:19621 -l warn \
    >/dev/null 2>$R/err &
PID=$!

# Waits until every line has been read, or until a time limit that is long
# enough even under valgrind. Polling the agent's counter instead of sleeping
# a fixed time keeps two runs comparable.
waited=0
while [ $waited -lt 600 ]; do
  read_so_far=$(wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null |
      awk '/^logagent_lines_read_total/{s+=$2} END{printf "%d", s+0}')
  [ "$read_so_far" -ge "$TOTAL" ] && break
  # Stop early if the agent has exited, instead of waiting ten minutes.
  kill -0 $PID 2>/dev/null || { echo "the agent exited: $(tail -2 $R/err)" >&2; exit 1; }
  sleep 1
  waited=$((waited + 1))
done
sleep 2

CPU=$(awk '{print ($14+$15)/'"$(getconf CLK_TCK)"'}' /proc/$PID/stat)
RSS=$(awk '/^VmRSS/{print $2}' /proc/$PID/status)
wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null > $R/m.txt
python3 - "$CPU" "$RSS" "$TOTAL" <<'PY'
import sys
m = {}
for line in open('/tmp/allocdrill/m.txt'):
    if line.startswith('#'):
        continue
    k, _, v = line.rpartition(' ')
    try:
        m[k.strip()] = float(v)
    except ValueError:
        pass
lines = sum(v for k, v in m.items() if k.startswith('logagent_lines_read_total'))
# Match by family name and label pair, not the exact series name, because
# every series has a role label and more labels may be added.
alloc = sum(v for k, v in m.items()
            if k.startswith('logagent_alloc_calls_total') and 'kind="allocate"' in k)
want  = float(sys.argv[3])
print('lines read        %12.0f  of %.0f%s' % (lines, want, '' if lines >= want else '   INCOMPLETE'))
print('allocations       %12.0f' % alloc)
print('allocations/line  %12.3f' % (alloc / lines if lines else 0))
print('cpu seconds       %12s' % sys.argv[1])
print('rss kB            %12s' % sys.argv[2])
# Print what the sink sent and dropped, because a run where the sink rejects
# everything does not measure the normal path.
sent    = sum(v for k, v in m.items() if k.startswith('logagent_sink_sent_total'))
dropped = sum(v for k, v in m.items() if k.startswith('logagent_sink_dropped_total'))
print('sent so far       %12.0f   dropped %.0f%s' % (sent, dropped, '   DROPPED' if dropped else ''))
# Print the compressed bytes sent, for the sinks that count them. Use this
# number to weigh a compressor's size against its speed.
wire = sum(v for k, v in m.items()
           if k.startswith('logagent_es_sent_bytes_total') or
              k.startswith('logagent_otlp_sent_bytes_total'))
if wire:
    print('wire bytes        %12.0f   %.1f a record' % (wire, wire / sent if sent else 0))
PY
kill -TERM $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
