#!/bin/sh
# Allocations per log line, over a fixed corpus.
#
#   scripts/devpod.sh run "sh scripts/allocdrill.sh"
#   scripts/devpod.sh run "PROF='valgrind --tool=dhat --dhat-out-file=/tmp/dhat.json' sh scripts/allocdrill.sh"
#   scripts/devpod.sh run "PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/cg.out' sh scripts/allocdrill.sh"
#
# The corpus is written before the agent starts and the agent runs until it has
# read all of it, so two runs process exactly the same bytes. That is what
# makes a few percent readable: memdrill.sh writes for a fixed *time*, and two
# runs of that differ by more than the thing being measured. Repeatability here
# is about 1% on CPU and 0.5% on RSS.
#
# What the numbers say about this agent:
#
#   Allocations per line is 1.0, and 99.6% of every allocation it makes is
#   record_new -- one block per log line, 133 bytes on average, carrying the
#   header, the message and the lifted fields together. There is no second
#   thing to find; everything else is startup and per-file.
#
#   The allocator is about 6% of the agent's instructions, and about 405
#   instructions go into each allocation-and-free pair. That is the whole
#   budget available to anything that sets out to allocate less.
#
# Which is why there is no record pool. Recycling records is easy and it works
# -- 60% of allocations can be removed by keeping freed blocks in size classes
# -- but at 405 instructions each that is under 3% of instructions, and it
# moves neither CPU seconds nor RSS out of the noise. The memory does not come
# back either: blocks the pool holds are blocks glibc would have held anyway.
# Anything proposed here should have to show one of the two on this drill: less
# RSS at the same CPU, or less CPU at the same RSS.
#
# Where the time actually goes on the JSON corpus, from callgrind self costs:
# JSON parsing ~21% (the value walk and the string scan in roughly equal
# halves), snappy 7%, lifting fields out of the parsed object 6%, memcpy 5%,
# the arena 3%, memchr 3%. Each of those is one number from
#
#   PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/cg.out' sh scripts/allocdrill.sh
#   callgrind_annotate /tmp/cg.out
#
# and the whole-program total on that line is the referee for anything that
# claims to make the agent cheaper. Instructions, not seconds: this machine
# runs a dev cluster beside the drill and CPU time moves several percent
# between runs, which is more than most changes are worth. Set BIN to compare
# a variant build against the default one -- and build the variant with
# CFLAGS='-O3 -g' if the annotation matters, because LTO merges functions and
# then the attribution is fiction.
#
# Which binary, though. build/logagent is linked against glibc, and what goes
# into the image is not: it is build/arm64/logagent or build/amd64/logagent,
# static against musl. About a tenth of what the agent runs is the C library,
# and it is not the same code in the two: glibc's string functions are
# hand-written assembly; musl's memchr, memcmp and strlen are C a word or a
# byte at a time, and its memmove is a byte at a time whenever the two ends
# are not aligned alike. A cost that is all inside one of those is invisible
# in the default build and real in the one that ships -- which is why the hot
# paths search with mem_find and compare with mem_eq, not with the library --
# so measure that one as well:
#
#   make static-arm64 && BIN=./build/arm64/logagent sh scripts/allocdrill.sh
#
# And which configuration. The default here is the bare pipeline: one parser,
# no masking, the sink in the clear. What deploy/gke/agent.yaml runs is more,
# and two settings bring the drill to it:
#
#   SHAPE=gke   the manifest's parse and redact settings -- JSON lifting,
#               automatic text format and multi-line detection, thirteen keys
#               and five shapes to mask
#   TLS=1       with SINK=gcp, entries:write behind TLS, as the real one is
#
# SINK is loki, gcp, es or otlp; COMPRESSION=none sends es and otlp as they
# are encoded; EXTRA adds lines to the sink's YAML.
#
# They matter because they are most of the bill. Per 400,000 lines to Cloud
# Logging (LINES=25000), static binary, in millions of instructions:
#
#                      bare    SHAPE=gke    SHAPE=gke TLS=1
#   FORMAT=json        2120       2564           4009
#   FORMAT=spring      2024       3006           4742
#
# TLS is a third of the last column and nearly all of it is the library's
# AES-GCM, a byte at a time: what moves it is sending fewer bytes. Masking is
# a tenth of it for JSON and a sixth for Spring Boot lines. A change that
# claims to make the fleet cheaper should show it in that column -- the totals
# there repeat to about 1%, against 0.1% in the first.
#
# And which sink. Bare, per 400,000 lines, static binary, in millions of
# instructions -- Elasticsearch and OTLP gzipped, which is a third of the
# first's figure and a seventh of the second's:
#
#                      loki     gcp    otlp      es
#   FORMAT=json        1827    2120    2145    2692
#   FORMAT=spring      1689    2024    2243    2843
#
# And how the lines arrive. This drill reads a backlog, hundreds of lines
# from one file before the next; a running node writes one line here and one
# there, and a line that is the only one of its pass, from a file that is not
# the one before, costs a third more than the columns above say.
# trickledrill.sh is this drill's other half.
#
# It is stripped. For names, build another beside it with
#   make static-arm64 BUILD=build-muslg RELEASE_OPT='-O3 -g -flto=thin' \
#       CROSS_LDFLAGS='-static-pie -fuse-ld=lld -rtlib=libgcc --unwindlib=none'
# and add --dump-instr=yes to the callgrind line: cost by instruction address,
# set against `nm -n`, is attribution that inlining cannot confuse.
set -e
ulimit -n 4096 2>/dev/null || true
R=/tmp/allocdrill
N=${N:-16}           # containers
LINES=${LINES:-4000} # lines per container
FORMAT=${FORMAT:-json} # json | logfmt | spring -- which parser the corpus exercises
SINK=${SINK:-loki}     # loki | gcp | es | otlp -- which encoder the delivery path exercises
EXTRA=${EXTRA:-}       # more lines of the sink's YAML, e.g. '    batches_in_flight: 4'
COMPRESSION=${COMPRESSION:-} # none | gzip, for es and otlp; unset is the fleet's, gzip for both
STUB_PORT=${STUB_PORT:-19701}
SHAPE=${SHAPE:-}       # gke -- the manifest's parse and redact settings, not the bare pipeline
TLS=${TLS:-}           # 1 -- with SINK=gcp, the write endpoint behind TLS
# Overridable so a variant build can be measured against the default one --
# a -O2 or a no-LTO binary, say, whose callgrind attribution is readable.
BIN=${BIN:-./build/logagent}

rm -rf $R; mkdir -p $R/pods
i=0
while [ $i -lt $N ]; do
  i=$((i+1))
  d=$R/pods/ns${i}_pod${i}_$(printf '%08d-0000-0000-0000-000000000000' $i)/app
  mkdir -p "$d"
  if [ "$FORMAT" = logfmt ]; then
    # The shape Grafana's own components write: a level, a zoned ts= the
    # parser must believe, a quoted message, and a handful of plain pairs.
    awk -v n="$LINES" -v c="$i" 'BEGIN{
      for (j = 1; j <= n; j++)
        printf "2026-08-23T10:00:00.000000000Z stdout F level=info ts=2026-08-23T10:00:00.000000000Z caller=flush.go:224 msg=\"completed chunk %d\" tenant=%d shards=12 duration=31.2ms success=true\n", j, c
    }' > "$d/0.log"
  elif [ "$FORMAT" = spring ]; then
    # Spring Boot's default console pattern: wall-clock date, padded level,
    # pid, thread in brackets, abbreviated logger, and prose.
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
# Harmless for the JSON corpus -- a line that parses as JSON never reaches
# the text parser -- and what makes the text corpora exercise their parser
# rather than shipping bare lines.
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

# The Cloud Logging sink talks to two Google endpoints, so the drill brings
# its own: one process answering the metadata facts, a token, and an
# entries:write that always accepts. Nothing is billed and nothing leaves the
# machine -- what is being measured is the encoder, not the API. The other
# sinks are answered by the same process, each in its own protocol's words:
# a destination that takes everything, at once, every time, so that two runs
# send the same requests and what differs between them is the agent. (The
# sink settings are the development fleet's: gzip for Elasticsearch and OTLP,
# snappy for Loki, which has no other. LOKI_URL points the Loki sink at a
# real one.)
if [ -n "$TLS" ]; then
  # A certificate for the length of the drill, which the sink is told to
  # trust by name: the handshake and the record protection are the real
  # ones, and the verification is of a chain one certificate long.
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

# Until every line has been read, or a ceiling that is generous even under
# valgrind. Polling the agent's own counter rather than sleeping is what keeps
# the two runs comparable.
waited=0
while [ $waited -lt 600 ]; do
  read_so_far=$(wget -qO- http://127.0.0.1:19621/metrics 2>/dev/null |
      awk '/^logagent_lines_read_total/{s+=$2} END{printf "%d", s+0}')
  [ "$read_so_far" -ge "$TOTAL" ] && break
  # An agent that did not start is not one to wait ten minutes for.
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
# Matched by family and label pair rather than the exact series name: every
# series carries the role label now, and more labels may yet arrive.
alloc = sum(v for k, v in m.items()
            if k.startswith('logagent_alloc_calls_total') and 'kind="allocate"' in k)
want  = float(sys.argv[3])
print('lines read        %12.0f  of %.0f%s' % (lines, want, '' if lines >= want else '   INCOMPLETE'))
print('allocations       %12.0f' % alloc)
print('allocations/line  %12.3f' % (alloc / lines if lines else 0))
print('cpu seconds       %12s' % sys.argv[1])
print('rss kB            %12s' % sys.argv[2])
# What the sink did with them, because a drill that measured a sink refusing
# everything has measured something else.
sent    = sum(v for k, v in m.items() if k.startswith('logagent_sink_sent_total'))
dropped = sum(v for k, v in m.items() if k.startswith('logagent_sink_dropped_total'))
print('sent so far       %12.0f   dropped %.0f%s' % (sent, dropped, '   DROPPED' if dropped else ''))
# The bytes on the wire, compressed as the sink sends them, where the sink
# counts them: what a compressor's size and speed trade is judged by.
wire = sum(v for k, v in m.items()
           if k.startswith('logagent_es_sent_bytes_total') or
              k.startswith('logagent_otlp_sent_bytes_total'))
if wire:
    print('wire bytes        %12.0f   %.1f a record' % (wire, wire / sent if sent else 0))
PY
kill -TERM $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
