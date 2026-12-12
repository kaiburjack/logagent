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
#   EXTRA='    batches_in_flight: 4' RATE=60000 DELAY_MS=100 sh scripts/ratedrill.sh
#
# With several batches in flight the ceiling is that many times the above --
# 9,700, 19,500 and 38,800 lines a second delivered at DELAY_MS=100 with one,
# two and four -- and what is held while they are out is a batch each.
#
# BUSY is how many of the FILES containers do the writing, for a node as nodes
# are: a few containers that log a great deal and many that say five lines
# as they start and then nothing -- or, with QUIET_EVERY=2, a line every two
# seconds from every other one of them:
#
#   FILES=110 BUSY=3 QUIET_EVERY=2 RATE=30000 DELAY_MS=50 sh scripts/ratedrill.sh
#
# LINE_BYTES=8000 makes every line about that long -- a stack trace's worth --
# where they are otherwise 165 bytes:
#
#   FILES=20 RATE=2000 LINE_BYTES=8000 DELAY_MS=50 sh scripts/ratedrill.sh
#
# OUTAGE=from:for is the destination refusing everything, from that many
# seconds into the writing and for that long:
#
#   EXTRA='    batches_in_flight: 4' RATE=20000 SECS=40 OUTAGE=5:25 sh scripts/ratedrill.sh
#
# ROTATE_BYTES rotates each busy container's log the way the kubelet does
# once it is past that size: the rotation before is put away (as .gz, which
# nothing reads, five of them kept), the log is renamed 0.log.<stamp>, and the
# writing goes on in a new 0.log. A container's next file is not read until
# the one before it has been delivered, and this is where that wait is paid:
#
#   ROTATE_BYTES=2000000 RATE=30000 DELAY_MS=50 sh scripts/ratedrill.sh
#
# The last five seconds of it are reported on their own: the lines read in
# them, which should be none -- the agent has what its queue and its lanes
# hold and reads no more -- and the most memory it had by then. At the end,
# once everything is delivered and the agent has been left alone for REST
# seconds, ten unless said, what it holds at rest: REST=40 is past the half
# minute after which a connection that is no longer needed is closed.
#
# The counters are read once a second while the writing goes on, which with
# 110 containers is two renderings of a 200 KB /metrics a second -- half the
# agent's page faults and a good part of its processor time, and nothing a
# node pays, where it is scraped every ten seconds at most. SCRAPE_EVERY=10
# reads them as such a node is read, for a processor time that is the
# agent's own; "furthest behind" is then seen only every that many seconds:
#
#   FILES=110 BUSY=3 QUIET_EVERY=2 RATE=3000 DELAY_MS=50 SCRAPE_EVERY=10 sh scripts/ratedrill.sh
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}
RATE=${RATE:-20000}  # lines a second, all the busy containers together
SECS=${SECS:-15}
FILES=${FILES:-1}
BUSY=${BUSY:-$FILES}   # how many of them do the writing; see below
QUIET_EVERY=${QUIET_EVERY:-0}
SCRAPE_EVERY=${SCRAPE_EVERY:-1}
DELAY_MS=${DELAY_MS:-0}
OUTAGE=${OUTAGE:-0:0}
STUB_PORT=${STUB_PORT:-19701}
R=/tmp/ratedrill

pkill -x logagent 2>/dev/null || true
rm -rf $R; mkdir -p $R/pods

cat > $R/writer.py <<'PY'
import os, sys, time
root, k, rate, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
busy = int(sys.argv[5]) if len(sys.argv) > 5 else k
quiet_every = float(sys.argv[6]) if len(sys.argv) > 6 else 0
fds, dirs = [], []
for i in range(1, k + 1):
    d = "%s/ns%d_pod%d_%08d-0000-0000-0000-000000000000/app" % (root, i % 7, i, i)
    os.makedirs(d, exist_ok=True)
    dirs.append(d)
    fds.append(os.open(d + "/0.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644))
rotate_bytes = int(os.environ.get("ROTATE_BYTES", "0"))
written = [0] * k
rotations = 0
def rotate(i):
    # The kubelet's order: the newest rotation so far is put away, the live
    # log becomes the newest, and the runtime reopens the live name.
    global rotations
    d = dirs[i]
    plain = sorted(f for f in os.listdir(d) if f.startswith("0.log.") and not f.endswith(".gz"))
    for f in plain:
        os.rename(d + "/" + f, d + "/" + f + ".gz")
    put_away = sorted(f for f in os.listdir(d) if f.endswith(".gz"))
    for f in put_away[:-5]:
        os.unlink(d + "/" + f)
    rotations += 1
    os.rename(d + "/0.log", d + "/0.log.20260823-%06d" % rotations)
    os.close(fds[i])
    fds[i] = os.open(d + "/0.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    written[i] = 0
pad = int(os.environ.get("LINE_BYTES", "0"))
tail = b'","response_code":200,"duration":12,"path":"/api/v1/items/42","user":"u-8812701"}\n'
trace = b" at com.example.Service.handle(Service.java:42)" * (pad // 47) + b"\n"
def line(n):
    if pad:
        # Not JSON: a field of a lifted line is cut at parse.json.max_field_bytes,
        # and what is wanted here is a record as long as its line.
        return (b'2026-08-23T10:00:00.%09dZ stdout F ERROR request %d failed' % (n % 1000000000, n)
                + trace)
    return (b'2026-08-23T10:00:00.%09dZ stdout F {"level":"info","msg":"request %d handled'
            % (n % 1000000000, n) + tail)
n, start, extra, said = 0, time.monotonic(), 0, 0
if busy < k and secs > 1:
    # What a container says as it starts, and then, for most of them, nothing.
    for fd in fds[busy:]:
        for _ in range(5):
            os.write(fd, line(extra)); extra += 1
while True:
    now = time.monotonic() - start
    if now >= secs:
        break
    due = int(now * rate)
    while n < due:
        i = n % busy
        written[i] += os.write(fds[i], line(n))
        if rotate_bytes and written[i] >= rotate_bytes:
            rotate(i)
        n += 1
    if quiet_every and busy < k and now - said >= quiet_every:
        # Every other one of the rest says a line now and then.
        said = now
        for fd in fds[busy::2]:
            os.write(fd, line(extra)); extra += 1
    time.sleep(0.001)
print(n + extra)
with open(os.path.join(os.path.dirname(root), "rotations"), "w") as f:
    f.write("%d\n" % rotations)
PY
python3 $R/writer.py $R/pods $FILES 1 0.01 >/dev/null   # the files, with next to nothing in them

DELAY_MS=$DELAY_MS OUTAGE=$OUTAGE python3 "$(dirname "$0")/gcp-stub.py" $STUB_PORT &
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

out_from=${OUTAGE%:*}; out_for=${OUTAGE#*:}; out_end=$((out_from + out_for))
python3 $R/writer.py $R/pods $FILES $RATE $SECS $BUSY $QUIET_EVERY > $R/written &
# The agent's processor time and minor page faults over the writing, from
# the second second to the one before the last: what it cost to keep up.
snap() { echo "$(awk '{print $1}' /proc/$PID/schedstat) $(awk '{print $10}' /proc/$PID/stat)"; }
s0=; s1=
t=0; behind=0; peak=0; at_stop_read=0; at_stop_sent=0; out_mark=0; out_read=; out_peak=0
while [ $t -lt $((SECS + 120)) ]; do
    sleep 1; t=$((t + 1))
    [ $t -lt $SECS ] && [ $((t % SCRAPE_EVERY)) -ne 0 ] && [ $out_for -le 6 ] && {
        rss=$(awk '/^VmRSS/{print $2}' /proc/$PID/status 2>/dev/null || echo 0)
        [ "${rss:-0}" -gt $peak ] && peak=$rss
        [ $t -eq 2 ] && s0=$(snap)
        [ $t -eq $((SECS - 1)) ] && s1=$(snap)
        continue
    }
    sent=$(metric logagent_sink_sent_total)
    rss=$(awk '/^VmRSS/{print $2}' /proc/$PID/status 2>/dev/null || echo 0)
    [ "${rss:-0}" -gt $peak ] && peak=$rss
    if [ $out_for -gt 6 ]; then
        [ $t -eq $((out_end - 6)) ] && out_mark=$(metric logagent_lines_read_total)
        [ $t -eq $((out_end - 1)) ] && out_read=$(($(metric logagent_lines_read_total) - out_mark)) && out_peak=$peak
    fi
    [ $t -eq 2 ] && s0=$(snap)
    [ $t -eq $((SECS - 1)) ] && s1=$(snap)
    if [ $t -le $SECS ]; then
        lag=$((RATE * t - sent)); [ $lag -gt $behind ] && behind=$lag
        at_stop_read=$(metric logagent_lines_read_total); at_stop_sent=$sent
    else
        total=$(cat $R/written 2>/dev/null || true)
        [ -n "$total" ] && [ "$sent" -ge "$total" ] && break
    fi
done
total=$(cat $R/written)

echo "containers            $FILES, $BUSY of them writing"
echo "written               $total lines in ${SECS}s"
echo "sink answers after    ${DELAY_MS}ms"
echo "read when it stopped  $at_stop_read"
echo "delivered by then     $at_stop_sent  ($((at_stop_sent / SECS)) a second)"
echo "furthest behind       $behind lines"
echo "all delivered         $((t - SECS))s after the writing stopped"
[ "${ROTATE_BYTES:-0}" -gt 0 ] && echo "rotations             $(cat $R/rotations 2>/dev/null)"
echo "dropped               $(metric logagent_sink_dropped_total)"
echo "peak rss kB           $peak"
[ -n "$s0" ] && [ -n "$s1" ] && echo "$s0 $s1" | awk -v n=$((SECS - 3)) '{
    printf "cpu while writing     %.2f ms/s, %.0f page faults/s\n", ($3 - $1) / 1e6 / n, ($4 - $2) / n }'
if [ -n "$out_read" ]; then
    echo "outage                ${out_for}s, from ${out_from}s in"
    echo "read in its last 5s   $out_read lines"
    echo "peak rss kB by then   $out_peak"
fi
sleep ${REST:-10}
echo "rss kB at rest        $(awk '/^VmRSS/{print $2}' /proc/$PID/status 2>/dev/null || echo 0)"

kill $PID 2>/dev/null || true
wait $PID 2>/dev/null || true
