#!/bin/sh
# Checks whether the agent keeps up with containers that log fast, and how far
# behind it falls when it does not.
#
#   scripts/devpod.sh run "make static-arm64 && BIN=./build/arm64/logagent RATE=20000 sh scripts/ratedrill.sh"
#   scripts/devpod.sh run "RATE=50000 DELAY_MS=50 sh scripts/ratedrill.sh"
#   scripts/devpod.sh run "RATE=50000 FILES=10 DELAY_MS=50 sh scripts/ratedrill.sh"
#
# The script writes RATE lines a second, spread over FILES containers, for
# SECS seconds. Each line is one write() call, paced to the millisecond. The
# agent runs the parse and redact settings of deploy/gke/agent.yaml and sends
# to the Cloud Logging stub, which responds to each write after DELAY_MS. Once
# a second the script reads the agent's counters for lines read and lines
# delivered. At the end it prints the largest lag in lines, how long after
# the writing stopped all lines were delivered, and whether any lines were
# dropped. No line should ever be dropped. An agent that cannot keep up stops
# reading, and the unread part of the file serves as the buffer.
#
# Throughput depends on the round trip time. A sink has one request in
# flight, a request carries at most one batch, and a file can have at most
# input.inflight_per_file unacknowledged lines. So at most
#
#     min(batch_entries, inflight_per_file for one container) / round trip
#
# lines are delivered per second. The stub runs on loopback and responds in a
# fraction of a millisecond, so DELAY_MS is the only way to show this limit
# here. Lines delivered per second with one container, the defaults, and the
# static binary:
#
#   DELAY_MS=0     60,000 written and 60,000 delivered
#   DELAY_MS=20    44,200
#   DELAY_MS=50    19,000
#   DELAY_MS=100    9,800
#
# EXTRA adds YAML to the sink, and INPUT adds YAML to the input section, so
# that a setting can be tried with the same writes:
#
#   INPUT='  inflight_per_file: 256' RATE=20000 DELAY_MS=50 sh scripts/ratedrill.sh
#   EXTRA='    batches_in_flight: 4' RATE=60000 DELAY_MS=100 sh scripts/ratedrill.sh
#
# With several batches in flight, the limit is that many times higher. At
# DELAY_MS=100, one, two and four batches in flight deliver 9,700, 19,500 and
# 38,800 lines a second. The agent holds one batch in memory for each request
# in flight.
#
# BUSY sets how many of the FILES containers write, to model a real node: a
# few containers that log a lot, and many that write five lines at startup
# and then nothing. With QUIET_EVERY=2, every other quiet container also
# writes a line every two seconds:
#
#   FILES=110 BUSY=3 QUIET_EVERY=2 RATE=30000 DELAY_MS=50 sh scripts/ratedrill.sh
#
# LINE_BYTES=8000 makes every line about that long, like a stack trace.
# Without it, lines are 165 bytes:
#
#   FILES=20 RATE=2000 LINE_BYTES=8000 DELAY_MS=50 sh scripts/ratedrill.sh
#
# OUTAGE=from:for makes the stub reject everything, starting "from" seconds
# after the writing starts and lasting "for" seconds:
#
#   EXTRA='    batches_in_flight: 4' RATE=20000 SECS=40 OUTAGE=5:25 sh scripts/ratedrill.sh
#
# ROTATE_BYTES rotates each busy container's log the way the kubelet does,
# once the log is past that size. The previous rotated file is renamed to .gz
# (the agent does not read .gz files, and five are kept), the log is renamed
# to 0.log.<stamp>, and writing continues in a new 0.log. The agent does not
# read a container's next file until the previous one has been delivered.
# This option measures the cost of that wait:
#
#   ROTATE_BYTES=2000000 RATE=30000 DELAY_MS=50 sh scripts/ratedrill.sh
#
# The last five seconds of an outage are reported separately: the lines read
# in them and the peak memory by then. The lines read should be zero, because
# the agent stops reading once its queue and its lanes are full. At the end,
# after all lines are delivered and the agent has been idle for REST seconds
# (default 10), the script prints the agent's memory at rest. REST=40 is
# longer than the 30 seconds after which the agent closes a connection it no
# longer needs.
#
# The script reads the counters once a second while writing. With 110
# containers, that renders a 200 KB /metrics page twice a second. That causes
# half the agent's page faults and a good part of its CPU time. A real node
# does not pay this cost, because it is scraped at most once every ten
# seconds.
# SCRAPE_EVERY=10 reads the counters at that rate, so the CPU time measured
# is the agent's own. "furthest behind" is then sampled only every
# SCRAPE_EVERY seconds:
#
#   FILES=110 BUSY=3 QUIET_EVERY=2 RATE=3000 DELAY_MS=50 SCRAPE_EVERY=10 sh scripts/ratedrill.sh
set -e
ulimit -n 4096 2>/dev/null || true
BIN=${BIN:-./build/logagent}
RATE=${RATE:-20000}  # lines a second, summed over all busy containers
SECS=${SECS:-15}
FILES=${FILES:-1}
BUSY=${BUSY:-$FILES}   # how many of them write, see the header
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
    # Rotates in the kubelet's order. The previous rotated file is renamed to
    # .gz, and only the newest five .gz files are kept. Then the live log is
    # renamed to the newest rotated name, and the live name is reopened, as
    # the container runtime does.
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
        # Not JSON, because the agent cuts a lifted JSON field at
        # parse.json.max_field_bytes. This test needs a record as long as
        # its line.
        return (b'2026-08-23T10:00:00.%09dZ stdout F ERROR request %d failed' % (n % 1000000000, n)
                + trace)
    return (b'2026-08-23T10:00:00.%09dZ stdout F {"level":"info","msg":"request %d handled'
            % (n % 1000000000, n) + tail)
n, start, extra, said = 0, time.monotonic(), 0, 0
if busy < k and secs > 1:
    # Each quiet container writes five lines at startup, and most write
    # nothing after that.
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
        # Every QUIET_EVERY seconds, every other quiet container writes a line.
        said = now
        for fd in fds[busy::2]:
            os.write(fd, line(extra)); extra += 1
    time.sleep(0.001)
print(n + extra)
with open(os.path.join(os.path.dirname(root), "rotations"), "w") as f:
    f.write("%d\n" % rotations)
PY
python3 $R/writer.py $R/pods $FILES 1 0.01 >/dev/null   # creates the files, almost empty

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
# Records the agent's CPU time and minor page faults during the writing, from
# second 2 to second SECS-1. This is the cost of keeping up.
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
