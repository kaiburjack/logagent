#!/bin/sh
# Tests the Loki sink end to end against a real Loki.
#
# Builds a synthetic pod log tree and runs the real binary on it with a Loki
# sink. Then it queries the server and checks that it returns what was sent:
# the lines, the stream labels, and the structured metadata taken from JSON.
#
# A stub server only shows that the agent sends something. A real Loki is
# needed to show that the protobuf field numbers, the snappy framing and the
# label syntax are right. A stub would likely get these wrong in the same way
# as the agent.
#
#   scripts/devpod.sh run scripts/loki-check.sh
#
# LOKI overrides the endpoint. The default is the dev instance in
# deploy/dev/loki.yaml. The default uses the short service name, which
# resolves through the pod's search domains. So it works with any cluster DNS
# domain.
set -e

LOKI=${LOKI:-http://loki.loki-dev:3100}
BIN=${BIN:-build/logagent}
ADDR=${ADDR:-127.0.0.1:9561}

NS="lokicheck-$$"
ROOT=$(mktemp -d)
UID_A=11111111-1111-1111-1111-111111111111

fails=0
check() {
    if [ "$2" = "$3" ]; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: got '$2', want '$3'"
        fails=$((fails + 1))
    fi
}
has() {
    if printf '%s' "$2" | grep -qF -- "$3"; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: '$3' not present"
        fails=$((fails + 1))
    fi
}

cleanup() {
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
    rm -rf "$ROOT"
}
trap cleanup EXIT

# --- a synthetic node ------------------------------------------------------

mkdir -p "$ROOT/pods/${NS}_api-0_${UID_A}/api"
mkdir -p "$ROOT/pods/${NS}_worker-0_${UID_A}/worker"
mkdir -p "$ROOT/pods/${NS}_bulk-0_${UID_A}/bulk"
API="$ROOT/pods/${NS}_api-0_${UID_A}/api/0.log"
WRK="$ROOT/pods/${NS}_worker-0_${UID_A}/worker/0.log"
BULK="$ROOT/pods/${NS}_bulk-0_${UID_A}/bulk/0.log"
BULK_LINES=600

ts() { date -u +%Y-%m-%dT%H:%M:%S.%N | sed 's/\(\.[0-9]\{9\}\).*/\1Z/'; }

cat > "$ROOT/config.yaml" <<YAML
input:
  pods_dir: $ROOT/pods
  start_position: beginning
parse:
  json:
    enabled: true
  multiline:
    rules:
      - { match: { container: worker }, mode: java }
sinks:
  - name: loki
    type: loki
    url: $LOKI/loki/api/v1/push
    batch_timeout: 200ms
    labels: [namespace, pod, container, stream]
routes:
  - { match: {}, sinks: [loki] }
telemetry:
  listen: $ADDR
YAML

# A plain line, a JSON line whose fields are extracted, and a stack trace that
# must arrive as one entry, not four.
{
    printf '%s stdout F plain line one\n' "$(ts)"
    printf '%s stdout F {"level":"error","msg":"disk full","disk":"/dev/sda","pct":97}\n' "$(ts)"
    printf '%s stderr F written to stderr\n' "$(ts)"
    # A JSON line with field names that the sink also writes as identity
    # labels. Applications often log a `pod` or `node` field. Structured
    # metadata is a list of pairs and can hold the same name twice. Loki
    # decides which value a query sees. The check below makes sure the
    # encoder writes the pairs in the order that makes Loki show the
    # agent's value.
    printf '%s stdout F {"msg":"impostor","pod":"not-my-pod","node":"not-my-node"}\n' "$(ts)"
} > "$API"

{
    printf '%s stdout F java.lang.IllegalStateException: boom\n' "$(ts)"
    printf '%s stdout F \tat com.example.Service.handle(Service.java:42)\n' "$(ts)"
    printf '%s stdout F \tat com.example.Main.main(Main.java:7)\n' "$(ts)"
    printf '%s stdout F Caused by: java.io.IOException: nope\n' "$(ts)"
    printf '%s stdout F after the trace\n' "$(ts)"
} > "$WRK"

# A stream much longer than the chunk size the sink uses for one stream. The
# sink sends it as several StreamAdapters with the same labels in one push.
# Loki must put all of them into the same stream.
python3 - "$BULK" "$BULK_LINES" <<'PY'
import sys, time
path, n = sys.argv[1], int(sys.argv[2])
base = time.time() - 60
with open(path, "w") as f:
    for i in range(n):
        t = base + i / 1000
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%09dZ" % int((t % 1) * 1e9)
        f.write("%s stdout F bulk line %04d, the same words over and over so that it compresses\n" % (stamp, i))
PY
WANT=$((6 + BULK_LINES))

# --- run -------------------------------------------------------------------

echo "loki-check: namespace $NS -> $LOKI"
NODE_NAME=check-node "$BIN" -c "$ROOT/config.yaml" -p "$ROOT/positions" -l debug \
    2> "$ROOT/agent.log" &
pid=$!

# Wait until Loki has acknowledged every record, not just until the records
# are queued.
#
# The pattern matches any label set that contains sink="loki", instead of
# listing all labels. These series also carry a role label, and a pattern
# with only the sink label would not match them.
sent=0
i=0
while [ "$i" -lt 100 ]; do
    sent=$(curl -s "http://$ADDR/metrics" 2>/dev/null |
        sed -n 's/^logagent_sink_sent_total{[^}]*sink="loki"[^}]*} \([0-9]*\)$/\1/p')
    [ -n "$sent" ] && [ "$sent" -ge "$WANT" ] && break
    i=$((i + 1))
    sleep 0.1
done

check "records acknowledged by Loki" "$sent" "$WANT"
if [ "$sent" != "$WANT" ]; then
    echo "--- agent log ---"
    tail -30 "$ROOT/agent.log"
fi

pushes=$(curl -s "http://$ADDR/metrics" |
    sed -n 's/^logagent_loki_pushes_total{[^}]*sink="loki"[^}]*} \([0-9]*\)$/\1/p')
errors=$(curl -s "http://$ADDR/metrics" |
    sed -n 's/^logagent_sink_errors_total{[^}]*sink="loki"[^}]*} \([0-9]*\)$/\1/p')
check "no push errors" "$errors" "0"
[ -n "$pushes" ] && [ "$pushes" -ge 1 ] && echo "  ok   at least one push accepted" ||
    { echo "  FAIL no push was accepted"; fails=$((fails + 1)); }

kill $pid 2>/dev/null
wait $pid 2>/dev/null || true
pid=

# --- read it back ----------------------------------------------------------

# Loki indexes accepted data shortly after it accepts it. So this loop
# queries until the data appears, instead of guessing how long that takes.
i=0
while [ "$i" -lt 60 ]; do
    now=$(date -u +%s)
    body=$(curl -sG "$LOKI/loki/api/v1/query_range" \
        --data-urlencode "query={namespace=\"$NS\"}" \
        --data-urlencode "start=$((now - 600))000000000" \
        --data-urlencode "end=$((now + 60))000000000" \
        --data-urlencode "limit=1000")
    printf '%s' "$body" | grep -q '"values":\[\[' && break
    i=$((i + 1))
    sleep 0.1
done

printf '%s' "$body" > "$ROOT/body.json"
BODY_FILE="$ROOT/body.json" python3 - <<'PY' > "$ROOT/parsed"
import json, os
data = json.load(open(os.environ["BODY_FILE"]))
result = data.get("data", {}).get("result", [])
print("STREAMS", len(result))
for s in result:
    lbl = s["stream"]
    for entry in s["values"]:
        meta = entry[2] if len(entry) > 2 else {}
        print("ENTRY", json.dumps({"labels": lbl, "line": entry[1], "meta": meta}, sort_keys=True))
PY

parsed=$(cat "$ROOT/parsed")
entries=$(grep -c '^ENTRY' "$ROOT/parsed" || true)
check "entries returned by Loki" "$entries" "$WANT"
bulk=$(grep '"pod": "bulk-0"' "$ROOT/parsed" | sed -n 's/.*"line": "bulk line \([0-9]*\),.*/\1/p' | sort -u | wc -l | tr -d ' ')
check "a stream in pieces came back whole" "$bulk" "$BULK_LINES"
bstreams=$(grep -c '"pod": "bulk-0"' "$ROOT/parsed" | tr -d ' ')
check "and every entry of it once" "$bstreams" "$BULK_LINES"

has "the plain line came back"      "$parsed" "plain line one"
has "the stderr line came back"     "$parsed" "written to stderr"
has "labels carry the container"    "$parsed" '"container": "api"'
has "labels carry the stream"       "$parsed" '"stream": "stderr"'
has "labels carry the pod"          "$parsed" '"pod": "worker-0"'

# The JSON line: the message is extracted, and the other fields become
# structured metadata, including the severity derived from "level".
has "json message was lifted"       "$parsed" '"line": "disk full"'
has "json field became metadata"    "$parsed" '"disk": "/dev/sda"'
has "severity was derived"          "$parsed" '"severity": "ERROR"'

# The identity comes from the agent, not from the workload. A container that
# logs a field called `pod` must not be able to rename itself. An application
# that logs a `node` field must not make its lines appear to come from another
# node. The encoder writes the identity after the extracted fields for this
# reason. This check shows that a real Loki then returns the agent's values.
has "the line arrived"              "$parsed" '"line": "impostor"'
# Check the impostor's own entry, not the whole output. Every other entry
# already has the right pod and node, so a search over all entries would
# prove nothing about this one.
impostor=$(printf '%s' "$parsed" | grep -F '"line": "impostor"')
has "identity beats the log line"   "$impostor" '"pod": "api-0"'
has "and so does the node"          "$impostor" '"node": "check-node"'
if printf '%s' "$parsed" | grep -q 'not-my-pod"'; then
    if printf '%s' "$parsed" | grep -q '"pod": "not-my-pod"'; then
        echo "  FAIL a log line renamed its own pod"
        fails=$((fails + 1))
    else
        echo "  ok   the workload's own value is kept, just not as the identity"
    fi
fi

# The stack trace: one entry with four lines, marked as joined.
has "stack trace joined"            "$parsed" 'at com.example.Main.main'
has "join is recorded in metadata"  "$parsed" '"joined_lines": "4"'

if [ "$fails" -eq 0 ]; then
    echo "loki-check: all checks passed"
else
    echo "loki-check: $fails check(s) failed"
    echo "--- what Loki returned ---"
    cat "$ROOT/parsed"
    echo "--- agent log ---"
    tail -40 "$ROOT/agent.log"
    exit 1
fi
