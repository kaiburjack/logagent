#!/bin/sh
# End-to-end check of the OTLP sink against a real OpenTelemetry Collector.
#
# Builds a synthetic pod-log tree, runs the real binary against it once per
# transport, and asserts that what comes out the far end is what went in.
#
# A stub server would prove the agent sends *something*. Only a real collector
# proves the message nesting, the protobuf field numbers, the gzip stream and
# the semantic-convention attribute names are right, because those are exactly
# the things a stub would get wrong in the same way the agent does.
#
# It reads back through Loki rather than out of the collector, because a
# collector will accept a request and then say nothing about what was in it.
# deploy/dev/otelcol.yaml exports to Loki's native OTLP endpoint, which puts
# two independent implementations between the agent and the assertions below:
# the collector parses our protobuf, and Loki parses the collector's. A field
# number we got wrong has to survive both to go unnoticed.
#
#   scripts/devpod.sh run scripts/otel-check.sh
#
# OTLP_HTTP, OTLP_GRPC and LOKI override the endpoints; the defaults are the
# dev instances. Note the short service names: they resolve through the pod's
# search domains, so they work whatever the cluster's DNS domain is.
set -e

OTLP_HTTP=${OTLP_HTTP:-http://otelcol.otel-dev:4318}
OTLP_GRPC=${OTLP_GRPC:-http://otelcol.otel-dev:4317}
LOKI=${LOKI:-http://loki.loki-dev:3100}
BIN=${BIN:-build/logagent}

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
hasnt() {
    if printf '%s' "$2" | grep -qF -- "$3"; then
        echo "  FAIL $1: '$3' is present and should not be"
        fails=$((fails + 1))
    else
        echo "  ok   $1"
    fi
}

cleanup() {
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
    rm -rf "$ROOT"
}
trap cleanup EXIT

ts() { date -u +%Y-%m-%dT%H:%M:%S.%N | sed 's/\(\.[0-9]\{9\}\).*/\1Z/'; }

# --- one run, over one transport -------------------------------------------
#
# Five records from two containers: three lines from the api container, and
# from the worker a four-line Java stack trace that has to arrive as one
# record plus the line after it. Two containers because a batch spanning two
# files has to become two ResourceLogs rather than one, and that grouping is
# the part of this sink with no counterpart in the others.
run_one() {
    ns="$1"; url="$2"; extra="$3"; addr="$4"

    # A pod tree per run. One shared tree meant the second agent discovered
    # the first run's files too and shipped them again, which showed up as a
    # record count that grew with every transport tested.
    pods="$ROOT/$ns/pods"
    mkdir -p "$pods/${ns}_api-0_${UID_A}/api"
    mkdir -p "$pods/${ns}_worker-0_${UID_A}/worker"
    api="$pods/${ns}_api-0_${UID_A}/api/0.log"
    wrk="$pods/${ns}_worker-0_${UID_A}/worker/0.log"

    {
        printf '%s stdout F plain line one\n' "$(ts)"
        printf '%s stdout F {"level":"error","msg":"disk full","disk":"/dev/sda","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7"}\n' "$(ts)"
        printf '%s stderr F written to stderr\n' "$(ts)"
    } > "$api"
    {
        printf '%s stdout F java.lang.IllegalStateException: boom\n' "$(ts)"
        printf '%s stdout F \tat com.example.Service.handle(Service.java:42)\n' "$(ts)"
        printf '%s stdout F \tat com.example.Main.main(Main.java:7)\n' "$(ts)"
        printf '%s stdout F Caused by: java.io.IOException: nope\n' "$(ts)"
        printf '%s stdout F after the trace\n' "$(ts)"
    } > "$wrk"

    cat > "$ROOT/$ns.yaml" <<YAML
input:
  pods_dir: $pods
  start_position: beginning
parse:
  json:
    enabled: true
  multiline:
    rules:
      - { match: { container: worker }, mode: java }
sinks:
  - name: otlp
    type: otlp
    url: $url
    batch_timeout: 200ms
$extra
routes:
  - { match: {}, sinks: [otlp] }
telemetry:
  listen: $addr
YAML

    NODE_NAME=check-node "$BIN" -c "$ROOT/$ns.yaml" -p "$ROOT/pos-$ns" -l debug \
        2> "$ROOT/agent-$ns.log" &
    pid=$!

    # Acknowledged by the collector, not merely queued. The label set is
    # matched rather than spelled out: these series carry a role label too.
    sent=0
    i=0
    while [ "$i" -lt 150 ]; do
        sent=$(curl -s "http://$addr/metrics" 2>/dev/null |
            sed -n 's/^logagent_sink_sent_total{[^}]*sink="otlp"[^}]*} \([0-9]*\)$/\1/p')
        [ -n "$sent" ] && [ "$sent" -ge 5 ] && break
        i=$((i + 1))
        sleep 0.1
    done

    metrics=$(curl -s "http://$addr/metrics")
    errors=$(printf '%s' "$metrics" |
        sed -n 's/^logagent_sink_errors_total{[^}]*sink="otlp"[^}]*} \([0-9]*\)$/\1/p')
    dropped=$(printf '%s' "$metrics" |
        sed -n 's/^logagent_sink_dropped_total{[^}]*sink="otlp"[^}]*} \([0-9]*\)$/\1/p' |
    awk '{ s += $1 } END { print s + 0 }')  # one series per reason; the check wants the sum
    exports=$(printf '%s' "$metrics" |
        sed -n 's/^logagent_otlp_exports_total{[^}]*sink="otlp"[^}]*} \([0-9]*\)$/\1/p')
    bytes=$(printf '%s' "$metrics" |
        sed -n 's/^logagent_otlp_sent_bytes_total{[^}]*sink="otlp"[^}]*} \([0-9]*\)$/\1/p')

    check "[$ns] records acknowledged" "$sent" "5"
    check "[$ns] no export errors" "$errors" "0"
    check "[$ns] nothing dropped" "$dropped" "0"
    if [ -n "$exports" ] && [ "$exports" -ge 1 ]; then
        echo "  ok   [$ns] at least one export accepted"
    else
        echo "  FAIL [$ns] no export was accepted"
        fails=$((fails + 1))
    fi
    if [ "$sent" != "5" ]; then
        echo "--- agent log ---"
        tail -30 "$ROOT/agent-$ns.log"
    fi

    echo "  --   [$ns] $bytes byte(s) on the wire for 5 records"
    last_bytes=$bytes

    kill $pid 2>/dev/null
    wait $pid 2>/dev/null || true
    pid=
}

# --- read back through Loki ------------------------------------------------
#
# The collector forwards, and Loki indexes a moment after accepting, so this
# asks until the answer is there rather than guessing how long that takes.
read_back() {
    ns="$1"
    want="$2"
    i=0
    while [ "$i" -lt 150 ]; do
        now=$(date -u +%s)
        body=$(curl -sG "$LOKI/loki/api/v1/query_range" \
            --data-urlencode "query={k8s_namespace_name=\"$ns\"}" \
            --data-urlencode "start=$((now - 900))000000000" \
            --data-urlencode "end=$((now + 60))000000000" \
            --data-urlencode "limit=100")
        got=$(printf '%s' "$body" | grep -o '"values":\[\[' | wc -l)
        lines=$(printf '%s' "$body" | grep -o '\[\"[0-9]\{19\}\"' | wc -l)
        [ "$lines" -ge "$want" ] && break
        i=$((i + 1))
        sleep 0.2
    done

    printf '%s' "$body" > "$ROOT/body-$ns.json"
    BODY_FILE="$ROOT/body-$ns.json" python3 - <<'PY' > "$ROOT/parsed-$ns"
import json, os
data = json.load(open(os.environ["BODY_FILE"]))
for s in data.get("data", {}).get("result", []):
    lbl = s["stream"]
    for entry in s["values"]:
        meta = entry[2] if len(entry) > 2 else {}
        print("ENTRY", json.dumps({"labels": lbl, "line": entry[1], "meta": meta},
                                  sort_keys=True))
PY
    cat "$ROOT/parsed-$ns"
}

# --- http ------------------------------------------------------------------

NS_HTTP="otelcheck-http-$$"
echo "otel-check: $NS_HTTP -> $OTLP_HTTP (gzip)"
run_one "$NS_HTTP" "$OTLP_HTTP" "    compression: gzip" 127.0.0.1:9564
gz_bytes=$last_bytes

parsed=$(read_back "$NS_HTTP" 5)

entries=$(printf '%s' "$parsed" | grep -c '^ENTRY' || true)
check "[http] records read back from Loki" "$entries" "5"

has "[http] the plain line arrived"      "$parsed" "plain line one"
has "[http] the stderr line arrived"     "$parsed" "written to stderr"

# The resource attributes, under the names Loki gives OTLP's own.
has "[http] k8s.pod.name"                "$parsed" '"k8s_pod_name": "api-0"'
has "[http] k8s.container.name"          "$parsed" '"k8s_container_name": "api"'
has "[http] k8s.pod.uid"                 "$parsed" "$UID_A"
has "[http] k8s.node.name"               "$parsed" "check-node"
# service.name falls back to the container when no app label resolved: a
# record without one lands under "unknown_service" wherever it goes.
has "[http] service.name"                "$parsed" '"service_name": "api"'

# Record attributes, which the conventions say must NOT be resource ones.
has "[http] log.iostream"                "$parsed" '"log_iostream": "stderr"'
has "[http] log.file.path"               "$parsed" '"log_file_path": "/'

# The JSON line: message lifted, fields carried, severity mapped, and the
# trace id promoted out of the attributes into LogRecord's own field.
has "[http] json message was lifted"     "$parsed" '"line": "disk full"'
has "[http] json field travelled"        "$parsed" '"disk": "/dev/sda"'
has "[http] severity mapped to ERROR"    "$parsed" '"severity_text": "ERROR"'
has "[http] trace id was promoted"       "$parsed" '"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736"'
has "[http] span id was promoted"        "$parsed" '"span_id": "00f067aa0ba902b7"'
# The stack trace: one record, four lines.
has "[http] stack trace joined"          "$parsed" "at com.example.Main.main"
has "[http] and after it"                "$parsed" "after the trace"

# The two containers are two Resources, which is what Loki sees as two series.
series=$(printf '%s' "$parsed" | grep -o '"k8s_pod_name": "[a-z0-9-]*"' | sort -u | wc -l)
check "[http] two pods, two resources" "$series" "2"

# --- grpc ------------------------------------------------------------------

NS_GRPC="otelcheck-grpc-$$"
echo "otel-check: $NS_GRPC -> $OTLP_GRPC (gzip)"
run_one "$NS_GRPC" "$OTLP_GRPC" "    transport: grpc" 127.0.0.1:9565

parsed=$(read_back "$NS_GRPC" 5)

entries=$(printf '%s' "$parsed" | grep -c '^ENTRY' || true)
check "[grpc] records read back from Loki" "$entries" "5"
has "[grpc] the plain line arrived"      "$parsed" "plain line one"
has "[grpc] json message was lifted"     "$parsed" '"line": "disk full"'
has "[grpc] k8s.pod.name"                "$parsed" '"k8s_pod_name": "api-0"'
has "[grpc] trace id was promoted"       "$parsed" '"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736"'
has "[grpc] stack trace joined"          "$parsed" "at com.example.Main.main"

# --- lz4 ---------------------------------------------------------------------
#
# The other Content-Encoding, which the collector has to decode before Loki
# sees anything: the frame is ours, the decoder is Go's.

NS_LZ4="otelcheck-lz4-$$"
echo "otel-check: $NS_LZ4 -> $OTLP_HTTP (lz4)"
run_one "$NS_LZ4" "$OTLP_HTTP" "    compression: lz4" 127.0.0.1:9567
lz4_bytes=$last_bytes

parsed=$(read_back "$NS_LZ4" 5)

entries=$(printf '%s' "$parsed" | grep -c '^ENTRY' || true)
check "[lz4] records read back from Loki" "$entries" "5"
has "[lz4] the plain line arrived"       "$parsed" "plain line one"
has "[lz4] json message was lifted"      "$parsed" '"line": "disk full"'
has "[lz4] k8s.pod.name"                 "$parsed" '"k8s_pod_name": "api-0"'
has "[lz4] stack trace joined"           "$parsed" "at com.example.Main.main"

# --- uncompressed, for the comparison --------------------------------------
#
# The point of the deflate encoder in one number. It is asserted rather than
# printed because a compression that silently stopped happening would cost
# more than twenty times the egress and change nothing else that is visible.

NS_PLAIN="otelcheck-plain-$$"
echo "otel-check: $NS_PLAIN -> $OTLP_HTTP (uncompressed)"
run_one "$NS_PLAIN" "$OTLP_HTTP" "    compression: none" 127.0.0.1:9566
raw_bytes=$last_bytes

if [ -n "$gz_bytes" ] && [ -n "$raw_bytes" ] && [ "$gz_bytes" -gt 0 ]; then
    ratio=$((raw_bytes / gz_bytes))
    echo "  --   $raw_bytes byte(s) uncompressed against $gz_bytes gzipped (${ratio}x)"
    if [ "$ratio" -ge 2 ]; then
        echo "  ok   gzip is doing something"
    else
        echo "  FAIL gzip saved almost nothing: ${raw_bytes} -> ${gz_bytes}"
        fails=$((fails + 1))
    fi
fi
if [ -n "$lz4_bytes" ] && [ -n "$raw_bytes" ] && [ "$lz4_bytes" -gt 0 ]; then
    echo "  --   $raw_bytes byte(s) uncompressed against $lz4_bytes in lz4"
    if [ "$lz4_bytes" -lt "$raw_bytes" ]; then
        echo "  ok   lz4 is doing something"
    else
        echo "  FAIL lz4 saved nothing: ${raw_bytes} -> ${lz4_bytes}"
        fails=$((fails + 1))
    fi
fi

if [ "$fails" -eq 0 ]; then
    echo "otel-check: all checks passed"
else
    echo "otel-check: $fails check(s) failed"
    echo "--- what Loki returned for $NS_HTTP ---"
    cat "$ROOT/parsed-$NS_HTTP" 2>/dev/null || true
    echo "--- agent log ---"
    tail -40 "$ROOT/agent-$NS_HTTP.log" 2>/dev/null || true
    exit 1
fi
