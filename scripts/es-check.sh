#!/bin/sh
# End-to-end check of the Elasticsearch sink against a real Elasticsearch.
#
# Builds a synthetic pod-log tree, runs the real binary against it with an
# elasticsearch sink, then searches the server and asserts that what comes
# back is what went in -- the documents, the ECS field names, and the types
# Elastic's own index template gave them.
#
# A stub server would prove the agent sends *something*. Only a real
# Elasticsearch proves the bulk framing, the index-template match and the ECS
# spellings are right, because those are exactly the things a stub would get
# wrong in the same way the agent does. Three of them were not obvious and are
# checked by name below:
#
#   - the agent's timestamps carry nine fractional digits, and @timestamp is
#     mapped as a `date`, which stores milliseconds;
#   - `filter_path` has to leave one item per document in the response, in
#     order, or the sink cannot settle records individually;
#   - `logs-<dataset>-<namespace>` matches Elastic's built-in `logs-*-*`
#     template, which makes a *data stream* -- and a data stream takes only
#     the `create` action the sink sends.
#
#   scripts/devpod.sh run scripts/es-check.sh
#
# ES overrides the endpoint; the default is the dev instance in
# deploy/dev/elasticsearch.yaml. Note the short service name: it resolves
# through the pod's search domains, so it works whatever the cluster's DNS
# domain is.
set -e

ES=${ES:-http://elasticsearch.es-dev:9200}
BIN=${BIN:-build/logagent}
ADDR=${ADDR:-127.0.0.1:9563}

NS="escheck-$$"
INDEX="logs-k8s-$NS"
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
# Fixed-string has() cannot express "nine digits", and that is exactly what
# the timestamp assertion below is about.
has_re() {
    if printf '%s' "$2" | grep -qE -- "$3"; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: /$3/ did not match"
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
    # The data stream is named after this run's pid, so it is this run's to
    # remove; leaving them behind fills a 5Gi volume over a few dozen checks.
    curl -s -XDELETE "$ES/_data_stream/$INDEX" >/dev/null 2>&1
    rm -rf "$ROOT"
}
trap cleanup EXIT

# --- a synthetic node ------------------------------------------------------

mkdir -p "$ROOT/pods/${NS}_api-0_${UID_A}/api"
mkdir -p "$ROOT/pods/${NS}_worker-0_${UID_A}/worker"
API="$ROOT/pods/${NS}_api-0_${UID_A}/api/0.log"
WRK="$ROOT/pods/${NS}_worker-0_${UID_A}/worker/0.log"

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
  - name: es
    type: elasticsearch
    url: $ES
    # gzip against the real thing: a server with http.compression off refuses
    # this, and a stub would accept anything.
    compression: gzip
    index: "logs-k8s-%{namespace}"
    batch_timeout: 200ms
    label_fields: [tenant]
routes:
  - { match: {}, sinks: [es] }
telemetry:
  listen: $ADDR
YAML

# A plain line; a JSON line whose fields are lifted; an access log, which has
# to arrive in ECS's http.* rather than as prose; and a stack trace that has to
# arrive as one document rather than four.
{
    printf '%s stdout F plain line one\n' "$(ts)"
    printf '%s stdout F {"level":"error","msg":"disk full","disk":"/dev/sda","pct":97,"tenant":"acme"}\n' "$(ts)"
    printf '%s stderr F written to stderr\n' "$(ts)"
    printf '%s stdout F {"msg":"served","method":"GET","path":"/healthz","protocol":"HTTP/1.1","response_code":"503","bytes_sent":"1234","duration_ms":"42","remote_addr":"10.244.2.7","user_agent":"curl/8.4.0"}\n' "$(ts)"
} > "$API"

{
    printf '%s stdout F java.lang.IllegalStateException: boom\n' "$(ts)"
    printf '%s stdout F \tat com.example.Service.handle(Service.java:42)\n' "$(ts)"
    printf '%s stdout F \tat com.example.Main.main(Main.java:7)\n' "$(ts)"
    printf '%s stdout F Caused by: java.io.IOException: nope\n' "$(ts)"
    printf '%s stdout F after the trace\n' "$(ts)"
} > "$WRK"

# --- run -------------------------------------------------------------------

echo "es-check: namespace $NS -> $ES ($INDEX)"
NODE_NAME=check-node "$BIN" -c "$ROOT/config.yaml" -p "$ROOT/positions" -l debug \
    2> "$ROOT/agent.log" &
pid=$!

# Wait for every document to be acknowledged item by item, not merely queued.
sent=0
i=0
while [ "$i" -lt 200 ]; do
    sent=$(curl -s "http://$ADDR/metrics" 2>/dev/null |
        sed -n 's/^logagent_sink_sent_total{[^}]*sink="es"[^}]*} \([0-9]*\)$/\1/p')
    [ -n "$sent" ] && [ "$sent" -ge 6 ] && break
    i=$((i + 1))
    sleep 0.1
done

check "documents acknowledged by Elasticsearch" "$sent" "6"
if [ "$sent" != "6" ]; then
    echo "--- agent log ---"
    tail -30 "$ROOT/agent.log"
fi

bulks=$(curl -s "http://$ADDR/metrics" |
    sed -n 's/^logagent_es_bulks_total{[^}]*sink="es"[^}]*} \([0-9]*\)$/\1/p')
errors=$(curl -s "http://$ADDR/metrics" |
    sed -n 's/^logagent_sink_errors_total{[^}]*sink="es"[^}]*} \([0-9]*\)$/\1/p')
dropped=$(curl -s "http://$ADDR/metrics" |
    sed -n 's/^logagent_sink_dropped_total{[^}]*sink="es"[^}]*} \([0-9]*\)$/\1/p' |
    awk '{ s += $1 } END { print s + 0 }')  # one series per reason; the check wants the sum
rejected=$(curl -s "http://$ADDR/metrics" |
    sed -n 's/^logagent_es_items_rejected_total{[^}]*sink="es"[^}]*} \([0-9]*\)$/\1/p')
check "no bulk errors" "$errors" "0"
check "nothing dropped" "$dropped" "0"
check "nothing refused for load" "$rejected" "0"
[ -n "$bulks" ] && [ "$bulks" -ge 1 ] && echo "  ok   at least one bulk accepted" ||
    { echo "  FAIL no bulk was accepted"; fails=$((fails + 1)); }

kill $pid 2>/dev/null
wait $pid 2>/dev/null || true
pid=

# --- read it back ----------------------------------------------------------

# The index name matched Elastic's built-in template, so what exists now is a
# data stream. That is what makes the `create` action the sink sends the only
# one that would have worked.
stream=$(curl -s "$ES/_data_stream/$INDEX?filter_path=data_streams.template" 2>/dev/null)
has "the built-in logs template claimed it" "$stream" '"template":"logs"'

# A document is searchable a refresh after it is indexed -- a second, by
# default -- and the six do not all become visible at the same instant. So
# this waits for the count it expects rather than for the first hit to appear,
# which is a race that shows up as five documents about one run in ten.
i=0
while [ "$i" -lt 100 ]; do
    total=$(curl -s "$ES/$INDEX/_count" 2>/dev/null |
        sed -n 's/.*"count":\([0-9]*\).*/\1/p')
    [ "$total" = "6" ] && break
    i=$((i + 1))
    sleep 0.2
done
body=$(curl -s "$ES/$INDEX/_search?size=20&sort=@timestamp:asc" 2>/dev/null)

printf '%s' "$body" > "$ROOT/body.json"
BODY_FILE="$ROOT/body.json" python3 - <<'PY' > "$ROOT/parsed"
import json, os
data = json.load(open(os.environ["BODY_FILE"]))
hits = data.get("hits", {}).get("hits", [])
print("HITS", len(hits))
for h in hits:
    print("DOC", json.dumps(h["_source"], sort_keys=True))
PY

parsed=$(cat "$ROOT/parsed")
hits=$(grep -c '^DOC' "$ROOT/parsed" || true)
check "documents returned by Elasticsearch" "$hits" "6"

has "the plain line came back"      "$parsed" "plain line one"
has "the stderr line came back"     "$parsed" "written to stderr"
has "ecs names the namespace"       "$parsed" '"kubernetes.namespace": "'"$NS"'"'
has "ecs names the container"       "$parsed" '"kubernetes.container.name": "api"'
has "ecs names it twice, as ecs does" "$parsed" '"container.name": "api"'
has "ecs names the node"            "$parsed" '"host.name": "check-node"'
has "the stream is recorded"        "$parsed" '"stream": "stderr"'

# The JSON line: the message is lifted out, the rest goes under labels as
# strings, and the severity becomes ECS's lower-case log.level.
has "json message was lifted"       "$parsed" '"message": "disk full"'
has "json field became a label"     "$parsed" '"labels.disk": "/dev/sda"'
has "a lifted number is a string"   "$parsed" '"labels.pct": "97"'
has "severity became log.level"     "$parsed" '"log.level": "error"'
has "label_fields was promoted"     "$parsed" '"tenant": "acme"'
hasnt "and not also a label"        "$parsed" '"labels.tenant"'

# The access log: ECS's own fields, with the numeric ones as numbers.
has "method became ecs"             "$parsed" '"http.request.method": "GET"'
has "url became ecs"                "$parsed" '"url.original": "/healthz"'
has "the scheme was stripped"       "$parsed" '"http.version": "1.1"'
has "status is a number"            "$parsed" '"http.response.status_code": 503'
has "size is a number"              "$parsed" '"http.response.body.bytes": 1234'
has "latency became nanoseconds"    "$parsed" '"event.duration": 42000000'
has "the address really is one"     "$parsed" '"client.ip": "10.244.2.7"'
hasnt "and is not said twice"       "$parsed" '"labels.method"'

# The stack trace: one document, four lines.
has "stack trace joined"            "$parsed" 'at com.example.Main.main'
# The count, not a flag: four physical lines became one document, and that
# number is the part somebody asks about.
has "the join count is recorded"    "$parsed" '"log.joined_lines": "4"'

# --- and the types, which are the half a stub could never check -------------

# Nobody wrote this mapping: the index name matched Elastic's built-in
# `logs-*-*` template, and its ecs@mappings component typed every one of these.
# That is the whole argument for naming indices logs-<dataset>-<namespace>
# instead of shipping a template of our own, so it is worth checking that it
# is still true rather than assuming it.
curl -s "$ES/$INDEX/_mapping" > "$ROOT/mapping.json" 2>/dev/null
MAP_FILE="$ROOT/mapping.json" python3 - <<'PY' > "$ROOT/types"
import json, os
m = json.load(open(os.environ["MAP_FILE"]))
props = m[list(m)[0]]["mappings"]["properties"]
def walk(d, pre=""):
    for k, v in sorted(d.items()):
        n = pre + k
        if "properties" in v:
            walk(v["properties"], n + ".")
        else:
            print("TYPE %s %s" % (n, v.get("type")))
walk(props)
PY

types=$(cat "$ROOT/types")
has "@timestamp is a date"          "$types" "TYPE @timestamp date"
has "client.ip really is an ip"     "$types" "TYPE client.ip ip"
has "a lifted field is a keyword"   "$types" "TYPE labels.pct keyword"
has "the status is a long"          "$types" "TYPE http.response.status_code long"
has "the latency is a long"         "$types" "TYPE event.duration long"
# Two types a hand-written template would not have reached for, and the reason
# the built-in is better than one: match_only_text indexes a log line for
# search without the positions it will never need, and wildcard is built for
# the leading-star queries people run against a URL.
has "message is match_only_text"    "$types" "TYPE message match_only_text"
has "the url is a wildcard"         "$types" "TYPE url.original wildcard"

# The agent writes nine fractional digits and the field is a date, which
# stores milliseconds. If Elasticsearch had refused that, nothing above would
# have been indexed at all -- so this asserts the value survived, not merely
# that the document did.
has_re "nanosecond timestamps are kept" "$parsed" \
       '"@timestamp": "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{9}Z"'

# A range query over the status: the reason for typing it at all. Text would
# have answered this wrongly rather than not at all.
n5xx=$(curl -s -XPOST "$ES/$INDEX/_search?filter_path=hits.total.value" \
    -H 'Content-Type: application/json' \
    -d '{"query":{"range":{"http.response.status_code":{"gte":500}}}}' 2>/dev/null |
    sed -n 's/.*"value":\([0-9]*\).*/\1/p')
check "a range query finds the 5xx" "$n5xx" "1"

if [ "$fails" -eq 0 ]; then
    echo "es-check: all checks passed"
else
    echo "es-check: $fails check(s) failed"
    echo "--- what Elasticsearch returned ---"
    cat "$ROOT/parsed"
    echo "--- agent log ---"
    tail -40 "$ROOT/agent.log"
    exit 1
fi
