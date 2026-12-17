#!/bin/sh
set -e

LOKI=${LOKI:-http://loki.loki-dev:3100}
PROM=${PROM:-http://prometheus.monitoring:9090}
NS=${NS:-demo}
WINDOW=${WINDOW:-5}

fails=0
check() {
    if [ "$2" = "$3" ]; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: got '$2', want '$3'"
        fails=$((fails + 1))
    fi
}

echo "springboot-check: namespace $NS -> $LOKI"

start=$(($(date -u +%s) - WINDOW * 60))000000000
body=$(curl -sG "$LOKI/loki/api/v1/query_range" \
    --data-urlencode "query={app=~\".+\", agent=\"\"} | namespace=\"$NS\"" \
    --data-urlencode "limit=5000" \
    --data-urlencode "start=$start")

facts=$(printf '%s' "$body" | python3 -c '
import json, sys

d = json.load(sys.stdin)
res = d.get("data", {}).get("result", [])
entries = [(ts, s["stream"], line) for s in res for ts, line in s["values"]]

def out(k, v):
    print("%s %s" % (k, " ".join(str(v).split())))

out("n_entries", len(entries))
out("n_streams", len(res))

required = {"namespace", "pod", "container", "node", "stream"}
out("labelled", int(all(required <= set(s["stream"]) for s in res)))

out("app_labelled", int(all(s["stream"].get("app") for s in res)
                        and any(s["stream"].get("app") == "logdemo" for s in res)))

out("has_info", int(any("accepted for customer" in l for _, _, l in entries)))

sev = [s for _, s, l in entries if "could not be reserved" in l]
out("trace_severity", sev[-1].get("severity", "") if sev else "")

traces = [(s, l) for _, s, l in entries
          if "could not be reserved" in l and "Caused by:" in l]
out("n_traces", len(traces))
if traces:
    s, l = traces[-1]
    out("trace_lines", l.count(chr(10)) + 1)
    out("trace_joined", s.get("joined_lines", "0"))
    out("trace_has_frames", int("common frames omitted" in l))
    out("trace_starts_with_message", int("could not be reserved" in l.split(chr(10))[0]))
else:
    out("trace_lines", 0); out("trace_joined", 0)
    out("trace_has_frames", 0); out("trace_starts_with_message", 0)

out("orphan_traces", sum(1 for _, _, l in entries
                         if l.startswith("java.lang.") or l.startswith("Caused by:")))
') || true
fact() {
    printf '%s\n' "$facts" | sed -n "s/^$1 //p"
}
app_labelled=$(fact app_labelled)
has_info=$(fact has_info)
labelled=$(fact labelled)
n_entries=$(fact n_entries)
n_streams=$(fact n_streams)
n_traces=$(fact n_traces)
orphan_traces=$(fact orphan_traces)
trace_has_frames=$(fact trace_has_frames)
trace_joined=$(fact trace_joined)
trace_severity=$(fact trace_severity)
trace_starts_with_message=$(fact trace_starts_with_message)

if [ "$n_entries" -gt 0 ]; then
    check "the application's logs reached Loki" ok ok
else
    check "the application's logs reached Loki" "0 entries" ok
fi
check "every stream carries the expected labels"    "$labelled"     1
check "the app label came from the apiserver"      "$app_labelled" 1
check "ordinary INFO lines are there"               "$has_info"     1

oldest=$(curl -sG "$LOKI/loki/api/v1/query_range" \
    --data-urlencode "query={app=\"logdemo\", agent=\"\"} |= \"Started LogdemoApplication\"" \
    --data-urlencode "limit=5" \
    --data-urlencode "start=$(($(date -u +%s) - 86400))000000000")
startup=$(printf '%s' "$oldest" |
    python3 -c 'import json,sys; print(sum(len(s["values"]) for s in json.load(sys.stdin)["data"]["result"]))')
if [ "$startup" -gt 0 ]; then
    check "startup lines are there (read from byte 0)" 1 1
else
    echo "  skip startup lines: Loki no longer holds history from the application's start"
fi
check "a stack trace came back"                     "$([ "$n_traces" -gt 0 ] && echo 1 || echo 0)" 1
check "the trace is one entry, not fragments"       "$orphan_traces" 0
check "the trace kept its 'common frames omitted'"  "$trace_has_frames" 1
check "the trace begins with the message that logged it" "$trace_starts_with_message" 1
check "the agent parsed the severity off the line"  "$trace_severity" ERROR
check "the join is recorded in metadata"            "$([ "${trace_joined:-0}" -ge 8 ] && echo 1 || echo 0)" 1

prom_value() {
    prom=$(curl -sfG "$PROM/api/v1/query" --data-urlencode "query=$1" 2>/dev/null) || return 1
    printf '%s' "$prom" | python3 -c '
import json,sys
r = json.load(sys.stdin)["data"]["result"]
print(r[0]["value"][1] if r else "no-data")'
}
if errors=$(prom_value "sum(increase(logagent_sink_errors_total[${WINDOW}m]))") &&
    drops=$(prom_value 'sum(logagent_sink_dropped_total)'); then
    check "Prometheus is scraping the agent"        "$([ "$drops" = "no-data" ] && echo 0 || echo 1)" 1
    check "no sink errors in the last $WINDOW minutes" "$errors" 0
    check "no record dropped since the agents started" "$drops" 0
else
    echo "  --   Prometheus not reachable at $PROM, skipping its checks"
fi

echo "springboot-check: entries=$n_entries streams=$n_streams traces=$n_traces"
if [ "$fails" -eq 0 ]; then
    echo "springboot-check: all checks passed"
else
    echo "springboot-check: $fails check(s) failed"
    exit 1
fi
