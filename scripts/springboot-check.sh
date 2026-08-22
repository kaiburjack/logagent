#!/bin/sh
# End-to-end check against a real application's real logs.
#
# loki-check.sh proves the wire format using a log tree this project wrote.
# This one proves nothing was assumed about what logs look like: a stock Spring
# Boot application runs in the cluster, logagent runs as a DaemonSet reading
# the kubelet's files, and the assertions are made on what comes back out of
# Loki -- including that a stack trace arrives as the single event it is,
# attached to the line that reported it.
#
#   kubectl apply -f deploy/dev/springapp/logdemo.yaml   # the application
#   kubectl apply -f deploy/dev/agent.yaml               # the agent
#   scripts/devpod.sh run scripts/springboot-check.sh
#
# It reads only, so it is safe to run repeatedly while either side is running.
# It looks at the last WINDOW minutes, which must not reach back past a change
# of agent build: Loki keeps what an older binary sent, and a window spanning
# both will report the old behaviour as a failure of the new one.
set -e

LOKI=${LOKI:-http://loki.loki-dev:3100}
PROM=${PROM:-http://prometheus.monitoring:9090}
NS=${NS:-demo}
WINDOW=${WINDOW:-5}    # minutes of history to look at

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
    --data-urlencode "query={namespace=\"$NS\"}" \
    --data-urlencode "limit=5000" \
    --data-urlencode "start=$start")

# One python pass over the response, printing "key value" lines for the shell
# to check, because the interesting properties are all about entry contents.
eval "$(printf '%s' "$body" | python3 -c '
import json, sys

d = json.load(sys.stdin)
res = d.get("data", {}).get("result", [])
entries = [(ts, s["stream"], line) for s in res for ts, line in s["values"]]

def out(k, v):
    print("%s=%s" % (k, json.dumps(str(v))))

out("n_entries", len(entries))
out("n_streams", len(res))

# Labels every entry must carry. Loki folds structured metadata into the
# stream map on the way out, so look at the keys that are always present.
required = {"namespace", "pod", "container", "node", "stream"}
out("labelled", int(all(required <= set(s["stream"]) for s in res)))

# The application name comes from the "app" label on the pod, which only the
# apiserver knows -- so this also says the pod watch is working.
# (No apostrophes in here: this block is inside a single-quoted shell string.)
out("app_labelled", int(all(s["stream"].get("app") == "logdemo" for s in res)))

out("has_info", int(any("accepted for customer" in l for _, _, l in entries)))

# The point of the exercise: one entry holding the ERROR line, the exception,
# a "Caused by:" and the frame-count tail.
traces = [(s, l) for _, s, l in entries
          if "could not be reserved" in l and "Caused by:" in l]
out("n_traces", len(traces))
if traces:
    s, l = traces[-1]
    out("trace_lines", l.count(chr(10)) + 1)
    out("trace_joined", s.get("joined_lines", "0"))
    out("trace_has_frames", int("common frames omitted" in l))
    out("trace_starts_with_log_line", int(l.lstrip().startswith("20")))
else:
    out("trace_lines", 0); out("trace_joined", 0)
    out("trace_has_frames", 0); out("trace_starts_with_log_line", 0)

# A trace must not also arrive as loose fragments.
out("orphan_traces", sum(1 for _, _, l in entries
                         if l.startswith("java.lang.") or l.startswith("Caused by:")))
')"

[ "$n_entries" -gt 0 ] && check "the application's logs reached Loki" ok ok ||
    check "the application's logs reached Loki" "0 entries" ok
check "every stream carries the expected labels"    "$labelled"     1
check "the app label came from the apiserver"      "$app_labelled" 1
check "ordinary INFO lines are there"               "$has_info"     1

# Whether reading began at byte zero is a fact about the application's start,
# not about the last few minutes, so it gets its own query over all of history.
# Asking it inside WINDOW would fail for no better reason than the application
# having been up for a while.
startup=$(curl -sG "$LOKI/loki/api/v1/query_range" \
    --data-urlencode "query={namespace=\"$NS\"} |= \"Started LogdemoApplication\"" \
    --data-urlencode "limit=5" \
    --data-urlencode "start=$(($(date -u +%s) - 86400))000000000" |
    python3 -c 'import json,sys; print(sum(len(s["values"]) for s in json.load(sys.stdin)["data"]["result"]))')
check "startup lines are there (read from byte 0)"  "$([ "$startup" -gt 0 ] && echo 1 || echo 0)" 1
check "a stack trace came back"                     "$([ "$n_traces" -gt 0 ] && echo 1 || echo 0)" 1
check "the trace is one entry, not fragments"       "$orphan_traces" 0
check "the trace kept its 'common frames omitted'"  "$trace_has_frames" 1
check "the trace begins with the line that logged it" "$trace_starts_with_log_line" 1
check "the join is recorded in metadata"            "$([ "${trace_joined:-0}" -ge 8 ] && echo 1 || echo 0)" 1

# The same run, seen through the thing that will actually watch it.
if prom=$(curl -sfG "$PROM/api/v1/query" --data-urlencode \
        'query=sum(logagent_sink_errors_total)+sum(logagent_sink_dropped_total)' 2>/dev/null); then
    bad=$(printf '%s' "$prom" | python3 -c '
import json,sys
r = json.load(sys.stdin)["data"]["result"]
print(r[0]["value"][1] if r else "no-data")')
    check "Prometheus is scraping the agent"        "$([ "$bad" = "no-data" ] && echo 0 || echo 1)" 1
    check "no sink errors or drops"                 "$bad" 0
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
