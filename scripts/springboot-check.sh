#!/bin/sh
# Runs an end-to-end check against the logs of a real application.
#
# loki-check.sh tests the wire format with a log tree that this project
# wrote. This script tests the agent with real logs, so that no assumption
# about the log format goes untested. A stock Spring Boot application runs in
# the cluster, and logagent runs as a DaemonSet that reads the kubelet's
# files. The script checks what Loki returns. One check is that a stack trace
# arrives as one entry, together with the line that logged it.
#
#   kubectl apply -f deploy/dev/springapp/logdemo.yaml   # the application
#   kubectl apply -f deploy/dev/agent.yaml               # the agent
#   scripts/devpod.sh run scripts/springboot-check.sh
#
# The script only reads, so it is safe to run repeatedly while the
# application and the agent run. It looks at the last WINDOW minutes. The
# window must not start before the current agent build was rolled out,
# because Loki keeps what an older binary sent, and the script would report
# the old binary's behaviour as a failure of the new one.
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
# The namespace is structured metadata, not a stream label, because the
# agent's label set is kept small at [app, container]. So the query matches it
# with a metadata filter after a selector for any app. In the selector itself
# it would silently match nothing. The dev Fluent Bit writes to the same Loki
# with agent=fluentbit-dev, a label this agent never sets. This query and the
# next one require that label to be absent.
body=$(curl -sG "$LOKI/loki/api/v1/query_range" \
    --data-urlencode "query={app=~\".+\", agent=\"\"} | namespace=\"$NS\"" \
    --data-urlencode "limit=5000" \
    --data-urlencode "start=$start")

# Parses the response once in python and prints "key value" lines for the
# shell to check, because all the checks are about entry contents. A value is
# text that an application logged. The shell reads it and never runs it.
facts=$(printf '%s' "$body" | python3 -c '
import json, sys

d = json.load(sys.stdin)
res = d.get("data", {}).get("result", [])
entries = [(ts, s["stream"], line) for s in res for ts, line in s["values"]]

def out(k, v):
    print("%s %s" % (k, " ".join(str(v).split())))

out("n_entries", len(entries))
out("n_streams", len(res))

# Labels that every entry must have. Loki merges structured metadata into the
# stream map in query results, so check the keys that are always present.
required = {"namespace", "pod", "container", "node", "stream"}
out("labelled", int(all(required <= set(s["stream"]) for s in res)))

# The application name comes from the "app" label on the pod, which only the
# apiserver has, so this also checks that the pod watch works. The namespace
# runs more than one application. Every stream must have an app name, and the
# logdemo entries must have the correct one.
# (No apostrophes in here: this block is inside a single-quoted shell string.)
out("app_labelled", int(all(s["stream"].get("app") for s in res)
                        and any(s["stream"].get("app") == "logdemo" for s in res)))

out("has_info", int(any("accepted for customer" in l for _, _, l in entries)))

# The spring parser reads the severity from the line and sends it as
# metadata. The entry itself holds only the message. Both are checked below.
sev = [s for _, s, l in entries if "could not be reserved" in l]
out("trace_severity", sev[-1].get("severity", "") if sev else "")

# The main check: one entry that holds the ERROR line, the exception, a
# "Caused by:" and the "common frames omitted" line at the end.
traces = [(s, l) for _, s, l in entries
          if "could not be reserved" in l and "Caused by:" in l]
out("n_traces", len(traces))
if traces:
    s, l = traces[-1]
    out("trace_lines", l.count(chr(10)) + 1)
    out("trace_joined", s.get("joined_lines", "0"))
    out("trace_has_frames", int("common frames omitted" in l))
    # The first line is the message of the logged line. The spring parser
    # moves the timestamp, level and logger into metadata, so the entry does
    # not start with them.
    out("trace_starts_with_message", int("could not be reserved" in l.split(chr(10))[0]))
else:
    out("trace_lines", 0); out("trace_joined", 0)
    out("trace_has_frames", 0); out("trace_starts_with_message", 0)

# A trace must not also arrive as separate fragments.
out("orphan_traces", sum(1 for _, _, l in entries
                         if l.startswith("java.lang.") or l.startswith("Caused by:")))
') || true
# fact KEY prints the value that the python code above printed for KEY.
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

# Whether reading started at byte zero depends on the application's start,
# not on the last few minutes, so this check has its own query over the last
# 24 hours. Inside WINDOW it would fail whenever the application has been
# running for a while.
oldest=$(curl -sG "$LOKI/loki/api/v1/query_range" \
    --data-urlencode "query={app=\"logdemo\", agent=\"\"} |= \"Started LogdemoApplication\"" \
    --data-urlencode "limit=5" \
    --data-urlencode "start=$(($(date -u +%s) - 86400))000000000")
startup=$(printf '%s' "$oldest" |
    python3 -c 'import json,sys; print(sum(len(s["values"]) for s in json.load(sys.stdin)["data"]["result"]))')
if [ "$startup" -gt 0 ]; then
    check "startup lines are there (read from byte 0)" 1 1
else
    # The single-binary dev Loki can lose unflushed data when it restarts, and
    # the startup line is the oldest line the application logged. So a missing
    # line means the result is unknown, not that the agent skipped bytes. The
    # integration suite tests reading from byte zero.
    echo "  skip startup lines: Loki no longer holds history from the application's start"
fi
check "a stack trace came back"                     "$([ "$n_traces" -gt 0 ] && echo 1 || echo 0)" 1
check "the trace is one entry, not fragments"       "$orphan_traces" 0
check "the trace kept its 'common frames omitted'"  "$trace_has_frames" 1
check "the trace begins with the message that logged it" "$trace_starts_with_message" 1
check "the agent parsed the severity off the line"  "$trace_severity" ERROR
check "the join is recorded in metadata"            "$([ "${trace_joined:-0}" -ge 8 ] && echo 1 || echo 0)" 1

# Checks the same run in Prometheus, which is what monitors it in practice. A
# sink error is a failed attempt that is retried, and an agent that starts
# before its destinations resolve has a few. So errors count only within
# WINDOW, like the other checks. A drop is a lost record, so drops count
# since the agents started.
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
