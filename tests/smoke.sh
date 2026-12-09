#!/bin/sh
# Smoke test: start the agent, exercise the telemetry endpoints, check that
# signals are handled through the event loop and that shutdown is clean.
#
#   tests/smoke.sh [path-to-binary]
set -e

BIN=${1:-./build/logagent}
ADDR=127.0.0.1:19550
fails=0

check() {
    if [ "$2" = "$3" ]; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: got '$2', want '$3'"
        fails=$((fails + 1))
    fi
}

contains() {
    if printf '%s' "$2" | grep -q -- "$3"; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: output does not contain '$3'"
        fails=$((fails + 1))
    fi
}

# One metric series, by name and by whichever of its labels the case cares
# about, without spelling out the whole label set.
#
# Every series carries a role label as well as its own, and its position among
# them is not ours to depend on: the assertions below named the full label set
# and stopped matching the day the control plane gave every series a role.
series() {
    if printf '%s' "$2" | grep -qE "^$3\{[^}]*$4[^}]*\} $5\$"; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: no $3 series with $4 = $5"
        fails=$((fails + 1))
    fi
}

# A real configuration file, so that SIGHUP exercises an actual reload rather
# than the "nothing to reload" path. The position file goes beside the pods
# rather than in the default /var/lib/logagent, which exists on a node the
# DaemonSet has run on and nowhere else: without it the sandbox refuses to
# start, and every check below fails for that reason alone.
CONF=/tmp/logagent-smoke.yaml
cat > "$CONF" <<'YAML'
input:
  pods_dir: /tmp/logagent-smoke-pods
checkpoint:
  path: /tmp/logagent-smoke-state/positions
telemetry:
  log_level: debug
YAML
mkdir -p /tmp/logagent-smoke-pods /tmp/logagent-smoke-state

"$BIN" -c "$CONF" -a "$ADDR" -l debug 2>/tmp/logagent-smoke.log &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT

# Wait for the listener rather than sleeping a fixed amount.
i=0
while [ $i -lt 100 ]; do
    if curl -sf "http://$ADDR/healthz" >/dev/null 2>&1; then break; fi
    i=$((i + 1))
    sleep 0.05
done

echo "smoke"
check "healthz" "$(curl -s "http://$ADDR/healthz")" "ok"
check "readyz" "$(curl -s "http://$ADDR/readyz")" "ok"
check "404 status" "$(curl -s -o /dev/null -w '%{http_code}' "http://$ADDR/nope")" "404"
check "405 status" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://$ADDR/healthz")" "405"
check "HEAD status" "$(curl -s -o /dev/null -w '%{http_code}' -I "http://$ADDR/metrics")" "200"
check "query string ignored" "$(curl -s "http://$ADDR/healthz?x=1")" "ok"

metrics=$(curl -s "http://$ADDR/metrics")
contains "metrics content type" "$(curl -sI "http://$ADDR/metrics")" "text/plain; version=0.0.4"
contains "build_info" "$metrics" "logagent_build_info{"
contains "uptime" "$metrics" "logagent_uptime_seconds "
contains "rss" "$metrics" "logagent_resident_memory_bytes{"
contains "cpu" "$metrics" "logagent_cpu_ms_total{"
contains "start_time" "$metrics" "logagent_start_time_seconds "

# RSS should be a plausible number, not zero: this is the budget we design to.
rss=$(printf '%s' "$metrics" | awk '/^logagent_resident_memory_bytes[ {]/{print $NF}')
if [ "$rss" -gt 100000 ] && [ "$rss" -lt 67108864 ]; then
    echo "  ok   rss plausible ($rss bytes)"
else
    echo "  FAIL rss implausible: $rss"
    fails=$((fails + 1))
fi

# Several concurrent scrapes must not wedge the single-threaded loop.
burst=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -s "http://$ADDR/metrics" >/dev/null &
    burst="$burst $!"
done
# Wait on exactly these, never a bare `wait`: the agent is a background job too.
for p in $burst; do wait "$p" 2>/dev/null || true; done
check "still serving after burst" "$(curl -s "http://$ADDR/healthz")" "ok"

# What a signal sets off happens on the agent's next pass, after kill has
# returned: the series is polled for, five seconds at most, not slept for.
wait_series() {
    i=0
    while [ $i -lt 100 ]; do
        if curl -s "http://$ADDR/metrics" | grep -qE "^$1\{[^}]*$2[^}]*\} $3\$"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.05
    done
    return 1
}

kill -HUP $pid
wait_series logagent_config_reloads_total 'outcome="applied"' 1 || true
contains "SIGHUP logged" "$(cat /tmp/logagent-smoke.log)" "SIGHUP"
check "alive after SIGHUP" "$(curl -s "http://$ADDR/healthz")" "ok"
series "reload applied" "$(curl -s "http://$ADDR/metrics")" \
    logagent_config_reloads_total 'outcome="applied"' 1

# A configuration that cannot be applied must be refused, not half-applied, and
# must never take the running agent down with it. Refused at the signal, and
# again half a second after the file changed, since the agent watches the
# file's directory too: how many refusals the check sees depends on how long
# it took to get there, so it asks for at least one.
cat > "$CONF" <<'YAML'
input:
  pods_dir: /tmp/somewhere-else
checkpoint:
  path: /tmp/logagent-smoke-state/positions
YAML
kill -HUP $pid
wait_series logagent_config_reloads_total 'outcome="rejected"' '[1-9][0-9]*' || true
check "alive after a bad reload" "$(curl -s "http://$ADDR/healthz")" "ok"
series "reload rejected" "$(curl -s "http://$ADDR/metrics")" \
    logagent_config_reloads_total 'outcome="rejected"' '[1-9][0-9]*'

kill -TERM $pid
# Not a bare `wait`: under set -e a non-zero exit would end the script here,
# and the check below is what reports it.
rc=0
wait $pid || rc=$?
trap - EXIT
check "clean exit code" "$rc" "0"
contains "shutdown logged" "$(cat /tmp/logagent-smoke.log)" "logagent stopped"
contains "logs are JSON" "$(head -1 /tmp/logagent-smoke.log)" '"level":"info"'

rm -rf /tmp/logagent-smoke-pods /tmp/logagent-smoke-state "$CONF"

# The configuration reference opens with a complete example, which is the first
# thing anyone copies. Check that it still parses, so the docs cannot drift away
# from the binary.
if [ -f docs/config.md ]; then
    awk '/^```yaml$/ { f = 1; next } /^```$/ { if (f) exit } f' docs/config.md         > /tmp/logagent-docs.yaml
    if "$BIN" -t -c /tmp/logagent-docs.yaml >/dev/null 2>&1; then
        echo "  ok   documented example parses"
    else
        echo "  FAIL documented example does not parse:"
        "$BIN" -t -c /tmp/logagent-docs.yaml 2>&1 | sed 's/^/         /'
        fails=$((fails + 1))
    fi
    rm -f /tmp/logagent-docs.yaml
fi

echo ""
if [ $fails -eq 0 ]; then
    echo "smoke: all checks passed"
else
    echo "smoke: $fails failure(s)"
fi
exit $fails
