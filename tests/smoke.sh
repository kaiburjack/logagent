#!/bin/sh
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

series() {
    if printf '%s' "$2" | grep -qE "^$3\{[^}]*$4[^}]*\} $5\$"; then
        echo "  ok   $1"
    else
        echo "  FAIL $1: no $3 series with $4 = $5"
        fails=$((fails + 1))
    fi
}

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

rss=$(printf '%s' "$metrics" | awk '/^logagent_resident_memory_bytes[ {]/{print $NF}')
if [ "$rss" -gt 100000 ] && [ "$rss" -lt 67108864 ]; then
    echo "  ok   rss plausible ($rss bytes)"
else
    echo "  FAIL rss implausible: $rss"
    fails=$((fails + 1))
fi

burst=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -s "http://$ADDR/metrics" >/dev/null &
    burst="$burst $!"
done
for p in $burst; do wait "$p" 2>/dev/null || true; done
check "still serving after burst" "$(curl -s "http://$ADDR/healthz")" "ok"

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
rc=0
wait $pid || rc=$?
trap - EXIT
check "clean exit code" "$rc" "0"
contains "shutdown logged" "$(cat /tmp/logagent-smoke.log)" "logagent stopped"
contains "logs are JSON" "$(head -1 /tmp/logagent-smoke.log)" '"level":"info"'

rm -rf /tmp/logagent-smoke-pods /tmp/logagent-smoke-state "$CONF"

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
