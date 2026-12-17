#!/bin/sh
# Runs one agent under valgrind through the changes that allocate and free the
# most memory.
#
#   scripts/devpod.sh run "sh scripts/leakdrill.sh"
#
# The unit and integration suites already run under sanitizers. But each agent
# in them runs for a few seconds with one configuration. This drill looks for
# leaks that need a sequence of events: a container appears and goes away, a
# filter rule matches and then does not, a routing rule discards a container
# and then does not, with a reload between each step. Each step frees a table
# and builds a new one, and each could leak the old table.
#
# The drill checks that the reloads happened before it trusts a clean
# memcheck report, because a drill that did nothing also leaks nothing. It
# fails with a clear message when they did not.
set -e

# valgrind does not start with a very high file descriptor limit, and
# container images often set one.
ulimit -n 1024 2>/dev/null || true

BIN=${1:-./build/logagent}
R=${LEAKDRILL_DIR:-/tmp/leakdrill}
PORT=${LEAKDRILL_PORT:-19581}

rm -rf $R
mkdir -p $R/pods

mk() { # namespace pod uid container -> path of its log
  d=$R/pods/$1_$2_$3/$4
  mkdir -p "$d"
  echo "$d/0.log"
}

cfg() { # filters routes
  cat > $R/config.yaml <<YAML
input:
  pods_dir: $R/pods
  start_position: beginning
  scan_interval: 300ms
$1
sinks:
  - { name: out, type: stdout, path: "$R/out.ndjson" }
  - { name: other, type: stdout, path: "$R/other.ndjson" }
  # A TLS sink pointed at the agent's own telemetry port, which does not
  # use TLS. The handshake fails, but the TLS library's cryptography is
  # initialized first, so its memory is checked too.
  - { name: tls, type: loki, url: "https://127.0.0.1:$PORT/loki/api/v1/push" }
routes:
$2
shutdown:
  drain_timeout: 2s
YAML
}

feed() { # file count prefix
  i=0
  while [ $i -lt $2 ]; do
    i=$((i + 1))
    printf '2026-08-23T10:00:00.000000000Z stdout F {"level":"info","msg":"%s %d"}\n' "$3" "$i" >> "$1"
  done
}

A=$(mk demo alpha 11111111-1111-1111-1111-111111111111 app)
B=$(mk demo bravo 22222222-2222-2222-2222-222222222222 app)
C=$(mk other charlie 33333333-3333-3333-3333-333333333333 sidecar)

cfg "" "  - { match: {}, sinks: [out] }"
feed "$A" 20 alpha
feed "$B" 20 bravo
feed "$C" 20 charlie

valgrind --error-exitcode=99 --leak-check=full --show-leak-kinds=all \
         --errors-for-leak-kinds=all --track-origins=yes --track-fds=yes \
         --num-callers=40 --log-file=$R/valgrind.log \
         "$BIN" -c $R/config.yaml -p $R/positions -a 127.0.0.1:$PORT -l info \
         >$R/agent.out 2>$R/agent.err &
VG=$!
# Waits until the telemetry endpoint responds. The agent installs its signal
# handlers before that, and a SIGHUP sent earlier would stop the agent
# instead of reloading it. How long startup takes under valgrind depends on
# the machine.
i=0
until curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; do
  i=$((i + 1))
  if [ $i -ge 600 ]; then
    echo "leakdrill: the agent did not answer on 127.0.0.1:$PORT within a minute"
    break
  fi
  sleep 0.1
done
sleep 2

step() { # description filters routes
  printf '  %s\n' "$1"
  cfg "$2" "$3"
  kill -HUP $VG 2>/dev/null || true
  sleep 3
  feed "$A" 10 alpha
  feed "$B" 10 bravo
  [ -f "$C" ] && feed "$C" 10 charlie
  sleep 2
}

echo "leakdrill:"
step "a rule discards one container entirely" "" \
     "  - { match: {container: sidecar}, action: drop }
  - { match: {}, sinks: [out] }"

step "and then does not" "" \
     "  - { match: {}, sinks: [out] }"

step "a filter excludes a pod" "  exclude:
    - { pod: bravo }" \
     "  - { match: {}, sinks: [out] }"

step "and then does not" "" \
     "  - { match: {}, sinks: [out] }"

step "an expression decides per record" "" \
     "  - { match: {where: \"severity >= error || namespace = other\"}, sinks: [other] }
  - { match: {}, sinks: [out] }"

step "a rule with a priority ahead of the table" "" \
     "  - { match: {pod: alpha}, sinks: [other] }
  - { match: {}, sinks: [out] }"

step "a sink over TLS, to a server that does not speak it" "" \
     "  - { match: {pod: alpha}, sinks: [tls] }
  - { match: {}, sinks: [out] }"

printf '  a container goes away\n'
rm -rf $R/pods/other_charlie_33333333-3333-3333-3333-333333333333
sleep 3

printf '  a container appears\n'
D=$(mk new delta 44444444-4444-4444-4444-444444444444 app)
feed "$D" 20 delta
sleep 4

kill -TERM $VG 2>/dev/null || true
# Under set -e, a bare `wait` on a process that exits non-zero would end the
# script here. valgrind exits non-zero when it finds an error, and that is
# the case the report below is for.
rc=0
wait $VG || rc=$?
sleep 1

# A clean report means something only if the drill did its work.
reloads=$(grep -c 'configuration reloaded' $R/agent.err || true)
delivered=$(cat $R/out.ndjson $R/other.ndjson 2>/dev/null | wc -l | tr -d ' ')
echo "--- did the work: $reloads reload(s), $delivered record(s) delivered"

fail=0
[ "$reloads" -ge 6 ] || { echo "leakdrill: only $reloads reloads; the drill did not run"; fail=1; }
[ "$delivered" -ge 100 ] || { echo "leakdrill: only $delivered records; the agent was not working"; fail=1; }

echo "--- memcheck:"
sed -n '/HEAP SUMMARY/,$p' $R/valgrind.log
if [ "$rc" -ne 0 ]; then
  echo "leakdrill: valgrind exited $rc"
  fail=1
fi

[ "$fail" -eq 0 ] && echo "leakdrill: clean"
exit $fail
