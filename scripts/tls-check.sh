#!/bin/sh
set -e

BIN=${BIN:-build/logagent}
CA=${CA:-/var/run/secrets/kubernetes.io/serviceaccount/ca.crt}
APISERVER=${APISERVER:-https://kubernetes.default:443}
PUBLIC=${PUBLIC:-https://www.google.com}

ROOT=$(mktemp -d)
fails=0

cleanup() {
    [ -n "$meta_pid" ] && kill "$meta_pid" 2>/dev/null
    rm -rf "$ROOT"
}
trap cleanup EXIT

if [ ! -r "$CA" ]; then
    echo "tls-check: no service-account CA at $CA; run this inside the cluster" >&2
    exit 2
fi

wait_for() {
    waited=0
    while [ "$waited" -lt 8000 ]; do
        grep -qE "$2" "$1" 2>/dev/null && return 0
        sleep 0.05
        waited=$((waited + 50))
    done
    return 1
}

run_agent() {
    d=$1
    verdict=$2

    mkdir -p "$d/pods/tls_probe-0_11111111-1111-1111-1111-111111111111/app"
    printf '2026-08-22T09:00:00.000000000Z stdout F probe\n' \
        > "$d/pods/tls_probe-0_11111111-1111-1111-1111-111111111111/app/0.log"

    "$BIN" -c "$d/config.yaml" -p "$d/positions" -l debug > /dev/null 2> "$d/agent.log" &
    apid=$!
    wait_for "$d/agent.log" "$verdict" || true
    sleep 0.2
    kill $apid 2>/dev/null || true
    wait $apid 2>/dev/null || true
}

saw() {
    if grep -qF -- "$3" "$1/agent.log"; then
        echo "  ok   $2"
        return 0
    fi
    echo "  FAIL $2: log does not mention '$3'"
    return 1
}
absent() {
    if grep -qF -- "$3" "$1/agent.log"; then
        echo "  FAIL $2: log unexpectedly mentions '$3'"
        return 1
    fi
    echo "  ok   $2"
    return 0
}

loki_config() {
    cat > "$1/config.yaml" <<YAML
input:
  pods_dir: $1/pods
  start_position: beginning
sinks:
  - name: tls
    type: loki
    url: $2/loki/api/v1/push
    batch_timeout: 100ms
$3
routes:
  - { match: {}, sinks: [tls] }
telemetry:
  listen: 127.0.0.1:$4
shutdown: { drain_timeout: 200ms }
YAML
}

case1() {
    d=$1
    rc=0
    echo "tls-check: 1. a certificate that verifies ($APISERVER)"
    loki_config "$d" "$APISERVER" "    ca_file: $CA" 19701
    run_agent "$d" "TLS established|HTTP [0-9]|rejected"

    saw "$d" "handshake completed" "TLS established with kubernetes.default" || rc=1
    if grep -qE 'HTTP (401|403|404)' "$d/agent.log"; then
        echo "  ok   an HTTP response came back over TLS"
    else
        echo "  FAIL no HTTP response over TLS"
        tail -20 "$d/agent.log"
        rc=1
    fi
    return $rc
}

case2() {
    d=$1
    rc=0
    echo "tls-check: 2. a certificate that does not verify ($PUBLIC against the cluster CA)"
    loki_config "$d" "$PUBLIC" "    ca_file: $CA" 19702
    run_agent "$d" "rejected|cannot load CA"

    saw "$d" "the certificate was rejected" "certificate for www.google.com rejected" || rc=1
    absent "$d" "nothing was delivered" "TLS established with www.google.com" || rc=1
    return $rc
}

case3() {
    d=$1
    rc=0
    echo "tls-check: 3. verification switched off"
    loki_config "$d" "$PUBLIC" "    insecure: true" 19703
    run_agent "$d" "TLS established"

    saw "$d" "handshake completed anyway" "TLS established with www.google.com" || rc=1
    return $rc
}

cat > "$ROOT/metastub.py" <<'PY'
import http.server, sys

FACTS = {
    "/computeMetadata/v1/project/project-id": "tls-check",
    "/computeMetadata/v1/instance/attributes/cluster-name": "tls-check",
    "/computeMetadata/v1/instance/attributes/cluster-location": "europe-west3",
    "/computeMetadata/v1/instance/name": "tls-check-node",
    "/computeMetadata/v1/instance/zone": "projects/1/zones/europe-west3-a",
    "/computeMetadata/v1/instance/service-accounts/default/token":
        '{"access_token":"not-a-real-token","expires_in":3600,"token_type":"Bearer"}',
}

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = FACTS.get(self.path)
        if body is None:
            self.send_response(404); self.end_headers(); return
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), H)
with open(sys.argv[1], "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PY

case4() {
    d=$1
    rc=0
    echo "tls-check: 4. the trust anchors compiled into the binary"

    cat > "$d/config.yaml" <<YAML
input:
  pods_dir: $d/pods
  start_position: beginning
sinks:
  - name: gcp
    type: cloud_logging
    url: $APISERVER/v2/entries:write
    metadata_endpoint: "127.0.0.1:$META_PORT"
    batch_timeout: 100ms
routes:
  - { match: {}, sinks: [gcp] }
telemetry:
  listen: 127.0.0.1:19704
shutdown: { drain_timeout: 200ms }
YAML
    run_agent "$d" "rejected|cannot load CA|TLS established"

    absent "$d" "the embedded anchors parsed" "cannot load CA certificates" || rc=1
    saw    "$d" "and they were enforced"      "rejected" || rc=1
    return $rc
}

python3 "$ROOT/metastub.py" "$ROOT/meta.port" &
meta_pid=$!
for _ in $(seq 1 60); do
    [ -s "$ROOT/meta.port" ] && break
    sleep 0.05
done
META_PORT=$(cat "$ROOT/meta.port" 2>/dev/null || echo 0)
if [ "$META_PORT" = 0 ]; then
    echo "tls-check: the metadata stub did not start" >&2
    exit 2
fi

pids=""
for c in 1 2 3 4; do
    mkdir -p "$ROOT/c$c"
    ( "case$c" "$ROOT/c$c" > "$ROOT/c$c.out" 2>&1; echo $? > "$ROOT/c$c.rc" ) &
    pids="$pids $!"
done
for pid in $pids; do
    wait "$pid" || true
done

for c in 1 2 3 4; do
    cat "$ROOT/c$c.out"
    [ "$(cat "$ROOT/c$c.rc" 2>/dev/null || echo 1)" = 0 ] || fails=$((fails + 1))
done

kill $meta_pid 2>/dev/null || true
meta_pid=

echo "tls-check: 5. a build without TLS refuses rather than downgrading"
if make TLS=0 -j"$(sh "$(dirname "$0")/cpus.sh")" build-notls/logagent > "$ROOT/notls-build.log" 2>&1; then
    if notls_out=$(build-notls/logagent -t -c "$ROOT/c4/config.yaml" 2>&1); then
        echo "  FAIL a build without TLS accepted an https url instead of refusing it"
        fails=$((fails + 1))
    elif printf '%s' "$notls_out" | grep -qiE 'tls|https'; then
        echo "  ok   the https configuration is refused, and the message says why"
    else
        echo "  FAIL refused, but not for a reason that names TLS: $notls_out"
        fails=$((fails + 1))
    fi
    mkdir -p "$ROOT/notls"
    cat > "$ROOT/notls/config.yaml" <<'PLAIN'
sinks:
  - { name: loki, type: loki, url: "http://127.0.0.1:3100/loki/api/v1/push" }
routes:
  - { match: {}, sinks: [loki] }
PLAIN
    if build-notls/logagent -t -c "$ROOT/notls/config.yaml" > /dev/null 2>&1; then
        echo "  ok   and it still accepts a plain http sink"
    else
        echo "  FAIL a build without TLS refused a plain http sink too"
        fails=$((fails + 1))
    fi
else
    echo "  FAIL could not build without TLS; see $ROOT/notls-build.log"
    fails=$((fails + 1))
fi

if [ "$fails" -eq 0 ]; then
    echo "tls-check: all checks passed"
else
    echo "tls-check: $fails check(s) failed"
    exit 1
fi
