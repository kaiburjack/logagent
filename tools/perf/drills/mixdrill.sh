#!/bin/sh
# A backlog of a dozen workloads' real lines into ES and OTLP, uncompressed,
# with the stub keeping bodies: what a mixed node's batches look like.
ulimit -n 4096
R=/tmp/mixdrill; rm -rf $R; mkdir -p $R/pods
cp -R tools/perf/data/mixcorpus/* $R/pods/
cat > $R/config.yaml <<YAML
input: { pods_dir: $R/pods, start_position: beginning }
parse:
  json: { enabled: true }
  text: { default: auto }
  multiline: { default: auto, flush_timeout: 1s }
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks:
  - { name: es, type: elasticsearch, url: "http://127.0.0.1:19741", compression: none, index: "logs-k8s-%{namespace}", batch_entries: 1000, batch_bytes: 4MB, batch_timeout: 500ms }
  - { name: otlp, type: otlp, url: "http://127.0.0.1:19741", compression: none, batch_entries: 1000, batch_bytes: 4MB, batch_timeout: 500ms }
routes:
  - { match: {}, sinks: [es, otlp] }
telemetry: { listen: 127.0.0.1:19743, log_level: warn }
YAML
mkdir -p /tmp/mixbodies; rm -f /tmp/mixbodies/*
KEEP=/tmp/mixbodies KEEP_FROM=4 python3 scripts/gcp-stub.py 19741 & STUB=$!
sleep 1
./build/logagent -c $R/config.yaml -p $R/positions >/dev/null 2>$R/err & PID=$!
sleep 8
kill $PID; wait $PID 2>/dev/null; kill $STUB
ls -la /tmp/mixbodies
