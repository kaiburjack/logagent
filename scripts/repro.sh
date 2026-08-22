#!/bin/sh
# Throwaway reproduction harness for one manual run of the agent.
#
#   scripts/repro.sh            build/logagent against a synthetic tree
#
# Kept out of the test suite on purpose: this is for looking at an agent's own
# log when a scenario fails, not for asserting anything.
set -e

BIN=${BIN:-build/logagent}
DIR=${DIR:-/tmp/repro}

rm -rf "$DIR"
mkdir -p "$DIR/pods/prod_web_uid/app"
printf '2026-08-21T09:00:00.000000000Z stdout F hello\n' > "$DIR/pods/prod_web_uid/app/0.log"

cat > "$DIR/config.yaml" <<'YAML'
input:
  start_position: beginning
sinks:
  - { name: file, type: stdout, path: OUTPUT }
routes:
  - { match: {}, sinks: [file] }
YAML
sed -i "s#OUTPUT#$DIR/out.ndjson#" "$DIR/config.yaml"

echo "--- config ---"
cat "$DIR/config.yaml"

"$BIN" -c "$DIR/config.yaml" -d "$DIR/pods" -p "$DIR/pos" \
       -a 127.0.0.1:19999 -l debug > "$DIR/agent.err" 2>&1 &
pid=$!
sleep 3
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true

echo "--- agent log ---"
cat "$DIR/agent.err" || true
echo "--- output ---"
cat "$DIR/out.ndjson" 2>/dev/null || echo "(no output file)"
