#!/bin/sh
set -e
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
NODE=${1:-logagent-worker4}
OUT=$ROOT/tools/perf/data/replica; mkdir -p $OUT
kubectl --context kind-logagent get pods -A --field-selector spec.nodeName=$NODE -o json > $OUT/pods.json
podman exec $NODE cat /var/lib/logagent/positions.logconfig > $OUT/positions.logconfig
podman exec $NODE sh -c 'tail -c 14000000 /var/log/pods/demo_gateway-*/gateway/*.log' | tail -n +2 > $OUT/gateway.log
ls -la $OUT
