#!/bin/sh
# For each TLS version and suite: the agent ships 3000 lines to an https Elasticsearch stub; the stub counts what it decrypted.
R=/tmp/tlssuite; rm -rf $R; mkdir -p $R
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $R/key.pem -out $R/cert.pem -days 2 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
port=19801
for spec in "1.2 ECDHE-ECDSA-AES128-GCM-SHA256" "1.2 ECDHE-ECDSA-AES256-GCM-SHA384" "1.2 ECDHE-ECDSA-CHACHA20-POLY1305" "1.3 TLS_AES_128_GCM_SHA256" "1.3 TLS_AES_256_GCM_SHA384" "1.3 TLS_CHACHA20_POLY1305_SHA256"; do
  set -- $spec; ver=$1; suite=$2; port=$((port+1)); d=$R/$suite; mkdir -p $d/pods/ns_p_11111111-1111-1111-1111-111111111111/app
  awk 'BEGIN{for (i = 1; i <= 3000; i++) printf "2026-11-28T10:00:00.000000000Z stdout F line %d of the record that is sealed\n", i}' > $d/pods/ns_p_11111111-1111-1111-1111-111111111111/app/0.log
  if [ "$ver" = 1.3 ]; then printf 'openssl_conf = c\n[c]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nCiphersuites = %s\n' $suite > $d/openssl.cnf; export OPENSSL_CONF=$d/openssl.cnf; else unset OPENSSL_CONF; fi
  python3 tools/perf/drills/tlssuite/stub.py $port $R/cert.pem $R/key.pem $ver $suite $d/count & SP=$!
  unset OPENSSL_CONF
  sleep 1
  cat > $d/config.yaml <<YAML
input: { pods_dir: $d/pods, start_position: beginning }
sinks:
  - { name: es, type: elasticsearch, url: "https://127.0.0.1:$port", ca_file: $R/cert.pem, index: logs, compression: none, batch_entries: 500 }
routes:
  - { match: {}, sinks: [es] }
telemetry: { listen: 127.0.0.1:$((port+100)) }
YAML
  ${BIN:-./build/logagent} -c $d/config.yaml -p $d/positions -l warn >/dev/null 2>$d/err & AP=$!
  i=0; while [ $i -lt 120 ] && ! grep -qs "^3000 " $d/count; do sleep 0.25; i=$((i+1)); done
  kill $AP $SP 2>/dev/null; wait $AP $SP 2>/dev/null
  printf "TLS %s %-34s server decrypted: %s\n" $ver $suite "$(cat $d/count 2>/dev/null || echo 'nothing')"
  grep -i "error\|fail" $d/err | head -2
done
