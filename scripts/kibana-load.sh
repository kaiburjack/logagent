#!/bin/sh
set -e

KIBANA=${KIBANA:-http://127.0.0.1:5601}
FILE=${FILE:-deploy/dev/kibana-dashboards.ndjson}

[ -f "$FILE" ] || { echo "kibana-load: no such file: $FILE" >&2; exit 1; }

i=0
while [ "$i" -lt 60 ]; do
    curl -sf "$KIBANA/api/status" 2>/dev/null | grep -q '"level":"available"' && break
    i=$((i + 1))
    [ "$i" = 1 ] && echo "kibana-load: waiting for $KIBANA"
    sleep 2
done

FILE="$FILE" KIBANA="$KIBANA" python3 - <<'PY'
import json, os, subprocess, sys

objs = [json.loads(l) for l in open(os.environ["FILE"]) if l.strip()]
objs.sort(key=lambda o: 0 if o["type"] == "lens" else 1)

base = os.environ["KIBANA"]
ok = bad = 0
for o in objs:
    body = json.dumps({"attributes": o["attributes"], "references": o["references"]})
    url = "%s/api/saved_objects/%s/%s?overwrite=true" % (base, o["type"], o["id"])
    p = subprocess.run(["curl", "-sS", "-XPOST", url, "-H", "kbn-xsrf: true",
                        "-H", "Content-Type: application/json", "--data-binary", body],
                       capture_output=True, text=True)
    try:
        got = json.loads(p.stdout)
    except ValueError:
        print("  FAIL %-22s %s" % (o["id"], p.stdout[:160]))
        bad += 1
        continue
    if got.get("id"):
        ok += 1
    else:
        bad += 1
        print("  FAIL %-22s %s" % (o["id"], json.dumps(got)[:200]))

print("kibana-load: %d loaded, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
PY
