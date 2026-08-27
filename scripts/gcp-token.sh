#!/bin/sh
# Mints a Google access token and puts it where the metadata stub serves it.
#
#   sh scripts/gcp-token.sh
#
# The Cloud Logging sink asks a metadata server for its credentials and there
# is no metadata server in kind, so deploy/dev/gcp-metadata.yaml stands in for
# one and this fills its Secret. The token is whoever `gcloud` is logged in as,
# which needs roles/logging.logWriter on the project.
#
# The token is never printed: it goes from gcloud into a file and from there
# into the Secret. Everything this script says out loud is metadata about it.
#
# It is declared to the agent as good for half an hour, which is well inside
# the hour Google actually gives it -- so the agent refetches at the 24 minute
# mark and always gets a live token, whether or not this has been re-run. Run
# it again within the hour to keep the sink delivering; nothing needs a
# restart, because nginx reads the file per request and the kubelet refreshes
# the mount on its own.
set -e

PROJECT=${PROJECT:-the-project-test-372213}
NAMESPACE=${NAMESPACE:-logagent-dev}
CONTEXT=${CONTEXT:-kind-logagent}
LIFETIME=${LIFETIME:-1800}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

gcloud auth print-access-token --project "$PROJECT" > "$tmp/token.txt"
[ -s "$tmp/token.txt" ] || { echo "gcp-token: gcloud returned nothing" >&2; exit 1; }

# Built with python rather than printf so the token is quoted as JSON demands
# and never travels through a shell word.
python3 - "$tmp/token.txt" "$tmp/token.json" "$LIFETIME" <<'PY'
import json, sys
token = open(sys.argv[1]).read().strip()
json.dump({"access_token": token, "expires_in": int(sys.argv[3]), "token_type": "Bearer"},
          open(sys.argv[2], "w"))
PY

kubectl --context "$CONTEXT" create secret generic gcp-token \
    --namespace "$NAMESPACE" \
    --from-file=token.json="$tmp/token.json" \
    --dry-run=client -o yaml | kubectl --context "$CONTEXT" apply -f - >/dev/null

echo "gcp-token: $NAMESPACE/gcp-token updated for $PROJECT"
echo "gcp-token: declared good for ${LIFETIME}s; Google's own expiry is about an hour"
