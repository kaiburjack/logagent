#!/bin/sh
set -e

PROJECT=${PROJECT:-the-project-test-372213}
NAMESPACE=${NAMESPACE:-logagent-dev}
CONTEXT=${CONTEXT:-kind-logagent}
LIFETIME=${LIFETIME:-1800}

INTERVAL=${INTERVAL:-120}

LABEL=dev.logagent.gcp-token
REPO=$(cd "$(dirname "$0")/.." && pwd)
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG=${LOG:-$HOME/Library/Logs/logagent-gcp-token.log}
LOG_MAX=${LOG_MAX:-65536}
DOMAIN="gui/$(id -u)"

say() { echo "gcp-token: $(date '+%Y-%m-%d %H:%M:%S') $*"; }

notify_reauth() {
    command -v osascript >/dev/null 2>&1 || return 0
    osascript -e 'display notification "gcloud needs a new login before the dev cluster can talk to Cloud Logging." with title "logagent: token refresh stopped"' \
        >/dev/null 2>&1 || true
}

trim_log() {
    [ -f "$LOG" ] || return 0
    [ "$(wc -c < "$LOG")" -gt "$LOG_MAX" ] || return 0
    tail -n 200 "$LOG" > "$LOG.trim" && cat "$LOG.trim" > "$LOG" && rm -f "$LOG.trim"
}

mint() {
    if ! kubectl --context "$CONTEXT" get namespace "$NAMESPACE" >/dev/null 2>&1; then
        say "$CONTEXT/$NAMESPACE is not reachable; nothing to refresh"
        return 0
    fi

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT INT TERM

    if ! gcloud auth print-access-token --project "$PROJECT" > "$tmp/token.txt" 2>"$tmp/err"; then
        say "gcloud would not mint a token; run: gcloud auth login"
        sed 's/^/gcp-token:   /' "$tmp/err" >&2
        notify_reauth
        return 1
    fi
    [ -s "$tmp/token.txt" ] || { say "gcloud returned nothing"; return 1; }

    python3 - "$tmp/token.txt" "$tmp/token.json" "$LIFETIME" <<'PY'
import json, sys
token = open(sys.argv[1]).read().strip()
json.dump({"access_token": token, "expires_in": int(sys.argv[3]), "token_type": "Bearer"},
          open(sys.argv[2], "w"))
PY

    if kubectl --context "$CONTEXT" get secret gcp-token --namespace "$NAMESPACE" \
           -o jsonpath='{.data.token\.json}' 2>/dev/null | base64 -d > "$tmp/have.json" 2>/dev/null &&
       cmp -s "$tmp/have.json" "$tmp/token.json"; then
        say "$NAMESPACE/gcp-token already holds gcloud's current token"
        return 0
    fi

    kubectl --context "$CONTEXT" create secret generic gcp-token \
        --namespace "$NAMESPACE" \
        --from-file=token.json="$tmp/token.json" \
        --dry-run=client -o yaml | kubectl --context "$CONTEXT" apply -f - >/dev/null

    say "$NAMESPACE/gcp-token updated for $PROJECT (declared ${LIFETIME}s; Google's own expiry is about an hour)"
}

set_agent_path() {
    dirs=
    for t in gcloud kubectl python3; do
        p=$(command -v "$t") || { echo "gcp-token: $t is not on PATH" >&2; return 1; }
        d=$(dirname "$p")
        case ":$dirs:" in *":$d:"*) ;; *) dirs="${dirs:+$dirs:}$d" ;; esac
    done
    AGENT_PATH="$dirs:/usr/bin:/bin:/usr/sbin:/sbin"
}

case "${1:-mint}" in
mint)
    trim_log
    mint
    ;;

install)
    set_agent_path
    mkdir -p "$(dirname "$PLIST")" "$(dirname "$LOG")"
    cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>$REPO/scripts/gcp-token.sh</string>
  </array>
  <key>WorkingDirectory</key><string>$REPO</string>
  <key>StartInterval</key><integer>$INTERVAL</integer>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>$AGENT_PATH</string>
    <key>PROJECT</key><string>$PROJECT</string>
    <key>NAMESPACE</key><string>$NAMESPACE</string>
    <key>CONTEXT</key><string>$CONTEXT</string>
    <key>LIFETIME</key><string>$LIFETIME</string>
  </dict>
</dict>
</plist>
EOF
    launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
    launchctl bootstrap "$DOMAIN" "$PLIST"
    say "installed $LABEL: every ${INTERVAL}s, logging to $LOG"
    say "it has just run once; see: sh scripts/gcp-token.sh status"
    ;;

uninstall)
    launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
    rm -f "$PLIST"
    say "removed $LABEL; the log stays at $LOG"
    ;;

status)
    if launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
        say "$LABEL is installed, running every ${INTERVAL}s"
        launchctl print "$DOMAIN/$LABEL" |
            sed -nE 's/^[[:space:]]*(runs|last exit code) = /gcp-token:   \1 = /p'
    else
        say "$LABEL is not installed; run: sh scripts/gcp-token.sh install"
    fi
    if [ -f "$LOG" ]; then
        echo "gcp-token: --- last lines of $LOG ---"
        tail -n 6 "$LOG"
    fi
    ;;

*)
    echo "usage: gcp-token.sh [mint|install|uninstall|status]" >&2
    exit 2
    ;;
esac
