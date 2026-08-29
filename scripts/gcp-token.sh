#!/bin/sh
# Mints a Google access token and puts it where the metadata stub serves it.
#
#   sh scripts/gcp-token.sh              mint one now
#   sh scripts/gcp-token.sh install      keep it minted, unattended
#   sh scripts/gcp-token.sh status       is it installed, and what has it done
#   sh scripts/gcp-token.sh uninstall    stop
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
# mark and always gets a live token, whether or not this has been re-run.
# Nothing needs a restart, because nginx reads the file per request and the
# kubelet refreshes the mount on its own.
#
# `install` puts that on a timer. Google's token lasts about an hour and this
# is the only thing that can mint one -- gcloud's credentials live on this
# workstation and not in the cluster -- so the timer runs here, as a launchd
# agent, every 25 minutes. The alternative would be a CronJob inside the
# cluster, which would need a service account key in a Secret: a credential
# with no expiry at all, standing in for one that expires hourly. That is a
# worse thing to leave lying around than the problem it solves.
#
# The one failure it cannot work around is gcloud's own session expiring.
# There is nothing to do about that but say so, which it does in the log and
# in a notification, because by then nobody is watching the terminal.
set -e

PROJECT=${PROJECT:-the-project-test-372213}
NAMESPACE=${NAMESPACE:-logagent-dev}
CONTEXT=${CONTEXT:-kind-logagent}
LIFETIME=${LIFETIME:-1800}

# 25 minutes: the Secret then holds a token with at least half of Google's hour
# still on it, which covers a slept laptop, the kubelet's own mount refresh,
# and a run that fails outright.
INTERVAL=${INTERVAL:-1500}

LABEL=dev.logagent.gcp-token
REPO=$(cd "$(dirname "$0")/.." && pwd)
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG=${LOG:-$HOME/Library/Logs/logagent-gcp-token.log}
LOG_MAX=${LOG_MAX:-65536}
DOMAIN="gui/$(id -u)"

# Every line is stamped. Interactively that is mild noise; in the log it is the
# history of a credential -- when it was replaced and when it could not be.
say() { echo "gcp-token: $(date '+%Y-%m-%d %H:%M:%S') $*"; }

# The scheduled runs are silent by construction, so the one failure that needs
# a person gets said somewhere a person will see it.
notify_reauth() {
    command -v osascript >/dev/null 2>&1 || return 0
    osascript -e 'display notification "gcloud needs a new login before the dev cluster can talk to Cloud Logging." with title "logagent: token refresh stopped"' \
        >/dev/null 2>&1 || true
}

# Two lines every 25 minutes is 4 MB a year. Trimmed in place rather than
# rotated, because launchd holds this file open in append mode and a rename
# would leave it writing to something nobody can find.
trim_log() {
    [ -f "$LOG" ] || return 0
    [ "$(wc -c < "$LOG")" -gt "$LOG_MAX" ] || return 0
    tail -n 200 "$LOG" > "$LOG.trim" && cat "$LOG.trim" > "$LOG" && rm -f "$LOG.trim"
}

mint() {
    # Asked before gcloud is, so that a run against a cluster that is not up
    # does not mint a live credential only to throw it away.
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

    # Built with python rather than printf so the token is quoted as JSON
    # demands and never travels through a shell word.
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

    say "$NAMESPACE/gcp-token updated for $PROJECT (declared ${LIFETIME}s; Google's own expiry is about an hour)"
}

# The agent runs without a login shell, so it is handed the directories the
# tools were actually found in here rather than a guess at where they live.
# Resolved into AGENT_PATH before the plist is written: a `command -v` that
# came up empty inside the heredoc's substitution would be a subshell failing
# quietly, and the result would be a scheduled job that cannot find gcloud.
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
    # Replacing an installed one rather than failing on it, so this is the
    # command for changing the interval or the project too.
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
