#!/bin/sh
# Creates a Google access token and stores it where the metadata stub serves
# it.
#
#   sh scripts/gcp-token.sh              create a token now
#   sh scripts/gcp-token.sh install      refresh the token on a timer
#   sh scripts/gcp-token.sh status       show whether the timer is installed
#                                        and its recent log
#   sh scripts/gcp-token.sh uninstall    remove the timer
#
# The Cloud Logging sink gets its credentials from a metadata server. kind has
# no metadata server, so deploy/dev/gcp-metadata.yaml provides a stub, and
# this script fills the stub's Secret. The token belongs to the account that
# `gcloud` is logged in as. That account needs roles/logging.logWriter on the
# project.
#
# The script never prints the token. The token goes from gcloud into a file
# and from there into the Secret. The script prints only metadata about it.
#
# The agent is told that the token is valid for half an hour, well within
# the hour that Google gives it. Nothing needs a restart, because nginx reads
# the file on every request and the kubelet refreshes the mount by itself.
#
# `install` runs this script on a timer. Google's token lasts about an hour.
# Only this workstation can create one, because gcloud's credentials are here
# and not in the cluster. So the timer runs here, as a launchd agent. The
# alternative is a CronJob in the cluster, but that needs a service account
# key in a Secret. Such a key never expires, which is worse than a token that
# expires every hour.
#
# The script cannot recover when gcloud's own login session expires. It
# reports that in the log and in a desktop notification, because nobody is
# watching the terminal at that point.
set -e

PROJECT=${PROJECT:-the-project-test-372213}
NAMESPACE=${NAMESPACE:-logagent-dev}
CONTEXT=${CONTEXT:-kind-logagent}
LIFETIME=${LIFETIME:-1800}

# The interval is two minutes because of gcloud's cache. `gcloud auth
# print-access-token` returns the token it already has, and creates a new one
# only after that one has expired. So the Secret always holds a token that
# expires at some point before the next run. Every hour there is a gap in
# which the stub serves an expired token while gcloud would return a valid
# one. The agent keeps its batch and retries, so nothing is dropped, but
# delivery stops during the gap. The gap lasts up to this interval plus the
# kubelet's mount refresh time. With 25 minutes the gap would be about a
# quarter of an hour. With two minutes it is about three minutes, and each
# run costs a quarter of a second of CPU.
#
# For the same reason, a run that finds the token unchanged writes nothing.
# The script updates the Secret only when the token is new, so the kubelet
# remounts it once an hour instead of thirty times.
INTERVAL=${INTERVAL:-120}

LABEL=dev.logagent.gcp-token
REPO=$(cd "$(dirname "$0")/.." && pwd)
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG=${LOG:-$HOME/Library/Logs/logagent-gcp-token.log}
LOG_MAX=${LOG_MAX:-65536}
DOMAIN="gui/$(id -u)"

# Prints a line with a timestamp. In the log, the timestamps show when the
# token was replaced and when a refresh failed.
say() { echo "gcp-token: $(date '+%Y-%m-%d %H:%M:%S') $*"; }

# Scheduled runs print only to the log. So the one failure that needs a
# person is also shown as a desktop notification.
notify_reauth() {
    command -v osascript >/dev/null 2>&1 || return 0
    osascript -e 'display notification "gcloud needs a new login before the dev cluster can talk to Cloud Logging." with title "logagent: token refresh stopped"' \
        >/dev/null 2>&1 || true
}

# A line every two minutes adds up to a few MB a year. The log is trimmed in
# place instead of rotated, because launchd keeps the file open in append
# mode. After a rename, launchd would keep writing to the old file, not to
# $LOG.
trim_log() {
    [ -f "$LOG" ] || return 0
    [ "$(wc -c < "$LOG")" -gt "$LOG_MAX" ] || return 0
    tail -n 200 "$LOG" > "$LOG.trim" && cat "$LOG.trim" > "$LOG" && rm -f "$LOG.trim"
}

mint() {
    # Check the cluster before calling gcloud. When the cluster is down,
    # this avoids creating a valid credential only to throw it away.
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

    # Use python rather than printf, so that the token is quoted as JSON
    # requires and is never passed as a shell word.
    python3 - "$tmp/token.txt" "$tmp/token.json" "$LIFETIME" <<'PY'
import json, sys
token = open(sys.argv[1]).read().strip()
json.dump({"access_token": token, "expires_in": int(sys.argv[3]), "token_type": "Bearer"},
          open(sys.argv[2], "w"))
PY

    # Compare with the current Secret instead of applying it blindly. Then
    # the log shows whether the token changed, and the mount is not touched
    # when the token is the same.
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

# Sets AGENT_PATH to the directories where the tools are found now. The
# launchd agent runs without a login shell, so it gets these directories
# instead of a guess. This runs before the plist is written. A `command -v`
# inside the heredoc's substitution would fail silently in a subshell, and
# the scheduled job could then not find gcloud.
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
    # Replace an installed agent instead of failing. So this command also
    # changes the interval or the project.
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
