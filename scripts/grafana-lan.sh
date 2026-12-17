#!/bin/sh
set -e

NAMESPACE=${NAMESPACE:-monitoring}
CONTEXT=${CONTEXT:-kind-logagent}
SERVICE=${SERVICE:-svc/grafana}

PORT=${PORT:-3000}
TARGET=${TARGET:-3000}

ADDRESS=${ADDRESS:-0.0.0.0}

NAME=${SERVICE#svc/}
LABEL=dev.logagent.$NAME-lan
REPO=$(cd "$(dirname "$0")/.." && pwd)
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG=${LOG:-$HOME/Library/Logs/logagent-$NAME-lan.log}
LOG_MAX=${LOG_MAX:-65536}
DOMAIN="gui/$(id -u)"

say() { echo "$NAME-lan: $(date '+%Y-%m-%d %H:%M:%S') $*"; }

lan_address() {
    for i in en0 en1 en2; do
        a=$(ipconfig getifaddr "$i" 2>/dev/null) && [ -n "$a" ] && { echo "$a"; return 0; }
    done
    echo ""
}

trim_log() {
    [ -f "$LOG" ] || return 0
    [ "$(wc -c < "$LOG")" -gt "$LOG_MAX" ] || return 0
    tail -n 200 "$LOG" > "$LOG.trim" && cat "$LOG.trim" > "$LOG" && rm -f "$LOG.trim"
}

set_agent_path() {
    p=$(command -v kubectl) || { echo "$NAME-lan: kubectl is not on PATH" >&2; return 1; }
    AGENT_PATH="$(dirname "$p"):/usr/bin:/bin:/usr/sbin:/sbin"
}

case "${1:-status}" in
run)
    trim_log
    exec kubectl --context "$CONTEXT" -n "$NAMESPACE" port-forward \
        --address "$ADDRESS" "$SERVICE" "$PORT:$TARGET"
    ;;

install)
    set_agent_path
    if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
        say "port $PORT is already listening here; installing anyway, but set PORT to"
        say "something else if the log below shows it could not bind:"
        lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | sed -n '2,4p' |
            sed "s/^/$NAME-lan:   /"
    fi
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
    <string>$REPO/scripts/grafana-lan.sh</string>
    <string>run</string>
  </array>
  <key>WorkingDirectory</key><string>$REPO</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>$AGENT_PATH</string>
    <key>CONTEXT</key><string>$CONTEXT</string>
    <key>NAMESPACE</key><string>$NAMESPACE</string>
    <key>SERVICE</key><string>$SERVICE</string>
    <key>PORT</key><string>$PORT</string>
    <key>TARGET</key><string>$TARGET</string>
    <key>ADDRESS</key><string>$ADDRESS</string>
    <key>LOG</key><string>$LOG</string>
  </dict>
</dict>
</plist>
EOF
    launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
    launchctl bootstrap "$DOMAIN" "$PLIST"
    say "installed $LABEL, listening on $ADDRESS:$PORT, logging to $LOG"
    lan=$(lan_address)
    [ -n "$lan" ] && say "on the phone: http://$lan:$PORT"
    say "there is no login at the other end: whoever reaches that port has the"
    say "run of $NAME, which includes every log line the cluster has collected"
    ;;

uninstall)
    launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
    rm -f "$PLIST"
    say "removed $LABEL; the log stays at $LOG"
    ;;

status)
    if launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
        say "$LABEL is installed, forwarding $NAMESPACE/$SERVICE to $ADDRESS:$PORT"
        tab=$(printf '\t')
        launchctl print "$DOMAIN/$LABEL" |
            sed -nE "s/^${tab}(runs|last exit code|state) = /$NAME-lan:   \\1 = /p"
        lan=$(lan_address)
        [ -n "$lan" ] && say "on the phone: http://$lan:$PORT"
    else
        say "$LABEL is not installed; run: sh scripts/grafana-lan.sh install"
    fi
    if [ -f "$LOG" ]; then
        echo "$NAME-lan: --- last lines of $LOG ---"
        tail -n 6 "$LOG"
    fi
    ;;

*)
    echo "usage: grafana-lan.sh [install|uninstall|status|run]" >&2
    exit 2
    ;;
esac
