#!/bin/sh
# Makes the dev cluster's Grafana reachable on this machine's LAN address, so
# that a phone on the same WLAN can open it.
#
#   sh scripts/grafana-lan.sh install      start it and keep it running
#   sh scripts/grafana-lan.sh status       show whether it runs, and the URL
#   sh scripts/grafana-lan.sh uninstall    stop and remove it
#   sh scripts/grafana-lan.sh run          run it in this terminal
#
# The script is named after Grafana, but every setting is a variable. The same
# script can also expose Kibana, under its own launchd label, and the two
# installs do not affect each other.
#
#   NAMESPACE=es-dev SERVICE=svc/kibana PORT=5601 TARGET=5601 \
#       sh scripts/grafana-lan.sh install
#
# The cluster is kind on a podman VM. The only port the node publishes to the
# host is the apiserver's. Adding another port means recreating the cluster,
# because kind sets a node's port mappings only at creation. So the script
# uses `kubectl port-forward`, which needs no port mapping. It uses the
# existing apiserver connection and listens on this machine.
#
# The downside is a process that must keep running. It also exits when the
# Grafana pod is replaced (by a rollout, a node restart or an eviction),
# because it forwards to a pod, not to the Service's address. launchd's
# KeepAlive handles this. When the forward exits, for any reason, launchd
# starts it again, and the phone's next request works.
#
# WHAT THIS EXPOSES. deploy/dev/grafana.yaml runs Grafana with anonymous
# access as Admin and basic auth off, so there is no login. Anyone who
# reaches this port is an administrator and can read everything Prometheus
# and Loki store, which is every log line the cluster collects. That is
# acceptable on a home WLAN and not on a shared or guest network. ADDRESS
# below controls who can connect.
set -e

NAMESPACE=${NAMESPACE:-monitoring}
CONTEXT=${CONTEXT:-kind-logagent}
SERVICE=${SERVICE:-svc/grafana}

# PORT is the local port and TARGET is the service port. They are separate
# because they can differ. k9s forwards Grafana to 127.0.0.1:3000 when someone
# opens it, and on macOS a second listener on port 3000 fails, even if it
# binds a different address. Setting PORT lets both run:
#
#   PORT=3300 sh scripts/grafana-lan.sh install
PORT=${PORT:-3000}
TARGET=${TARGET:-3000}

# The address to listen on. 0.0.0.0 means every interface of this machine,
# which keeps working when DHCP changes the LAN address. Setting the LAN
# address instead is narrower. Use it on a machine that is also on a VPN or a
# guest network:
#
#   ADDRESS=192.168.3.22 sh scripts/grafana-lan.sh install
ADDRESS=${ADDRESS:-0.0.0.0}

# The launchd label and the log file are named after the service, not after
# Grafana, because the script forwards any SERVICE. If two installs shared
# one label, each install would replace the other. With the default SERVICE,
# the label is dev.logagent.grafana-lan.
NAME=${SERVICE#svc/}
LABEL=dev.logagent.$NAME-lan
REPO=$(cd "$(dirname "$0")/.." && pwd)
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG=${LOG:-$HOME/Library/Logs/logagent-$NAME-lan.log}
LOG_MAX=${LOG_MAX:-65536}
DOMAIN="gui/$(id -u)"

say() { echo "$NAME-lan: $(date '+%Y-%m-%d %H:%M:%S') $*"; }

# Prints this machine's LAN address, the one to type into the phone. The
# socket binds to 0.0.0.0, but a client cannot connect to that address.
lan_address() {
    for i in en0 en1 en2; do
        a=$(ipconfig getifaddr "$i" 2>/dev/null) && [ -n "$a" ] && { echo "$a"; return 0; }
    done
    echo ""
}

# Keeps the last 200 lines once the log is larger than LOG_MAX. KeepAlive
# restarts the forward whenever it exits, and it exits every time the Grafana
# pod is replaced, so this log grows quickly.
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
    # Always print this warning. Both services this script forwards have no
    # authentication. Grafana runs anonymous access as Admin, and Kibana has
    # no users because its Elasticsearch has security turned off.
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
        # Match exactly one tab, not any indent, because the nested endpoint
        # and service sections also contain `state`, and those lines are not
        # the job's state.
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
