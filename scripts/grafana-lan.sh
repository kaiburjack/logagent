#!/bin/sh
# Puts the dev cluster's Grafana on this machine's LAN address, so a phone on
# the same WLAN can open it.
#
#   sh scripts/grafana-lan.sh install      keep it up
#   sh scripts/grafana-lan.sh status       is it up, and at what URL
#   sh scripts/grafana-lan.sh uninstall    take it down
#   sh scripts/grafana-lan.sh run          hold it open in this terminal
#
# It is named after Grafana because that is what it was written for, but every
# part of it is a variable: the same script puts Kibana on the same WLAN, under
# its own launchd label, without either install disturbing the other.
#
#   NAMESPACE=es-dev SERVICE=svc/kibana PORT=5601 TARGET=5601 \
#       sh scripts/grafana-lan.sh install
#
# The cluster is kind on a podman VM, and the only port the node publishes to
# the host is the apiserver's -- adding another means recreating the cluster,
# because kind fixes a node's port mappings at creation. So the hop to the LAN
# is `kubectl port-forward`, which needs no mapping at all: it rides the
# apiserver connection this machine already has and listens here.
#
# What that costs is a process that has to keep running, and one that does not
# survive the Grafana pod being replaced -- a rollout, a node restart, an
# eviction -- because the forward is to a pod and not to the Service's address.
# launchd's KeepAlive is the whole answer: when the forward exits, for any
# reason, it is started again, and the phone's next request works.
#
# WHAT THIS EXPOSES. deploy/dev/grafana.yaml runs Grafana with anonymous access
# as Admin and basic auth off, so there is no login: whoever reaches this port
# is an administrator, and can read everything Prometheus and Loki hold, which
# is every log line the cluster collects. That is a fine trade on a home WLAN
# and a bad one on a shared or guest network. ADDRESS below is what decides who
# can try.
set -e

NAMESPACE=${NAMESPACE:-monitoring}
CONTEXT=${CONTEXT:-kind-logagent}
SERVICE=${SERVICE:-svc/grafana}

# The port here and the port there, separately, because they are not the same
# question. k9s forwards Grafana to 127.0.0.1:3000 whenever somebody opens it,
# and a second listener on 3000 -- even one bound to a different address --
# does not get the port on macOS. Leaving this settable is what lets both
# exist:
#
#   PORT=3300 sh scripts/grafana-lan.sh install
PORT=${PORT:-3000}
TARGET=${TARGET:-3000}

# What to listen on. 0.0.0.0 is every interface this machine has, which is the
# setting that survives the LAN address changing under DHCP. Naming the LAN
# address instead is the narrower choice, and the one to make on a machine that
# is also on a VPN or a guest network:
#
#   ADDRESS=192.168.3.22 sh scripts/grafana-lan.sh install
ADDRESS=${ADDRESS:-0.0.0.0}

# The launchd label and the log beside it are named after the service rather
# than after Grafana, because nothing below is about Grafana: it forwards
# whatever SERVICE names, and two of these sharing one label would be one
# install that kept replacing itself. With the default SERVICE the name comes
# out as it always did, so an install made before this still answers to it.
NAME=${SERVICE#svc/}
LABEL=dev.logagent.$NAME-lan
REPO=$(cd "$(dirname "$0")/.." && pwd)
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG=${LOG:-$HOME/Library/Logs/logagent-$NAME-lan.log}
LOG_MAX=${LOG_MAX:-65536}
DOMAIN="gui/$(id -u)"

say() { echo "$NAME-lan: $(date '+%Y-%m-%d %H:%M:%S') $*"; }

# This machine's address on the LAN, which is the one to type into the phone.
# 0.0.0.0 is what the socket binds to and not somewhere anything can connect.
lan_address() {
    for i in en0 en1 en2; do
        a=$(ipconfig getifaddr "$i" 2>/dev/null) && [ -n "$a" ] && { echo "$a"; return 0; }
    done
    echo ""
}

# KeepAlive restarts the forward whenever it exits, and it exits every time the
# Grafana pod is replaced, so this file fills faster than most.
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
    # Not a footnote. Both things this forwards are unauthenticated: Grafana
    # runs anonymous access as Admin, and Kibana has nobody to authenticate
    # against because the Elasticsearch under it has security off.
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
        # One tab, not any indent: the nested endpoint and service sections
        # repeat `state` and would be reported as if they were the job's.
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
