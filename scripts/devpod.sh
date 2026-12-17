#!/bin/sh
set -e

CLUSTER=${LOGAGENT_KIND_CLUSTER:-logagent}
CTX="kind-$CLUSTER"
NS=${LOGAGENT_BUILD_NS:-logagent-build}
POD=${LOGAGENT_BUILD_POD:-builder}
REPO=$(cd "$(dirname "$0")/.." && pwd)

KIND_EXPERIMENTAL_PROVIDER=${KIND_EXPERIMENTAL_PROVIDER:-podman}
export KIND_EXPERIMENTAL_PROVIDER

k() { kubectl --context "$CTX" "$@"; }

PID_LIMIT=16384

pid_limit_default() {
    [ "$(engine)" = podman ] || return 0
    podman machine ssh "grep -qs '^pids_limit = $PID_LIMIT\$' \
        /etc/containers/containers.conf.d/10-pids-limit.conf || \
        { sudo mkdir -p /etc/containers/containers.conf.d && \
          printf '[containers]\npids_limit = $PID_LIMIT\n' | \
          sudo tee /etc/containers/containers.conf.d/10-pids-limit.conf >/dev/null && \
          sudo systemctl restart podman.service; }" \
        >/dev/null 2>&1 || echo "devpod: could not set the machine's default pid limit" >&2
}

pid_limit() {
    [ "$(engine)" = podman ] || return 0
    for node in $(podman ps -a --filter "label=io.x-k8s.kind.cluster=$CLUSTER" \
                      --format '{{.Names}}' 2>/dev/null); do
        if [ "$(podman inspect "$node" --format '{{.HostConfig.PidsLimit}}' 2>/dev/null)" \
                 != "$PID_LIMIT" ]; then
            podman update --pids-limit "$PID_LIMIT" --health-cmd none --health-timeout 30s \
                "$node" >/dev/null 2>&1 || echo "devpod: could not raise $node's pid limit" >&2
        fi
    done
}

builder_exec() {
    k -n "$NS" exec "$POD" -- sh -c '
        log=/proc/1/fd/1
        rm -f /tmp/devpod.rc
        printf "\n=== devpod: %s\n" "$1" > $log
        cd /work || exit 1
        { ( eval "$1" ); echo $? > /tmp/devpod.rc; } 2>&1 | tee $log
        rc=$(cat /tmp/devpod.rc 2>/dev/null || echo 1)
        printf "=== devpod: exit %s\n" "$rc" > $log
        exit "$rc"
    ' -- "$1"
}

engine() { [ "$KIND_EXPERIMENTAL_PROVIDER" = podman ] && echo podman || echo docker; }
cluster_exists() {
    [ -n "$($(engine) ps -a --filter "label=io.x-k8s.kind.cluster=$CLUSTER" \
                          --format '{{.Names}}' 2>/dev/null)" ]
}

case "$1" in
up)
    if cluster_exists; then
        echo "devpod: cluster $CLUSTER already exists"
    else
        pid_limit_default
        tmp=$(mktemp)
        sed "s|__REPO__|$REPO|" "$REPO/deploy/dev/kind.yaml" > "$tmp"
        kind create cluster --config "$tmp"
        rm -f "$tmp"
    fi
    if [ "$(engine)" = podman ]; then
        podman machine ssh \
            'grep -q "^makestep 1 -1" /etc/chrony.conf 2>/dev/null || { echo "makestep 1 -1" | sudo tee -a /etc/chrony.conf >/dev/null && sudo systemctl restart chronyd; }' \
            >/dev/null 2>&1 || echo "devpod: could not adjust the VM clock policy" >&2
    fi
    pid_limit_default
    pid_limit
    if ! out=$(k apply -f "$REPO/deploy/dev/builder.yaml" 2>&1); then
        case "$out" in
            *"pod updates may not change"*)
                echo "devpod: builder spec changed; replacing the pod"
                k -n "$NS" delete pod "$POD" --ignore-not-found --wait=true
                k apply -f "$REPO/deploy/dev/builder.yaml"
                ;;
            *) echo "$out" >&2; exit 1 ;;
        esac
    else
        echo "$out"
    fi
    k apply -f "$REPO/deploy/dev/loki.yaml"
    k -n "$NS" wait --for=condition=Ready "pod/$POD" --timeout=600s
    k -n loki-dev wait --for=condition=Available deploy/loki --timeout=600s
    echo "devpod: ready -- source at /work, Loki at http://loki.loki-dev:3100"
    ;;
run)
    shift
    [ $# -gt 0 ] || { echo "usage: devpod.sh run <command>" >&2; exit 2; }
    pid_limit
    builder_exec "$*"
    ;;
check)
    pid_limit
    builder_exec '
        make -j"$(sh scripts/cpus.sh)" build/logagent build/unit_tests build/itest > /tmp/build.log 2>&1 ||
            { cat /tmp/build.log; exit 1; }

        ./build/unit_tests            > /tmp/c-unit.log  2>&1 & p1=$!
        ./build/itest build/logagent  > /tmp/c-itest.log 2>&1 & p2=$!
        sh tests/smoke.sh             > /tmp/c-smoke.log 2>&1 & p3=$!
        sh scripts/loki-check.sh      > /tmp/c-loki.log  2>&1 & p4=$!
        sh scripts/tls-check.sh       > /tmp/c-tls.log   2>&1 & p5=$!
        sh scripts/es-check.sh        > /tmp/c-es.log    2>&1 & p7=$!
        sh scripts/otel-check.sh      > /tmp/c-otel.log  2>&1 & p8=$!

        make fuzz-regress             > /tmp/c-fuzz.log  2>&1 & p6=$!

        rc=0
        for p in $p1 $p2 $p3 $p4 $p5 $p6 $p7 $p8; do wait $p || rc=1; done
        cat /tmp/c-unit.log /tmp/c-itest.log /tmp/c-smoke.log /tmp/c-loki.log \
            /tmp/c-es.log /tmp/c-otel.log /tmp/c-tls.log /tmp/c-fuzz.log
        exit $rc'
    ;;
sh)
    k -n "$NS" exec -it "$POD" -- bash
    ;;
down)
    kind delete cluster --name "$CLUSTER"
    ;;
*)
    echo "usage: devpod.sh {up|run <cmd>|check|sh|down}" >&2
    exit 2
    ;;
esac
