#!/bin/sh
# Drive the local Linux build-and-test environment.
#
# logagent is Linux-only -- epoll, inotify, signalfd, /proc -- so it cannot be
# compiled on the macOS workstation at all. Everything therefore happens inside
# a single-node kind cluster on the local podman machine:
#
#   scripts/devpod.sh up             create the cluster, dev Loki and builder
#   scripts/devpod.sh run make test  compile and run the unit tests
#   scripts/devpod.sh check          the full pass: unit, integration, smoke,
#                                    loki-check, tls-check
#   scripts/devpod.sh sh             interactive shell in the builder
#   scripts/devpod.sh down           delete the cluster
#
# The checkout is bind-mounted the whole way down -- workstation, podman VM,
# kind node, builder pod -- so there is no copy step: edit here, compile there,
# and build/ appears in the working tree as if it had been built locally.
#
# Every kubectl call below names the kind context explicitly. This machine has
# several GKE clusters in its kubeconfig and a stray `kubectl apply` against one
# of them would be somebody's afternoon.
#
# Release binaries need none of this: `make static` cross-builds them with zig
# from any host.
set -e

CLUSTER=${LOGAGENT_KIND_CLUSTER:-logagent}
CTX="kind-$CLUSTER"
NS=${LOGAGENT_BUILD_NS:-logagent-build}
POD=${LOGAGENT_BUILD_POD:-builder}
REPO=$(cd "$(dirname "$0")/.." && pwd)

# kind speaks to docker unless told otherwise, and this machine has podman.
KIND_EXPERIMENTAL_PROVIDER=${KIND_EXPERIMENTAL_PROVIDER:-podman}
export KIND_EXPERIMENTAL_PROVIDER

k() { kubectl --context "$CTX" "$@"; }

# `kind get clusters` is unusable with podman 6.x: kind asks for the cluster
# label with a Go template that podman's newer `ps` output no longer satisfies
# (.Labels became a slice), and the command exits 125. Ask the engine for the
# node container ourselves instead.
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
        # The node config carries an absolute hostPath, which is this checkout
        # and nobody else's, so it is substituted rather than committed.
        tmp=$(mktemp)
        sed "s|__REPO__|$REPO|" "$REPO/deploy/dev/kind.yaml" > "$tmp"
        kind create cluster --config "$tmp"
        rm -f "$tmp"
    fi
    k apply -f "$REPO/deploy/dev/builder.yaml"
    k apply -f "$REPO/deploy/dev/loki.yaml"
    k -n "$NS" wait --for=condition=Ready "pod/$POD" --timeout=600s
    k -n loki-dev wait --for=condition=Available deploy/loki --timeout=600s
    echo "devpod: ready -- source at /work, Loki at http://loki.loki-dev:3100"
    ;;
run)
    shift
    [ $# -gt 0 ] || { echo "usage: devpod.sh run <command>" >&2; exit 2; }
    k -n "$NS" exec "$POD" -- sh -c "cd /work && $*"
    ;;
check)
    # What has to be green before a milestone counts as done.
    #
    # Built once, then run all at once. The five are independent -- separate
    # temporary trees, separate port ranges, separate Loki namespaces -- and
    # four of them are mostly waiting, so running them in sequence is most of
    # a minute of an idle machine. Output is printed per check when everything
    # is done, because five interleaved streams are unreadable.
    k -n "$NS" exec "$POD" -- sh -c 'cd /work &&
        make -j8 build/logagent build/unit_tests build/itest > /tmp/build.log 2>&1 ||
            { cat /tmp/build.log; exit 1; }

        ./build/unit_tests            > /tmp/c-unit.log  2>&1 & p1=$!
        ./build/itest build/logagent  > /tmp/c-itest.log 2>&1 & p2=$!
        sh tests/smoke.sh             > /tmp/c-smoke.log 2>&1 & p3=$!
        sh scripts/loki-check.sh      > /tmp/c-loki.log  2>&1 & p4=$!
        sh scripts/tls-check.sh       > /tmp/c-tls.log   2>&1 & p5=$!

        rc=0
        for p in $p1 $p2 $p3 $p4 $p5; do wait $p || rc=1; done
        cat /tmp/c-unit.log /tmp/c-itest.log /tmp/c-smoke.log /tmp/c-loki.log /tmp/c-tls.log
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
