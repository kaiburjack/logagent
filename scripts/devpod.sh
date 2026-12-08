#!/bin/sh
# Drive the local Linux build-and-test environment.
#
# logagent is Linux-only -- epoll, inotify, signalfd, /proc -- so it cannot be
# compiled on the macOS workstation at all. Everything therefore happens inside
# a kind cluster on the local podman machine:
#
#   scripts/devpod.sh up             create the cluster, dev Loki and builder
#   scripts/devpod.sh run make test  compile and run the unit tests
#   scripts/devpod.sh check          the full pass: unit, integration, smoke,
#                                    loki-check, es-check, otel-check,
#                                    tls-check, fuzz-regress
#   scripts/devpod.sh sh             interactive shell in the builder
#
# Everything `run` and `check` do is mirrored into the builder's container log,
# so `kubectl logs -f -n logagent-build builder` -- or k9s -- is a live view of
# what the pod is being asked to do.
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
# Release binaries come out of the same builder: `devpod.sh run make static`
# cross-compiles both architectures with its clang, and Containerfile builds
# the shipping image from the same toolchain.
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

# podman caps a container at 2048 tasks, and this cluster idles around 1900:
# one rollout burst -- two varnishd generations at ~200 threads each, a JVM
# booting -- and clone() fails node-wide, which surfaces as runc "Resource
# temporarily unavailable", varnishd children dying in pthread_create, and an
# integration run that cannot fork the agent it is meant to be testing. Docker
# sets no such default, so only podman needs any of this.
#
# Two settings, answering two different questions.
PID_LIMIT=16384

# What a node created from here on is born with. The API service inside the VM
# resolves containers.conf -- not the client on this side -- so it is restarted
# when the file is written, or the setting would not be seen until the VM next
# boots. Only `up` needs this: it is the only thing here that creates a node,
# and it is a round trip to the VM.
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

# What the node in front of us has. A node keeps the limit it was created with,
# wherever its cgroup has been poked since, because podman writes the stored
# figure again every time the container starts -- so the stored figure is what
# has to change, and `podman update` is what changes it, applying to the
# running cgroup at the same time.
#
# It also validates the healthcheck fields on every update and refuses a
# container whose timeout is zero, which is every container that has no
# healthcheck, this node included. Naming the healthcheck the node actually
# has -- none -- is what gets past that.
#
# Called by everything that talks to the cluster. It is one inspect, 80ms, when
# the limit is already right; the alternative is finding out it is wrong from a
# test suite that fails three scenarios in and does not say why.
pid_limit() {
    [ "$(engine)" = podman ] || return 0
    # Every node, not only the control plane: the builder is pinned to a
    # worker, and it is the builder's clone() calls that fail first.
    for node in $(podman ps -a --filter "label=io.x-k8s.kind.cluster=$CLUSTER" \
                      --format '{{.Names}}' 2>/dev/null); do
        if [ "$(podman inspect "$node" --format '{{.HostConfig.PidsLimit}}' 2>/dev/null)" \
                 != "$PID_LIMIT" ]; then
            podman update --pids-limit "$PID_LIMIT" --health-cmd none --health-timeout 30s \
                "$node" >/dev/null 2>&1 || echo "devpod: could not raise $node's pid limit" >&2
        fi
    done
}

# Runs a command in the builder, mirroring it and everything it prints into the
# container's own log.
#
# `kubectl exec` starts a process whose output goes down the exec stream and
# nowhere else, so a pod whose entire purpose is running our commands has a log
# that stops talking after startup -- which is exactly when somebody looks at
# it. Writing to /proc/1/fd/1 puts it where `kubectl logs builder` and k9s can
# see it, and tee keeps it on our terminal too.
#
# The exit status has to survive the pipe, and POSIX sh has no pipefail: the
# status is stashed in a file and read back afterwards. The command runs inside
# its own ( ) because the pipe already makes a subshell of the braces -- a
# command ending in `exit`, which is how `check` reports, would otherwise take
# that subshell down with it and leave the status file holding whatever the
# previous run put there. Hence also the rm: a missing file is a failure, not
# an invitation to report the last command's success again.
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
        # The machine default has to be in place before the nodes are
        # created: a node is born with the limit of its moment.
        pid_limit_default
        tmp=$(mktemp)
        sed "s|__REPO__|$REPO|" "$REPO/deploy/dev/kind.yaml" > "$tmp"
        kind create cluster --config "$tmp"
        rm -f "$tmp"
    fi
    if [ "$(engine)" = podman ]; then
        # The podman VM's clock pauses while the host sleeps, and chrony's
        # default step policy then leaves it hours behind -- Prometheus
        # stamps samples in the past (the dashboard reads "no data") and the
        # eventual correction fires every liveness deadline at once. Always
        # stepping keeps a wake-up boring.
        podman machine ssh \
            'grep -q "^makestep 1 -1" /etc/chrony.conf 2>/dev/null || { echo "makestep 1 -1" | sudo tee -a /etc/chrony.conf >/dev/null && sudo systemctl restart chronyd; }' \
            >/dev/null 2>&1 || echo "devpod: could not adjust the VM clock policy" >&2
    fi
    pid_limit_default
    pid_limit
    # A Pod's spec is immutable apart from its image, so a builder created
    # before a change to this manifest cannot be updated into the new one --
    # apply fails and says so. Replace it instead: it holds nothing but a
    # bind mount of the checkout.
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
    # What has to be green before a milestone counts as done.
    #
    # Built once, then run all at once. The eight are independent -- separate
    # temporary trees, separate port ranges, separate namespaces and indices --
    # and most of them are mostly waiting, so running them in sequence is most
    # of a minute of an idle machine. Output is printed per check when
    # everything is done, because eight interleaved streams are unreadable.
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

        # The fuzz regressions: every input that ever found something, replayed
        # once. Seconds, not minutes -- `make fuzz` is the search, this is only
        # the memory of what the search already turned up.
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
