#!/bin/sh
# Controls the local Linux build and test environment.
#
# logagent is Linux-only (epoll, inotify, signalfd, /proc), so it does not
# compile on the macOS workstation. All builds and tests run inside a kind
# cluster on the local podman machine:
#
#   scripts/devpod.sh up             create the cluster, dev Loki and builder
#   scripts/devpod.sh run make test  compile and run the unit tests
#   scripts/devpod.sh check          run everything: unit, integration, smoke,
#                                    loki-check, es-check, otel-check,
#                                    tls-check, fuzz-regress
#   scripts/devpod.sh sh             interactive shell in the builder
#   scripts/devpod.sh down           delete the cluster
#
# `run` and `check` copy their commands and output into the builder's
# container log. So `kubectl logs -f -n logagent-build builder`, or k9s,
# shows live what the pod is running.
#
# The checkout is bind-mounted through every layer: workstation, podman VM,
# kind node and builder pod. So there is no copy step. Edit here and compile
# there, and build/ appears in the working tree as if it was built locally.
#
# Every kubectl call below names the kind context explicitly. This machine has
# several GKE clusters in its kubeconfig, and a stray `kubectl apply` to one of
# them could cost hours to repair.
#
# Release binaries come from the same builder. `devpod.sh run make static`
# cross-compiles both architectures with its clang, and Containerfile builds
# the release image with the same toolchain.
set -e

CLUSTER=${LOGAGENT_KIND_CLUSTER:-logagent}
CTX="kind-$CLUSTER"
NS=${LOGAGENT_BUILD_NS:-logagent-build}
POD=${LOGAGENT_BUILD_POD:-builder}
REPO=$(cd "$(dirname "$0")/.." && pwd)

# kind uses docker by default, and this machine has podman.
KIND_EXPERIMENTAL_PROVIDER=${KIND_EXPERIMENTAL_PROVIDER:-podman}
export KIND_EXPERIMENTAL_PROVIDER

k() { kubectl --context "$CTX" "$@"; }

# podman limits a container to 2048 tasks, and this cluster uses about 1900
# when idle. One burst during a rollout, such as two varnishd generations at
# ~200 threads each plus a JVM starting, makes clone() fail on the whole node.
# This shows up as runc "Resource temporarily unavailable", varnishd children
# dying in pthread_create, and an integration run that cannot fork the agent
# it tests. Docker sets no such default, so only podman needs this.
#
# There are two settings: the default for new nodes (pid_limit_default) and
# the limit of existing nodes (pid_limit).
PID_LIMIT=16384

# Sets the pid limit that new nodes get. The API service inside the VM reads
# containers.conf, not the client on this side. So this function restarts the
# service after it writes the file. Otherwise the setting would only take
# effect at the next VM boot. Only `up` calls this, because only `up` creates
# nodes, and the call costs a round trip to the VM.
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

# Sets the pid limit of existing nodes. A node keeps the limit it was
# created with, even if its cgroup was changed later, because podman writes
# the stored value again every time the container starts. So the stored value
# must change. `podman update` changes it, and also applies it to the running
# cgroup.
#
# `podman update` also validates the healthcheck fields, and it rejects a
# container whose healthcheck timeout is zero. A container without a
# healthcheck has a zero timeout, and the kind nodes have no healthcheck.
# Passing the node's actual healthcheck, which is none, avoids the error.
#
# Every command that uses the cluster calls this. When the limit is already
# right, it costs one inspect, about 80ms. Without it, a wrong limit shows up
# as a test suite that fails a few scenarios in, with no clear reason.
pid_limit() {
    [ "$(engine)" = podman ] || return 0
    # Check every node, not only the control plane. The builder is pinned to
    # a worker, and the builder's clone() calls fail first.
    for node in $(podman ps -a --filter "label=io.x-k8s.kind.cluster=$CLUSTER" \
                      --format '{{.Names}}' 2>/dev/null); do
        if [ "$(podman inspect "$node" --format '{{.HostConfig.PidsLimit}}' 2>/dev/null)" \
                 != "$PID_LIMIT" ]; then
            podman update --pids-limit "$PID_LIMIT" --health-cmd none --health-timeout 30s \
                "$node" >/dev/null 2>&1 || echo "devpod: could not raise $node's pid limit" >&2
        fi
    done
}

# Runs a command in the builder, and copies the command and all its output
# into the container's own log.
#
# `kubectl exec` sends a process's output only to the exec stream. So without
# this, the builder's log would show nothing after startup, although running
# commands is the pod's only job. Writing to /proc/1/fd/1 makes the output
# visible to `kubectl logs builder` and k9s, and tee also prints it on the
# local terminal.
#
# The exit status must survive the pipe, and POSIX sh has no pipefail. So the
# status is saved to a file and read back afterwards. The command runs in its
# own ( ) because the pipe already runs the braces in a subshell. A command
# that ends with `exit`, as `check` does, would otherwise end that subshell
# too. The status file would then still hold the previous run's status. For
# the same reason the file is removed first, so a missing file counts as a
# failure and never repeats the last command's success.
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

# `kind get clusters` does not work with podman 6.x. kind reads the cluster
# label with a Go template that does not match podman's newer `ps` output
# (.Labels is now a slice), and the command exits 125. So these functions ask
# the engine for the node containers directly.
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
        # The node config contains an absolute hostPath to this checkout, which
        # differs on every machine. So the path is substituted here, not
        # committed. The machine default must be set before the nodes are
        # created, because a node keeps the limit it was created with.
        pid_limit_default
        tmp=$(mktemp)
        sed "s|__REPO__|$REPO|" "$REPO/deploy/dev/kind.yaml" > "$tmp"
        kind create cluster --config "$tmp"
        rm -f "$tmp"
    fi
    if [ "$(engine)" = podman ]; then
        # The podman VM's clock stops while the host sleeps. With chrony's
        # default step policy, the clock then stays hours behind. Prometheus
        # stamps samples in the past, so the dashboard shows "no data", and
        # the later correction triggers every liveness deadline at once.
        # Always stepping the clock avoids both problems after a wake-up.
        podman machine ssh \
            'grep -q "^makestep 1 -1" /etc/chrony.conf 2>/dev/null || { echo "makestep 1 -1" | sudo tee -a /etc/chrony.conf >/dev/null && sudo systemctl restart chronyd; }' \
            >/dev/null 2>&1 || echo "devpod: could not adjust the VM clock policy" >&2
    fi
    pid_limit_default
    pid_limit
    # A Pod's spec cannot change except for its image. So a builder created
    # before a change to this manifest cannot be updated, and apply fails
    # with an error. In that case the pod is replaced. This is safe because
    # it holds only a bind mount of the checkout.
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
    # Runs the checks that must pass before a milestone is done.
    #
    # Builds once, then runs all eight checks in parallel. They are
    # independent: each has its own temporary tree, port range, namespace and
    # index. Most of them spend most of their time waiting, so running them
    # one after another would leave the machine idle for most of a minute.
    # The output of each check is printed after all are done, because eight
    # interleaved streams are unreadable.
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

        # The fuzz regressions replay once every input that ever found a bug.
        # This takes seconds, not minutes. `make fuzz` searches for new
        # inputs, and this only replays the ones already found.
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
