#!/usr/bin/env bash
# Tests the Helm chart in a cluster. Installs charts/logagent into a new
# namespace of a kind cluster and checks that:
#   - the DaemonSet (and the control plane, if the values enable it) starts,
#     and `helm test` passes, so every pod serves /readyz and /metrics;
#   - a line logged by a pod in that namespace is printed by the agent on the
#     pod's node, with the pod's `app` label. The label comes from the
#     apiserver or from the control plane, depending on the values;
#   - an upgrade that changes only the chart version restarts no pod, and a
#     config change does.
# Then uninstalls the release and deletes the namespace it created.
#
#   scripts/chart-smoke.sh [--kube-context NAME] VALUES_FILE [helm install args ...]
#   e.g. scripts/chart-smoke.sh charts/logagent/ci/kind-values.yaml \
#          --set image.repository=localhost/logagent --set image.tag=dev
#
# The agents read only that namespace (config.input.include is set to it),
# from the beginning, and write to the default stdout sink. So the script
# looks for the line in `kubectl logs` of the agent.
#
# Safety: the script runs only against a kind cluster (the current context
# must be `kind-*`), unless a context is named with --kube-context or
# KUBE_CONTEXT. Every kubectl and helm call uses that context. The script
# stops if the namespace already exists, and its cleanup removes only what
# it created (the namespace and the release in it). Helm installs the
# LogConfig CRD from crds/ if the cluster does not have it, and never removes
# it.
#
# Environment:
#   KUBE_CONTEXT  kube context to use (same as --kube-context, any name)
#   NAMESPACE     namespace to create and delete (default
#                 logagent-smoke-<directory>-<values name>, e.g.
#                 logagent-smoke-ci-kind-controlplane)
#   KEEP=1        leave the namespace and release installed (for debugging)
# helm is the version pinned in tools/go.mod (scripts/tool). kubectl comes
# from PATH (the runner's kubectl in CI). The script also runs with macOS's
# bash 3.2.
set -euo pipefail

usage="usage: $0 [--kube-context NAME] VALUES_FILE [helm install args ...]"
CONTEXT=${KUBE_CONTEXT:-}
if [ "${1:-}" = --kube-context ]; then
  CONTEXT=${2:?$usage}
  shift 2
fi
VALUES=${1:?$usage}
shift
for a in "$@"; do
  case "$a" in
    --kube-context*|--kubeconfig*|--namespace*|-n)
      echo "$a: not as a helm argument (use --kube-context / KUBE_CONTEXT, KUBECONFIG, NAMESPACE)" >&2
      exit 2 ;;
  esac
done
VALUES=$(cd "$(dirname "$VALUES")" && pwd)/$(basename "$VALUES")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# Use the named context, or the current one if it is a kind cluster.
if [ -z "$CONTEXT" ]; then
  CONTEXT=$(kubectl config current-context 2>/dev/null) || CONTEXT=""
  case "$CONTEXT" in
    kind-?*) ;;
    *)
      echo "refusing to run: the current kube context ${CONTEXT:-(none)} is not a kind cluster (kind-*)." >&2
      echo "This script installs and deletes things; name a context explicitly with --kube-context or KUBE_CONTEXT to use another one." >&2
      exit 2 ;;
  esac
fi
kubectl config get-contexts "$CONTEXT" >/dev/null 2>&1 || {
  echo "kube context $CONTEXT does not exist" >&2
  exit 2
}
kubectl() { command kubectl --context "$CONTEXT" "$@"; }
helm() { "$ROOT/scripts/tool" helm --kube-context "$CONTEXT" "$@"; }

# The default namespace is logagent-smoke-<parent directory>-<file name
# without -values>, made into a valid DNS label. For example,
# charts/logagent/ci/kind-values.yaml gives logagent-smoke-ci-kind.
name=$(basename "$VALUES" .yaml)
name=$(basename "$(dirname "$VALUES")")-${name%-values}
name=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9-' '-')
NAMESPACE=${NAMESPACE:-$(printf 'logagent-smoke-%s' "$name" | cut -c1-63 | sed 's/-*$//')}
RELEASE=logagent
MARKER=smoke-marker
WORK=$(mktemp -d)
CREATED_NS=""

cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ -n "$CREATED_NS" ]; then
    echo "::group::cluster state (failure, exit $rc)"
    kubectl --namespace "$NAMESPACE" get all,configmap,secret,networkpolicy -o wide || true
    kubectl --namespace "$NAMESPACE" describe pods || true
    kubectl --namespace "$NAMESPACE" logs --all-containers --prefix --tail=100 \
      --selector app.kubernetes.io/instance="$RELEASE" || true
    echo "::endgroup::"
  fi
  # Remove only what this run created, never a namespace (or a release in
  # it) that existed before.
  if [ -n "$CREATED_NS" ] && [ "${KEEP:-0}" != 1 ]; then
    helm uninstall "$RELEASE" --namespace "$NAMESPACE" --wait >/dev/null 2>&1 || true
    kubectl delete namespace "$NAMESPACE" --wait=false >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK:?}"
  exit "$rc"
}
trap cleanup EXIT

if kubectl get namespace "$NAMESPACE" >/dev/null 2>&1; then
  echo "namespace $NAMESPACE already exists: refusing to touch it (set NAMESPACE to another name)" >&2
  exit 2
fi
kubectl create namespace "$NAMESPACE" >/dev/null
CREATED_NS=1

echo "::group::helm install ($(basename "$VALUES"), context $CONTEXT, namespace $NAMESPACE)"
helm install "$RELEASE" charts/logagent --namespace "$NAMESPACE" \
  --values "$VALUES" \
  --set-json "config.input.include=[{\"namespace\":\"$NAMESPACE\"}]" \
  "$@" --wait --timeout 5m
kubectl --namespace "$NAMESPACE" get pods -o wide
echo "::endgroup::"

echo "::group::helm test"
helm test "$RELEASE" --namespace "$NAMESPACE" --logs --timeout 3m
echo "::endgroup::"

# Starts a pod that logs one unique line. It uses the chart's test image,
# which is pinned by digest, so the script needs no image of its own.
image=$(helm get hooks "$RELEASE" --namespace "$NAMESPACE" | awk '$1 == "image:" { print $2; exit }')
[ -n "$image" ] || { echo "no test image in the release's hooks" >&2; exit 1; }
token="logagent-smoke-$(date +%s)-$$"
echo "::group::a line from a pod labelled app=$MARKER: $token"
kubectl --namespace "$NAMESPACE" run "$MARKER" --image="$image" --restart=Never \
  --labels "app=$MARKER" --overrides='{"apiVersion":"v1","spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"'"$MARKER"'","image":"'"$image"'","args":["sh","-c","echo '"$token"'; sleep 600"],"securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}}}]}}' \
  >/dev/null
kubectl --namespace "$NAMESPACE" wait --for=condition=Ready "pod/$MARKER" --timeout=2m >/dev/null
node=$(kubectl --namespace "$NAMESPACE" get pod "$MARKER" -o jsonpath='{.spec.nodeName}')
agent=$(kubectl --namespace "$NAMESPACE" get pods \
  --selector "app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/component=agent" \
  --field-selector "spec.nodeName=$node" -o jsonpath='{.items[0].metadata.name}')
[ -n "$agent" ] || { echo "no agent on node $node" >&2; exit 1; }
echo "the marker runs on $node, its agent is $agent"
found=""
for _ in $(seq 1 60); do
  kubectl --namespace "$NAMESPACE" logs "$agent" > "$WORK/agent.log" 2>/dev/null || true
  # No -q on the last grep. With -q it would stop reading early, the grep
  # before it would get SIGPIPE, and pipefail would fail the pipeline.
  if grep -F "$token" "$WORK/agent.log" | grep -F "\"pod\":\"$MARKER\"" | grep -F "\"app\":\"$MARKER\"" >/dev/null; then
    found=1
    break
  fi
  sleep 2
done
if [ -z "$found" ]; then
  echo "::error::the agent on $node did not print the marker's line with app=$MARKER within 2 minutes"
  echo "what it printed of the marker:"
  grep -F "$token" "$WORK/agent.log" || echo "(nothing)"
  exit 1
fi
grep -F "$token" "$WORK/agent.log" | head -1
echo "::endgroup::"

# Prints the generations of the DaemonSet and the control plane's
# Deployment. A generation increases when the object's spec changes, which
# includes the pod template. A change to the object's own labels does not
# increase it.
generations() {
  kubectl --namespace "$NAMESPACE" get daemonset,deployment \
    --selector "app.kubernetes.io/instance=$RELEASE" \
    -o jsonpath='{range .items[*]}{.kind}/{.metadata.name}={.metadata.generation} {end}'
}
echo "::group::an upgrade to a new chart version, and nothing else, rolls no pod"
before=$(generations)
cp -R charts/logagent "$WORK/chart"
sed -e 's/^version: .*/version: 99.99.99/' charts/logagent/Chart.yaml > "$WORK/chart/Chart.yaml"
helm upgrade "$RELEASE" "$WORK/chart" --namespace "$NAMESPACE" --reuse-values --wait --timeout 5m >/dev/null
after=$(generations)
echo "before: $before"
echo "after:  $after"
if [ "$before" != "$after" ]; then
  echo "::error::the chart version alone changed a pod template: the pods rolled"
  helm get manifest "$RELEASE" --namespace "$NAMESPACE" --revision 1 > "$WORK/r1.yaml"
  helm get manifest "$RELEASE" --namespace "$NAMESPACE" --revision 2 > "$WORK/r2.yaml"
  diff -u "$WORK/r1.yaml" "$WORK/r2.yaml" || true
  exit 1
fi
# Check that the test detects a rollout when there is one, using a config
# change.
helm upgrade "$RELEASE" "$WORK/chart" --namespace "$NAMESPACE" --reuse-values \
  --set config.telemetry.log_level=debug >/dev/null
changed=$(generations)
echo "config: $changed"
if [ "$changed" = "$after" ]; then
  echo "::error::a configuration change did not change the pod templates"
  exit 1
fi
echo "::endgroup::"

echo "chart smoke passed: $(basename "$VALUES")"
