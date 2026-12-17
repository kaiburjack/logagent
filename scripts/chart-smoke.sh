#!/usr/bin/env bash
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
