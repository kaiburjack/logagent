#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

cd "$(dirname "$0")/.."
CHART=charts/logagent
tool() { scripts/tool "$@"; }

KUBE_VERSIONS=(1.35.11 1.36.7 1.37.3)
K8S_SCHEMAS_REF=e62c03bd5a52fd34ff6ac28d083e2a300e0ae7c1
CRD_SCHEMAS_REF=b47880ea17febcd167ee477066b2dee882a5c37a
SCHEMA_K8S="https://raw.githubusercontent.com/yannh/kubernetes-json-schema/$K8S_SCHEMAS_REF/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json"
SCHEMA_CRD="https://raw.githubusercontent.com/datreeio/CRDs-catalog/$CRD_SCHEMAS_REF/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
chmod 755 "$WORK"
cache=()
if [ -n "${KUBECONFORM_CACHE:-}" ]; then
  mkdir -p "$KUBECONFORM_CACHE"
  cache=(-cache "$KUBECONFORM_CACHE")
fi
engine=${CONTAINER_ENGINE:-docker}
if [ -z "${LOGAGENT_IMAGE:-}" ]; then
  echo "::warning::LOGAGENT_IMAGE is not set: the rendered configs are not checked by the agent"
fi

config_of() {
  awk '/^  config.yaml: \|$/ { on = 1; next } on && /^    / { print substr($0, 5); next } on { exit }' "$1"
}

check_config() {
  local file=$1
  shift
  [ -n "${LOGAGENT_IMAGE:-}" ] || return 0
  chmod 644 "$file"
  "$engine" run --rm --network none --user 65532:65532 -v "$WORK:/cfg:ro" \
    "$LOGAGENT_IMAGE" "$@" -t -c "/cfg/$(basename "$file")"
}

versioned_selectors() {
  if ! awk '
    { indent = match($0, /[^ ]/) - 1 }
    on && indent <= at { on = 0 }
    on && /app\.kubernetes\.io\/version|helm\.sh\/chart/ { print FILENAME ":" NR ": " $0; bad = 1 }
    !on && /^ *(- )?(selector|matchLabels|podSelector|labelSelector):/ { on = 1; at = indent }
    END { exit bad }' "$1"; then
    echo "::error file=$CHART::a selector holds a version label: it would stop matching on every upgrade"
    exit 1
  fi
}

for v in default "$CHART"/ci/*-values.yaml "$CHART"/tests/values/*.yaml; do
  args=()
  [ "$v" = default ] || args=(-f "$v")
  name=$(basename "$v" .yaml)
  echo "::group::$name: helm lint, kubeconform, kube-linter, logagent -t"
  tool helm lint --strict "$CHART" ${args[@]+"${args[@]}"}
  for k in "${KUBE_VERSIONS[@]}"; do
    tool helm template logagent "$CHART" --namespace logagent --kube-version "$k" \
      ${args[@]+"${args[@]}"} > "$WORK/$name-$k.yaml"
    tool kubeconform -strict -summary -kubernetes-version "$k" ${cache[@]+"${cache[@]}"} \
      -schema-location "$SCHEMA_K8S" -schema-location "$SCHEMA_CRD" "$WORK/$name-$k.yaml"
  done
  tool kube-linter lint --config .kube-linter.yaml "$WORK/$name-$k.yaml"
  versioned_selectors "$WORK/$name-$k.yaml"
  tool helm template logagent "$CHART" --namespace logagent ${args[@]+"${args[@]}"} \
    --show-only templates/configmap.yaml > "$WORK/$name-cm.yaml"
  config_of "$WORK/$name-cm.yaml" > "$WORK/$name-agent.yaml"
  check_config "$WORK/$name-agent.yaml"
  if tool helm template logagent "$CHART" --namespace logagent ${args[@]+"${args[@]}"} \
      --show-only templates/controlplane-configmap.yaml > "$WORK/$name-cpcm.yaml" 2>/dev/null; then
    config_of "$WORK/$name-cpcm.yaml" > "$WORK/$name-cp.yaml"
    check_config "$WORK/$name-cp.yaml" --control-plane
  fi
  echo "::endgroup::"
done

echo "::group::a chart version alone rolls no pod"
cp -R "$CHART" "$WORK/bumped"
sed -E 's/^(version|appVersion): .*/\1: "99.99.99"/' "$CHART/Chart.yaml" > "$WORK/bumped/Chart.yaml"
without_metadata() { awk '/^metadata:/ { skip = 1; next } skip && /^[^ ]/ { skip = 0 } !skip'; }
for pin in image.tag=1.2.3 "image.digest=sha256:$(printf '%064d' 0)"; do
  for t in templates/daemonset.yaml templates/controlplane-deployment.yaml; do
    for c in "$CHART" "$WORK/bumped"; do
      tool helm template logagent "$c" --namespace logagent --set "$pin" \
        --set controlPlane.enabled=true --set controlPlane.token.existingSecret=cp-token \
        --show-only "$t" | without_metadata > "$WORK/pods-$(basename "$c").yaml"
    done
    if ! diff -u "$WORK/pods-logagent.yaml" "$WORK/pods-bumped.yaml"; then
      echo "::error file=$CHART/$t::a new chart version alone changes the pod template ($pin): every pod would roll"
      exit 1
    fi
  done
done
echo "::endgroup::"

echo "::group::each dashboard's ConfigMap fits in the annotation an apply keeps of it"
tool helm template logagent "$CHART" --namespace logagent --set grafanaDashboard.enabled=true \
  --show-only templates/grafana-dashboard.yaml > "$WORK/dashboard.yaml"
if ! LC_ALL=C awk -v max=262144 '
    function said() { if (name != "") { printf "%s: %d of %d bytes\n", name, n, max; if (n > max) bad = 1 } }
    /^---$/ { said(); n = 0; name = ""; next }
    /^  name: / { name = $2 }
    { n += length($0) + 1; line = $0; n += gsub(/["\\]/, "", line); n += 5 * gsub(/[<>&]/, "", line) }
    END { said(); exit bad }' "$WORK/dashboard.yaml"; then
  echo "::error file=$CHART/files/dashboards::a dashboard's ConfigMap is too large to be applied with kubectl apply: its last-applied-configuration annotation would pass 262144 bytes"
  exit 1
fi
echo "::endgroup::"

echo "::group::helm-unittest"
tool helm-unittest --strict "$CHART"
echo "::endgroup::"

echo "::group::helm-docs"
cp "$CHART/README.md" "$WORK/README.md.before"
tool helm-docs --chart-search-root "$CHART" --log-level warning
if ! diff -u "$WORK/README.md.before" "$CHART/README.md"; then
  echo "::error file=$CHART/README.md::stale: regenerate it with helm-docs (done now in this checkout) and commit it"
  exit 1
fi
echo "::endgroup::"
echo "chart lint passed"
