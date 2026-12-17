#!/usr/bin/env bash
# Fails when a version that is pinned in more than one place differs between
# those places:
#
#   scripts/check-version-sync.sh
#
#   - the released version: .release-please-manifest.json = the chart's
#     version, appVersion and the image tag of its artifacthub.io/images
#     (charts/logagent/Chart.yaml). release-please updates all of them
#     together (release-please-config.json).
#   - the alert rules: charts/logagent/files/prometheus-rules.yaml (the
#     chart's PrometheusRule) = the logagent.rules.yml of
#     deploy/dev/prometheus.yaml and deploy/gke/prometheus.yaml
#   - the local toolchain image's tag: deploy/dev/builder.yaml = the
#     TOOLCHAIN defaults of Containerfile and Containerfile.glibc = the build
#     and import commands in deploy/dev/toolchain/Containerfile's header
#   - the `go` line of tools/kube-linter/go.mod: not newer than the one in
#     tools/go.mod, which sets the Go version that CI installs for both
#
# Every other pin is set in one place only: tools/go.mod,
# tools/images.Dockerfile, the toolchain's commits in its Containerfile, and
# the action SHAs, which zizmor checks. The script also runs with macOS's
# bash 3.2.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
# same LABEL VALUE...: prints ok if all values are identical and non-empty.
# Otherwise prints an error and sets fail.
same() {
  local label=$1 first=$2 v
  shift 2
  for v in "$first" "$@"; do
    if [ -z "$v" ] || [ "$v" != "$first" ]; then
      printf '::error::%s: %s\n' "$label" "$(printf "'%s' " "$first" "$@")"
      fail=1
      return
    fi
  done
  printf 'ok    %s: %s\n' "$label" "$first"
}
# Prints group 1 of the first match of an extended regex (sed -E), or "".
pick() { sed -nE "s|$1|\\1|p" "$2" | head -n 1; }
# Prints group 1 of every match of an extended regex, one per line.
pick_all() { sed -nE "s|$1|\\1|p" "$2"; }
# version_le A B: true if A <= B (dotted numeric versions).
version_le() { [ "$(printf '%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; }

same "released version (manifest, Chart.yaml version, appVersion, artifacthub.io/images)" \
  "$(pick '^ *"\.": *"([^"]+)".*' .release-please-manifest.json)" \
  "$(pick '^version: *([^ #]+).*' charts/logagent/Chart.yaml)" \
  "$(pick '^appVersion: *"?([^ "#]+)"?.*' charts/logagent/Chart.yaml)" \
  "$(pick '^ *image: ghcr\.io/[^/]+/logagent:([^ #]+) # x-release-please-version$' charts/logagent/Chart.yaml)"

# Prints the logagent.rules.yml block of a Prometheus ConfigMap, de-indented.
rules_of() {
  awk '/^  logagent\.rules\.yml: \|$/ { on = 1; next }
       on && (/^    / || /^$/) { print substr($0, 5); next }
       on { exit }' "$1" |
    awk '{ line[NR] = $0 } $0 != "" { last = NR } END { for (i = 1; i <= last; i++) print line[i] }'
}
for f in deploy/dev/prometheus.yaml deploy/gke/prometheus.yaml; do
  if diff -u charts/logagent/files/prometheus-rules.yaml <(rules_of "$f") > /dev/null; then
    printf 'ok    alert rules: %s = charts/logagent/files/prometheus-rules.yaml\n' "$f"
  else
    printf '::error::alert rules: %s differs from charts/logagent/files/prometheus-rules.yaml\n' "$f"
    diff -u charts/logagent/files/prometheus-rules.yaml <(rules_of "$f") | head -20
    fail=1
  fi
done

toolchain_tag='localhost/logagent-toolchain:([0-9]{4}-[0-9]{2}-[0-9]{2})'
# shellcheck disable=SC2046 # one argument per mention in the header
same "local toolchain image tag (builder.yaml, Containerfile, Containerfile.glibc, toolchain header)" \
  "$(pick "^ *image: *$toolchain_tag *\$" deploy/dev/builder.yaml)" \
  "$(pick "^ARG TOOLCHAIN=$toolchain_tag\$" Containerfile)" \
  "$(pick "^ARG TOOLCHAIN=$toolchain_tag\$" Containerfile.glibc)" \
  $(pick_all "^#.* $toolchain_tag.*" deploy/dev/toolchain/Containerfile)

tools_go=$(pick '^go ([0-9.]+)$' tools/go.mod)
linter_go=$(pick '^go ([0-9.]+)$' tools/kube-linter/go.mod)
if [ -n "$tools_go" ] && [ -n "$linter_go" ] && version_le "$linter_go" "$tools_go"; then
  printf 'ok    Go of tools/kube-linter (%s) <= tools/go.mod (%s)\n' "$linter_go" "$tools_go"
else
  printf '::error::tools/kube-linter/go.mod wants Go %s, newer than tools/go.mod'"'"'s %s, which CI installs\n' "$linter_go" "$tools_go"
  fail=1
fi

exit "$fail"
