{{/* Names and labels */}}
{{- define "logagent.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "logagent.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/* The namespace of every namespaced object */}}
{{- define "logagent.namespace" -}}
{{- default .Release.Namespace .Values.namespaceOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Name of the control plane's objects: <fullname>-control-plane */}}
{{- define "logagent.cpName" -}}
{{- printf "%s-control-plane" (include "logagent.fullname" . | trunc 49 | trimSuffix "-") }}
{{- end }}

{{/*
Name of a cluster-scoped object. It includes the namespace, because releases
in two namespaces can have the same name.
*/}}
{{- define "logagent.clusterName" -}}
{{- printf "%s-%s" (include "logagent.namespace" .root) .name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "logagent.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "logagent.labels" -}}
helm.sh/chart: {{ include "logagent.chart" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{ include "logagent.stableLabels" . }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/* Pod template labels: the stable labels, commonLabels and the image version */}}
{{- define "logagent.podLabels" -}}
{{ include "logagent.stableLabels" . }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- include "logagent.podVersionLabel" . }}
{{- end }}

{{/*
Labels that do not change with the chart version, for pod templates. A
changed label in a pod template restarts the pods. Pod templates add
logagent.podVersionLabel to these.
*/}}
{{- define "logagent.stableLabels" -}}
app.kubernetes.io/name: {{ include "logagent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: logagent
{{- end }}

{{- define "logagent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "logagent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: agent
{{- end }}

{{- define "logagent.cpSelectorLabels" -}}
app.kubernetes.io/name: {{ include "logagent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: control-plane
{{- end }}

{{- define "logagent.cpServiceAccountName" -}}
{{- if .Values.controlPlane.serviceAccount.create }}
{{- default (include "logagent.cpName" .) .Values.controlPlane.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.controlPlane.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Renders imagePullSecrets from `{name: ...}` entries or bare names */}}
{{- define "logagent.imagePullSecrets" -}}
{{- if .Values.imagePullSecrets -}}
imagePullSecrets:
{{- range .Values.imagePullSecrets }}
  - name: {{ if kindIs "map" . }}{{ .name }}{{ else }}{{ . }}{{ end }}
{{- end }}
{{- end }}
{{- end }}

{{- define "logagent.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "logagent.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Returns the image tag. This is image.tag if it is set. Otherwise, without a
digest, it is `default` (the chart's appVersion). With a digest and no tag,
it is empty, so that the pinned digest is the whole reference and a new chart
version does not change it. The tag may include the digest
("1.38.0@sha256:...", the form that Dependabot's docker ecosystem updates in
values.yaml).
*/}}
{{- define "logagent.imageTag" -}}
{{- $tag := toString (.image.tag | default "") }}
{{- if and (not $tag) (not .image.digest) }}{{ $tag = toString .default }}{{ end }}
{{- $tag }}
{{- end }}

{{/* Returns the image reference: repository[:tag][@digest] */}}
{{- define "logagent.imageRef" -}}
{{- $tag := include "logagent.imageTag" . }}
{{- $ref := .image.repository }}
{{- if $tag }}{{ $ref = printf "%s:%s" $ref $tag }}{{ end }}
{{- if .image.digest }}
{{- if contains "@" $tag }}{{ fail (printf "%s: the tag %q already has a digest; unset the digest" .image.repository $tag) }}{{ end }}
{{- $ref = printf "%s@%s" $ref .image.digest }}
{{- end }}
{{- $ref }}
{{- end }}

{{/*
The pods' app.kubernetes.io/version label: the tag of the image they run,
without the digest. It changes exactly when the image changes. It is set only
if the tag is a valid label value. It follows the image, not the chart,
because a pod template value that follows the chart would restart every pod
on a chart upgrade that changed nothing else. scripts/chart-lint.sh checks
that a chart upgrade alone does not change the pod templates.
*/}}
{{- define "logagent.podVersionLabel" -}}
{{- $tag := include "logagent.imageTag" (dict "image" .Values.image "default" .Chart.AppVersion) | splitList "@" | first }}
{{- if regexMatch "^[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$" $tag }}
app.kubernetes.io/version: {{ $tag | quote }}
{{- end }}
{{- end }}

{{/*
Converts an agent duration ("250ms", "5s", "10m", "2h") to milliseconds.
Returns "" for any other format.
*/}}
{{- define "logagent.ms" -}}
{{- $d := toString . }}
{{- if regexMatch "^[0-9]+(ms|s|m|h)$" $d }}
{{- $n := regexFind "^[0-9]+" $d | int64 }}
{{- $u := trimPrefix (toString $n) $d }}
{{- mul $n (get (dict "ms" 1 "s" 1000 "m" 60000 "h" 3600000) $u) }}
{{- end }}
{{- end }}

{{/*
Fails if the agent's startup probe can give up before the agent's first start
is done. The agent becomes Ready after it waits for the first pod list
(enrich.kubernetes.startup_grace) and scans its node, which this check allows
thirty seconds. If the probe gives up, the kubelet kills the agent, and the
next start waits as long again.
*/}}
{{- define "logagent.checkStartupProbe" -}}
{{- $c := .root.Values.config | default dict }}
{{- if ne (toString (dig "enrich" "kubernetes" "enabled" true $c)) "false" }}
{{- $graceSet := dig "enrich" "kubernetes" "startup_grace" "2s" $c }}
{{- $grace := include "logagent.ms" $graceSet }}
{{- $budget := mul (int64 (.probe.periodSeconds | default 10)) (int64 (.probe.failureThreshold | default 3)) }}
{{- if and $grace (lt (mul $budget 1000) (add (int64 $grace) 30000)) }}
{{- fail (printf "startupProbe allows %ds, and an agent's first start can take config.enrich.kubernetes.startup_grace (%s) and a scan of its node before it is ready: raise startupProbe.failureThreshold" $budget (toString $graceSet)) }}
{{- end }}
{{- end }}
{{- end }}

{{/* Returns "true" if the agents read pod metadata from the apiserver directly */}}
{{- define "logagent.agentsReadPods" -}}
{{- $on := dig "enrich" "kubernetes" "enabled" true (.Values.config | default dict) }}
{{- if and (ne (toString $on) "false") (not .Values.controlPlane.enabled) }}true{{ end }}
{{- end }}

{{/*
Returns "true" when the configuration reads namespace labels. That is when
config.enrich.kubernetes.namespaces is true, or when the control plane is
enabled and its own setting is true. Then the component that watches pods
also watches namespaces.
*/}}
{{- define "logagent.namespacesWatched" -}}
{{- $agents := dig "enrich" "kubernetes" "namespaces" false (.Values.config | default dict) }}
{{- $cp := dig "enrich" "kubernetes" "namespaces" false (.Values.controlPlane.config | default dict) }}
{{- if or (eq (toString $agents) "true") (and .Values.controlPlane.enabled (eq (toString $cp) "true")) }}true{{ end }}
{{- end }}

{{/*
The DaemonSet's update strategy. Fails if it sets maxSurge, because the new
agent on a node waits until the old one releases the position file, and a
surge deletes the old agent only after the new one is ready.
*/}}
{{- define "logagent.updateStrategy" -}}
{{- $s := .Values.updateStrategy | default dict }}
{{- $surge := toString (dig "rollingUpdate" "maxSurge" 0 $s) }}
{{- if not (has $surge (list "0" "0%")) }}
{{- fail (printf "updateStrategy.rollingUpdate.maxSurge (%s): two agents on a node share its position file, and the new one waits for the old one to stop, which a surge does only once the new one is ready: use maxUnavailable" $surge) }}
{{- end }}
{{- toYaml $s }}
{{- end }}

{{/* Node directory of the position file. It must be an absolute, clean path. */}}
{{- define "logagent.positionsHostPath" -}}
{{- $p := .Values.hostPaths.positions | default (printf "/var/lib/logagent/%s-%s" (include "logagent.namespace" .) (include "logagent.fullname" .)) }}
{{- if or (not (hasPrefix "/" $p)) (ne (clean $p) $p) }}
{{- fail (printf "hostPaths.positions (%s) must be an absolute, clean path" $p) }}
{{- end }}
{{- $p }}
{{- end }}

{{/* Container directories of the position file and of the control plane token */}}
{{- define "logagent.positionsDir" -}}/var/lib/logagent{{- end }}
{{- define "logagent.tokenDir" -}}/etc/logagent-cp{{- end }}

{{/* Name of the Secret with the control plane token, and the token's key */}}
{{- define "logagent.cpTokenSecretName" -}}
{{- .Values.controlPlane.token.existingSecret | default (printf "%s-token" (include "logagent.cpName" .)) }}
{{- end }}
{{- define "logagent.cpTokenKey" -}}
{{- ternary .Values.controlPlane.token.key "token" (not (empty .Values.controlPlane.token.existingSecret)) }}
{{- end }}

{{/*
Returns the control plane token that the chart generates. On upgrades it
reads the token from the live Secret with lookup. Otherwise it creates a new
random token. `helm template` cannot use lookup and gets a new token on every
render, so set controlPlane.token.existingSecret there. The token is cached
for the rest of the render, so that the Secret and the pods' checksums use the
same token.
*/}}
{{- define "logagent.cpToken" -}}
{{- if not (hasKey .Values "__logagentCpToken") }}
{{- $live := lookup "v1" "Secret" (include "logagent.namespace" .) (include "logagent.cpTokenSecretName" .) }}
{{- $t := "" }}
{{- if and $live $live.data (hasKey $live.data "token") }}
{{- $t = index $live.data "token" | b64dec }}
{{- else }}
{{- $t = randAlphaNum 48 }}
{{- end }}
{{- $_ := set .Values "__logagentCpToken" $t }}
{{- end }}
{{- get .Values "__logagentCpToken" }}
{{- end }}

{{/*
A checksum of the generated token, for the pods' checksum annotations, so that
a new token restarts the pods. Empty with an existingSecret.
*/}}
{{- define "logagent.cpTokenChecksum" -}}
{{- if and .Values.controlPlane.enabled (not .Values.controlPlane.token.existingSecret) }}
{{- printf "logagent-chart-checksum:%s" (include "logagent.cpToken" .) | sha256sum }}
{{- end }}
{{- end }}

{{/* The critical priority classes this release's pods use, for the ResourceQuota */}}
{{- define "logagent.criticalClasses" -}}
{{- $critical := list "system-node-critical" "system-cluster-critical" }}
{{- $used := list }}
{{- if has .Values.priorityClassName $critical }}{{ $used = append $used .Values.priorityClassName }}{{ end }}
{{- if and .Values.controlPlane.enabled (has .Values.controlPlane.priorityClassName $critical) }}
{{- $used = append $used .Values.controlPlane.priorityClassName }}
{{- end }}
{{- $used | uniq | toJson }}
{{- end }}

{{/*
Renders a value in the agent's YAML subset (docs/config.md, "The YAML
subset"):
- maps and sequences by indentation
- a sequence indented under its key (toYaml puts it at the key's indent,
  which the agent rejects)
- an empty map or sequence as `{}` or `[]`
- a string plain where the agent reads it back unchanged, and double quoted
  otherwise, with only the escapes the agent decodes
A null value drops the key, as in Helm's own value merging.
*/}}
{{- define "logagent.yaml" -}}
{{- include "logagent.yaml.map" (dict "v" . "i" 0) | trimPrefix "\n" }}
{{- end }}

{{- define "logagent.yaml.map" -}}
{{- $i := int .i }}
{{- range $k, $v := .v }}
{{- if not (kindIs "invalid" $v) }}
{{- printf "\n%s%s:%s" (repeat $i " ") (include "logagent.yaml.scalar" $k) (include "logagent.yaml.value" (dict "v" $v "i" $i)) }}
{{- end }}
{{- end }}
{{- end }}

{{- define "logagent.yaml.value" -}}
{{- $i := int .i }}
{{- if kindIs "map" .v }}
{{- $body := include "logagent.yaml.map" (dict "v" .v "i" (add $i 2)) }}
{{- if $body }}{{ $body }}{{ else }}{{ " {}" }}{{ end }}
{{- else if kindIs "slice" .v }}
{{- if .v }}{{ include "logagent.yaml.seq" (dict "v" .v "i" (add $i 2)) }}{{ else }}{{ " []" }}{{ end }}
{{- else }}
{{- printf " %s" (include "logagent.yaml.scalar" .v) }}
{{- end }}
{{- end }}

{{- define "logagent.yaml.seq" -}}
{{- $i := int .i }}
{{- $pad := repeat $i " " }}
{{- $inner := printf "\n%s" (repeat (int (add $i 2)) " ") }}
{{- range .v }}
{{- if kindIs "map" . }}
{{- $body := include "logagent.yaml.map" (dict "v" . "i" (add $i 2)) }}
{{- if $body }}
{{- printf "\n%s- %s" $pad (trimPrefix $inner $body) }}
{{- else }}
{{- printf "\n%s- {}" $pad }}
{{- end }}
{{- else if kindIs "slice" . }}
{{- fail (printf "a sequence inside a sequence (%v): the agent's configuration has none" .) }}
{{- else if kindIs "invalid" . }}
{{- fail "a null in a sequence: the agent's configuration has none" }}
{{- else }}
{{- printf "\n%s- %s" $pad (include "logagent.yaml.scalar" .) }}
{{- end }}
{{- end }}
{{- end }}

{{- define "logagent.yaml.scalar" -}}
{{- if kindIs "bool" . }}
{{- . }}
{{- else if or (kindIs "int" .) (kindIs "int64" .) (kindIs "int32" .) (kindIs "uint64" .) }}
{{- . }}
{{- else if kindIs "float64" . }}
{{- if eq . (floor .) }}{{ int64 . }}{{ else }}{{ . }}{{ end }}
{{- else }}
{{- $s := toString . }}
{{- $words := list "true" "false" "yes" "no" "on" "off" "null" "~" }}
{{- if and (regexMatch "^[A-Za-z0-9_./][A-Za-z0-9_./:@%+-]*$" $s) (not (hasSuffix ":" $s)) (not (has (lower $s) $words)) }}
{{- $s }}
{{- else }}
{{- $q := $s | replace "\\" "\\\\" | replace "\"" "\\\"" | replace "\n" "\\n" | replace "\t" "\\t" | replace "\r" "\\r" | replace "\b" "\\b" | replace "\f" "\\f" }}
{{- if regexMatch "[\\x00-\\x1f\\x7f]" $q }}
{{- fail (printf "%q has a control character the agent's YAML cannot carry" $s) }}
{{- end }}
{{- printf "\"%s\"" $q }}
{{- end }}
{{- end }}
{{- end }}

{{/* Makes .m[.k] a map if needed. It returns nothing, so read it with get. */}}
{{- define "logagent.ensureMap" -}}
{{- if not (kindIs "map" (get .m .k)) }}{{ $_ := set .m .k dict }}{{ end }}
{{- end }}

{{/*
The agents' config.yaml: .Values.config plus the keys the chart sets. The
chart's checks of .Values.config are here, so they run in every manifest that
includes this template. The agent checks the rest at startup (`logagent -t`
in CI).
*/}}
{{- define "logagent.agentConfig" -}}
{{- $c := deepCopy (.Values.config | default dict) }}
{{- if dig "checkpoint" "path" "" $c }}
{{- fail "config.checkpoint.path is set by the chart, on the hostPaths.positions volume: remove it" }}
{{- end }}
{{- if dig "telemetry" "listen" "" $c }}
{{- fail "config.telemetry.listen is set by the chart: use telemetry.port" }}
{{- end }}
{{- if hasKey $c "control_plane" }}
{{- fail "config.control_plane configures the control plane: put it under controlPlane.config" }}
{{- end }}
{{- $k8s := dig "enrich" "kubernetes" dict $c }}
{{- if or (hasKey $k8s "source") (hasKey $k8s "control_plane") }}
{{- fail "config.enrich.kubernetes.source and .control_plane are set by the chart: use controlPlane.enabled" }}
{{- end }}
{{- /* input.pods_dir must be below hostPaths.logs or an extraVolumeMounts path */}}
{{- $pods := toString (dig "input" "pods_dir" "/var/log/pods" $c) }}
{{- $mounts := list (clean .Values.hostPaths.logs) }}
{{- range (.Values.extraVolumeMounts | default list) }}{{ $mounts = append $mounts (clean (toString .mountPath)) }}{{ end }}
{{- $found := false }}
{{- range $mounts }}
{{- if or (eq $pods .) (hasPrefix (printf "%s/" (trimSuffix "/" .)) $pods) }}{{ $found = true }}{{ end }}
{{- end }}
{{- if not $found }}
{{- fail (printf "config.input.pods_dir (%s) is not below hostPaths.logs (%s) or an extraVolumeMounts path: the agent could not see it" $pods .Values.hostPaths.logs) }}
{{- end }}
{{- /* The drain must fit in the grace period, with 10s left for the loop
     iteration that runs when the signal arrives, the last checkpoint and the
     exit */}}
{{- $drain := include "logagent.ms" (dig "shutdown" "drain_timeout" "5s" $c) }}
{{- if and $drain (gt (add (int64 $drain) 10000) (mul (int64 .Values.terminationGracePeriodSeconds) 1000)) }}
{{- fail (printf "terminationGracePeriodSeconds (%v) must exceed config.shutdown.drain_timeout (%s) by at least 10s" .Values.terminationGracePeriodSeconds (dig "shutdown" "drain_timeout" "" $c)) }}
{{- end }}
{{- /* Keys the chart sets */}}
{{- include "logagent.ensureMap" (dict "m" $c "k" "checkpoint") }}
{{- $_ := set $c.checkpoint "path" (printf "%s/positions" (include "logagent.positionsDir" .)) }}
{{- include "logagent.ensureMap" (dict "m" $c "k" "telemetry") }}
{{- $_ := set $c.telemetry "listen" (printf "0.0.0.0:%d" (int .Values.telemetry.port)) }}
{{- if .Values.controlPlane.enabled }}
{{- if eq (toString (dig "enrich" "kubernetes" "enabled" true $c)) "false" }}
{{- fail "controlPlane.enabled serves the agents pod metadata: config.enrich.kubernetes.enabled must not be false" }}
{{- end }}
{{- include "logagent.ensureMap" (dict "m" $c "k" "enrich") }}
{{- include "logagent.ensureMap" (dict "m" $c.enrich "k" "kubernetes") }}
{{- $_ := set $c.enrich.kubernetes "source" "control_plane" }}
{{- $_ := set $c.enrich.kubernetes "control_plane" (dict
      "endpoint" (printf "%s.%s:%d" (include "logagent.cpName" .) (include "logagent.namespace" .) (int .Values.controlPlane.ports.fanout))
      "token_file" (printf "%s/token" (include "logagent.tokenDir" .))) }}
{{- end }}
{{- include "logagent.yaml" $c }}
{{- end }}

{{/* The control plane's config.yaml: .Values.controlPlane.config plus the chart-managed keys */}}
{{- define "logagent.cpConfig" -}}
{{- $c := deepCopy (.Values.controlPlane.config | default dict) }}
{{- if dig "telemetry" "listen" "" $c }}
{{- fail "controlPlane.config.telemetry.listen is set by the chart: use controlPlane.ports.telemetry" }}
{{- end }}
{{- $k8s := dig "enrich" "kubernetes" dict $c }}
{{- if hasKey $k8s "source" }}
{{- fail "controlPlane.config.enrich.kubernetes.source: a control plane watches the apiserver itself; remove it" }}
{{- end }}
{{- if eq (toString (get $k8s "enabled")) "false" }}
{{- fail "controlPlane.config.enrich.kubernetes.enabled: false leaves the control plane nothing to serve" }}
{{- end }}
{{- include "logagent.ensureMap" (dict "m" $c "k" "control_plane") }}
{{- $cp := $c.control_plane }}
{{- range list "listen" "token_file" }}
{{- if hasKey $cp . }}{{ fail (printf "controlPlane.config.control_plane.%s is set by the chart: remove it" .) }}{{ end }}
{{- end }}
{{- range $block, $keys := dict "agent_config" (list "configmap" "key") "overrides" (list "configmap" "key") }}
{{- range $keys }}
{{- if hasKey (get $cp $block | default dict) . }}
{{- fail (printf "controlPlane.config.control_plane.%s.%s is set by the chart: remove it" $block .) }}
{{- end }}
{{- end }}
{{- end }}
{{- $_ := set $cp "listen" (printf "0.0.0.0:%d" (int .Values.controlPlane.ports.fanout)) }}
{{- $_ := set $cp "token_file" (printf "%s/token" (include "logagent.tokenDir" .)) }}
{{- include "logagent.ensureMap" (dict "m" $cp "k" "agent_config") }}
{{- $_ := set $cp.agent_config "configmap" (include "logagent.fullname" .) }}
{{- $_ := set $cp.agent_config "key" "config.yaml" }}
{{- include "logagent.ensureMap" (dict "m" $cp "k" "overrides") }}
{{- $_ := set $cp.overrides "configmap" (printf "%s-overrides" (include "logagent.fullname" .)) }}
{{- $_ := set $cp.overrides "key" "overrides.yaml" }}
{{- include "logagent.ensureMap" (dict "m" $c "k" "enrich") }}
{{- include "logagent.ensureMap" (dict "m" $c.enrich "k" "kubernetes") }}
{{- $_ := set $c.enrich.kubernetes "enabled" true }}
{{- /* The agents get namespace labels from the control plane. If the agents
     read namespace labels, the control plane must watch namespaces. */}}
{{- if eq (toString (dig "enrich" "kubernetes" "namespaces" false (.Values.config | default dict))) "true" }}
{{- if eq (toString (get $k8s "namespaces")) "false" }}
{{- fail "config.enrich.kubernetes.namespaces: true with controlPlane.config.enrich.kubernetes.namespaces: false: the agents have a namespace's labels from the control plane; remove the second" }}
{{- end }}
{{- $_ := set $c.enrich.kubernetes "namespaces" true }}
{{- end }}
{{- include "logagent.ensureMap" (dict "m" $c "k" "telemetry") }}
{{- $_ := set $c.telemetry "listen" (printf "0.0.0.0:%d" (int .Values.controlPlane.ports.telemetry)) }}
{{- include "logagent.yaml" $c }}
{{- end }}
