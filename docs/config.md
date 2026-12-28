# Configuration

logagent reads one YAML file, by default `/etc/logagent/config.yaml`. Every setting has a
working default, so the file needs only your changes. An empty file is valid.

```sh
logagent -c /etc/logagent/config.yaml
logagent -t -c /etc/logagent/config.yaml   # check it and exit
```

**Unknown keys are a startup error.** `pods_dirr` fails like a missing file does, with the
line number, instead of being silently ignored.

## The whole file

```yaml
input:
  pods_dir: /var/log/pods
  start_position: end          # 'end' or 'beginning', for files already on disk
  collect_self: false          # tail our own container log? see "Feeding itself"
  termination_records: false   # after a container's last line, how it ended:
                               # see "How a container ended"
  read_chunk: 64KB
  max_line_bytes: 256KB
  max_record_bytes: 256KB
  iteration_budget: 1MB      # bytes read per event-loop pass, across all files
  rotated_linger: 2s         # hold a rotated-away file open this long after
                             # it last produced anything
  max_open_files: 512
  max_deleted_bytes: 1GB     # most of what the kubelet deleted that is kept
                             # open for a sink that is down; 0 keeps it all
  inflight_per_file: 1024    # lines one file may have read and not yet
                             # acknowledged. Left out, it is what the sinks
                             # can have in flight: "One container on its own"
  scan_interval: 10s
  read_interval: 100ms       # a container that keeps writing is read this
                             # often rather than line by line; 0 turns it off
  include: []                  # empty means everything
  exclude:
    - { namespace: kube-system, container: istio-proxy }

checkpoint:
  path: /var/lib/logagent/positions
  interval: 5s

# buffer:                      # per sink. Left out, as here, each sink's
#   max_records: 2048          # queue is as deep as one of its own batches,
#   max_bytes: 16MB            # in records and in bytes

enrich:
  workload:                                 # first label the pod has wins
    app:       [app, app.kubernetes.io/name, k8s-app, app.kubernetes.io/component, component]
    instance:  [app.kubernetes.io/instance, release]
    component: [app.kubernetes.io/component, component]
  # fields:                                 # more of a pod, on every record
  #   version: [app.kubernetes.io/version, version]
  #   commit:  { annotations: [example.com/git-commit] }
  sink_annotation: logagent.dev/sinks   # a pod may name its own destinations
  workload_metrics: false               # label counters by workload
  kubernetes:
    enabled: true
    resync: 10m
    startup_grace: 2s
    max_labels_per_pod: 32
    max_pods: 512                       # the agent's default; a control plane's is 32768
  # namespaces: true                    # the namespaces' labels as well as the pods'

parse:
  # library: {version: 1}      # optional local patterns, joins and formats
  json:
    enabled: true
    lift_fields: true
    severity_keys: [level, severity, lvl, log.level, levelname, "@l", Level, LogLevel]
    time_keys: [time, ts, timestamp, "@timestamp", t, "@t", Timestamp]
    message_keys: [msg, message, log]
    lift_nulls: false          # a member whose value is null becomes no field
    max_fields: 32
    max_field_bytes: 1KB
  text:
    default: none              # none|auto, or any mode from the parser table below
    rules:
      - { match: { container: istio-proxy }, mode: istio }
  multiline:
    default: none              # none|indented|java|python|go|node|postgres|timestamp|pattern|auto
    flush_timeout: 1s
    max_lines: 500
    max_bytes: 64KB
    rules:
      - { match: { container: api }, mode: java }

redact:                        # masking off unless keys or shapes are given
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
  rules:
    - match: { namespace: vault }
      keys: []                 # this workload's business is secrets
      shapes: []

edit:                          # no rules unless written: see "Editing fields"
  - match: { namespace: payments }
    remove: [card_hint, "debug_*"]
    rename: { usr: user }
    set: { team: payments }

sinks:
  - { name: dev, type: stdout, path: "-" }
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
  # tenant: team-a           # X-Scope-OrgID; omit it for a single-tenant Loki
  # tenant_from: namespace   # a tenant per namespace instead, `tenant` for what has none
  # cluster: prod-eu         # the stream label `cluster`, on every record
  # static_labels: { env: live }   # more labels of your own, on every record
    labels: [namespace, pod, container, node, stream]
    structured_metadata: true
    batch_bytes: 1MB
    batch_entries: 1000
    batches_in_flight: 1       # the most batches sent and not yet answered;
                               # see "Several batches in flight"
    batch_timeout: 1s
    timeout: 30s
    queue_records: 8192
    queue_bytes: 16MB
  - name: gcp
    type: cloud_logging
  # project: my-project      # only off GKE, where the metadata server cannot say
    batch_entries: 1000
    batch_bytes: 4MB
    batch_timeout: 2s

routes:
  - { match: { namespace: kube-system }, action: drop }
  - { match: {}, sinks: [loki, gcp] }

telemetry:
  listen: 0.0.0.0:9550
  log_level: info
  instructions: true          # count instructions retired, where the CPU lets us

security:                     # see "Sandbox"
  landlock: true
  seccomp: true
```

## The YAML subset

Supported:

- `key: value` maps and `- item` sequences, by indentation
- single-line flow collections (`{a: 1}`, `[x, y]`)
- single- and double-quoted scalars, and `#` comments
- sizes with binary multipliers (`64KB`, `4MB`, `1GiB`)
- durations (`250ms`, `5s`, `10m`, `2h`)
- booleans (`true`/`yes`/`on` and their opposites)
- integers with `_` separators

Not supported: anchors and aliases, tags, block scalars (`|`, `>`), multiple documents, and
multi-line flow collections. **Tabs used for indentation are rejected**: a file that parses
differently from how it looks is worse than an error.

## Parsing lines that are not JSON

`parse.text` selects how to extract a message, timestamp, severity and fields from a
container's logs. For a known format, select a built-in mode.

```yaml
parse:
  text:
    default: logfmt
    rules:
      - { match: { container: istio-proxy }, mode: istio }
```

Rules are checked in order, and the first match wins. The top-level selection covers the
remaining files. A rule picks the parser for a whole file. It can test the path and the pod's labels
and annotations (from the pod cache), but not stream, severity or fields. With a pod cache,
the file waits if a missing label could affect the choice. Without a pod cache, the agent
skips label-dependent text rules and uses the next matching rule or the default. An explicit
LogConfig parser other than `auto` takes precedence over these rules. See
[parser precedence](#parser-precedence) for the complete order.

In the agent configuration, a file rule chooses one of `mode`, `format` or `use`.
The top level takes `default` in place of `mode`. Use a [template](scan.md#templates)
for a fixed header or `use` for a [named format](format.md). For example, an
`app` line reading `APP WARN checkout | queue full` becomes a warning with
`service=checkout` and message `queue full`.

```yaml
parse:
  text:
    rules:
      - {match: {container: app}, format: 'APP {level} {service} | {message}'}
      - {match: {container: istio-proxy}, use: builtin.istio_common}
```

The table below describes the native modes. The editable
[`_common` programs](format.md#edit-and-verify-the-shipped-formats) implement
common layouts with scan steps and can have narrower recognition rules.

| mode | for | lifts |
|---|---|---|
| `logfmt` | Grafana, Loki, Prometheus, most of Go | every `key=value` pair. The timestamp, severity and message keys fill the record itself |
| `envoy` | Envoy's default access log, its own [ts][pid][level][component] lines, and [LEVEL]-led consoles (notably CoreDNS's) | access lines: method, path, protocol, response code, byte counts, duration, user agent, authority, upstream. Other lines: their level and the text after it |
| `istio` | the Istio sidecar | all of `envoy`, plus Istio's tab-separated lines, Go's standard logger and logfmt access lines. The logfmt probe requires at least two pairs covering the whole line |
| `spring` | Spring Boot's default console format | timestamp and severity. Pid, application, thread and logger as fields, and the message without them |
| `nginx` | nginx's access ("combined") and error logs, chosen per line | access: address, method, path, code, bytes, agent, and the severity the status implies. Error: its [level] and the client/server/request context nginx appends, in nginx's order. A line with ", client: " twice (possible in a decoded request path) gets no context: no client rather than a forged one |
| `nextjs` | Next.js's own logger, and Node consoles generally | glyph-led framework lines (✓ ⚠ ⨯) get the glyph's severity. An Error-led line, the head of a V8 stack that `node` mode joins, is an error |
| `varnish` | varnishd's console, the same from the 6.0 LTS through 9 | the leading Debug/Info/Error/Security/Cli is the severity. A relayed child line ("Info: Child (27) said Warning: ...") gets the inner level. The access log is varnishncsa's NCSA output, which `nginx` reads |
| `klog` | Kubernetes' klog text: cert-manager's binaries, kubelets, most controller-runtime era operators | the leading I/W/E/F is the severity. A structured payload's quoted message and key="value" context are lifted, also in the older "msg"="..." form (trust-manager before v0.11). A quoted name that merely begins a sentence leaves the whole text after the header as the message. The header's file and line are lifted as `caller` (`controller.go:211`), unless the payload has a `caller` of its own. The header's process number is not kept. Its clock has no year or zone, so the CRI timestamp is used |
| `nats` | nats-server's console, which argo-events' eventbus pods run unchanged | the three-letter [INF] tag is the severity. Aligned continuation values stay in the message. Local, zoneless clock: the CRI timestamp is used |
| `redis` | redis-server's console, which runs beside every Argo CD | the one-character level: . and - are debug, * is notice, # is warn. Local, zoneless clock: the CRI timestamp is used |
| `zerolog` | zerolog's console, Traefik v3's default format | the three-letter INF/WRN/ERR token is the severity. The RFC3339 clock has a zone and is used. Trailing key=value context is lifted. ANSI colors (on by default, even piped) are stripped. Traefik's CLF access log is the `nginx` format with a longer tail, read by the `nginx` parser, extras included |
| `haproxy` | haproxy's console formats: padded [NOTICE]-style diagnostics, httplog and tcplog traffic lines, the kubernetes-ingress controller's own log | the bracketed label or the response code sets the severity (ALERT is fatal, as in syslog). Local, zoneless traffic clock: the CRI timestamp is used |
| `node` | Node console formats: NestJS's ConsoleLogger, pino-pretty, morgan's dev format, winston's simple and cli lines, the debug package, the runtime's own warnings and stack heads | NestJS, morgan and winston's cli color even when piped, so escapes are stripped first. Under auto only the distinctive formats claim a file. Winston's "info: ..." looks like prose, so it is read only once auto has locked onto this mode. All clocks are partial or local except the debug package's, which has a zone and is used |
| `go` | Go's standard logger: binaries with no logging library, the istio sidecar's stderr, the haproxy ingress controller's log | local, zoneless slash-dated clock: the CRI timestamp is used. A level is read when present: a bare "INFO" (slog's default handler) or "error:" in any case (log.Printf conventions), never a bare lower-case word that may start a sentence. The file:line is lifted as `caller`, before the message (Lshortfile flag) or after the level (ingress controller). Trailing key=value context is lifted. Other lines fall through to `logfmt` only if they are all pairs |
| `postgres` | PostgreSQL's stderr log, and Pgpool-II's (PostgreSQL's elog with another default prefix) | the tag is the severity (LOG is info, PANIC is fatal). `log_line_prefix` is read in the shapes operators configure: `[%p]` as `pid`, `%u@%d` as `user` and `db`, `key=value` pairs by name, pgpool's `%a pid %p` as `process` and `pid`, space-separated or colon-joined as in `%t:%r:%u@%d:[%p]:`. The rest is kept whole as `prefix`. `[unknown]` is not lifted. A slow query's `duration: 1.234 ms` becomes `duration`. The clock is used with UTC, GMT or a numeric offset, not with an abbreviation like CEST or pgpool's zoneless stamp. A line with an impossible date, or one past what a timestamp can hold, is not this format. A lone DETAIL, HINT, STATEMENT or CONTEXT line keeps its tag as its message head, with no severity. Joined to its message by `postgres` joining, it loses the prefix it repeats |
| `auto` | when nobody wants to say | probes lines against the parsers above, most specific first, and remembers the winner per stream. A container can change format, so each line tries the remembered parser first (one probe, as a fixed mode costs) and falls back to detection if it declines. A line nothing recognises ships as a plain message |
| `none` | the default | nothing. A non-JSON line is a message |

**logfmt is a format, not a bag of pairs.** `t=`, `level=` and `msg=` set the record's
timestamp, severity and message, through the `parse.json.time_keys`, `severity_keys` and
`message_keys` lists. Everything else becomes a field, also a second key of these lists, such as
`message=` beside `msg=`. Otherwise a Grafana line would arrive
with the whole `logger=... t=... level=... msg=...` string as its message and no level.

A key is letters, digits, `_`, `.` and `-`, with at least one letter or digit. So
`bytes -= n` in a program's output is not lifted as a pair with the key `-`. No destination
can name that field, and one rejects the whole request containing it.

Words outside the pairs stay in the message. If a `logfmt`, `klog` or `zerolog` line has some,
its message is the whole text: for `logfmt` the line, for the other two what follows the header.
Its pairs are still lifted. `level=warn msg=disk almost full` is such a line, because an unquoted
value ends at the first space, and so is a klog line with a value like
`labels=map[app:web tier:front]`. ASCII punctuation alone does not count: the message of
`level="info", msg="copied", files="17"` is `copied`. The exceptions are `-`, `_` and `.`, which can
be part of a key: a dash between two pairs is text.

Native logfmt preserves keys longer than 128 bytes. JSON and configured map
projections limit field names to 128 bytes. If `builtin.logfmt` leaves out a pair for that
reason, the whole line is the message. When the native parser retains the raw
line, a longer key also keeps that line in OTLP's `body: message` mode.

On tab-separated Istio diagnostics, explicit tags take priority over the
implicit `scope` field. A quoted phrase such as `reason="bad gateway"` in
the final column stays in the message if the tags cannot be lifted in full.

**An access log gets the severity its status code implies**, because neither Envoy nor nginx
writes one. `5xx` becomes `ERROR`, `4xx` becomes `WARNING`, `2xx` and `3xx` become `INFO`.
Otherwise every access line would show as "unknown".

With default inference this mapping runs again for any application record with lifted fields
and no severity. A `level` or `severity` field that spells a level wins. Otherwise a
`status` or `response_code`
of exactly three digits is mapped. So a JSON access log, such as Envoy's
`accessLogEncoding: JSON` with `response_code` and no level, gets the same severity as its text
form. Requiring three digits keeps durations and gRPC codes out.

**A crash is fatal.** A record that starts like a Go runtime dump (`panic:`, `fatal error:`,
`SIGQUIT:`) ships as `FATAL` if no parser read a level. With `go` joining, which `auto` locks
onto at the first such head, the whole dump is one fatal record. A complete joined Python
traceback can also supply a missing `ERROR` level. A named format's
[`infer` list](format.md#detail-and-inference) replaces the default inference rules.
Use `infer: []` to disable them. An [edit rule](#editing-fields) can set a
missing severity, by stream or anything a match block
tests, or replace one.

**A parse failure keeps the raw message.** By default the agent tries a whole-event JSON
object first, then the selected text parser. A named format can put JSON in its own
rule order with [`json: explicit`](#json-lifting). A failed rule leaves no partial
fields for the next rule. If none matches, the entire event stays intact.

## Match blocks

One match language does three jobs, so there is only one to learn.

| key | matches against |
|---|---|
| `namespace`, `pod`, `container` | the log file's path |
| `label`, `annotation` | pod metadata from the apiserver, as `key` (present) or `key=value` |
| `namespace_label` | a label of the pod's namespace, same forms. See [A namespace's labels](#a-namespaces-labels) |
| `owner` | the pod's workload, as a glob over `Kind/name`: `Deployment/checkout`, `StatefulSet/db-*`, `Rollout/*`. See [Matching a workload](#matching-a-workload) |
| `field` | a field lifted from the log line, same three forms |
| `message` | the record's message, as a glob; "contains" is `"*pattern*"`. A joined multiline record's message is the whole block, newlines included, so `"*Caused by*"` finds a line deep in a stack trace |
| `stream` | `stdout` or `stderr` |
| `min_severity` | the entry's severity, after parsing |

Each of `label`, `annotation`, `namespace_label` and `field` takes three forms:

| form | true when |
|---|---|
| `key` | the key is present |
| `key=glob` | the key is present and its value matches |
| `key!=glob` | the value does not match **or the key is absent** |

Note the last row. `response_code!=2*` is true for a line with no response code. So a rule for
"everything except the successful requests" does not silently exclude lines that were never
requests.

Values are **globs**, not regular expressions: `*`, `?`, bracket expressions (`[a-z]`,
`[!0-9]`) and `\` escapes. An empty match block matches everything and serves as a catch-all.

Where a block is evaluated decides what it may test:

- **`routes`** run per record and can test everything.
- **`input.include` / `input.exclude`** decide whether to open a file. A file has no `stream`,
  `min_severity`, `field` or `message`, so these are rejected at load time.
- **`parse.text.rules`** select a parser for a file and accept the same file-scoped
  selectors as `input.include`. A program's conditions can then test each event.
- **`parse.multiline.rules`** in the local file test only path components.
  A pushed LogConfig's multiline selector may also use pod metadata. The
  [join rules](join.md) themselves inspect each application line.

### Matching a workload

`owner` is a pod's workload, written `Kind/name`. A rule naming it applies to that workload's
pods, whatever their labels, including pods it creates later:

    routes:
      - { match: { namespace: payments, owner: "Rollout/checkout", min_severity: warn }, sinks: [gcp] }
      - { match: { namespace: payments, owner: "Deployment/*" }, sinks: [loki] }

The owner is the pod's controller, the `ownerReferences` entry with `controller: true`. Two
controllers create pods through a ReplicaSet, and for them the agent goes one step further. A
Deployment names each ReplicaSet `<deployment>-<pod-template-hash>`, an Argo Rollout
`<rollout>-<hash>`. Both put that hash on every pod, as `pod-template-hash` and
`rollouts-pod-template-hash`. So a pod of Deployment `web` is `Deployment/web`, not
`ReplicaSet/web-7d9f8b6c4`. The agent reads this from the pod alone, with no ReplicaSet fetch
and no extra permission.

Any other controller is the owner its reference names: `StatefulSet/db`,
`DaemonSet/node-exporter`, `Job/backup-29412840`, `Node/<node>` for a static pod's mirror,
`CloneSet/web` for an operator's own kind. A pod without a controller has no owner. No `owner`
pattern matches it, but `where: "owner != Deployment/web"` does.

The kind is spelled as the apiserver spells it, and the pattern is a glob:
`owner: "*/checkout"` is every workload named checkout. An owner is pod metadata, so
`parse.multiline.rules` and `redact.rules`, which cannot wait for the pod cache, refuse it. A
rule testing it waits while the cache does not know the pod.

To change what a workload's logs do, change a rule, not the pods. An annotation in a pod
template means a rollout; a rule does not. A `LogConfig` with `selector.owner` does this per
team (see [LogConfigs](#logconfigs-per-application-configuration-by-custom-resource)).

### Expressions

A match block ANDs fixed conditions and cannot say "either of these". For an OR, a range or a
grouping, add a `where:`:

    - match:
        namespace: payments
        where: "severity >= info && severity <= warn || response_code = 2*"
      action: drop

Both must hold: `where` narrows the match block and does not replace it. Keep
`namespace: payments` as a fixed condition.

**What it can name.** `namespace`, `pod`, `container`, `stream`, `severity` (or `level`), `msg`
(or `message`, the message text), `owner` (the pod's workload, `Kind/name`), `label.<key>`,
`annotation.<key>`, `namespace_label.<key>`, `field.<key>`. Any other bare name is a lifted
field, so `response_code = 2*` works as it reads. Use the bracket form
(`label["app.kubernetes.io/name"]`) for a key the bare form cannot hold.

**Operators.** `||`, `&&`, `!` and parentheses, from loosest to tightest binding. So
`a && b || c` is `(a && b) || c`. Comparisons are `=` (or `==`), `!=`, `<`, `<=`, `>`, `>=`.
A name with no operator tests presence.

**Comparison follows the rest of the file.** `=` is a glob, like every other pattern here.
Ordering is numeric when both sides are numbers, otherwise lexicographic, so
`response_code >= 500` works as expected. `severity` compares by severity order, not spelling.
A literal that is not a severity name is a load-time error.

**Absence satisfies a negated test.** `response_code != 2*` is true for a line with no
response code, as with fixed conditions.

**Undecidable propagates.** A pod-label term is unknown until the cache knows the pod, so
evaluation is three-valued: `unknown && no` is `no`, `unknown && yes` is `unknown`,
`unknown || yes` is `yes`. Filters wait on `unknown`. Routing treats it as "does not match",
as with a plain match block.

**Scope is checked at load time.** `severity`, `stream` and fields belong to a record, and a
filter decides per file before any record exists. So an expression using them is refused in
`input.include`/`exclude` and in multiline or text rules, and the error names the setting.

## Pod metadata

The log file's path gives a namespace, pod, pod UID and container name. Labels and annotations
exist only in the apiserver. Routing on `label`, filtering on `annotation` and the application
name on every record need it reachable:

```yaml
enrich:
  workload:
    app: [app, app.kubernetes.io/name, k8s-app, app.kubernetes.io/component, component]
  kubernetes:
    enabled: true
    resync: 10m
```

The agent LISTs, then WATCHes, the pods on its own node: one connection per agent, not a poll
per pod. It selects on `$NODE_NAME`, which the DaemonSet must set from the Downward API.
Without it, enrichment stays off and the agent logs this once at startup. The service account
needs `get`, `list` and `watch` on pods.

**Enrichment never blocks and never buffers.** If the apiserver is unreachable, records ship
with what the path gives. Filters therefore tell "no" from "not yet". A rule about a label the
agent cannot see yet holds the *file* aside, unread, offset kept. Routing never waits.

**A restart routes by labels it can see.** Until a run's first pod list arrives, no pod's
labels are known. Not even those the last run knew: they may have changed meanwhile. A file
that only a rule about its pod would deliver (a label route ahead of a drop, or of no rule)
waits unread, position kept, until the list arrives. Otherwise lines written while the agent
was down would be routed as unlabelled, and dropped. Files the rules settle without the pod (a
dropped path, a route that takes everything) are read or skipped at once. So are files that a
route behind the label route delivers, once `startup_grace` is over.

If neither an apiserver nor a control plane responds within `startup_grace`, the agent routes
by what the last run knew of each pod until the list arrives. A label route takes its lines
before the route behind it, and a pod annotated to ship nowhere ships nothing. This never
discards: a file of such a pod that the rules would not collect, or deliver nothing from,
waits unread for the list, position kept. A pod the last run did not know (started while the
agent was down) is routed as unlabelled.

**What is kept of a pod is bounded, and what is left out is chosen.** Per pod, the agent keeps up to
`max_labels_per_pod` (32) labels in four kilobytes, and the same for annotations. Controllers can
write large annotations. When a pod has more, the agent keeps first what the configuration reads by
name: the annotation named by `enrich.sink_annotation`, the labels of `enrich.workload`, and the
labels and annotations `enrich.fields` reads. Next come short-valued pairs in apiserver order, then
long ones.

A key named only in a rule (a `label:`, an `annotation:`, a `where:` term) is not kept first.
A single pair over the four kilobytes is left out whole, whoever reads it. A field from such an
annotation is absent, not truncated. Everything left out is counted in
`logagent_k8s_metadata_cut_total` and logged once per pod, since a rule naming a cut key does
not match.

Under a control plane, an agent knows what the control plane kept. Its `max_labels_per_pod`
bounds every agent's. It keeps first the names the agents' configuration reads, from their
ConfigMap (see [The agents' configuration](#the-agents-configuration)), read
before it lists pods. Where it cannot read that, it uses its own.

**A deleted pod is remembered for as long as its files are read.** The apiserver may drop a pod
before the agent has read its last lines. The kubelet keeps the files a minute or so, and an
agent that is behind, or whose sink is down, reads them later. The agent keeps the deleted pod
until none of its files is open and its log directory is gone. So the last lines are routed,
parsed and joined by the same labels and annotations. It finds the pod by UID, never by name,
which a StatefulSet's next pod reuses. At most `max_pods` deleted pods are kept. Past that,
the longest-deleted is forgotten, and the rest of its files is read as an unknown pod's.

**A pod that has ended makes way for one that has not.** A `Succeeded` or `Failed` pod (a
finished Job's) stays in the apiserver until deleted, possibly for days. A node running many
Jobs can have more of those than running pods. A cache at `max_pods` gives up an ended pod for
one that has not ended, so pods that can still write keep known labels. The pod given up is
kept by UID while its files are read, like a deleted pod. A control plane tells its agents
which pods have ended and which containers have terminated, so they choose alike. It also tells
them when it gave up a pod itself.

Where room ran out:

- `logagent_k8s_pods_refused_total` counts pods the cache had no room for. Their lines go
  without labels. `logagent_k8s_pods_refused` is how many there are now.
- `logagent_k8s_pods_let_go_total{reason}` counts pods dropped to make room. `ended`: an ended
  pod given up for one that has not ended; its files keep their labels. `deleted`: a deleted
  pod beyond `max_pods` whose files were still being read; they are read on without labels.

This holds across restarts and crashes. The agent writes what it knows of its node's pods to
`<checkpoint.path>.pods`, beside the checkpoint, on every change and at most once a second. It
reads the file back at start, before the first pod list. A pod still in the list is updated
from it. A pod no longer in it (deleted while the agent was down, or before its last lines were
read) is kept as a deleted pod while its files exist. Only pods whose files are still on the
node are restored. Status that cannot change again comes with them: a pod that has ended, a
container instance that has terminated. Such files are read to their end and closed, not held
open. Otherwise a filter that asks for the labels of a pod deleted across a restart would hold
its files unread until the kubelet removes them.

A relist every `resync` reconciles the cache, in case the watch silently misses an event. The agent
re-establishes the watch whenever the apiserver closes it, which is routine.

### Rotation

The kubelet rotates a container's log by renaming `0.log` aside and starting a new one at the
same path. The agent holds the old file open by descriptor, so the rename loses nothing.

The end of that file need not be its last line: the writer still has the descriptor.
`input.rotated_linger` (default 2s) is how long the agent keeps a rotated file open after it
last produced anything. Closing at the first empty read would drop the inotify watch. Later
lines would land on an inode no watch or scan finds, since the rotated name is not a `*.log`.
The cost is one descriptor and one inotify watch per rotated file, for that long after it goes
quiet.

At each rotation the kubelet also compresses the previous rotation into
`0.log.<timestamp>.gz` and deletes the plain file. What the agent had not read by then is only
in the copy. That happens when the agent was down, or behind because a sink was, and then
stopped or was killed. At the next start, or the next search for files whose name is gone, the
agent finds the copy:

- by the file's rotated name, which its position records from the first scan that saw it there;
- for a file never seen under a rotated name, as the copy that holds, at the position's guard, the
  bytes the agent read there. That line's runtime timestamp must be no later than when the agent
  read it and no earlier than the file's creation, with a second's slack either way. The time check
  is needed because an earlier or later rotation of a container whose lines all have one length and
  end alike can hold the same bytes at the same place.

A copy whose rotated name another position has belongs to that file only. The agent reads the
rest from the copy. A file it still has open, or has lines of that a sink has not confirmed, is
read through what it holds. Its copy is left alone until a start needs it.

The agent reads a gzip file with several members as one continuous log. The saved position
and the disk budget count uncompressed bytes across all members. If the agent runs out of
memory while matching a copy to a position, it keeps the position and retries on a later scan.

The copy is decompressed into a file in the positions' directory (`checkpoint.path`), unlinked
at once. It takes the plain file's disk space while read, and none after. No writer can append
to this private file, so the agent closes it at EOF without waiting for `input.rotated_linger`.
The next log still waits for the sinks to acknowledge the last records. Copies being read
plus deleted files held open stay within `input.max_deleted_bytes`. Past it, a copy waits on
the node, compressed, until another is done. One copy is always read, whatever its size, and
the container's later files are not held back for a waiting one. A copy that cannot be
decompressed, for lack of room or otherwise, is retried once a minute and counted in
`logagent_files_unreadable` meanwhile.

A read copy keeps a mark in the position file while it is on the node. The position of a file
read to its end, or of a fully delivered copy, becomes a mark on the copy. Marks let a start
tell copies apart. A copy no entry names was never read: it was written, rotated and compressed
while the agent was down, however long and whatever happened to earlier files. It is read
whole. Copies are read before the container's uncompressed files, in the order of the stamps in
their names. Only a start does this. A copy appearing while the agent runs is of a file it had,
and is read through that file. If the start's first scan cannot list a directory, the first
scan that can judges its copies.

The first agent on a node reads no copy. Nothing says whether something else read them, so it marks
them, like the plain rotations beside them. The same happens at the first start over a position file
from a version without such marks. The exception is copies written after a copy that still had
unread lines: those were certainly not read, and are read. If the position file exists but cannot be
used, every copy is read, like every other file.

Two cases can make a start read a copy again. Neither makes it skip an unread copy:

- a file never seen under its rotated name and not read from since the agent started, so
  nothing identifies its copy;
- a lost or set-aside position file.

Files nothing will write to again are closed the same way:

- an instance's `N.log`, once its container has a later one or its status says it terminated
  (an init container that has run);
- every file of an ended pod (`Succeeded` or `Failed`).

Once such a file is read to its end,
acknowledged and quiet for `input.rotated_linger`, it is closed. Later scans and restarts leave
it closed. The kubelet keeps these files while the pod exists, for days for a finished Job.
Held open, they would take `input.max_open_files` slots that running containers need. If one
grows after all, the next scan sees it longer than its read position and reads the rest.

A container's files are read one after another, in the order written: each instance's `N.log` (`N`
is its restart count) after the previous instance's, and a log after its own rotations. Within an
instance the order is creation time, which a rename does not change. On a filesystem without
creation times, the stamps in rotated names decide. A file waits until the one before is read to its
end and all its records are acknowledged. Reading in order alone is not enough, because batches in
flight can be acknowledged out of order. While a file waits, the agent asks the sinks to send what
they hold rather than wait out `batch_timeout`. On a busy container this costs about one round trip
per rotation. After an outage, the wait keeps the backlog ahead of newer lines; see *A stream is
shared across nodes* under the Loki sink.

At `input.max_open_files`, the same order decides which file opens. The earliest with anything
still to deliver takes the free slot, and later ones wait.

### The application name

A workload has three parts, and one label cannot name them all. `enrich.workload` lists, per
part, the pod labels to try in order. The **first label a pod actually carries wins**.

```yaml
enrich:
  workload:
    app:       [app, app.kubernetes.io/name, k8s-app, app.kubernetes.io/component, component]
    instance:  [app.kubernetes.io/instance, release]
    component: [app.kubernetes.io/component, component]
```

| dimension | answers | example |
|---|---|---|
| `app` | what the software is | `prometheus` |
| `instance` | which deployment of it, the release | `prometheus-prod` |
| `component` | which piece of that | `alertmanager` |

These defaults follow what pods in a real cluster carry. Among pods without an `app` label,
`k8s-app` names the add-ons (`kube-dns`, `kube-proxy`, `metrics-server`), and `component` names the
whole static control plane (`etcd`, `kube-apiserver`, `kube-controller-manager`, `kube-scheduler`),
with the right values. Without these fallbacks they would all ship as `app="unknown"`.

**`tier` is deliberately not in any list.** Five pods in that cluster carry it, and four
distinct control-plane workloads all say `tier=control-plane`. It would merge etcd and the
apiserver into one name, in metrics and in log streams, which is worse than no name. A fallback
label must *identify*, not *categorise*.

`app` stays ahead of the recommended `app.kubernetes.io/name`. Reordering would rename
resolved workloads in every cluster, and pods that carry both nearly always agree. If your
cluster is consistent, put the recommended one first:

```yaml
enrich:
  workload:
    app: [app.kubernetes.io/name, app]
```

A dimension also takes a single name. `enrich.app_label` is accepted as an older spelling of
`workload.app`:

```yaml
enrich:
  app_label: app          # the same as workload.app: app
```

A label that is present but empty counts as carried and stops the search. A workload that set
`app: ""` said something; the next label would name an application its manifest does not mention.

### Static pods

A static pod's log directory is named after the hash of its manifest, not the mirror pod's UID, and
the two never match. Every pod of a node's control plane is static. When the UID misses, the agent
looks the pod up by that hash, which the mirror pod carries in its `kubernetes.io/config.mirror`
annotation. For a mirror pod without the annotation, it looks up the namespace and name. Otherwise
nothing above would resolve for the control plane, nor would label filters or metadata routing. A
static pod deleted while its files are still read (its manifest removed while the agent was behind)
is kept by hash, as other pods by UID, across restarts too. After a manifest edit, the old pod's
last lines keep the old pod's labels.

What a pod resolves to travels with each of its records:

| sink | where it appears |
|---|---|
| stdout | `"app"`, `"instance"` and `"component"` fields |
| Loki | `app` as a stream label by default. `instance` and `component` as structured metadata, and as stream labels if named in `labels` |
| Cloud Logging | `labels.app`, `labels.instance`, `labels.component` on the entry |

Only `app` becomes a metric label. Each label multiplies a family's series, and instance and
component change with every rollout. On records they cost nothing.

A pod without the label gets no field, label or entry label rather than an empty one: Loki and
Prometheus treat an empty value as a real one.

### More of a pod on every record

Other pod metadata, such as the version, the build commit or the owning team, goes on records
by name:

```yaml
enrich:
  fields:
    version: [app.kubernetes.io/version, version]
    commit:  { annotations: [example.com/git-commit] }
    team:    { labels: [team], annotations: [example.com/team] }
```

Each entry is a record field and where on the pod its value is. A list or a single name means
pod labels, tried in order like a workload dimension. The map form names `labels`,
`annotations`, `namespace_labels`, or several. Pod labels are tried first, then annotations,
then the namespace's labels (see [A namespace's labels](#a-namespaces-labels)), so a pod can
override its namespace. A pod that carries none of them, or carries one empty, has no such
field, and nothing is sent instead.

| sink | where it appears |
|---|---|
| stdout | a member of the line, `"version":"1.4.2"`, beside `app` |
| Loki | structured metadata, `version="1.4.2"`. A stream label instead when the sink's `label_fields` names it |
| Elasticsearch | `kubernetes.labels.version` |
| OpenTelemetry | the Resource attribute `k8s.pod.label.version` |
| Cloud Logging | `labels.version` on the entry |

The place is the same whether the value comes from a label or an annotation.

Only a Loki stream label costs anything, so the `label_fields` rule for line fields applies. A
version or team has a handful of values and is worth it; a commit has one per build and is
not. Named in `label_fields`, the pod's value is the label even on a line with a field of the
same name.

At most eight fields. A name is lowercase letters, digits and underscores, starting with a
letter. It may not be a name records already have (`app`, `namespace`, `cluster`, `severity`
and the like), or one a sink uses otherwise: a Loki sink's `static_labels`, a Cloud Logging
sink's `label_fields`, or an OpenTelemetry sink's `resource_attributes` entry
`k8s.pod.label.<name>`. Up to 256 bytes of a value are sent. Non-UTF-8 bytes and control
characters become underscores. Label values contain neither; annotation values can contain
anything.

The fields come from the pods. With `enrich.kubernetes.enabled: false` the setting is refused.
An agent with no node to ask about (`$NODE_NAME` unset) logs at startup that no record carries
them.

The value follows the pod. A relabelled pod's next line has the new value, and a deleted pod's
lines keep the last one. The labels and annotations named here are kept first when a pod has
too many (see [Pod metadata](#pod-metadata)). A reload applies the setting. A record read
before it and sent after has the fields its file has then, never one the new configuration
dropped.

### A namespace's labels

Ownership, environment and whether logs are wanted are often set once, on the namespace. With
`enrich.kubernetes.namespaces: true`, a pod's namespace labels can be tested wherever its own
labels can:

```yaml
input:
  include:
    - { namespace_label: "logging=enabled" }
enrich:
  fields:
    team: { namespace_labels: [team] }
  kubernetes:
    namespaces: true
routes:
  - { match: { namespace_label: "environment=prod" }, sinks: [loki, archive] }
  - { match: { where: "namespace_label.team = payments && severity >= warn" }, sinks: [pager] }
  - { match: {}, sinks: [loki] }
```

A `namespace_label` condition takes the three forms of `label`. A `where` expression uses
`namespace_label.<key>`. An `enrich.fields` entry lists `namespace_labels`, which is also how a
namespace label becomes a Loki sink's tenant (see
[A tenant per namespace](#a-tenant-per-namespace)). The `kubernetes.io/metadata.name` label
every namespace carries is included.

The setting is off by default. A configuration that asks about a namespace label without it is
refused at load, naming the line, since the answer would be "not known" forever. When on, the
agent holds one more watch, on the cluster's namespaces. Its service account needs `list` and
`watch` on namespaces, besides the three verbs on pods.

Under a control plane, the control plane watches namespaces and needs the permission. Set the
setting in its configuration as well as the agents'. It sends each pod with its namespace's
labels, and serves no agent before it has listed the namespaces, so no pod goes out without
them. The Helm chart does both from the one setting in `config`. A control plane that watches
no namespaces while its agents ask logs this when it reads their ConfigMap, since those rules
would wait forever. A rule of an override or a `LogConfig` that asks about a namespace label
matches nothing where no namespace is known, like any rule about unknown metadata.

Namespace labels are held like a pod's: up to `max_labels_per_pod` in four kilobytes, those
`enrich.fields` reads first. They are held once per namespace, however many pods it has, for up
to 16384 namespaces.

**A namespace that is not known yet is "not yet", as a pod is.** A filter asking about its
label holds the file unread, position kept, until the namespace is listed. A route asking does
not match, and the record goes to the next rule. A field has no value. Every namespace is in
this state until a run's first list arrives. All stay so while the permission is missing:
`logagent_k8s_namespace_errors_total` counts the refusals,
`logagent_k8s_namespace_lists_total` stays at zero, and held files show in
`logagent_files_deferred`. A restart begins from what the last run knew of each pod, its
namespace's labels included.

**A namespace that is relabelled changes its pods.** The change applies to each pod from its next
line. A filter starts or stops reading its files where they are, a route sends its records
elsewhere, and a field takes the new value. A deleted namespace takes its pods with it. What is
still read of their files keeps the labels it had.

### How a container ended

A container killed for its memory writes nothing about it. Its log stops, and the reason is in
its pod's status. With

```yaml
input:
  termination_records: true
```

every ended container instance's log is followed by one more record, made from its status:

```
container terminated: OOMKilled (exit code 137, restart 2)
```

It is a record of that container like any line. It has the pod's labels and fields, rules
route, drop and mask it, and sinks count it. It is an `error` on `stderr` when the exit code is
not zero or the status names a signal, and an `info` on `stdout` for a clean exit. Its fields:

| field | |
|---|---|
| `event` | `container_terminated`, on every such record and nothing else the agent makes |
| `reason` | the status's word for it, if any: `OOMKilled`, `Error`, `Completed`, `ContainerCannotRun`, ... |
| `exit_code` | the exit code |
| `signal` | the signal's number, if the status names one |
| `restart_count` | which instance it was: 0 for the first, and the number in its log file's name |

Its time is the last nanosecond of the second in the status's `finishedAt`, which has no
fraction. So it sorts after everything the instance wrote in that second. The termination
message is not included. A route can select these records by the field:
`where: 'field.event = "container_terminated"'` sends them somewhere of their own, or drops
them for a workload that ends all day.

The setting is off by default, since the container did not write the record. It needs the pods
(`enrich.kubernetes.enabled`), from the apiserver or a control plane, and no further
permission. A reload applies it.

**When it is made.** The record is made once the instance's log is read to its end and the
status says how the instance ended. The kubelet reports that within a second or two of the
exit:

- as the previous state of a container that exits and is started again;
- while it waits in back-off, `CrashLoopBackOff` included;
- after a container that will not be started again;
- when its pod ends.

The record follows the file the instance was writing when it ended, not an earlier rotation. A
deleted pod takes its logs with it, often before its last status arrives. A log deleted while being
read is read to its end like any deleted file, and its record follows. An instance that could not
start (`StartError`, `ContainerCannotRun`) leaves an empty log, also followed by its record. The
next instance's lines do not wait; they are read and sent as they come. A status that arrives after
some of them puts the record behind them, with its earlier time.

After a restart the runtime can reuse a log file name. If the file contains a CRI timestamp
from a later second than the previous exit, the agent keeps reading it and ignores that exit.
This keeps a rotation from reporting the previous instance's exit again. A line from the same
second as the exit can still belong to that instance.

**When there is none.** A status describes at most two instances: the one its restart count
names and the one before. While the container waits to be restarted, it describes only the
first. So there is no record for a log:

- whose instance the status has moved past, such as the backlog of a container that restarted
  several times while no agent ran, or no sink accepted its lines;
- whose pod was deleted before its status reported;
- whose status has no exit code or no time, as the kubelet reports for a container the runtime
  lost track of.

The agent waits thirty seconds from the file's end for a status, and no longer.
`logagent_termination_records_total` counts records made, and
`logagent_termination_records_unknown_total` logs without one. Under a control plane, the
control plane supplies the status. One from a version that does not know the setting supplies
none, and every log goes without.

**Across a restart of the agent.** A start does not reopen a log read and acknowledged to its
end. So before a position reaches a file's end, the agent records which files still need their
record in `<checkpoint.path>.ends`, beside the positions. An agent stopped or killed between a
container's last line and the record's acknowledgement makes the record when it starts again.
So does one that was not running when the container ended, while the log is still on the node.
A log deleted while no agent ran leaves nothing to follow.

The record is delivered at least once, like lines, and is identical each time: time and text
come from the status, identity from the file. Destinations that detect repeats by content keep
one: the `_id` in Elasticsearch, the `insertId` in Cloud Logging, and Loki, which keeps one of
two entries of a stream with the same time and text.

**Turned on, it is about the logs read from then on.** Turning it on replays nothing. Logs read
to their end before, and empty logs already there (every init container that ever finished
silently), are not opened for it. A log still being read, or with lines left, gets its record
when it ends. When the setting was turned on is kept in the same file beside the positions.
Turned off, nothing is pending any more, even for a later start with it on again.

### Per-workload metrics

`enrich.workload_metrics: true` labels every counter that belongs to one container's log with
its workload:

```
logagent_bytes_read_total{namespace="prod",pod="api-0",container="server",app="checkout"}
logagent_records_emitted_total{namespace="prod",pod="api-0",container="server",app="checkout"}
logagent_records_dropped_total{reason="routing_rule",namespace="prod",...}
```

This covers the read and route path: lines and bytes read, malformed lines, truncated records,
multiline joins and cuts, records emitted and dropped, and backpressure. A pod with no
application label is counted as `app="unknown"`, not without the label: a label that comes and
goes is worse.

**What is not labelled, and why.** Sink counters (batches, retries, bytes accepted) are per
sink, and a batch spans workloads. Process-level gauges (resident memory, uptime, DNS timings)
have no workload.

**Every series carries `role`.** The agent and the control plane are one binary with the same
metric families. Telling them apart by pod-name pattern invites mistaking one for the other.
Every metric the process renders, including the allocator gauges and the apiserver watch either
mode can hold, carries `role="agent"` or `role="control_plane"`, set once at startup.

**It is off by default because it is not free.** It multiplies about a dozen families by the
containers on the node. `pod` is the expensive part, because pod names change on every rollout.
A container's series are removed about five minutes after its last file leaves the node, long
enough for a scrape to see the last counts. So the table holds current containers and those of
the last few minutes. With a dozen services on a node this costs nothing; with two hundred,
think first. The table holds 4096 series, the last 256 reserved for series of no workload. Past
that, affected counters stop moving, the agent logs it once, and `LogagentMetricsIncomplete`
fires for as long as it lasts.

### Routing by content: a worked example

This is what `field` is for. A mesh sidecar logs more than the application it fronts, nearly
all of it successful requests nobody reads. The few failures deserve the expensive destination:

```yaml
parse:
  text:
    rules:
      - { match: { container: istio-proxy }, mode: istio }

routes:
  # Anything from the sidecar that is not a 2xx is worth the expensive
  # destination as well. So is a line with no status code at all -- a crash,
  # a config error, a connection that never became a request.
  - match: { container: istio-proxy, field: "response_code!=2*" }
    sinks: [loki, gcp]

  # The rest of the sidecar's output: cheap destination only.
  - match: { container: istio-proxy }
    sinks: [loki]

  # Everything else, both places.
  - match: {}
    sinks: [loki, gcp]
```

The first match wins, so order is the design: specific rules go above general ones. A rule
below a catch-all never runs.

Exceptions go above the rule they are an exception to. "Every sidecar's 5xx goes to both,
everything else from a sidecar goes to Loki only, *except* the ingress gateways, which always
go to both":

```yaml
routes:
  # The exception, first: it would be unreachable below the general rules.
  - match: { namespace: istio-ingress, container: istio-proxy }
    sinks: [loki, gcp]

  - match: { container: istio-proxy, field: "response_code=5*" }
    sinks: [loki, gcp]

  - match: { container: istio-proxy }
    sinks: [loki]

  - match: {}
    sinks: [loki, gcp]
```

A record goes to every sink its matching rule lists. So "5xx to Cloud Logging *and* Loki" is
one rule naming both. With two rules, only the first would run.

### A pod may name its own destinations

The routing table is cluster-wide, but what a workload's logs are worth is usually known per
workload. `enrich.sink_annotation` (default `logagent.dev/sinks`) lets a pod override the
table:

```yaml
metadata:
  annotations:
    logagent.dev/sinks: "loki"     # this workload, cheap destination only
    # logagent.dev/sinks: "none"   # or nowhere at all
```

The value is a comma-separated list of sink names. It replaces the table's whole decision: a
drop, a delivery, or no match. `none` or an empty value drops the records deliberately, counted
as a routing drop. A name that is not a configured sink is ignored with a warning naming the
pod. A value with *only* such names is a typo, not a request: the table decides as if the
annotation were absent, and a second warning says so. A misspelt annotation must not switch a
workload's logs off.

Set `enrich.sink_annotation` to another key to change it, or to the empty string to turn the
mechanism off. A reload that changes the key re-reads every pod (listed again, or resent by the
control plane), so the new key is the annotation a pod keeps first.

## Sinks

A sink is a destination with its own queue, retry schedule and meaning of
"delivered". A full queue refuses records instead of buffering them, so a slow
destination causes backpressure, not memory growth. See
[Backpressure](#backpressure).

| setting | applies to | meaning |
|---|---|---|
| `name` | all | how routes refer to it: letters, digits, `.`, `_` and `-`; shorter than 32 characters; not `none` |
| `type` | all | `stdout`, `loki`, `cloud_logging`, `elasticsearch` or `otlp` |
| `queue_records`, `queue_bytes` | all | limit on what may wait; one batch if neither is set here or under `buffer` |
| `batch_bytes`, `batch_entries`, `batch_timeout` | network sinks | when a batch is sent |
| `batches_in_flight` | network sinks | most batches sent and awaiting a response, 1 to 16; see [Several batches in flight](#several-batches-in-flight) |
| `timeout` | network sinks | how long the server may stay silent before the attempt fails |
| `idle_timeout` | network sinks | unused time after which the agent closes a connection: 100ms to 1h, default 30s, shorter if an HTTP/1.1 server's `Keep-Alive: timeout=` is shorter. Set it below the idle timeout of anything in between that silently closes idle connections, so the agent always closes first |
| `ca_file`, `insecure` | network sinks | TLS trust |
| `path` | stdout | `-` for standard output, or a file |
| `url` | loki, elasticsearch, otlp | push endpoint, Elasticsearch base URL, or OTLP endpoint: `http://` or `https://`, a host, optional port and path. Credentials before the host (`user:password@`) are refused when the configuration is read: no sink sends them from a url, and the url appears in the agent's log. Elasticsearch takes them as `username` and `password_file`, OTLP as a header |
| `tenant` | loki | sent as `X-Scope-OrgID` |
| `tenant_from` | loki | `namespace`, or an `enrich.fields` name: each record goes under its own tenant, or under `tenant` if it has none; see [A tenant per namespace](#a-tenant-per-namespace) |
| `max_push_bytes` | loki | starting push ceiling: Loki's message limit, with room to spare |
| `labels` | loki | which facts become stream labels |
| `label_fields` | loki, cloud_logging, elasticsearch | lifted fields to promote to a field of their own |
| `structured_metadata` | loki | attach lifted fields and severity |
| `cluster` | loki, elasticsearch, otlp | cluster name on every record; tells clusters apart in a shared destination |
| `static_labels` | loki, elasticsearch | your own labels on every record, one value each, such as environment or region |
| `project`, `cluster`, `location` | cloud_logging | override what the metadata server reports |
| `sink_annotation` | (enrich) | pod annotation that overrides sink selection |
| `metadata_endpoint` | cloud_logging | metadata server address, for testing |
| `transport` | cloud_logging | `rest` (default) or `grpc` |
| `transport` | otlp | `http` (default) or `grpc` |
| `index` | elasticsearch | index name, with placeholders |
| `pipeline` | elasticsearch | ingest pipeline to run server-side |
| `username`, `password_file` | elasticsearch | HTTP basic auth |
| `api_key_file` | elasticsearch | `Authorization: ApiKey`, instead of basic |
| `document_ids` | elasticsearch | `true`: each document gets an `_id` from its record's position, so a record sent twice is one document; `false`: Elasticsearch assigns ids |
| `headers` | otlp | request headers, from the ConfigMap |
| `header_file` | otlp | request headers, from a Secret |
| `resource_attributes` | otlp | attributes added to every record's Resource |
| `body` | otlp | `line` (default), `message` or `none` |
| `compression` | otlp | `gzip` (default), `lz4` (HTTP only, if the receiver supports it) or `none` |
| `compression` | elasticsearch | `gzip` or `none` (default) |

### Loki

```yaml
sinks:
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
```

The sink groups records into streams, encodes them as protobuf, compresses them
with snappy and posts them. A batch is sent at `batch_entries` or `batch_bytes`, or
`batch_timeout` after its first record, whichever comes first. A busy node thus
batches for throughput, and an idle one still sends promptly.

The push is compressed during encoding, so the sink holds only the compressed push.
A stream's entries go as StreamAdapters of about 16 KB, each with the stream's
labels, which Loki appends to the one stream. Every 64 KB is compressed and the
buffer emptied. The protobuf passes through the process's stream window, at most
about 80 KB at a time (see
[What is left is the allocator](#what-is-left-is-the-allocator-not-the-settings)).

A batch is also sent, whatever `batch_bytes` says, when the encoded push would reach
`max_push_bytes` (default 3 MB). Loki refuses every attempt of a push above its gRPC
message limit, `server.grpc_server_max_recv_msg_size` (4 MiB unless raised). The
sink's estimate of the encoded size errs high, so the setting can be three quarters
of Loki's limit:

```yaml
    max_push_bytes: 12MB      # Loki runs with grpc_server_max_recv_msg_size: 16777216
```

**The setting is only where the ceiling starts.** The second byte count in a
gRPC error such as `received message larger than max (5242880 vs. 4194304)`
gives Loki's limit. The sink lowers the ceiling to three quarters of that limit
and below the refused push, then splits the batch to fit. Unrelated comparisons,
counts with units and incomplete limits do not set a byte limit. HTTP 408 and
429 trigger a retry. For a `413` or an explicit gRPC message size refusal
without a complete limit, the sink tries half the push
size, down to 4 KiB. If the estimate would send the same records again, it
halves the record count. The sink skips an unsent record only when its message
alone exceeds a limit Loki has named. A size refusal for a single record or
a push below 4 KiB causes the sink to count and drop the refused records. This
keeps a proxy that sends `413` for everything from trapping the sink in a loop.

After five seconds without a refusal the ceiling doubles, and again every five
seconds, up to three quarters of Loki's named limit, or the setting if none was
named. So a proxy that sent `413` for a while cannot hold the sink at the floor. One
that always refuses above a limit it never names costs a refused push every few
seconds; its warning means you should set `max_push_bytes` to that limit.
`logagent_loki_max_push_bytes` shows the current ceiling,
`logagent_loki_configured_push_bytes` the configured one.

Set too high, `max_push_bytes` costs one refused push and a warning, once Loki names
its limit. Set too low, it costs only smaller pushes: a larger record goes alone, and
only Loki can refuse it. Raise it together with Loki's limit, and change nothing
else. A `batch_bytes` above the ceiling still limits what is held but no longer
closes batches; the agent logs this at startup.

**Stream labels are the expensive part.** Each distinct label combination is a
separate Loki stream with its own index and chunks. The default is the smallest set
worth indexing:

```yaml
labels: [app, container]
```

Everything else the agent knows (namespace, pod, node, stream, pod UID) goes as
**structured metadata**, so fewer `labels` shrink the index without losing
information. `pod` is not a default label: pod names change on every rollout, which
would add new streams with each deploy, forever.

**A stream is shared across nodes.** With the default labels, every replica of an
application writes to one `{app, container}` stream, on any node, and so does every
agent collecting them. Loki accepts out-of-order entries only within a window behind
a stream's newest entry: half its `max_chunk_age`, an hour by default. It refuses
older ones with a `400` ("entry too far behind"), which the agent drops and counts in
`logagent_sink_dropped_total`. An agent that keeps up never sees this. One that falls
further behind while others keep writing loses the older part of its backlog: after
an outage only it saw, or on a node that was down. Remedies:

- Add `node` to `labels`, giving each node its own streams, at one stream per node
  per combination. A node that was down then delivers its full backlog: restarted
  containers write new files, and a container's files go out in order (see
  *Rotation*).
- Raise Loki's `max_chunk_age` to widen the window.

The default stays, because the shared stream makes `{app="checkout"}` one stream,
not one per node.

`labels` accepts only these names:

| | from |
|---|---|
| `namespace`, `pod`, `container`, `pod_uid` | the log file's path |
| `app` | the pod's `app` label, via the apiserver |
| `node` | `$NODE_NAME`, via the Downward API |
| `stream` | `stdout` or `stderr` |

**The cluster, and other facts about all of it.** An agent cannot ask a cluster its
name. In a Loki shared by several clusters, `{app="checkout"}` from all of them is
one stream unless a label separates them:

```yaml
sinks:
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
    cluster: prod-eu
    static_labels: { env: live, region: eu-west }
```

`cluster` becomes the stream label `cluster`, and each `static_labels` entry a label
of its own name, on every stream the sink writes. Each has one value per agent, so
they add no streams, only longer names. The rules:

- at most eight static labels;
- names of lowercase letters, digits and underscores, starting with a letter;
- values of at most 63 bytes;
- `cluster` and the static labels together may use 192 bytes of a stream's label
  set;
- a name the sink already writes (one of `labels`' own, `cluster`, `severity`, a
  `label_fields` entry), or a value Loki would not accept, is refused when the file
  is read: on every record, either would make every push fail.

Loki allows 15 label names per stream unless its `max_label_names_per_series` says
otherwise, and refuses every push holding a stream with more. `labels`,
`label_fields`, `cluster` and `static_labels` can total 22. A sink whose streams can
exceed 15 logs a warning when it is created, but is not refused: the limit is the
server's. Loki does not count `service_name`.

### A tenant per namespace

A shared Loki keeps teams apart by tenant, the `X-Scope-OrgID` of a push. `tenant`
sets one tenant for the whole sink. `tenant_from` takes it from each record:

```yaml
sinks:
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
    tenant_from: namespace
    tenant: unsorted
```

`namespace` comes from the log file's path, so it needs no pod metadata and is never
unknown. Any other value names an `enrich.fields` entry, so the tenant can come from
what the cluster already sets on its namespaces:

```yaml
enrich:
  fields:
    org: { namespace_labels: [example.com/tenant] }
  kubernetes:
    namespaces: true
sinks:
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
    tenant_from: org
    tenant: unsorted
```

When the tenant isolates teams, read it from the namespace, as above. Its labels are
set by whoever may edit the namespace, usually a cluster administrator. A field that
also reads the pod's own `labels` or `annotations` reads those first. Then anyone who
may create a pod in a namespace chooses its tenant. That can be another team's, to
write into it, or one a gateway in front of Loki refuses. Such pushes are retried
ahead of every other tenant's records on the node while the pod exists.

`tenant` is required with `tenant_from`. It takes records without a tenant of their
own:

- a namespace without the label;
- a pod the agent does not know yet;
- a value Loki does not accept. A tenant is up to 150 letters, digits and
  `!-_.*'()`, and not `.` or `..`.

The agent logs the first such value once, with its container. Enrichment does not
delay records, so lines read before the pod's metadata arrives also go under
`tenant`. `tenant_from: namespace` never does this.

A push has one tenant. A batch can mix tenants and is sent one tenant at a time, the oldest record's
tenant first, each file's lines in order. A batch holds up to 32 tenants and is sent when a
thirty-third arrives. Tenants share the sink's connection, queue and retries. So a push Loki keeps
refusing for one tenant (its rate limit, or a gateway that does not know it) is retried ahead of the
other tenants' records, like any refused push. Tenants that must not wait for each other need a sink
each, with a route by `namespace` or `namespace_label`.

### Indexing a field

`labels` holds facts about the container. To index a value from the log line
itself:

```yaml
labels: [app, container]
label_fields: [response_code]
```

`{app="checkout", response_code="503"}` is then an index lookup, not a scan of every
line the sidecar wrote.

**Use this setting with care.** A label's cost is its cardinality, and these values
come from the log line. A status code has twenty or so values and is worth indexing.
A request id, a duration or a URL with an id has one value per request, and would
make one stream per request. At most four fields are allowed. Names are validated as
Loki validates label names, since Loki rejects the whole push for a malformed one. A record without
the field gets no label, not an empty one.

A name from `enrich.fields` makes the label the pod's: `label_fields: [version]`,
with `version` read from the pod's labels, gives
`{app="checkout", version="1.4.2"}`, one stream per application version.

A label with an unknown value is left out, since Loki would make an empty label a
stream of its own. With `enrich.kubernetes.startup_grace`, the agent waits briefly
for the first pod list before reading. A container's first records then do not land
in an `app="unknown"` stream that never merges with the right one. The wait is
bounded and never fatal: with a slow or absent apiserver, the agent starts anyway.
`/readyz` reports ready only after the wait and the first scan of the node, so a
startup probe must allow more than the grace. The chart's probe allows two minutes,
and the chart refuses one shorter than the grace plus thirty seconds.

**Structured metadata** is indexed but not part of the stream identity. It carries:

- the identity facts not in `labels`;
- the fields lifted from the log line;
- the derived `severity`;
- `truncated`, `reassembled` and `joined_lines`, only when true.

Keys are folded into Loki's label alphabet (anything outside `[a-zA-Z0-9_]` becomes
`_`), because one malformed key fails the whole push. A key with no letter or digit
left (a JSON member `_`, or one of only punctuation) fits the alphabet, but Loki
responds `500` to every push carrying it. The sink leaves such pairs out, and
`label_fields` refuses such names when the configuration is loaded.

A push Loki will never accept is dropped, not held: any `4xx` except `401`, `403`, `408`,
`413` and `429`, and a `500` whose body says the push is invalid (Loki's form of that
refusal). `401` and `403` are held and retried, and `413` makes the sink cut the batch into
smaller pushes (see the table below).
Everything else is an outage and is retried. The log line for a failed attempt quotes
the first line of Loki's response, since `HTTP 500` alone does not tell an outage
from a refusal.

Structured metadata needs schema `v13` and `allow_structured_metadata: true`. For an
older Loki, set `structured_metadata: false`; the log suggests this when a 400
response mentions it.

#### The identity is the agent's answer

Structured metadata carries the agent's identity facts and the lifted fields in one
list, so a name can appear twice. Applications often log `pod`, `node` and
`container` fields.

**The agent writes its values last, and Loki keeps the last of a repeated name.** So
a container cannot rename its pod, or its node, by logging such a field. The
workload's value is still sent, but queries do not see it. `scripts/loki-check.sh`
tests this against a real Loki, because it relies on how Loki collapses a repeat, not
on a Loki promise.

The same applies to `severity`. A line with both `level` and `severity` gets its severity
from `level`, the first of `parse.json.severity_keys`. Its own `severity` is sent as a
field, but queries see the agent's.

The Elasticsearch sink is not exposed to this. Lifted fields go under `labels.`
there, and a lifted key cannot contain a dot, so it never reaches
`kubernetes.pod.name`.

### What happens when a push fails

| response | what the agent does |
|---|---|
| `2xx` | acknowledges the records; their offsets can be checkpointed |
| `2xx` with a web page | holds and retries the batch: something in between responded instead of Loki; see below |
| `4xx` (not 401/403/408/413/429) | drops and counts the push, and logs it loudly with the server's reason |
| `401`, `403` | holds and retries the batch; logs once what to check |
| `3xx` | holds and retries the batch; logs where the server redirected to |
| `413`, or a response saying the message exceeds Loki's limit | lowers the ceiling and re-cuts the batch to fit; see above |
| `5xx` saying `invalid name` | drops and counts it like a `4xx`: Loki responds `500`, for ever, to a push naming a label or metadata key it rejects |
| `429`, any other `5xx`, no response | retries the same push, with backoff and jitter |

Retries never give up. While a batch is held, its queue fills, the pipeline refuses
records and the tailer stops reading. Unread bytes stay in the kubelet's files, a
buffer already sized and rotated. Dropping after some number of attempts would trade
a bounded delay for unbounded loss.

The pause before a retry starts at about half a second and doubles with each failed
attempt in a row, up to about 30 seconds. A destination can name the pause itself: with
`Retry-After` and a number of seconds up to 3600, or over gRPC with `RetryInfo` or the
trailer `grpc-retry-pushback-ms`, of which the agent keeps an hour at most. A pause
named over gRPC that is shorter than half a second, zero, negative or missing is not
kept: the agent's own applies.

Every sink logs a warning on the first failed attempt and every tenth after it, with
the reason: the status, the connection error, or for a redirect the server's
`Location`, which is what `url` should be. An outage shows as one line every few
minutes, not a silent counter.

A `4xx` means *never*: a retry would fail for as long as the agent runs and block
everything behind it. `401` and `403` are the exception on every sink. A
configuration change or Secret rotation fixes a credential, and the records should
still be there then. Loki itself has no credentials: its `401` means a missing tenant
header, or something in front of it refusing.

The sink judges a response by its status even if it cannot read the rest:

- a body longer than the sink reads: 64 KB, 1 MB for Cloud Logging, 8 MB for
  Elasticsearch;
- headers longer than 64 KB;
- a body cut short by the connection closing or failing, or by `timeout`.

A partly read `4xx` is still a refusal and a `2xx` still a delivery. Resent, one
would be refused for ever and the other stored twice. Only the body's details are
lost, such as which records a partial success refused. The log says the response was
not read in full, and why. Such a `2xx` is not a failed attempt: its records count
as sent, and also in `logagent_sink_sent_unverified_total{sink}`, since refusals among
them went unseen.

**A `2xx` can come from something in between**, such as a proxy or a login page, and
the destination then has none of the records. What the agent does depends on the body:

| body of the `2xx` | |
|---|---|
| begins with `<`, after a byte order mark and white space if any | a web page, however long: the batch is held and retried, and the log quotes how the page begins. The attempt counts in `logagent_sink_errors_total` under the kind `answer` |
| something else the destination does not send, such as a proxy's `OK` | the records count as sent, and also in `logagent_sink_sent_unverified_total`; logged once, until a usual response comes. Loki sends no body, Cloud Logging a JSON object, an OTLP receiver an export response |
| empty | the records count as sent. It cannot be told from the destination's own response, so records lost this way show nowhere |

Elasticsearch instead holds every `2xx` whose body is not a bulk response it can read,
because the body is the verdict on each document.

`timeout` limits the server's silence, counted from the last byte it accepted, so a
large batch on a slow link is not cut off mid-upload. The attempt fails if the
server stops reading, or does not respond within `timeout` once it has everything.
A connect or TLS handshake gets ten seconds, or `timeout` if shorter. One that does
not finish fails that address, and the next attempt tries the name's next address.
An expired timeout with the response already in the socket is postponed once, so the
agent reads it. Otherwise an agent that was not running for a while (stopped, frozen
by its cgroup, given no CPU) would fail the attempt and send the batch again.

### What a drop was

`logagent_sink_dropped_total` has a `reason` label beside the sink, the same on every
sink:

| reason | what it says |
|---|---|
| `rejected` | refused for good: a `4xx` about the batch, a mapping conflict, refusals in a partial success; the log quotes the server |
| `too_large` | a record no request can carry. Loki: over the limit named in a refusal, or refused as too large alone. Elasticsearch: refused alone, or over 1 MiB with no message left to cut. Cloud Logging: over 256 KB with no message left to cut, or refused as too large alone. OTLP: refused alone |
| `labels_too_long` | a Loki stream label set over the cap, or with every label resolved to nothing; shorten `labels` or `label_fields`, or name one the pod has |
| `unencodable` | out of memory: the request body could not be built, or a batch refused as too large could not be set aside to resend in halves |
| `unwritable` | the stdout sink's write or flush failed |
| `shutdown` | queued or in flight when the sink was torn down; not acknowledged, so read again from the files at the next start |
| `removed` | held by a sink a reload removed or changed, whose destination then accepted nothing for `shutdown.drain_timeout`; see [Reload](#reload) |

A drop is counted only when the destination will never accept the record.
Recoverable failures are retried and never counted here: a `429`, a `5xx` the sink's
rules call recoverable, a held `401`, a document Elasticsearch refused for load. They
show in `logagent_sink_errors_total` by [kind](#what-a-failure-was) and in the
per-sink retry counters. Each sink's section lists them. OTLP over HTTP, per its
specification, retries only `502`, `503` and `504` among `5xx`.

These are not drops either:

- requests refused as too large and resent smaller, as every HTTP sink does, counted
  in `logagent_sink_requests_split_total{sink}`;
- documents Elasticsearch refused for load and resent, counted in
  `logagent_es_items_rejected_total`;
- records sent with a label or field cut short or left out by a destination's
  limits, counted in `logagent_sink_fields_cut_total{sink}`.

A cut is one of these:

- a Loki stream label value, or a structured metadata name not already a label name,
  over 127 bytes;
- an Elasticsearch field value over a kilobyte, or an index name over 255 bytes;
- an OTLP attribute key or value over a kilobyte;
- a Cloud Logging label beyond the 32 an entry carries, or with a name over 512
  bytes.

A cut counts once, when the record's request gets its final response, accepted or
refused. Writing the record again (for a retry, in the halves of a too-large request,
or beside the next batch while Elasticsearch holds it for a privilege) adds nothing.
A record never sent counts nothing.

OTLP's `logagent_otlp_records_rejected_total` counts what a partial success refused.
The specification says not to retry those, so they are drops, under `rejected`.

`shutdown` is the one reason that is not a loss: the records were never acknowledged or
checkpointed, so the next start reads them again. A deleted file is the exception, since the next
start cannot find it. What it held unsent at the stop is counted, in bytes, in
`logagent_deleted_bytes_abandoned_total` under `shutdown`.

Every series exists at zero from the first scrape, so a `rate()` shows a loss from
its start.

### What a failure was

`logagent_sink_errors_total{sink, kind}` counts every attempt that did not deliver,
retried or not. `kind` has the same eleven values on every sink, over HTTP and gRPC.
It says what to fix: a rotated-away credential and a restarting destination can fail
equally often.

| `kind` | the attempt | look at |
|---|---|---|
| `resolve` | the name gave no address, or none in time | the `url`, cluster DNS |
| `connect` | no TCP connection: refused, unreachable, timed out | whether the destination is up; a NetworkPolicy or firewall in between |
| `tls` | no TLS session: no CA, certificate refused, no protocol agreed, handshake timed out | `ca_file`, the certificate's names and dates; `http://` against a TLS port, or the reverse |
| `timeout` | connected, but no full response within the sink's `timeout` | an overloaded destination; `timeout` against its response time, below |
| `connection` | connected, but the connection was lost before the full response | a proxy or load balancer closing connections; a restarting destination |
| `auth` | `401`, `403` or `407`; gRPC `UNAUTHENTICATED` or `PERMISSION_DENIED` | the credential and what its role may write |
| `throttled` | `429`; gRPC `RESOURCE_EXHAUSTED` | the destination's ingestion limits against this cluster's volume |
| `server` | `5xx`; gRPC `UNAVAILABLE`, `INTERNAL`, `UNKNOWN`, `DEADLINE_EXCEEDED`, `ABORTED`, `CANCELLED` or `DATA_LOSS` | the destination's own health and log |
| `rejected` | any other non-success, and records refused within a success | the agent's log, which quotes the response; `logagent_sink_dropped_total` for the cost |
| `answer` | an unusable response: not the protocol, too long to read, a web page, a success that does not match the request | something between agent and destination responding in its place |
| `local` | never sent: the request could not be built or started, or a local file write failed | the agent's memory limit; the stdout sink's file |

The first five got no response, and show how far the attempt came. All eleven series
exist at zero from the first scrape, so a rate starts before the first failure.

`logagent_sink_requests_total{sink}` counts ended requests, with or without a
response. `logagent_sink_request_ms_total{sink}` sums their milliseconds. Their rates
divided give the mean request time, connect and TLS handshake included:

```
rate(logagent_sink_request_ms_total[5m]) / rate(logagent_sink_requests_total[5m])
```

A request is timed from when it leaves the agent, already read, encoded and
compressed, to when the agent reads the response. The agent's own work is excluded,
however busy it is. Besides the destination, the time holds only the delay between a
response arriving and the agent's loop reaching it: at most one loop turn, whose
reading `input.iteration_budget` bounds. A request that could not start counts only
in `logagent_sink_errors_total{kind="local"}`.

The mean tells a destination that responds in two seconds from one that responds in
twenty milliseconds. Check it when `logagent_sink_delay_seconds` grows without
errors. Requests count when they end, so a pending one is in neither counter.

`logagent_sink_slow_requests_total{sink, over}` counts requests slower than `over`
(`100ms`, `1s`, `10s`), each also under every shorter bound. Its rate over the
request rate is the share of slow requests.

Connections are counted for every client in the process (a sink's, the subscription
to a control plane, the API server's), by the peer's configured host and port:

| metric | |
|---|---|
| `logagent_connections_total{peer, result}` | ended attempts to open a connection: `opened`, or `failed` (a name that did not resolve, a connect or TLS handshake refused or timed out, or one the process could not begin). An attempt its owner abandons is neither |
| `logagent_connect_ms_total{peer, step}` | milliseconds of the attempts that opened one: `connect`, start to TCP connection including the name lookup, and `tls`, the handshake |

Connections are kept, so `opened` grows when a process starts and after an idle
close. If it grows with requests, the destination or something on the way closes the
connection after each one, and every request pays the connection cost again. This
query gives the mean cost since each process started, including connections opened
before the first scrape:

```
sum by (peer, step) (logagent_connect_ms_total) / on (peer) group_left () sum by (peer) (logagent_connections_total{result="opened"})
```

A peer's series exist while any connection for it exists, open or not, and go about
five minutes after the last. A sink that a reload points at another host does not
keep the old host's series.

### What a sink is waiting for

Failure counts do not show cost. One failure among thousands holds nothing up, and a
sink waiting out a quarter of an hour the destination asked for fails nothing.
`logagent_sink_wait_ms_total{sink, cause}` adds every millisecond a sink holds
undelivered records, under what it waits for:

| `cause` | the sink is waiting |
|---|---|
| `batch` | for a batch to fill, for `batch_timeout`, or for its turn; none of it sent yet |
| `request` | for the response to a request sent for the first time |
| `token` | for an access token (Cloud Logging) |
| a `kind` of the table above | for a batch the destination did not accept: from the failed attempt, through the wait and the next attempt, until it is accepted |

A sink that holds nothing counts nothing. So the rates add up to the share of time
the sink held records, and each rate is one cause's share:

```
sum by (sink, cause) (rate(logagent_sink_wait_ms_total[10m])) / 1000
```

A sink that keeps up is nearly all `batch`, with some `request`. Time under a
failure's kind is an outage of that kind, and its length. With several
`batches_in_flight`, the sink counts once, under the cause of the request furthest
from delivery. Single documents Elasticsearch refuses within an accepted request
count too: `throttled` for those it asks for again, `auth` for those held for a
privilege.

`logagent_sink_full_ms_total{sink}` counts the milliseconds the sink's queue was
full. Reading of the files routed to the sink waits meanwhile, so the rate is the
share of time this sink held the node back:

```
sum by (pod, sink) (rate(logagent_sink_full_ms_total[15m])) / 1000
```

Full with a failure's kind is that outage. Full with nearly all time under `request`
is a destination that responds, but slower than the node writes: raise
`batches_in_flight`, send larger requests, or add destination capacity. The alerts
`LogagentSinkFailing` and `LogagentSinkSlow` are based on these two cases.
`LogagentLogsLate` and `LogagentBacklog` use them to name the cause in their text.

### TLS

An `https://` url uses the vendored mbedTLS. A `FROM scratch` image has no system
trust store, so name a trust anchor:

```yaml
sinks:
  - name: loki
    type: loki
    url: https://loki.example.com/loki/api/v1/push
    ca_file: /etc/ssl/certs/ca.pem
```

The file may hold any number of certificates, a whole system bundle included. A
certificate the library cannot read (an algorithm or format this build does not
support) is skipped and logged once; the rest are trusted.

`insecure: true` skips verification. It is meant for a self-signed test server, and
the agent logs that it is set at every start.

The agent supports TLS 1.3, and TLS 1.2 with an ephemeral elliptic-curve key exchange
(ECDHE with an RSA or ECDSA certificate). That covers the apiserver, Google's
endpoints and any server maintained this decade. A server that offers TLS 1.2 with
only an RSA or finite-field key exchange cannot complete the handshake: the library
supports neither, the server sends an alert, and the sink logs on every attempt:

    TLS handshake with loki.example.com: SSL - A fatal alert message was received from our peer

A binary built with `make TLS=0` refuses an `https://` url when the configuration is
read, instead of sending logs in the clear.

### Elasticsearch

```yaml
sinks:
  - name: es
    type: elasticsearch
    url: http://elasticsearch.es-dev:9200
    index: "logs-k8s-%{namespace}"
```

Records are encoded as NDJSON and posted to `_bulk`: for each document, a line saying
where it goes, then the document. A batch is sent at `batch_entries` or
`batch_bytes`, or `batch_timeout` after its first record, whichever comes first.

The action is always `create`, never `index`. A **data stream** accepts only
`create`, and a plain index accepts it too.

**Every document carries its own `_id`**, built from the node, the file's inode and
creation time, the runtime's timestamp on the record's first line, and the record's
offset. A record sent again is the same document. A different record is a different
document even when it ends at the same offset, as in a file truncated and rewritten
in place, or one given an earlier file's inode. Elasticsearch responds to a repeated
`create` with "already there" (`409 version_conflict_engine_exception`, counted as
delivered), not a copy. This covers a lost response, a proxy's `504` for a write
that happened, and a replay after a restart. The node is `$NODE_NAME`. Without it
the host name is used (in a pod, the pod's name), and a replay by the *next* agent
pod is not recognised. Nor are lines sent just before the agent was killed, if the
kubelet has compressed their file by the next start: the compressed copy has an
inode and creation time of its own.

```yaml
    document_ids: false    # let Elasticsearch assign them
```

turns this off. Ids the cluster assigns are a little cheaper to index (no existing
document to look up), but every request sent twice then creates duplicates.

#### Name the index so Elastic's own template maps it

**`index` is a template**, with placeholders from the same fixed set as `labels:`:

| | from |
|---|---|
| `namespace`, `pod`, `container`, `pod_uid` | the log file's path |
| `app`, `instance`, `component` | the pod's labels, via the apiserver |
| `node` | `$NODE_NAME`, via the Downward API |
| `stream` | `stdout` or `stderr` |

A placeholder that resolves to nothing becomes `unknown`, and the record is kept: a
pod without an `app` label is ordinary. Substituted values are folded to what an
index name allows: lowercase, with anything outside `[a-z0-9._-]` turned into `-`.
The literal parts are *not* folded. A capital letter in them is a configuration
error, so a typo is reported, not hidden.

**Use `logs-<dataset>-<namespace>`**, as in `logs-k8s-%{namespace}`. Elasticsearch's
built-in index template `logs` matches `logs-*-*` and composes `ecs@mappings`, which
types the whole ECS field set. Every field this sink sends is then mapped for you:
`@timestamp` as a date, `http.response.status_code` and `event.duration` as longs,
`client.ip` as an ip, `labels.*` as keywords, `message` as `match_only_text` and
`url.original` as `wildcard`. To extend that instead of replacing it, define the
component template `logs@custom`; the built-in composes it and works without it. The name needs two
dashes to match `logs-*-*`. What gets created is a data stream, not an index, hence
the `create` action.

**Splitting by namespace has a cost.** Every distinct index is at least one shard, a
Lucene index with its own files, heap and place in the cluster state, as the Loki
section warns about streams. `%{pod}` is a trap: pod names change on every rollout,
so it means a new index per deploy, forever.

#### The document

Field names are ECS, which Kibana's index templates, saved searches and dashboards
read. They are dotted, not nested; Elasticsearch expands them at index time.

| field | from |
|---|---|
| `@timestamp` | the record's timestamp, RFC 3339 |
| `message` | the log line |
| `log.level` | the severity, in ECS's lower case; absent when unknown |
| `stream` | `stdout` or `stderr` |
| `log.file.path` | the file it was read from |
| `kubernetes.namespace`, `.pod.name`, `.pod.uid`, `.container.name`, `.node.name` | the path, and `$NODE_NAME` |
| `container.name`, `host.name` | the same two facts, in ECS's names |
| `service.name` | the pod's `app` label: ECS's field for "which software is this", which Kibana groups by |
| `kubernetes.workload.app`, `.instance`, `.component` | the three workload dimensions, named as elsewhere in the agent |
| `kubernetes.labels.<name>` | each of `enrich.fields` the pod has a value for, where Filebeat writes pod labels |
| `orchestrator.cluster.name` | the `cluster` setting, when given: ECS's field for the cluster |
| `fields.<name>` | each `static_labels` entry, where Filebeat's own `fields:` setting writes |
| `log.truncated`, `log.reassembled`, `log.joined_lines` | what the agent had to do to produce the entry, only when it did |
| `labels.<key>` | every field lifted from the log line |
| `<key>` | a field named in `label_fields`, promoted to the top level |

**A promoted field cannot take a name this sink already writes.** The configuration
refuses `message`, `stream` and the ECS parents (`log`, `http`, `url`, `client`,
`kubernetes`, `container`, `host`, `service`, `event`, `user_agent`, `labels`,
`orchestrator`, `fields`). Elasticsearch refuses a whole document with a duplicate
field, every time, and this sink treats that as a drop: `label_fields: [message]`
would lose every record. The check is exact, so names like `logger` or `messages` are
fine.

`app` appears twice on purpose. ECS has a field for only one of the three workload
dimensions, `service.name`, and none for a release or a component. So all three are
also written together, where a query moved from the Loki sink finds all three.
`container.name` beside `kubernetes.container.name` is the same trade, at the same
cost: a few bytes in a string that is memcpy'd, not built.

**No field the agent writes can share a name with one a log line produces.** Lifted
fields go under `labels.`, so the agent's rows are `kubernetes.workload.*`, `log.*`
and `fields.*`, not `labels.*`. Otherwise an application logging its own `app` would
overwrite the agent's. A lifted key never contains a dot (it is folded to an
underscore), so agent names with a dot are out of reach by construction.

`joined_lines` is a count, not a flag, named as in the Loki sink. Its presence says
the entry was joined; its value says from how many lines.

**A repeated key is dropped, not sent twice.** Elasticsearch refuses a whole document
that carries a field twice, and JSON with a repeated key is ambiguous and not rare.
Keys that differ only by a dot (`a.b` and `a_b`) collide the same way once folded.
The sink sends the first value and drops the repeat, instead of losing the line.

**Everything is a string except the fields ECS types.** Elasticsearch fixes a field's
type from the first document that carries it, for the life of the index. A
`response_code` sent as `"200"` on Monday and `200` on Tuesday makes every later
document fail with a mapping conflict. Lifted keys are an open set, so they travel as
text, and Elasticsearch coerces them to whatever your template declares. Only the
access-log mapping below sends numbers: its fields are a fixed set and always get the
same type.

#### An access log

A record with a method or a status is recognised as an HTTP request and mapped to
ECS's own fields. Kibana renders it as a request, and
`http.response.status_code >= 500` is a query, not a substring match. The Cloud
Logging sink uses the same recogniser for `httpRequest`, with the same gate: without a
method or status a record is not a request, whatever else it carries. That keeps an
application's own `duration=` from becoming a latency it never meant.

| ECS field | from | |
|---|---|---|
| `http.request.method` | `method` | |
| `url.original` | `path` | |
| `http.version` | `protocol` | `HTTP/1.1` becomes `1.1` |
| `http.response.status_code` | `response_code`, `status` | a number |
| `http.request.body.bytes` | `bytes_received` | a number |
| `http.response.body.bytes` | `bytes_sent`, `bytes` | a number |
| `event.duration` | `duration`, `duration_ms` | milliseconds, sent as nanoseconds |
| `user_agent.original` | `user_agent` | |
| `http.request.referrer` | `referer` | |
| `client.ip` | `remote_addr` | only when it really is an address |

ECS types `client.ip` as an `ip`, and Elasticsearch refuses the whole *document* if
such a field is not an address. Proxies often log `10.0.0.1:53124` or a hostname. So
the sink checks the entire value and sends a non-address to `client.address`.

If a duration in milliseconds would exceed the signed 64-bit range in nanoseconds,
the sink keeps the original field under `labels.` and omits `event.duration`.

Fields mapped into the request are not repeated under `labels.`, unless
`label_fields` names one; then it also goes where you asked.

#### What happens when part of a batch is refused

`_bulk` responds `200`, then reports per document what it took. Under load
Elasticsearch refuses a *subset* with `429`, its backpressure signal, not an outage.
So the sink reads the response one document at a time:

| the server said | |
|---|---|
| `200`, `201` | delivered; the record is released |
| `409` `version_conflict_engine_exception` | delivered: with its own `_id`, the document was sent before |
| `429`, `502`, `503`, `504` | held, and sent again after a backoff |
| any other `5xx` | held and sent again five times, counting each document's own tries, whatever the others do: a node that left holding the request responds `500` for its documents. Then dropped, since the document itself may be at fault, and one that breaks an ingest pipeline must not hold up the sink |
| `401`, `403` | the role does not cover that document's index; held, see below |
| anything else, any other `409` | dropped and counted, with the error type in the log |

A document refused for load is **not lost and not counted as dropped**. It leads the
next attempt, on its own.

**A document refused for a privilege does not hold up the others.** The index comes
from the namespace. So a namespace the role does not cover gets `403`, while the
request's other documents are accepted. The sink resends those documents beside
whatever follows, at the batch's pace, for five minutes, so a pending role can
arrive. Then it drops them, and every document refused the same way, until none has
been for an hour. With several batches in flight, a connection holding such documents
gets the next batch to send beside them; the others keep getting theirs. Held
documents are not an outage. Accepted documents show the credential works. If none
is accepted, the credential is at fault, and every document is held as long as it
takes, as when the whole request is refused.

Two counters tell held from dropped:

| metric | |
|---|---|
| `logagent_es_items_rejected_total` | documents Elasticsearch asked for again |
| `logagent_sink_dropped_total{reason="rejected"}` | documents that will never be accepted |

A rising rejection rate with a flat drop rate is a cluster asking for less load and
getting it. A rising drop rate is a mapping conflict; the log names the `error.type`.

**A request refused as too large is halved, not dropped.** A `413` concerns the
request (a proxy, an ingress, `http.max_content_length`), not a document in it, as
long as it holds more than one. The sink resends the documents in half-size requests,
halving again until they are accepted, and keeps that size for later requests. Only
such a refusal lowers it. Requests accepted without one double it every five seconds,
back to the start, so a proxy that refused for a while does not keep requests small
for the life of the process. Only a document refused alone is itself too large; it is
dropped under `reason="too_large"`.

**A document over 1 MiB is cut to fit, with a warning.** The limit is the sink's own,
keeping requests far below Elasticsearch's `http.max_content_length` (100 MB unless
changed). A line of bytes that JSON writes as six characters each can exceed it, as
can a line or joined record past the default caps. The sink sends as much of the
message as fits, to within a few hundred bytes, with `log.truncated: "true"` as for a
line cut at `input.max_line_bytes`. It counts the document in
`logagent_es_documents_cut_total{sink}` and logs a warning naming its namespace, pod
and container. Lifted fields are kept, each cut to a kilobyte as always. A document
still too large with no message left is dropped under `reason="too_large"`, logged
the same way.

A response with `errors: false` accepts the whole request. The sink does not compare how
many documents it names. A response that reports errors gives each document its result, in
the order they were sent. If it names a different number of documents, or if the sink cannot
read it, it settles nothing, and the whole request goes again. With document
ids this does not duplicate; without them it can. That is the at-least-once contract;
the alternative is releasing records the server may never have indexed. The retry line quotes
the first bytes of the response. When a `200` is not a bulk response, that is the only
clue: a proxy responding in Elasticsearch's place shows only in the first line of its
HTML.

#### Compression

```yaml
    compression: gzip
```

**Off by default, and worth turning on.** ECS documents repeat their field names, like
OTLP requests, and compress as well. On the development cluster under load, the same
68,000 records in one minute:

| | bytes/record | per minute |
|---|---|---|
| uncompressed | 1,299 | 89.6 MB |
| gzip | 64 | 4.4 MB |

That is twenty times smaller, on by far the cluster's largest network consumer, but
it is an upper bound. The cluster's gateway was failing every request, so the logs
were long, near-identical Envoy errors that compress unusually well. Healthy, the
sink sent 51 bytes a record compressed; the uncompressed size was not measured. The
saving is large, and depends on how alike the lines are.

The default is `none`, unlike the OTLP sink, because of the failure mode.
Elasticsearch's `http.compression` defaults to `true` only on plain HTTP. With TLS
on, as a production cluster runs, it defaults to `false`. Such a server responds to a
compressed body with a 4xx, which this sink treats as permanent, dropping the batch.
Check the cluster's setting before turning this on against an `https://` URL. A
rejection while compression is on mentions compression in the log.

Compressed, the request is never held whole: each document is encoded straight into
the compressor's 128 KB window and compressed there, so the sink holds only the
compressed request. The window is the process's,
shared with every other sink (see [What is left is the
allocator](#what-is-left-is-the-allocator-not-the-settings)). Uncompressed, the
request is held whole, as it goes on the wire.

#### Credentials

```yaml
    username: elastic
    password_file: /var/run/secrets/es/password
```

or, for an API key, which Elastic recommends over the `elastic` user:

```yaml
    api_key_file: /var/run/secrets/es/apikey
```

The file's first line holds the `encoded` value the create-API-key call returns, the
base64 form of `id:api_key`, sent after `ApiKey`. The cluster refuses the
`id:api_key` pair itself with a 401.

Credentials are files, so they come from a Secret, not the ConfigMap with the routing
rules. **The sink re-reads the file whenever the server rejects the credential.** If
the read fails, it keeps the credential it has: Kubernetes swaps a Secret by moving a
symlink, so a read can catch it mid-swap. Rotating a Secret is therefore a Secret
update, not a rollout. For the same reason a `401` is retried, not dropped. A wrong
password backs the sink up without losing anything. The refusal is logged once per outage,
and the retry line on the first attempt and every tenth.

#### Looking at what arrived

`deploy/dev/elasticsearch.yaml` and `deploy/dev/kibana.yaml` start a single-node
Elasticsearch and a Kibana with a default data view on `logs-k8s-*`, so Discover opens
on the logs, not a setup page. Grafana has an Elasticsearch datasource on the same indices, with
`message` and `log.level` named, so its Explore view shows logs, not rows of JSON.

`sh scripts/kibana-load.sh` loads two dashboards from
`deploy/dev/kibana-dashboards.ndjson`:

| | |
|---|---|
| **Logs: overview** | volume over time by application, level and namespace; the busiest applications and noisiest containers; which containers log errors |
| **Logs: HTTP requests** | requests, 4xx and 5xx; status over time; median and 95th-percentile duration; the most requested paths, and which application serves and fails them |

The file is in Kibana's export format, so it works both ways: change a dashboard in the UI, export
it from Stack Management, and commit the result.

#### OpenSearch

OpenSearch has the same `_bulk` and `filter_path`, so this sink should work against it
unchanged, but it is not tested. The index-template behaviour above does not apply:
OpenSearch does not ship Elastic's `logs-*-*` template, so you define the mapping.

### Cloud Logging

```yaml
sinks:
  - name: gcp
    type: cloud_logging
```

That is the whole configuration on GKE. There is only one Cloud Logging, so the endpoint has a
correct default. Where an entry came from is in the log file's path or the GCE metadata server.

Each entry is stored with:

| field | from |
|---|---|
| `logName` | `projects/<project>/logs/stdout` or `.../stderr` |
| `resource` | type `k8s_container`, labelled with project, location, cluster, namespace, pod and container |
| `timestamp` | the line's own time where a parser accepts one, with missing digits [filled in](#json-lifting) from the container runtime's timestamp; otherwise that timestamp |
| `severity` | the derived severity, in Cloud Logging's spelling; absent when unknown |
| `insertId` | `<node>-<inode>-<created>-<time>-<offset>` |
| `labels` | the node as `compute.googleapis.com/resource_name`; the pod's `app`, `instance` and `component`, where set; each of `enrich.fields` with a value; what the agent did to the entry (`truncated`, `reassembled`, `joined_lines`); any lifted field named in `label_fields` |
| `httpRequest` | for an access-log record: method, url, protocol, status, sizes, latency, user agent, remote address and referer |
| `trace`, `spanId`, `traceSampled`, `sourceLocation`, `operation` | the line's own `logging.googleapis.com/...` members, when it is JSON and has them; see below |
| `textPayload` or `jsonPayload` | the message, or the message plus the fields lifted from it |

**The application's structured-logging members go into the entry.** The sink places the JSON
members that Google documents for its own logging agent where that agent places them:

| member of the line | becomes |
|---|---|
| `logging.googleapis.com/trace` | `trace`. A bare id becomes `projects/<project>/traces/<id>` using the sink's `project`, falling back to the project from metadata. A full name stays as it is |
| `logging.googleapis.com/spanId` | `spanId` |
| `logging.googleapis.com/trace_sampled` | `traceSampled` |
| `logging.googleapis.com/sourceLocation` | `sourceLocation`: its `file`, `line` and `function` |
| `logging.googleapis.com/operation` | `operation`: its `id`, `producer`, `first` and `last` |
| `logging.googleapis.com/labels` | entry `labels`, next to the agent's own |

Each member leaves the payload. Application labels never replace the agent's: the node, the
workload's `app`, `instance` and `component`, names in `enrich.fields` and `label_fields`, and
markers like `truncated` keep the agent's value. The API refuses a whole request over a repeated
key. At most 32 application labels are taken, with keys up to 512 bytes. A member without the
expected shape stays in the payload as a field: a `sourceLocation` that is not an object, a
`trace_sampled` neither `true` nor `false`, a value cut at `max_field_bytes`.
`logging.googleapis.com/insertId` is not used: the agent's own `insertId` merges a line read twice
into one entry.

**Shared values are sent once per request.** `entries.write` takes a log name, a resource and
labels that apply to every entry without its own: the log name and resource whole, labels key by
key. Each request carries the node label, plus the resource and log most of its entries share (a
resource is some two hundred bytes, the same for every line of a container). An entry states its
own log or resource only where it differs. The stored entries are the same, and Google's client
libraries batch this way too. An entry costs 265 bytes instead of 571 for one busy container's
Spring Boot lines, and 423 instead of 536 drawn evenly from a hundred and ten containers. That is
also less to encrypt. The API's 256 KB limit still applies to each entry as stored.

**A payload has each name once.** The API refuses a whole request in which a payload has one name
twice. Names repeat when a [format](format.md) keeps the repeated entries of a line, and when they
differ only in bytes that are not UTF-8. The first is sent, and `logagent_sink_fields_cut_total`
counts the others.

**A field called `message` arrives as `_message`.** In `jsonPayload`, `message` is the record's
message. A line with both `msg` and `message` therefore shows `msg` as `message` and its own
`message` as `_message`. If the line has a field `_message` of its own, that field is sent and the
second message is left out and counted the same way.

**The transport is `rest` or `grpc`. The entries are the same either way.**

    sinks:
      - name: gcp
        type: cloud_logging
        transport: grpc

`rest` is the default: a JSON POST to `entries:write` over HTTP/1.1. `grpc` is the API's native
transport, protobuf over HTTP/2. Google's client libraries use it, and the REST endpoint is
transcoded into it. What an entry says does not change. Protobuf is more exact in three places:

- `int64` fields (`httpRequest.requestSize`, `responseSize`) are numbers, not the strings of
  proto3's JSON mapping.
- `httpRequest.latency` is a real `Duration`, not the text `"1.500s"`.
- The timestamp is seconds and nanoseconds, not an RFC 3339 string to render and parse back.

Over gRPC, a refused write is HTTP 200 with a status code in a *trailer*. A rejected batch is
`INVALID_ARGUMENT`, not `400`, and the agent's messages name the gRPC code. The retry policy is the
same:

- `UNAVAILABLE`, `RESOURCE_EXHAUSTED` and `DEADLINE_EXCEEDED` are retried.
- `UNAUTHENTICATED` and `PERMISSION_DENIED` fetch a fresh token first.
- `INVALID_ARGUMENT` or `NOT_FOUND` end the batch: the same bytes would always be refused.

A reload that changes `transport` creates a new sink, as a change to any sink setting does (see
[Reload](#reload)). A build without HTTP/2 refuses a `grpc` sink at load instead of falling back to
REST. A build without TLS refuses an `https` url the same way: a silent fallback would go
unnoticed.

The three markers appear only when they apply, because each label is billed on every entry.
`joined_lines` is a count, not a flag. The Loki and Elasticsearch sinks use the same names.

**`label_fields` decides what is indexed.** Cloud Logging indexes `labels.*`. `jsonPayload.*`
needs a custom index on the log bucket, which nobody has set up. Promote a field you filter on
every day:

```yaml
sinks:
  - name: gcp
    type: cloud_logging
    label_fields: [response_code]   # labels.response_code, indexed
```

The Loki sink has the same setting. It has no default on purpose: a request id or trace id among
the labels makes the index expensive. A promoted field leaves the payload. A field can be both a
label and part of the `httpRequest` below: indexing `response_code` and comparing
`httpRequest.status` are different queries.

**A number is sent as a number.** A lifted value that clearly is one goes into `jsonPayload`
unquoted, so `jsonPayload.free_pct < 10` compares numbers. `true` and `false` go the same way. A
mistake would change what a value *is*, so these stay strings:

- a leading zero: `007` is an identifier;
- more than fifteen integer digits: Cloud Logging stores doubles, and a trace id would change;
- an exponent, a unit or a second dot: `1e5`, `31.2ms`, `1.2.3`.

Labels are strings: a promoted `response_code` is `"503"` there and `503` in the payload.

**An access log is sent as a request.** The viewer shows it as a request, and
`httpRequest.status >= 500` is a query, not a string match. The sink maps the access-log parsers'
lifted names to request fields and leaves them out of the payload. The message still holds the
raw line. Values are checked: a status is three digits, sizes and latencies are whole numbers, a
method is a short run of capitals. The mapping needs a method or a status, so an application's
`duration=31.2ms` never becomes a latency. Latency is read as milliseconds, as the parsers write
it.

**`insertId` makes at-least-once delivery safe.** A record can be sent twice: after a restart, or
after a retry whose response was lost. The identifier is built from the node, the file's inode and
creation time, the runtime's time on the record's first line, and the record's end offset. Both
copies carry it, and Cloud Logging discards the second. A file offset is used because, unlike a
counter, it does not start again. Lines sent just before the agent was killed are stored twice if
the kubelet has compressed their file by the next start: the compressed copy has an inode and
creation time of its own.

**Credentials come from the metadata server.** On GKE with Workload Identity, the pod's
Kubernetes service account maps to a Google service account. `http://metadata.google.internal`
issues a token for it: no key file, no JWT signing. The token is refreshed at 80% of its
lifetime. The service account needs `roles/logging.logWriter`.

Without a token, the sink **holds its records instead of dropping them** and sends nothing
unauthenticated. A cluster without Workload Identity set up yet backs up instead of losing data.
The sink logs a warning once, and again when a token arrives.

`project`, `cluster` and `location` override the metadata server, so the sink works outside GKE.
A plain Compute Engine instance has no `cluster-name` attribute, and off Google's infrastructure
there are none.

A cluster name or location that is not configured and that the metadata server does not have (`404`)
is asked for again for up to 5 seconds before the first entries go out. After that they go out with
an empty `cluster_name`, or with the machine's zone as their `location`, and a warning says that the
cluster name is missing. The agent asks again once a minute. Once the server has the name, new
entries carry it.

Failures are handled as in the table below. A `401` or `403` also discards the token and fetches
another before the retry, because tokens expire and IAM bindings change at run time. Re-sending a
rejected token until it expired would fail for an hour after the binding was fixed.

Requests are capped at the API's limits: 1000 entries and just under 10 MB. `batch_entries` is
clamped to 1000.

**An entry over the API's 256 KB is cut to fit, and marked.** The limit covers the stored entry,
labels and resource included. A line of the default `input.max_line_bytes` exceeds it through
that envelope. So does a shorter line of bytes JSON writes as six characters each. Such an entry
gets the `truncated` label, as a line cut at `max_line_bytes` does, and keeps what fits:

- A large enough message is cut first, to within a few hundred bytes.
- Otherwise lifted fields are left out whole, largest first, until the rest fits. A value cut in
  the middle may no longer be a number or an object. The message gives up the rest.

Each cut is counted in `logagent_gcp_entries_cut_total{sink}` and logged as a warning naming the
namespace, pod and container. An entry whose labels or `httpRequest` alone exceed the limit is
dropped, counted under `reason="too_large"` and logged the same way: every attempt would fail.

The sink asks for `partialSuccess`, so a refused entry does not fail the rest of its request.
Refused entries are reported and not retried. The response has the status of one refused entry
and lists the others. Whatever the status, entries the list does not name count as written. The
list names each refusal, of up to a thousand entries:

- Over REST it is read up to a megabyte. A longer response still settles the batch: its status
  says it would be refused again, so every entry is counted and logged as refused.
- Over gRPC it is one trailer, read whole up to 1 MiB as sent: several times what a thousand
  refusals take. A longer header cannot be read and settles nothing. The batch is sent again, and
  the log says the server's headers could not be decoded.

**What is sent again and what is not.** A response about the moment, the credential or the call
holds the batch for a retry. A response about the entries gives it up:

| | sent again | given up |
|---|---|---|
| `rest` | no response at all, a `2xx` with [a web page](#what-happens-when-a-push-fails), `3xx`, `408`, `409`, `429`, `499`, `5xx`; `401` and `403` after a fresh token | every other `4xx` except `413` |
| `grpc` | no response or no `grpc-status`, `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, `INTERNAL`, `UNKNOWN`, `CANCELLED`, `ABORTED`; `UNAUTHENTICATED` and `PERMISSION_DENIED` after a fresh token | `INVALID_ARGUMENT`, `NOT_FOUND`, `FAILED_PRECONDITION`, `OUT_OF_RANGE`, `UNIMPLEMENTED` and the rest |

**A request refused as too large is halved, not dropped.** The sink stays well under the API's ten
megabytes, so a size refusal comes from something on the way, such as an egress proxy or a
gateway. Over REST it is a `413`. Over gRPC it is a proxy's HTTP `413`, which reads as `UNKNOWN`,
or a server's [own words for it](#a-refusal-for-size-over-grpc).

A request of several entries is sent again at once as requests of half the entries and half the
bytes, and the byte limit is kept. Requests accepted without such a refusal raise it again, one
doubling every five seconds, back to the start. A past refusal does not shrink requests for the
life of the process. Each refusal logs a warning, each increase an info line. An entry refused on
its own is itself too large. It is dropped under `reason="too_large"`, with an error naming its
namespace, pod and container: in full for the first in a minute, then as a count.

A line the runtime did not write as CRI, usually one torn by a crash, has no timestamp. It gets the
timestamp of the last line before it that had one. A torn line at the start of a file gets the
file's creation time. In both cases `timestamp` and `insertId` stay the same however often the file
is read. Any other line without a timestamp gets the time at which it is read, so it is stored twice
if it is read again: further lines before the first timestamp, the first line of a file that was
truncated and written again, and every line in Docker's own JSON format (cri-dockerd). With JSON
parsing on, the `timestamp` of such a Docker line is still its own `time`; only its `insertId` is
built from the time of reading. The `insertId` is built from the node, the file's inode and creation
time, the runtime's time on the record's first line, and the record's offset. That matches an
Elasticsearch document's `_id`, whichever run reads the record.

#### Trust anchors

`logging.googleapis.com` is HTTPS only, and a `FROM scratch` image has no system trust store. So
Google's roots are **compiled into the binary**: Google Trust Services R1 to R4 and the
GlobalSign roots that cross-sign them. They are `src/cacerts.pem`, which `scripts/mkcacerts.sh`
writes from the build host's Mozilla bundle, embedded unchanged.

`ca_file` replaces them, for a proxy that re-signs TLS. `insecure: true` skips verification, for
pointing the sink at a local stub.

**A note on cost.** If you enable this sink on GKE, turn off the managed logging agent for
workloads (`--logging=SYSTEM`). Otherwise every line is ingested and billed twice.

### OpenTelemetry

```yaml
sinks:
  - name: otlp
    type: otlp
    url: http://otelcol.observability:4318
```

That is the whole configuration for a collector in the same cluster. The path defaults to
`/v1/logs`, the transport to OTLP/HTTP, and the body is gzipped.

Choose this sink for its reach. Collectors and the vendors behind them accept OTLP, so one sink
reaches Grafana Cloud, Honeycomb, Datadog, Splunk, New Relic, Elastic or ClickHouse, depending
only on the URL.

#### Two transports, one message

`transport: http` posts an `ExportLogsServiceRequest` to `/v1/logs` as `application/x-protobuf`.
`transport: grpc` sends the same bytes to `LogsService/Export`. Only the envelope differs.

```yaml
    url: http://otelcol.observability:4317
    transport: grpc
```

HTTP is the default because every build has it. gRPC needs the HTTP/2 support that `H2=1`
compiles in. Without it, `transport: grpc` is refused at load, not silently downgraded: the
downgrade would still deliver, and nobody would notice.

Collectors listen on 4317 for gRPC and 4318 for HTTP by convention. A URL's path is used as given.
A URL with only a host and port gets `/v1/logs` appended.

#### What a record becomes

Each `ResourceLogs` carries one `Resource` and the records that share it. A batch from two
containers is two groups, so the pod identity is written once per group, not per record.

The `Resource` describes the file:

| attribute | from |
|---|---|
| `k8s.namespace.name`, `k8s.pod.name`, `k8s.pod.uid`, `k8s.container.name` | the log file's path |
| `k8s.node.name` | `$NODE_NAME` |
| `k8s.cluster.name` | the `cluster` setting, when given |
| `service.name` | the pod's `app` label, else the container name |
| `service.namespace`, `service.instance.id` | the namespace and the `instance` label |
| `k8s.workload.component` | the pod's `component` label |
| `k8s.pod.label.<name>` | each of `enrich.fields` the pod has a value for |
| whatever `resource_attributes` lists | you |

A Resource has each attribute once. A `resource_attributes` entry with a name above is refused
when the file is read. `k8s.cluster.name` is refused only next to `cluster`, which sets it too.

The `LogRecord` describes the line:

| field or attribute | from |
|---|---|
| `time_unix_nano` | the record's timestamp, unrounded |
| `severity_number`, `severity_text` | the severity, when one was determined |
| `body` | the message; see `body:` below |
| `log.iostream`, `log.file.path` | `stdout`/`stderr`, and the file |
| `log.record.truncated`, `.reassembled`, `.joined_lines` | what the agent did to the entry |
| `trace_id`, `span_id` | taken out of the lifted fields; see below |
| every other lifted field | a string attribute |

`log.iostream` and `log.file.path` are *record* attributes, as the semantic conventions say. Two
streams of one container share a `Resource` and differ only in these.

Every attribute value is a string. The parser records no type, so an `int_value` for something
that looks like a number would be a guess.

The severity mapping is the specification's own, so `NOTICE` is `INFO2`:

```
UNKNOWN 0 · TRACE 1 · DEBUG 5 · INFO 9 · NOTICE 10 · WARN 13 · ERROR 17 · FATAL 21
```

#### Trace correlation

A lifted field called `trace_id` or `traceId` becomes `LogRecord.trace_id`, and `span_id` or
`spanId` becomes `LogRecord.span_id`. This makes a log line clickable from a trace in Grafana
Tempo, Jaeger or Honeycomb. It is the strongest reason to send OTLP instead of JSON.

An invalid value stays an ordinary string attribute: the wrong length, not hex, or all zeroes,
which OTLP defines as *unset*. It is not dropped, and not linked to a trace that does not exist.

#### `body`: what to do about a line that repeats itself

```yaml
    body: message
```

An access log lifted into thirty fields has no `message` key, so the whole line is its message.
The record then carries the text twice: as the body and as thirty attributes.

| value | meaning |
|---|---|
| `line` | the record's text, always. The default, and what the other sinks do |
| `message` | the text, unless it would repeat the attributes |
| `none` | no body at all |

`message` drops the body only when fields were lifted, *and* no parser named a message, *and* the
fields hold the whole line. A line no parser recognised keeps its text, which is all it has. So
does a line whose fields hold less than it: a value cut at `max_field_bytes`, members past
`max_fields`, a key that is repeated, empty or over 128 bytes.
The body also stays for joined records, when OTLP cuts an attribute at 1,024 bytes, when
logfmt leaves text outside the pairs, a quoted value is unfinished, or an access log
contains a value the parser skips. A configured format keeps the raw body unless
an imported map or one explicit field spans the event. Even if several explicit
fields together cover the input, the agent conservatively keeps that text.
OTLP keeps the raw text when it omits a
field spelling `null` under `lift_nulls`, or when an access log's original
timestamp falls outside the trust window and cannot be restored as an attribute.
HAProxy traffic lines retain the client address, local clock and timing columns
in the body.

#### Compression

```yaml
    compression: gzip     # the default
```

Compression is on by default. An OTLP request repeats every attribute key on every record, so it
is bulky raw and compresses very well.

The saving depends almost entirely on **how full the batches are**. That is why the two real
measurements below differ so much. Do not quote either one alone.

Twenty thousand Envoy-shaped JSON lines, arriving fast enough to fill batches:

| | bytes/record |
|---|---|
| raw input | 564 |
| OTLP, uncompressed | 647 |
| OTLP + gzip | 30 |

The development cluster's mixed traffic (nginx, varnish, Java stack traces, Istio access logs
across several namespaces), on nodes quiet enough that `batch_timeout` closes a batch after about
seven records:

| | bytes/record |
|---|---|
| OTLP, uncompressed | 450 |
| OTLP + gzip | 147 |

Twenty-one times against three. Seven records give deflate little to work with: the gzip wrapper
alone is eighteen bytes, and the match finder has almost no history. A busy node fills its batches
and is nearer the first table. If the ratio matters more than delivery latency, tune
`batch_timeout`, not this setting. For comparison, the Loki sink, which writes labels once per
stream, gets 56 bytes a record with snappy on the first workload.

gzip is the default because every OTLP receiver accepts it; the specification names no other. The
compressor is most of what this sink costs, so ask for `compression: lz4` where the receiver
takes it. The OpenTelemetry Collector does, and so does Loki's OTLP endpoint. On the development
cluster's captured requests, compressed as the sink does it, with the release's compiler:

| | of the request | per second |
|---|---|---|
| gzip, mixed workloads | 6.4 -- 8.1% | 1.9 -- 2.9 GB |
| lz4, mixed workloads | 7.7 -- 9.7% | 6.3 -- 7.4 GB |
| gzip, one workload | 3.2% | 5.0 -- 5.2 GB |
| lz4, one workload | 4.2 -- 4.4% | 10.6 -- 11.0 GB |

lz4 is two to three times faster for a fifth to two fifths more bytes. It is a Content-Encoding,
so only OTLP/HTTP has it. gRPC names compression in its own frames, where receivers take gzip.
`lz4` is refused at load with `transport: grpc`, and on any other sink. Loki's OTLP endpoint
responds 400 to a snappy body, so the Loki sink's codec is not offered. Use `compression: none`
only when something on the way already compresses.

The request is compressed as it is encoded, and never held whole uncompressed. Records are encoded
straight into the compressor's window. A group's records go as ResourceLogs of 24 KB each with
gzip and 48 KB with lz4, each carrying the group's Resource. A receiver reads several with the
same Resource exactly as it reads one. Each is as large as it can be while the Resource before it
is in the compressor's reach. That costs under one per cent on the wire with lz4, and nothing
measurable with gzip. So the sink holds only the compressed request.

The window is 128 KB for gzip and 256 KB for lz4, whose blocks are linked so each one's matches
reach into the 64 KB before it. One window serves the process, shared with every other sink (see
[What is left is the allocator](#what-is-left-is-the-allocator-not-the-settings)). With
`compression: none`, records are encoded into the request itself, which is held whole because it
is what goes on the wire.

#### Credentials

OTLP has no authentication header of its own; every backend names one. Of the two settings, pick
by whether the value is a secret:

```yaml
    headers:
      x-scope-orgid: tenant-a          # in the ConfigMap
    header_file: /etc/otlp/headers     # from a Secret
```

`headers` holds literals and belongs in the ConfigMap next to the routing rules. `header_file`
names a file of `Name: value` lines, one per header, mounted from a Secret. An API key goes there:

```
x-honeycomb-team: hcaik_01j...
```

Blank lines and lines beginning with `#` are ignored. The file is re-read when the receiver
refuses the credential, so rotating one is a Secret update, not a rollout. Both sets are sent on
either transport; over gRPC they are metadata, the same thing on the wire. Header values are never
logged. The file's *name* is, because that is what an operator has to check.

#### What happens when an export fails

The specification makes 429, 502, 503 and 504 retryable and everything else permanent, 400 in
particular: a request the receiver could not parse stays unparseable. A permanent refusal drops
the batch, counts it, and logs the receiver's message. `408` is also held and sent again. No
receiver sends it, but a proxy does when the request came too slowly, and none of it reached the
receiver. Over gRPC a proxy's `408` reads as `UNAVAILABLE`.

Over gRPC, `CANCELLED`, `DEADLINE_EXCEEDED`, `ABORTED`, `OUT_OF_RANGE`, `UNAVAILABLE` and
`DATA_LOSS` are retryable. `RESOURCE_EXHAUSTED` is retryable only when the server says that a retry
can succeed: with `RetryInfo`, whatever [delay](#what-happens-when-a-push-fails) it holds, or with
the trailer `grpc-retry-pushback-ms`, unless that is negative, which means that it cannot.
This set differs from the Cloud Logging sink's on purpose: the two APIs disagree about several
codes. A call with no `grpc-status` at all is not a refusal. Something on the way ended it, so the
batch is held and sent again.

**The uncompressed request limit is 3 MiB.** If the encoded batch exceeds this
limit, the sink splits it before sending. For a large record sent alone, the
sink measures the encoded attributes and framing to find how much room remains
for the body. Each malformed UTF-8 byte needs three bytes for its replacement.
Valid text keeps its original byte length.

If the body still exceeds the space available, the sink cuts it at a character
boundary and includes `log.record.truncated: "true"`. It counts each cut in
`logagent_otlp_records_cut_total{sink}` and logs a warning naming the namespace,
pod and container.

**A request refused as too large is halved, not dropped.** An ingress taking one megabyte in front
of a collector taking four responds `413`. A collector over its own limit responds `400` with
`request body too large`. A gRPC server uses [its own words](#a-refusal-for-size-over-grpc).
Several records are sent again in requests of half the size, in the order taken and ahead of
anything read since. The smaller size holds until requests are accepted without such a refusal.
Then it doubles every five seconds, back to the start. A record refused on its own is dropped under
`reason="too_large"`.

`401` and `403` depart from the specification, which calls them permanent. Here the header is
wrong, not the request, and a Secret rotation or a configuration change fixes it. The sink holds
the batch and retries, on both transports and with either header setting:

- With `header_file`, it re-reads the file before every attempt, so a rotated value is picked up
  without a restart.
- With `headers`, it waits, and logs this once.

The Elasticsearch and Cloud Logging sinks make the same trade: logs dropped over a credential that
is already fixed do not come back.

A `3xx` is the other departure. It is about the url, not the batch: an ingress redirecting `http`
to `https`, for example. The batch is held as in an outage, and the retry log line names where
the receiver pointed. gRPC has no redirects; a proxy that redirects a gRPC call has already failed
it. A `2xx` with [a web page](#what-happens-when-a-push-fails) is held the same way.

#### A refusal for size over gRPC

gRPC has no code for a request that is too large. The server's library ends the call with
`RESOURCE_EXHAUSTED`, or `OUT_OF_RANGE`, and says in the message what is wrong. The agent knows the
messages of grpc-go, grpc-java, grpc-dotnet, grpc-js, gRPC's C core, connect-go and tonic. Such a
call is a refusal for size, and the request goes again in halves, unless the server also says when to
send it again, with `RetryInfo` or `grpc-retry-pushback-ms`.

A message the agent does not know counts as its code alone says, and the request keeps its size.
`RESOURCE_EXHAUSTED` is then dropped at OTLP, and repeated by the Cloud Logging sink until it is
accepted. With `OUT_OF_RANGE` it is the other way round. A lower `batch_bytes` keeps requests below
such a limit.

#### A partial success is final

A receiver may accept a request and refuse some of its records. It reports *how many*, never
*which*. The specification forbids retrying a partial success, so those records are lost.

They are counted as dropped, never as sent, and also in `logagent_otlp_records_rejected_total`. A
rising rejection rate means the receiver refuses what it is sent; its message is in the agent's
log.

A gRPC receiver may compress its response. One built on grpc-go does so whenever the sink's
`compression` is `gzip`, and the agent unpacks it. A response that cannot be read gives no count: one
longer than 64 KB, packed or unpacked, one missing or cut short, and one compressed other than as
gzip. The batch then counts as sent, and also in `logagent_sink_sent_unverified_total`. A warning
says so, once until a response can be read again.

#### Sending straight to Loki

Loki 3 accepts OTLP natively, so the collector is optional:

```yaml
    url: http://loki.loki-dev:3100/otlp/v1/logs
```

Loki promotes OTLP resource attributes to *labels*, including `k8s.pod.name` and `k8s.pod.uid`.
That is a new stream per rollout, forever: the cardinality the native Loki sink's `labels` setting
avoids. A collector in between can drop or demote attributes. Going direct, only Loki's own
`otlp_config` can. To send to Loki and nothing else, the `loki` sink is the better choice.

#### Which keys do not apply

`labels`, `label_fields`, `tenant`, `structured_metadata`, `index` and the Elasticsearch
credentials are accepted on any sink, because the configuration binder ignores the sink type. This
sink ignores them all. OTLP has no index and no unindexed fields: every lifted field is already an
attribute.

## Routing

Rules are ordered and **the first match wins**, as in firewalls and ingress controllers. Unlike
"most specific wins", this reads top to bottom. Each rule either names `sinks` or sets
`action: drop`.

```yaml
routes:
  - { match: { annotation: "logagent.dev/exclude=true" }, action: drop }
  - { match: { namespace: "prod-*", min_severity: warn }, sinks: [loki, gcp] }
  - { match: { namespace: "prod-*" }, sinks: [loki] }
  - { match: {}, sinks: [loki] }
```

A record that matches no rule is dropped and counted under
`logagent_records_dropped_total{reason="no_matching_route"}`. If you leave out the catch-all, watch
that counter: dropping by default is fine, dropping by accident is not.

### A container nothing can deliver is not read

`action: drop` still costs reading, parsing and copying each record. For a chatty sidecar nobody
collects, that is the agent's largest wasted work. So when the rules *prove* that every record of
a container is discarded, its log file is not opened: no descriptor, no inotify watch, no reads.

The proof walks the merged rule table in evaluation order:

- A rule that cannot apply to the file is skipped.
- A rule that could apply and does not drop settles it: some record might be delivered.
- Only a rule that *certainly* applies and drops proves the case.

Anything undecidable counts as "could apply": a label the pod cache cannot answer for, and any rule
that tests each record (`min_severity: error` discards only some lines). So does the sink
annotation of a pod the cache does not know, which could name any destination. A pod deleted while
its file is still being read therefore keeps being read, and the rest of the file goes where its
annotation last sent it.

    routes:
      - { match: { container: istio-proxy }, action: drop }   # not read at all
      - { match: { container: envoy, min_severity: error }, action: drop }   # still read
      - { match: {}, sinks: [loki] }

A pod annotated `logagent.dev/sinks: none` gives the same proof another way, and saves the most.

**Two things it does not do, on purpose.**

- Matching no rule is *not* proof, although such records are dropped as unrouted. To the engine,
  "discard this" and "you forgot a rule" look the same. To an operator they are opposites, and
  `logagent_records_dropped_total{reason="no_matching_route"}` shows the second.
- `logagent_files_unrouted` is a gauge of its own, not a reason on the filter counter, so "why
  isn't my file being read" gets the right one of two very different answers.

**The position is replaced by a mark, and reading resumes at the end.** Lines written while the
rules discarded them were unwanted, so no resume point is kept. The position is dropped when
tailing stops. When the rules match again, reading starts at the end of the file as it is then:
no backlog. Lines written between the rule change and the next scan (`input.scan_interval`) are not
collected. A rule lifted while the agent is down extends that gap to the restart. The mark records
that the file was discarded, not when that ended, so the restarted agent starts at the end it
first finds.

Records read before the rule are still delivered. Until a sink acknowledges them, the file's entry
is a *stop*: where those records begin, and where reading stopped. An agent that stops, is killed
or loses its node meanwhile reads that range again when it is back, and nothing after it. What is
read again is routed by the routes active then, as after any restart. While they still discard the
container, it is dropped again, counted under
`logagent_records_dropped_total{reason="routing_rule"}`. A collection switched off
([`collect: false`](#logconfigs-per-application-configuration-by-custom-resource)) holds none of it
back. The next scan still notices a rule lifted while those records are on their way. Reading
resumes where the file then ended, once they are acknowledged, or after a restart once they are
read again. A sink outage that holds them up does not widen the gap.

These decisions (a file stopped, a stop fully delivered, a rule lifted) are written to the position
file at once, not at the next `checkpoint.interval`. Otherwise a kill in between would make the
agent read what the rule discarded, or skip what lifting it let through.

In the position file, a *skip mark* takes the position's place: the same identity, with the word
`skip` where an offset would be. While records are undelivered, a *stop* takes it. A file's
identity is its device, inode, creation time and path. The creation time tells a file from the
next one to get its inode number, at the same path the next `0.log`. It is 0 where the filesystem
does not report one:

    logagent-positions 2 copies
    64516 148437036 3493974 1756886400123456789 /var/log/pods/prod_api-0_1f2e.../app/0.log
    skip 64516 148437400 1756886411000000000 /var/log/pods/prod_istio-0_2a3b.../istio-proxy/0.log
    stop 64516 148437512 20480 24576 0 1756886420000000000 /var/log/pods/prod_web-0_3c4d.../app/0.log

A stop holds the device, the inode, where the undelivered range begins and ends, where reading
goes on after delivery (0 while the rules still discard the container), the creation time and the
path. Once delivered, it becomes a mark, or a position where reading goes on.

Without the mark, a restarted agent would find an inode it has no record of. Under
`start_position: beginning` it would read it from byte zero: the whole backlog the rule discarded.
A marked file is adopted at its end, whether the rule was lifted a second ago or across a reboot.
Reading the file again turns the mark back into a position. The mark is removed like any other
entry once the file is gone.

A version 1 file, without creation times, is still read, every creation time unknown. An older
agent reads only version 1, and treats a version 2 file as no position file at all. One that reads
version 2 but not the word `stop` passes over that line and reads the file from byte zero. Either
costs a replay, never a silent skip.

The word `copies` after the version means the file keeps a mark on every
[compressed copy](#rotation) that was read. A version that does not know the word reads the number,
ignores the rest, and writes the line back without it. The next start of a version that knows it
then marks the copies it finds instead of reading them.

**A rule that discards only *some* of a file's lines changes none of this.** `min_severity`, a
`message` glob, a field or expression condition is decided per record and proves nothing about the
file. The file is read as usual, records are dropped one at a time after parsing, and the position
file holds an ordinary offset. The file resumes where it was, and lines written while the agent was
down are collected.

`input.skip_unrouted: false` turns all of this off. Such files are then read and their records
discarded, which is what the drop counters measure.

### What routing costs

The table is not walked rule by rule for every record. The agent builds a small program from it,
as from the [edit rules](#what-the-rules-cost), and runs each record through that.

- **A program for each file, with its pod as a constant.** What a rule says of the namespace, pod,
  container, labels, annotations, owner and namespace labels is decided when the program is built.
  A rule the pod cannot meet is left out, and one it always meets has no test left. For most files
  one rule takes every record, untested.
- **One program for every file, where no rule names a pod.** A table that routes only by severity,
  fields and message is built once when it changes, and no file keeps a copy.
- **Built again only for a reason.** When the table changes: a reload, pushed overrides, a
  LogConfig. A program that asked the pod cache anything is also rebuilt when that pod changes,
  not when another pod on the node does. `logagent_route_programs_built_total` counts the builds.

Inside a program, a record pays only for what is still undecided, so a long table is not a long
walk:

- **Stream and severity** are one comparison, whatever the rules ask of them.
- **Rules for a text are looked up, not tried.** That is a rule for a field's value
  (`tenant=acme`), for how a field or the message begins (`path=/api/*`) or ends
  (`logger=*.PaymentService`), or for a phrase either contains (`message: "*connection refused*"`).
  The record goes straight to the first rule, in table order, it can match. Rules for different
  fields are looked up together. Their cost does not grow with their number: five hundred tenants
  cost a record what five do.
  - A *value* is one lookup.
  - *Beginnings* may have any lengths: `/api/*`, `/api/v1/*`, `/api/v1/orders/*`. The value is
    read once for all of them, with a lookup at each length some rule has. *Ends* work the same,
    from the end. A value under several beginnings goes to those rules only, earliest first.
  - *Phrases* are found in one reading of the text, however many there are. Each is found by a
    few bytes the other phrases lack, and a small bit filter passes over most of the text a byte
    at a time.
- **The rest are tried in order**: a number against a bound (`where: "code >= 500"`), a pattern
  with a `?`, a phrase of fewer than three bytes, and rules that test only the severity. A number
  is read once for all its bounds. What an earlier rule settled is not tested again: after
  `code >= 500` failed, `code < 500` is known. Fewer than eight phrases for one field are also
  tried in order, which is cheaper than reading the text for them. So is a run of fewer than four
  rules that could be looked up.
- **The first match still wins.** A rule that is looked up is the first the record can match. If
  its other tests fail, the record goes on to the next rule in order. A rule written between two
  looked-up rules keeps its place.

Instructions per record, under callgrind with the builder's compiler, on records of twelve fields
from a pod in `payments`:

| table | by the program | tried as written |
|---|---|---|
| 1 rule for everything | 2 | 77 |
| 5 rules by namespace and label | 2 | 932 |
| 2: errors also to a second sink | 20 | 142 |
| 3: health checks dropped by a field | 232 | 399 |
| 3: fields and the message in a `where` | 745 | 2377 |
| 300 namespaces, a rule each | 2 | 34323 |
| 400 rules by a label | 2 | 112329 |
| 600 rules of other pods, 2 of this one by severity | 20 | 48668 |
| 800 rules, 8 of them this pod's | 604 | 70870 |
| 8 rules by severity and stream | 50 | 416 |
| 40 rules, each a status code | 374 | 8938 |
| 5 rules, each a range of status codes | 421 | 2559 |
| 200 rules, each a range of a number | 8956 | 116771 |
| 500 tenants by a field | 466 | 123261 |
| 200 beginnings of a path, of three lengths | 854 | 33222 |
| 250 beginnings of a logger's name, of thirty lengths | 1186 | 69734 |
| 120 paths under paths, each rule with a second test | 6765 | 22177 |
| 300 endings of a name | 641 | 227318 |
| 60 phrases in the message | 1245 | 74577 |
| 300 rules across three fields, all this pod's | 777 | 55496 |

Building a program costs one to three hundred instructions for each rule the pod settles, and two
to four thousand for each it does not. Ranges of one number cost the most, some seventeen thousand
each. This is paid when the table or the pod changes, not per record. A program has room for some
65,000 steps, three for a rule of one test. A table too long for one, twenty thousand rules and
more, is tried as written, with the same results. `tools/perf/bench/route/cg.sh` is the
measurement.

## Redaction

The agent is the last chokepoint on the node. After `pipeline_emit`, a record is immutable, shared
by every sink it is routed to, and on its way into systems built to remember. A password that
reaches Loki stays for the retention period. `redact:` masks sensitive values before that record
exists, replacing each with the fixed marker `[REDACTED]`.

```yaml
redact:
  keys: [password, secret, token, api_key, authorization]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
  rules:
    - match: { namespace: vault }   # path identity only, like multiline rules
      keys: []                      # empty lists are the opt-out: this
      shapes: []                    # workload's operational log stays readable
```

Detection uses two fixed-shape scanners. There is no regex engine, for the reason the parsing
sections give.

**Keys** mask the value of any pair whose key names a secret, wherever pairs appear: a lifted JSON
or logfmt field, or `key=value`, `key: value` or `"key":"value"` in message text. That includes
text somebody serialised, such as a request body logged as a member of a JSON line, where every
quote has a backslash: `\"key\":\"value\"` and `key=\"value\"`, through three rounds of escaping.
Some encoders write such a sign as a number instead, and it counts as the sign it stands for:
`\u0022key\u0022:\u0022value\u0022` (.NET), `key\u003dvalue` (Gson),
`\x22key\x22:\x22value\x22` (nginx). nginx also writes a backslash that way, so text that was
serialised before nginx logged it (`\x5C\x22key\x5C\x22`) is not recognised.

A key matches case-insensitively, as the whole token or its tail after a `-`, `_` or `.`. So
`password` covers `DB_PASSWORD` and `user.password`, and `api_key` covers `X-Api-Key` (`-` and `_`
match each other). A key never matches as a bare substring: `auth` does not match inside `oauth`.
Lifted fields are masked too, because the sinks serialise them. A `password=` pair the parser
lifted would otherwise leak.

A pair is not always written tightly, and a key is not always a bare word. These are all pairs:

| spelling | where it comes from |
|---|---|
| `"key" : "value"`, `key = value` | blanks around the separator: Jackson's pretty printer, INI, TOML, HCL. A tab may be written as `\t` |
| `"key"=>"value"`, `:key => 'value'` | a rocket: Ruby, PHP, Elixir |
| `'key': 'value'` | apostrophes around the key: Python's `dict` repr |
| `` `key` = 'value' `` | backticks around the key: MySQL's statements |
| `user[key]=value`, `{"user[key]":"value"}` | a form body's brackets: Rails, PHP; also as a JSON key, and as a lifted field's name |
| `\nKEY=value`, `\t"key":"value"` | an escape's letter against the key, in serialised text |
| `\u0026key=value` | a `\uXXXX` or `\xXX` escape before the key. Go's encoder writes `&`, `<` and `>` so, and a query string in a JSON line has its pairs behind `\u0026` |
| `\x1b[36mkey\x1b[0m=value` | terminal colour codes before the key, the separator or the value, with or without blanks: loggers colour output even when it is piped. In serialised text they are `\u001b[36m` |
| `key:` and the value on the next line | a value after a line break and its indentation, or a YAML block scalar (`key: \|`) whose every line is the value. An escaped break (`\n`) with nothing indented after it is part of the value |
| `some.long.property.name.key=value` | a name longer than a key may be, whose last segment is the key |

**Where a value ends.** A quoted value ends at its closing quote. An unquoted one ends at white
space, a line break, a quote, or a closing brace or parenthesis. It ends at a comma, a semicolon or
an ampersand only where that character separates pairs: `password=p@ss,w0rd!` is one value, while
`a=1, b=2`, `a=1&b=2` and `name=bob, password=x` are lists of pairs. A character written as a
number does what the character does: `\u0026` separates pairs, and `\u002B` belongs to the value.
No value reaches past the string it stands in. If a program cut a request body to a length before
it logged it, the members behind the body stay. A quote that closes the string around the key opens
no value: `{"msg":"invalid token: ","code":7}` stays as it is. Also:

- **A wrapped value is taken whole**, to the closer that balances it: `["a","b"]`, `{"k":"v"}`,
  `Some("x")`, `b'x'`. A list of header values or a nested object under a secret's name is masked
  as one.
- **A header's value is everything the header says.** `Authorization: Token …`, `ApiKey …` and
  `Negotiate …` are masked with their scheme, as `Bearer …` is. A `Cookie` or `Set-Cookie` is
  masked with every cookie and attribute after the first, a `Digest` with its fields. So is a
  signature with its parameters: `SharedAccessSignature …`, and every scheme that names its hash,
  such as `AWS4-HMAC-SHA256 …`. The value ends at the next header: a name and a colon. Behind an
  equal sign only `Bearer` and `Basic` take the next word with them. In
  `authorization=Token hunter2` the second word stays readable, because the next word of such a
  line is usually a pair of its own.

**The password in a URL is a value of the key `password`.** With that key configured,
`postgres://app:hunter2@db:5432/shop` becomes `postgres://app:[REDACTED]@db:5432/shop`, whatever
the scheme is. The user, the host and everything after them stay readable. The password reaches
from the first colon after the slashes to the last `@` before the host. It may hold a `/`, `?` or
`#` that somebody forgot to write as `%2F`, `%3F` or `%23`, and an `@` as in `p@ss,w0rd!`. If one
of those three signs, a quote or a bracket follows the `@` (`p@ss/word`), only the part before the
`@` is masked, because the rest looks like a host and what follows it. Nothing but digits up to the
end of the URL or the next `/`, `?`, `#`, `,`, `;` or `&` is a port, so `http://web:8080/a@b` is
left alone.

**An XML element is a pair as well.** `<password>hunter2</password>` becomes
`<password>[REDACTED]</password>`, also with a namespace (`<wsse:Password Type="…">`), with one
CDATA section, and in serialised text, where the brackets are `\u003c` and `\u003e`. The element
needs its closing tag, because a `<password>` without one is a placeholder in a usage text. An
element that holds other elements or a comment is not masked as a whole. The elements in it are
judged by their own names.

**An option and its argument are a pair**, with one dash or two: `--password hunter2`,
`-token "x"`. So are two neighbours in a list of arguments, the way programs print one:
`"--password","x"`, `['--password', 'x']`. A usage text looks the same, so an argument without
quotes counts only if it has a digit in it and does not begin with `<`, `[` or `(`.
`--password string` and `--token <32 bytes>` stay as they are. An option that begins with `no-` has
no argument.

**A match hides nothing.** A masked value, and whatever is glued on after it, is scanned too. In
`token=x_db_password: "y"`, a value is followed by another pair, and both values are masked. A
credential glued into a key, or a key glued to the end of a credential, is each found.

**Shapes** recognise credentials that carry their own evidence, with no key name:

| shape | what it recognises |
|---|---|
| `bearer` | `Bearer <token>` and `Basic <token>`. The scheme word stays and the token goes, with any spaces or tabs between them, also a tab written as `\t`, and with a `/`, `+` or `=` an encoder escaped (`\/`, `\u002B`) inside it. A token under 16 bytes is prose, unless it follows `Basic` and decodes to a user, a colon and a password (`cm9vdDpyb290` is `root:root`) |
| `jwt` | a compact JWT. Both leading segments must start with `eyJ`, which keeps ordinary base64 out. A truncated two-segment token still matches |
| `aws_key` | an AWS access key ID: `AKIA` plus exactly sixteen of `[A-Z0-9]`, word-bounded |
| `gcp_key` | a GCP API key (`AIza` + 35), an OAuth access token (`ya29.` + a long run), a GCS HMAC access ID for the S3-interoperable API (`GOOG1` + 20 or more) |
| `pem` | `-----BEGIN … PRIVATE KEY-----` through its END armor, a PGP block's `PRIVATE KEY BLOCK-----` included. Certificates are left alone. A GCP service-account JSON key is caught here, by its `private_key` value. A block spread over lines needs the joiner: without multiline joining, only the BEGIN line is masked, and the body lines hold nothing a scanner can recognise |

A shape is recognised wherever no letter or digit stands before it:

- at the start of a token;
- after any `-`, `_` or `.` in a token, however long the token and wherever the separator falls;
- after a colour code, a `\uXXXX` or `\xXX` escape, or an escaped line break or tab (`\n`, `\r`,
  `\t`): a private key after a certificate in a serialised bundle, a token on the line after a word.

A credential glued onto an identifier (`trace-<sixty hex digits>-AKIA…`, `prefix.eyJ…`) is found at
its own boundary.

**Every ambiguity resolves toward masking.**

- An unterminated quote masks to the end of the string it stands in, or to the end of the text.
- A PEM block whose END armor a size limit cut off masks everything after BEGIN.
- More than 64 hits in one record mask from the last one to the end.
- An allocation failure mid-rewrite replaces the whole value.

Masking too much costs a reader a value. Masking too little costs a credential rotation.

**These are not recognised**, unless a shape recognises the secret itself:

- an argument without quotes and without a digit (`--password hunter`), one in a list that begins
  with a dash, one in a list without quotes (`[mysql, --password, hunter2]` of Java) or on the next
  line, and one behind an option of a single letter (`-p hunter2`, `curl -u app:hunter2`);
- a secret in a sentence (`the password is hunter2`), behind nothing but a blank (`login app
  password hunter2` in a `.netrc` file, the columns of a table), or in an SQL statement without an
  equal sign (`ALTER USER app PASSWORD 'hunter2'`, `INSERT INTO users (name, password) VALUES
  ('bob', 'hunter2')`);
- a token that is the user of a URL (`https://TOKEN@host`) or a part of its path;
- the piece of a URL's password that an error message repeats: `invalid port ":hun" after host` of
  Go;
- a connection string that is not a URL: `app:hunter2@tcp(db:3306)/shop` of Go's MySQL driver,
  `app/hunter2@db` of Oracle's drivers;
- a URL or a pair written with percent signs throughout (`postgres%3A%2F%2Fapp%3Ahunter2%40db`,
  `password%3Dhunter2`), and text whose quotes and brackets are written as `&quot;`, `&lt;` and
  `&gt;`;
- a value whose name stands beside it as a value of its own:
  `{"name":"DB_PASSWORD","value":"hunter2"}`, `<property name="password" value="hunter2"/>`,
  `<entry key="password">hunter2</entry>`, and the part of a form that follows
  `Content-Disposition: form-data; name="password"`.

**Routing runs after redaction.** A `message:` glob or a `where:` expression sees what the sinks
see, so a rule cannot match on a secret, and a rule that globbed for one stops matching. A redacted
field in a sink's `label_fields` becomes a `[REDACTED]` stream label with a cardinality of one, as
a leaking label should.

**Rules match on path identity only**: namespace, pod and container. Multiline rules do the same,
for the same reason: the result is memoised per file, before pod metadata is guaranteed to exist.
An override inherits the default's lists and replaces those it restates. Restating one as empty
opts a workload out.

The cost is one gated linear scan per record: first-byte gates, bounded walks, no backtracking. A
record with nothing to mask allocates and copies nothing. A quarter of a megabyte of near-misses,
each opening like a credential, costs the same as a quarter of a megabyte of anything else. With
the thirteen keys and five shapes of `deploy/gke/agent.yaml`, the scan costs about a seventh of
the instructions a JSON line costs on its way to Cloud Logging. For a Spring Boot line it is a
quarter. TLS is not counted.

`logagent_redactions_total` counts the masked values. It carries the workload labels when
`enrich.workload_metrics` is on, to show which workload is leaking secrets into its logs.
Redaction is configured in the ConfigMap only. Per-application redaction through LogConfig
resources is a planned follow-up.

## Editing fields

`edit:` removes, renames or sets a record's fields before it is routed. It is for fields nobody
wants to pay to store, fields two teams spell differently, and a constant a dashboard wants on
every record of one workload. A rule can also give a record its severity.

```yaml
edit:
  - remove: [trace_flags, "debug_*"]          # every record, of every pod
  - match: { namespace: payments }
    remove: [card_hint]
    rename: { usr: user }
    set: { team: payments }
  - match: { where: "code >= 500 && path = /api/*" }
    set: { failed: "1" }
```

| key | |
|---|---|
| `match` | a [match block](#match-blocks), with everything a route can test: the pod's names, labels, annotations, owner and namespace labels; the record's stream, severity, fields and message; a `where:` expression. Without it, the rule applies to every record |
| `remove` | field names, or globs over names: `"debug_*"` removes every field whose name begins so |
| `rename` | `old: new`. A record without a field `old` is unchanged. A record that already has a field `new` loses it to the renamed one: no record has two fields of one name |
| `set` | `name: value`. The value is the literal text, not an expression. An existing field's value is replaced |
| `severity` | a severity, spelled as for `min_severity`. It becomes the record's severity, whatever it had: written in the line, or [inferred](#parsing-lines-that-are-not-json) from a status code |
| `default_severity` | the same, only for a record without a severity. One the line gave or the agent inferred stays |

A rule has at least one of `remove`, `rename`, `set`, `severity` and `default_severity`, and not
both of the last two.

**A severity for the lines that name none.** The agent gives a record a severity only where the
line states one, or a status code or a crash implies it (see
[Parsing lines that are not JSON](#parsing-lines-that-are-not-json)). It never takes one from the
stream: many programs write everything to stderr (Go's `log` package, klog, Python's default
handler), and all those lines would be errors. Where a workload uses the streams that way, a rule
says so:

```yaml
edit:
  - match: { namespace: payments, stream: stderr }
    default_severity: error
  - match: { namespace: payments, stream: stdout }
    default_severity: info
  - match: { where: "status >= 500 || response_code >= 500" }
    severity: warn        # an upstream's 5xx is not this service failing
```

The third rule replaces a severity from a status code, and one the application wrote too; the
match decides which records. nginx lifts the code as `status`, Envoy as `response_code`. The
severity is set after the rule's fields are changed. Later rules, the routes' `min_severity` and
`where`, the sinks and the `level` label of the agent's own metrics all see the severity the rules
left. It is not a field, and is not counted in `logagent_fields_edited_total`.

**Every rule that matches is applied, in the order written**, each to the record as earlier rules
left it. A rule can test a field an earlier one set, and a field an earlier one removed is gone.
Within one rule the order is `remove`, then `rename`, then `set`. A rule's renames run in the order
written, so `{ a: b, b: c }` leaves what `a` held under `c`. A rename that brings a value back to
its old name, `{ a: b, b: a }`, moves nothing and loses what `b` held, so it is refused. A swap
needs a spare name: `{ a: spare, b: a, spare: b }`.

**The fields are the ones a parser lifted out of the line** (see [Parsing](#parsing)), plus any an
earlier rule set. The message, the severity, the timestamp and what the sinks write about the pod
(its namespace, its labels, [`enrich.fields`](#more-of-a-pod-on-every-record)) are not fields here.
Of these, only the severity is changed, by `severity` and `default_severity`. With
`parse.json.lift_fields: false`, only fields the rules set can be edited.

The member the parser takes as the severity, the time or the message is not a field, so a rule
cannot remove or rename it. `parse.json.severity_keys`, `time_keys` and `message_keys` name the
candidates, such as `level`, `ts` and `msg`. A candidate that is not taken is a field, and rules
apply to it: `remove: [severity]` changes a line that has both `level` and `severity`, and does
nothing to a line that has only `severity`.

**The message is not edited, and a line with no message key is its own message.** A JSON line with
none of `parse.json.message_keys` is sent whole as the record's text, next to its lifted fields. A
field removed here is gone from the fields but still in that text, at every sink. Where the value
must not be stored, mask it with [redaction](#redaction), which covers the text as well as the
fields.

**Edits run after redaction and before routing.** A rule sees a masked value as `[REDACTED]`,
never the secret. A route's `field:` condition, its `where:` and a sink's `label_fields` see the
fields as the rules left them. So you can mark a record here and route on the mark there:

```yaml
edit:
  - match: { message: "*healthz*" }
    set: { probe: "1" }
routes:
  - { match: { field: "probe=1" }, action: drop }
  - { match: {}, sinks: [loki] }
```

**A condition about a pod that is not known yet does not hold.** A rule that names a label, an
annotation, an owner or a namespace's label applies once the pod cache knows the pod, as a route
does. Until then, records go on without that rule's changes. Rules that name only the record, or
the namespace, pod and container names, never wait.

**The limits are checked when the file is loaded.**

- At most 1024 rules, and at most 64 removals, renames and sets together in one rule.
- A name is 1 to 128 bytes with no control character, whether removed, renamed or set.
- A value that is set is no longer than `parse.json.max_field_bytes`.
- A record holds 128 fields. The fields the rules can add to one record plus
  `parse.json.max_fields` must be 128 at most, so a `set` always finds room. A `set` adds a field
  where the record has none of that name. Each name counts once, plus once for each time a
  `rename` moved the field away before the name is set again.

`logagent_fields_edited_total` counts the fields removed, renamed and set on records that went on
to a sink. It carries the workload labels when `enrich.workload_metrics` is on. A reload reads the
section again, and it applies from the next line of a file already being read. LogConfig resources
carry edit rules too, applied after these: see
[LogConfigs](#logconfigs-per-application-configuration-by-custom-resource).

### What the rules cost

The rules are not walked one after another for every record. The agent builds a small program from
them and runs each record through that.

- **A program for each file, with its pod as a constant.** What a rule says of the namespace, pod,
  container, labels, annotations, owner and namespace labels is decided when the program is built.
  A rule the pod cannot meet is left out, and one it always meets has no test left. Of 300 rules
  for thirty teams, a file runs its own few. A file no rule is about runs nothing.
- **One program for every file, where no rule names a pod.** `remove: [trace_flags]` for everybody
  is built once when the configuration is loaded, and no file keeps a copy.
- **Built again only for a reason.** When the rules change. A program that asked the pod cache
  anything is also rebuilt when that pod's labels, annotations or namespace labels change, not
  when another pod on the node changes. A file in `shop` whose only label rules are `payments`'
  never asked, and is never rebuilt for a pod. `logagent_edit_programs_built_total` counts the
  builds, and `logagent_edit_rules` the rules they are built from. A build count that rises while
  nothing changes means programs built over and over, which is then what the rules cost.
- **Rules that fit no program are walked as written.** A program holds 4096 distinct field names
  and some 65,000 steps, which rules within the limits can still exceed. The agent then logs a
  warning once, counts no program as built, and takes each record through the rules one after
  another: the same result, for more work. The routing table is treated the same way.

Inside a program, a record pays only for what is still undecided:

- The fields are gone through once, for every name any rule asks about. What is removed from every
  record is removed in that pass. A field no rule names is usually passed over by its name's length
  alone. One whose length matches a rule's name is compared with it eight bytes at a time.
- Where the rules begin by testing one field (`level=error`, a `logger`), that field alone is
  looked for first. A record it settles has its other fields left unread. That pays when it settles
  most records and costs a second look for the others, so each file keeps count. Where it does not
  pay, the file's records are read the ordinary way, and one in sixty-four tries again.
- A field compared with one value after another (a hundred rules, each for one `logger`) is looked
  up among them once. A number compared with one bound after another is read once.
- The names one rule removes are taken out in one step, however many.
- What an earlier test settled is not tested again. After `code >= 500` held, `code >= 400` is not
  tested and `code < 300` is known to fail. After `path=/api/*` failed, `path=/api/v1/*` is passed
  over. The same goes for a field an earlier rule removed or set.
- Rules for another stream or severity cost one comparison together. A record they all pass over
  is not looked at further.

Instructions per record, under callgrind with the builder's compiler, on records of twelve fields:

| rules | by the program | applied as written |
|---|---|---|
| 6, all of other pods | 0 | 1448 |
| 1: two names removed | 234 | 412 |
| 1: a removal, a rename and a set | 613 | 1008 |
| 1: a pattern over one field | 318 | 405 |
| 1: a severity, a number and a message pattern | 267 | 1015 |
| 8 with conditions on fields | 1043 | 3935 |
| 300, six of them this pod's | 971 | 53670 |
| 40 under one condition | 241 | 10838 |
| 100, each for one value of a field | 529 | 48757 |
| 5 removing 200 names | 364 | 21487 |
| 30 for paths under paths | 1300 | 10843 |

Building a program costs from two thousand to a few hundred thousand instructions, the long tables
of rules about one field the most. It is paid when the rules or the pod change, not per record.
`tools/perf/bench/edit/cg.sh` is the measurement.

## Filtering which files are read

`input.exclude` wins over `input.include`. An empty include list means "everything".

```yaml
input:
  include:
    - { namespace: "prod-*" }
    - { label: "logging=enabled" }
  exclude:
    - { container: istio-proxy }
    - { annotation: "logagent.dev/exclude" }
```

An excluded container costs nothing: no descriptor, no inotify watch, no reads. Filters are
re-evaluated on every directory scan, so a pod label edit applies without a restart.

A file that *starts* failing the filter is paused, not drained or discarded. Its descriptor and
watch are released, and it keeps its position. New writes stay in the file. If the filter lets it
back in, reading resumes there. A multiline entry being joined is emitted as far as it goes. A
line without its newline yet, or an unfinished record the runtime split, is read again whole on
resume, so it does not arrive cut short.

### Where pod metadata comes from

```yaml
enrich:
  kubernetes:
    enabled: true
    source: apiserver        # apiserver | control_plane
```

**`apiserver`** (the default): each agent runs one LIST and WATCH for its own node, as the kubelet
does. `spec.nodeName` is an indexed trigger, so the watches are cheap. The list is the cost, and
`resourceVersion=0` keeps it cheap: the apiserver serves it from its watch cache, at no cost to
etcd. Without it, the apiserver reads from etcd and range-scans *every pod in the cluster* before
applying the field selector.

**`control_plane`** connects the agent to a `logagent --control-plane` deployment, which watches
the whole cluster once and streams each node its slice.

```yaml
enrich:
  kubernetes:
    source: control_plane
    control_plane:
      endpoint: logagent-control-plane.logagent-dev:9551
      token_file: /etc/logagent-cp/token
```

`endpoint` is required with this source. A configuration without it is refused, by `-t` too, so
agents never start without pod metadata.

Before choosing it:

- *It is not mainly a load fix.* `resourceVersion=0` already makes the list cheap. The gains are
  that agents need no pod RBAC (two pods list every pod in the cluster, not two hundred), and a
  place to watch resources an agent cannot watch itself. The costs are a component, a dependency
  in the agent's startup path, and a second thing that can be down.
- *An outage degrades, it does not stop.* Agents keep their cache and keep shipping. They never
  fall back to the apiserver: the whole fleet doing so at once is what this source avoids. A pod
  that appears during an outage is unknown, so a filter on its labels defers its file. Nothing is
  lost (the offset is kept), but nothing ships from it until the control plane returns. Watch
  `logagent_cp_client_stale_seconds`: it is the only sign of stale metadata served for ever.
- *Roll out the binary before the ConfigMap.* An unknown key is a fatal startup error, so
  `source:` stops an older binary's log collection instead of degrading it.

The control plane's own settings go in a top-level `control_plane:` block, ignored in agent mode.
Both roles share one configuration shape, so a typo fails in both.

### The subscription the agents connect to

    control_plane:
      listen: 0.0.0.0:9551        # where agents subscribe; this is the default
      token_file: /etc/logagent-cp/token
      max_subscribers: 256        # slots; 1-8192
      keepalive: 20s              # 1s-1m; an agent gives up on 90s of silence
      subscriber_buffer: 1MB      # per subscriber; 64KB-64MB

`token_file` holds the bearer token on its first line. It is read again for each subscription: by
the control plane to check it, and by an agent, from its own
`enrich.kubernetes.control_plane.token_file`, to present it. A Secret rotated in place needs no
restart, and connected agents stay connected, since a subscription is checked only when made. An
agent that reconnects while the two mounts disagree is refused. It retries until the kubelet
updates both, within its sync period of about a minute.

The connection is plain HTTP, so the token crosses the pod network in clear text. Only a
NetworkPolicy that limits the port to the agents protects it, such as
`deploy/dev/controlplane-networkpolicy.yaml`. Without a `token_file`, anyone who reaches the port
is accepted and learns which pods run where.

**The agents do not authenticate the control plane.** They apply whatever responds at their
configured address: overrides, compiled LogConfig rules (what is collected, how it is parsed and
joined, which configured sink it goes to, what is dropped), and pod metadata. It cannot add a
destination, since sinks come only from the agent's own configuration. It can drop or misroute
logs, and label records with the wrong pods. Two things stand in the way: RBAC on who can make
something respond at that address (Services, EndpointSlices and pods with the control plane's
labels in its namespace), and the same NetworkPolicy, which keeps that traffic between the two.

A node that disappears without closing its connection (power loss, a partition) frees its slot
within about a minute. The control plane probes quiet connections, and data it sends, keepalives
included, may stay unacknowledged for a minute at most. The same holds for every connection the
agent's own listener accepts.

**`max_subscribers` × `subscriber_buffer` is a memory figure, not only a capacity.** A fully
unresponsive fleet can cost that much: 400 nodes at the default buffer hold 400 MB. Set the slot
count to the node count plus room for an overlapping rollout, and size the memory request from the
product.

**`subscriber_buffer` bounds what has *not* drained, not what is sent.** Writes go straight to the
socket, and only what the kernel will not take is held. It need not fit a node's whole slice: 60
pods and 130 KB of frames pass a 64 KB buffer untouched. Do not size it for the largest node in
the cluster. A subscriber past the limit is dropped, not queued for. It reconnects for a fresh
snapshot, which is bounded, unlike buffering for a stalled peer.

The only mistake is setting it too low. A buffer too small for a *snapshot* drops the subscriber
on every reconnect, for ever. The log line names the setting:

    control plane: could not send 10.244.1.7 the snapshot for node kind-worker: it does not
    fit in 65536 byte(s), reached 41 pod(s). Raise control_plane.subscriber_buffer.

Each frame must fit too. The override and compiled LogConfig documents travel whole: up to 256 KB
of text, more once escaped. One larger than the whole buffer is sent to nobody. Agents keep their
document and their subscription. Each attempt is logged at `error`, naming the setting:

    control plane: the LogConfig document is 181304 byte(s), 190112 as a frame, and a
    subscriber's whole buffer is 65536: it cannot be sent to any agent, and they keep the
    rules they have. Raise control_plane.subscriber_buffer.

An agent reads frames of at most 1 MiB, whatever the buffer, and a longer one is held back the
same way. Reaching that takes control characters. In a frame each takes six bytes; a quote,
backslash or line break takes two, a byte that is not UTF-8 three, anything else one. The log line
names the limit instead of the setting:

    control plane: the override document is 200454 byte(s), 1200735 as a frame, and an
    agent reads a frame of at most 1048576: it cannot be sent to any agent, and they keep
    the rules they have. Shorten the document.

**`keepalive` keeps a silent connection visible.** A node whose pods do not change sends nothing,
so keepalives re-arm the agent's idle deadline. A failed write is the only way to notice a peer
that vanished without a FIN. The agent gives up after 90 seconds of silence, a value compiled in,
so keep `keepalive` well below it.

All five need a restart, like everything under `control_plane`. The agent has two more, for its
reconnect backoff:

    enrich:
      kubernetes:
        source: control_plane
        control_plane:
          reconnect_min: 250ms    # 50ms-1m
          reconnect_max: 30s      # 1s-10m

The backoff doubles from floor to ceiling, with jitter at every step. Every agent notices a
replica restart within one round trip. Without jitter they would reconnect in lockstep: the
stampede this design takes off the apiserver, aimed at the control plane.

### Asking to be restarted

    control_plane:
      restart_when_stale: 15m    # 0, the default, never fails /healthz

After this long without reaching the apiserver, `/healthz` responds 503 and the kubelet restarts
the container. `/readyz` is unaffected.

**Know its limits.** A liveness probe restarts the *container*, in the same pod sandbox, at the
same address (measured with an injected fault). It escapes nothing in the pod's network namespace.
Only replacing the pod does, and a probe cannot.

Whether the failure it targets lives there is unknown. In that failure, a control plane's
apiserver connections time out while a pod beside it on the same node reaches the same address in
under a millisecond. Replacing the pod always cures it. A Chaos Mesh partition lives in the
namespace by design, so it proves nothing here. The obvious explanation fails too: conntrack keys
on the source port, and each retry gets a new one.

To tell, `wget` the apiserver through `kubectl exec` from inside the failing pod, not beside it.
If it succeeds, the namespace is fine and the fault is the process's: a restart would cure it. If
it fails, the fault is the namespace's, and a restart would not.

In that case a restart does harm. A synced control plane keeps serving a stale cache and stays in
the Service endpoints, the better of two bad outcomes. Restarted, it loops on the startup probe,
since `/readyz` needs a first list. It leaves the endpoints, and the fleet has nothing to
subscribe to. Detect that failure with an alert on `logagent_k8s_stale_seconds`. Fix it by
deleting the pod, a job for a person or a controller, not a probe.

**Off by default, on purpose.** A restart helps only when one pod alone is in trouble. When the
apiserver is down for everyone, a restarted replica has not listed, so it fails `/readyz` and
leaves the Service endpoints. The fleet goes from *enriching from a stale cache* to *no control
plane to subscribe to at all*. A stale answer beats no answer.

Set it well above `enrich.kubernetes.resync`, or it replaces replicas a resync was about to
repair.

## Overrides

Routes and filters come from the ConfigMap, so redirecting one workload's logs takes a pull
request, a merge and a rollout. That suits a policy, not three in the morning. So the control
plane sends **overrides**: routing rules every agent evaluates *before* its own table. They live
in a ConfigMap of their own, which operators edit with kubectl.

    control_plane:
      overrides:
        configmap: logagent-overrides
        key: overrides.yaml
        poll: 5s

An override document is the `routes:` syntax under another key, read by the same binder:

    overrides:
      - match: {namespace: payments, container: istio-proxy}
        action: drop
      - match: {label: "tier=debug", min_severity: error}
        sinks: [loki]
      - match: {namespace: demo, field: "response_code=5*"}
        sinks: [loki, gcp]

Six things about it are essential:

**Everything is one order.** Configured rules and overrides form one first-match-wins list. A
configured rule is numbered by position: the first is 100, the second 200. An override takes its
`priority:`, default 0, ahead of everything. So `priority: 150` falls between the first two
configured rules. An override sharing a configured rule's number comes just before it.

    overrides:
      - match: {pod: noisy-*}
        priority: 150          # after configured rule 1, before configured rule 2
        action: drop

A record an override does not match falls *through* to the rules after it. So an override can only
redirect what it names. Numbers follow position: a rule inserted at the top of the ConfigMap
shifts every later number, and an override's place among its neighbours moves with them.

**No rule may match everything.** An empty match block would shadow the whole configured table. To match every record, use a pattern (`namespace: "*"`): a
deliberate act, visible as one in the stored document.

**A document that does not apply changes nothing.** An agent keeps its current rules if it cannot
parse a document, lacks a sink it names, or has no memory to apply it. It counts
`logagent_overlay_errors_total` once and shows
`logagent_pushed_document_refused{document="overrides"}` at 1 until it receives one it can apply.
Nothing checks the document before the agents receive it, and a node can run an older
configuration. Dropping the active rules instead would ship what somebody explicitly asked not to
ship.

**An agent remembers.** It writes the document next to the checkpoint. A node that reboots while
the control plane is down comes back with the rules it last received. The file is read only with
`source: control_plane`. After a switch back to `apiserver`, it stays on disk, ignored.

**A remembered rule discards nothing until the control plane confirms it still holds.** The
remembered documents are the last ones received, and the control plane may have moved on while the
agent was down. Or the copy on disk may be unreadable, leaving only the ConfigMap's routes. A
document is confirmed once it is applied and its replica reports that it reads what the document
is made of. These do not confirm:

- a document held back as older than the agent's: its replica is only behind;
- a document from a replica that cannot read: it repeats what the replica last read;
- a document sent after the replica's LogConfig reads failed, until it has compiled what it read
  since.

Until both documents are confirmed and the pod list received in this run, some files wait unread,
keeping their position, and count in `logagent_files_deferred`. These are files the held rules
would not collect or deliver anything from: a drop, a rule needing a label not known yet, or no
rule. Read under the held rules, their records would be dropped. Decided by them, the file would
be stopped and later resumed at its end, past every line written while the agent was down.

- A file the held rules deliver from is read and routed by them: routing never waits.
- A file the configured input filters exclude does not wait either: it stays excluded. If the
  control plane's collect rules take it in, it is read from its first byte (on a node's first
  start, from where that start began). One deleted before then is not counted in any metric.

**An older document does not roll an agent back.** Replicas can be at different points in the
apiserver's history. An agent that reconnects or restarts gets whichever one the Service picks.

- Each document carries the `resourceVersion` it was built from. The remembered copy has it on its
  first line.
- One older than the applied document is held back and counted in
  `logagent_cp_client_documents_ignored_total`. A replica behind catches up in seconds, and its
  next document applies.
- The LogConfig document is stamped with its replica's watch position, which moves at each
  replica's own pace, even when nothing changed. The agent reports its version on subscribing. A
  replica that sent an older one resends once its watch passes that version.
- A deleted ConfigMap yields an empty document stamped one past its replica's last read version. A
  replica that has not seen the deletion yet does not bring the overrides back. A recreated
  ConfigMap is newer than both.
- A LogConfig document with no version, from a replica that takes the CRD for not installed, is
  held back the same way while the agent holds a stamped one.

A document that stays behind means history went back: etcd restored from a snapshot without
`--bump-revision`. After five minutes on one subscription in which every document was older, the
agent applies the newest of them and logs a warning. It does not do this:

- While the replica cannot read the apiserver. Such a replica stays ready, since a stale answer
  beats none, and keeps sending what it last read. Its keepalives say so, the agent logs it, and
  the five minutes restart for as long as this lasts.
- While no replica responds. What a subscription held back ends with it, and the agent keeps the
  applied document however long it receives nothing. The next subscription resends its documents,
  and the five minutes count from those.

Whether a replica can read is measured by the override store's reads, which run every `poll`. For
the LogConfig document, it is measured by the LogConfig watch, which can fail while those reads
work and is reported separately. The control plane itself takes a restored etcd's state at once,
for the override ConfigMap and every LogConfig.

The limits are 1024 rules and 256 KB. A record is not tested against every override. Each file's
routing program holds only the rules its pod can meet, found by what they ask for ([what routing
costs](#what-routing-costs)). But every agent builds that program for each file it reads, and
again on every override change. Unlike a reviewed ConfigMap, "add one more override" has no
natural stopping point.

### Where overrides are kept

In a ConfigMap. It survives a rolling restart. Both control-plane replicas read it, so they
converge without talking to each other. `kubectl get cm logagent-overrides -o yaml` shows what the
fleet is doing even when the control plane is down. Change it with kubectl:

    kubectl -n logagent create configmap logagent-overrides --from-file=overrides.yaml \
        --dry-run=client -o yaml | kubectl apply -f -

The ConfigMap is polled, not watched, since it changes rarely. Each replica reads it every `poll`,
so for up to that long one replica may still send the previous rules. A ConfigMap that does not
exist means no overrides.

The control plane needs `get` on that one ConfigMap, and `$POD_NAMESPACE`. Without the variable
it cannot read the ConfigMap: it logs this at startup and sends agents no override document, so
they keep theirs. A control plane with no override ConfigMap configured sends the empty document
instead, which lifts every override. LogConfig resources likewise go unwatched without
`$POD_NAMESPACE`, leaving the agents' rules alone.

### The agents' configuration

The control plane reads the DaemonSet's own ConfigMap:

    control_plane:
      agent_config:
        configmap: logagent
        key: config.yaml
        poll: 60s

It is only read, never sent to agents; each agent reads it itself. A LogConfig resource naming a
sink this file lacks is rejected, with the reason in its status. It also tells the control plane
which annotation the agents name their sinks by. A pod with more annotations than the control
plane keeps keeps that one first, since agents know of a pod only what the control plane sends.
Changing it makes the control plane list the pods again.

Without the block, the control plane does not check LogConfig sink names; each agent still leaves
out a resource naming a sink it lacks. Pods then keep first the annotation the control plane's own
file names.

Watch `logagent_overlay_rules` (what each agent runs), `logagent_overlay_matched_total` (whether
those rules match anything, not just exist) and `logagent_pushed_document_refused` (nodes running
other rules than they were sent, while they do; `logagent_overlay_errors_total` counts each
refusal). An override every agent holds and none matches is otherwise invisible.

### Metadata that is not known yet

"Does this pod carry that label?" has three answers: yes, no, and *not yet*. The pod cache is
empty at startup and goes stale if the watch drops. Treating "not yet" as "no" would make an
opt-in filter silently collect nothing for ever. Treating it as "yes" would collect logs you asked
not to.

So an undecidable filter **defers** the file, by design. The offset it would have started from is
recorded then and used when the file is adopted, so a late decision reads what an early one would
have. A file on disk at startup still starts at its end, and one that appeared later at byte zero.
A container's rotated logs wait with it. `logagent_files_deferred` counts the waiting files. The
kubelet does not wait: a waiting file it deletes (a busy container's oldest rotation, or a deleted
pod's) takes its unread data with it. That is logged at `warn` and counted in
`logagent_deleted_bytes_abandoned_total` under `undecided`.

Routing does the opposite and never waits: an undecidable route rule does not match, and the
record falls through to the next rule. The one wait is at startup, before the run's first pod list
and control-plane documents, for a file only such a rule would deliver from. See "A restart routes
by labels it can see" under [Pod metadata](#pod-metadata), and "A remembered rule discards
nothing" under [Overrides](#overrides).

## LogConfigs: per-application configuration by custom resource

A team configures logging for its own services with a `LogConfig` resource in its own namespace,
under its own RBAC, without touching the central ConfigMap:

```yaml
apiVersion: logagent.dev/v1alpha1
kind: LogConfig
metadata:
  name: checkout
  namespace: payments
spec:
  selector:                    # optional; present = this application only
    matchLabels:
      app: checkout
  routes:                      # ordered, first match wins within this resource
    - match: {container: istio-proxy, minSeverity: warn}
      sinks: [loki]
    - match: {container: istio-proxy}
      action: drop
    - sinks: [loki]
  collect:                     # whether files are read at all
    default: true
    exclude: [debug-sidecar]
  multiline:                   # how lines join into records
    - {container: checkout, mode: java}
  parser:                      # which text parser reads non-JSON lines
    - {container: istio-proxy, mode: istio}
  edit:                        # what is done to the fields; every rule that matches applies
    - match: {field: "status=5*"}
      severity: warn
    - remove: ["debug_*"]
      rename: {usr: user}
```

**One workload, by its owner.** The selector picks pods by `matchLabels`, by `owner` (one workload
of the resource's namespace, by kind and name), or by both, when a pod must match both:

```yaml
apiVersion: logagent.dev/v1alpha1
kind: LogConfig
metadata:
  name: checkout
  namespace: payments
spec:
  selector:
    owner: {kind: Rollout, name: checkout}     # or Deployment, StatefulSet, DaemonSet, ...
  routes:                                      # first match wins
    - match: {message: "*GET /healthz*"}
      action: drop
    - match: {field: "status=5*"}
      sinks: [gcp, loki]
    - match: {minSeverity: warn}
      sinks: [gcp, loki]
    - match: {where: "severity = info && duration_ms > 1000"}   # the slow requests
      sinks: [loki]
    - action: drop                             # debug and trace go nowhere
```

The owner is as in [Matching a workload](#matching-a-workload): a Deployment's or Rollout's pods,
not their ReplicaSet's. Kind and name are exact, as the apiserver spells them. A route's match
takes `container`, `stream`, `minSeverity`, `message`, `field` (`"key"`, `"key=glob"` or
`"key!=glob"` over a lifted field) and `where` (an [expression](#expressions)), as the agents' own
routes do, each narrowed by the selector. A `where` the agents cannot parse, or a `field` with no
name before its `=`, gets the resource refused before it reaches them, with the reason on its
status.

**Edit rules.** `edit:` takes the ConfigMap's [edit section](#editing-fields) rules (`remove`,
`rename`, `set`, `severity`, and `defaultSeverity` for `default_severity`) with a route's match,
narrowed by the selector. Routes stop at the first match; every matching edit rule applies, each to
the record as the earlier ones left it. So edit rules run in reverse route order: the ConfigMap's,
the cluster tier's, the namespace defaults', the applications' last. The most specific resource has
the last word on its records. A resource with an edit rule the agents would refuse is refused, with
their reason on its status.

The apiserver stores a resource's maps sorted by key, not as written. So a `rename` whose result
depends on order is refused: a new name that is also renamed (a chain or a swap), or one new name
for two fields. Write a chain or swap as one rule per step, in list order:
`[{rename: {a: spare}}, {rename: {b: a}}, {rename: {spare: b}}]`.

A LogConfig change takes effect within seconds, without restarting pods or rolling out the workload.

The CRD is `charts/logagent/crds/logconfigs.yaml`, installed by the Helm chart. Examples are in
`deploy/dev/logconfig-examples.yaml`. `kubectl get logconfigs -A` (short name `lc`) lists every
resource with its tier and verdict.

**Placement alone sets precedence.**

- A LogConfig in the control plane's own namespace is a cluster-wide default.
- One in any other namespace is that namespace's default.
- One with a `selector` is application-specific and outranks both.

Teams set no priorities and coordinate nothing. The control plane compiles all resources into one
ordered document: applications (priority 40), namespace defaults (60), cluster defaults (80), then
the ConfigMap's own `routes:` from 100. The operators' override document outranks every LogConfig
and wins ties, so it stays an emergency lever. The pod's own `logagent.dev/sinks` annotation
outranks the whole table.

A LogConfig names sinks but cannot define them. Sink definitions, credentials, buffers and limits
stay in the platform's ConfigMap on purpose: pointing logs at any endpoint is a far larger grant
than routing among the platform's sinks. Per namespace, at most one LogConfig without a selector
is active: the lexicographically first name, on every replica. The others are rejected. A `selector`
in the control plane's namespace is always rejected, since nobody has agreed whether a
platform-wide application rule should beat a team's own.

**Verdicts are per resource.** The control plane writes each resource's verdict onto its status:
`Accepted`, or the reason it is not (an invalid selector or edit rule, a sink no agent has, edit
rules a record has no room for, a duplicate default, the compiled document at its ceiling). A
broken resource is skipped; all others stay active. `logagent_cp_logconfigs_rejected` counts the
rejected. Writing verdicts needs `patch` on
`logconfigs/status`. `logagent_cp_logconfig_status_writes_total` counts writes,
`logagent_cp_logconfig_status_errors_total` failures. Failures are logged too, naming the permission
if it is missing.

When `control_plane.agent_config` names the agents' ConfigMap, the control plane reads it and checks
each resource against it:

- **Sinks.** A resource naming a sink no agent has is left out with `UnknownSink`.
- **Room for edits.** The fields all edit rules can add to a record (the ConfigMap's and the
  resources', in order) must fit beside `parse.json.max_fields`, as the ConfigMap's alone must (see
  [Editing fields](#editing-fields)). No value a rule sets may exceed `parse.json.max_field_bytes`.
  A resource that does not fit is left out with `EditDoesNotFit`. Resources are taken in order, and
  every one that fits is kept, also after one that did not.

The first verdicts wait for that read to succeed or fail. Without the ConfigMap, or while the read
fails, such a resource reaches the agents. Every agent then leaves out all its rules in the same
way, logs it, and counts it in `logagent_logconfig_resources_left_out`. The rest of the document
applies. The resource's status cannot show this, as only the control plane writes it.

The compiled document holds at most 512 routes, 512 rules in each other section, and 256 KB. Past
that, the cluster tier is served first, then namespace defaults, then applications, by name within
each. A resource that does not fit is left out with `Overflow`. Every one that fits stays, whatever
its place. A record's room counts only the edit rules kept under these ceilings: an `Overflow`
resource takes none of it, and an `EditDoesNotFit` one leaves its place to the next that fits.

**What the agents do with it.** The compiled document is pushed whole, beside the override
document, under the same rules:

- An agent that cannot apply it keeps the previous one, counts `logagent_logconfig_errors_total`,
  and shows `logagent_pushed_document_refused{document="logconfig"}` at 1 until one applies.
- A document older than the active one is held back, like an older override document.
- The active document is saved beside the checkpoint and replayed at startup, so a node rebooting
  while the control plane is down comes back with the fleet's configuration.
- Deleting the last resource pushes the empty document, a real state that reverts everything.

The document has an `edit` section only while some resource has edit rules. An agent that does not
know it refuses the whole document and keeps the previous one, so upgrade the agents before
creating the first resource with edit rules.

Three behaviours in detail:

- **`collect: false` is a decision, not a wait.** The file's position is discarded. If the rule is
  lifted, reading resumes at the file's end rather than replaying unwanted lines. Lines read before
  the rule are still delivered, also across a restart: the file is *stopped*, as by a route that
  discards a container (see
  [A container nothing can deliver is not read](#a-container-nothing-can-deliver-is-not-read)).
  An explicit `collect: true` in a more specific resource re-includes what a broader exclusion
  turned off, which the ConfigMap's include/exclude sets cannot express.
- **Multiline and parser rules with a selector may wait.** A selector needs pod labels to decide
  how to parse the file. If a new rule applies to an open file and the labels are missing, the
  agent pauses reading and keeps any partial lines and open group until the rule can be decided.
  Control-plane mode pushes metadata ahead, so the wait is usually short. Routing never waits.
  `logagent_logconfig_unresolved_total` counts the rare case where metadata was still missing and
  the configured fallback decided. It should stay at zero.
- **Label changes apply within a bounded delay.** Records route by new labels at once. Files waiting
  for a label re-evaluate within about a second of it arriving. A live file that a label change
  should now stop is caught by the periodic scan, within `input.scan_interval`.

**Nobody has to name a format.** Both `parser` and `multiline` accept `mode: auto`. With one
cluster-default resource saying so, team resources need not mention formats:

```yaml
apiVersion: logagent.dev/v1alpha1
kind: LogConfig
metadata: {name: default, namespace: logagent-dev}
spec:
  multiline: [{mode: auto}]
  parser:    [{mode: auto}]
  routes:    [{sinks: [loki]}]
```

### Parser precedence

Text parsing and multiline joining choose their rules independently. The agent
checks the pushed LogConfig rules in priority order, then the local file rules.

| First matching pushed rule | Effective parser or join |
|---|---|
| An explicit mode, including `none` | That pushed rule |
| `auto` | The first matching local file rule, or pushed `auto` if none matches |
| No matching pushed rule | The first matching local file rule, or the local top-level selection |

A cluster-wide `auto` therefore supersedes a ConfigMap default. To retain a
local template or named program for a container, select it in a matching
`parse.text.rules` or `parse.multiline.rules` entry. The library, `format`,
`use` and `single` are local configuration features. A LogConfig selects a
mode and can supply its own pattern globs for multiline joining.

In `auto` mode the agent tries parsers in order and remembers the winner per stream.
When that parser rejects a line, detection runs again. Automatic joining starts once
a file shows a known shape, such as a timestamp-led line, a Node stack, a klog header,
a PostgreSQL or pgpool line, or a Go runtime dump's `panic:` head. Unrecognised
lines ship as plain messages.

LogConfig multiline rules inherit only the agent's default `flush_timeout`, `max_lines`
and `max_bytes`. The local default's globs, `single` and named program stay local.
When a LogConfig selects `auto`, a matching ConfigMap rule can set limits for just that
container, even if it also selects `auto`.

### Watching LogConfigs

Configure the control plane under `control_plane.logconfigs`.

```yaml
control_plane:
  logconfigs:
    enabled: true        # watch logagent.dev/v1alpha1 LogConfigs, cluster-wide
    resync: 10m          # periodic re-list, like the pod watch's
    status_updates: true # write each resource's verdict onto its status
```

All three need a restart, like everything under `control_plane`. The group and version are
compiled in: they are the wire contract with the CRD, not a deployment choice.

A cluster without the CRD works:

- A 404 that persists (three in a row over a couple of seconds) means "no resources". The control
  plane becomes ready and checks again within seconds, then less and less often, finally every five
  minutes. `logagent_cp_logconfig_available` shows the state.
- A 403 before the first list counts the same.
- An error that does not persist (an apiserver restarting, an authorization webhook not up yet) is
  retried. A control plane starting meanwhile stays not ready until it has the response, rather than
  send its agents a document without the cluster's LogConfigs.
- A control plane that holds LogConfigs trusts a 404 only after a minute. Uninstalling a CRD deletes
  its resources first, and the watch sees each go. So a 404 while some are held is an apiserver that
  has not re-registered the CRD yet. Trusting it would strip every team's routes, parsers and
  collect rules from every agent.
- A control plane starting while the apiserver restarts holds none, and may take a 404 outlasting
  its three tries as "not installed". Its document then has no `resourceVersion`. An agent that
  holds a stamped document holds this one back, as it holds back an older one. It applies the
  document stamped by the next list, a moment later. With the CRD really gone, the empty document
  applies after five minutes.

The RBAC is a separate ClusterRole bound only to the control plane. The agents' role stays
pods-only.

Watch `logagent_logconfig_rules` (what each agent holds, by section),
`logagent_logconfig_matched_total` (whether routing rules decide records, not just exist) and
`logagent_pushed_document_refused` (nodes running without the document they were sent), as for
overrides. Also watch `logagent_logconfig_resources_left_out`, above zero while a resource names a
sink the agent lacks or has edit rules a record has no room for.

## Parsing

### Local parser library

`parse.library.version: 1` enables three independent namespaces. A
[pattern](scan.md) scans bytes into captures. A [join program](join.md)
decides event boundaries after CRI fragment reassembly. A [format program](format.md)
projects the finished event into a message, severity, time and fields. A join
and a format can reuse the same pattern. Select them separately with
`parse.multiline.use` and `parse.text.use`.

The [runtime examples](runtime-formats.md) show how to select a format per
container. See [parser coverage](parser-coverage.md) for native callbacks
and [parser functions](parser-api.md) for conditions and projections that
can inspect individual captures.

Names starting with `builtin.` refer to shipped definitions. Use
`logagent --parser-presets` to export editable copies under `preset.` names.
The loader checks even unused local definitions, rejects cycles and unknown
references and limits compiled parser tables to 1 MiB. See
[testing a parser locally](#testing-a-parser-locally) before deploying a change.

### JSON lifting

With `parse.json.enabled: true` (the default), a complete event that parses as
a JSON object normally goes through JSON lifting before text rules. This also
applies to templates and `mode: none`. The agent takes a timestamp, a severity
and a message, then lifts the remaining members as fields.

To match JSON at a specific point in a named format, set `json: explicit`
on that format and add a [JSON scan](scan.md#map-and-token-steps) to a rule.
Use `subject: event` when the object can span multiple lines. Only that
program's own rules then decide which members to project or consume. Turning
off `parse.json.enabled` disables both automatic object lifting and explicit
JSON scans. The key selection rules below describe automatic lifting.

```
{"time":"2026-08-21T10:11:12Z","level":"error","msg":"disk full","disk":"/dev/sda","pct":97}
                ↓
ts=2026-08-21T10:11:12Z  severity=ERROR  message="disk full"  fields={disk, pct}
```

Candidate keys are tried in your configured order, not the application's. The first one with a
usable value gives the time, the severity or the message, and is not a field. Every other
candidate is a field like any other member: `message` beside `msg`, `severity` beside `level`, a
`time` that says `yesterday`. If a line has several fields of one name, the first is kept.

Severity understands common spellings: names (`warn`, `WARNING`, `err`, `critical`, `panic`),
syslog's `0`–`7`, bunyan and pino's `10`–`60`, and Cloud Logging's `100`–`800`. Anything else leaves
it unset rather than guessing `INFO`.

The default lists begin with the common names. After them come those of loggers with names of their
own: Serilog (`@t` and `@l`, or `Timestamp` and `Level`), .NET's JSON console (`Timestamp` and
`LogLevel`), Elastic's ECS format (`log.level`) and python-json-logger (`levelname`). A list you set
replaces the default one. python-json-logger's `asctime` has no zone, so it stays a field and the
record keeps the CRI stamp.

Under `Level`, `LogLevel` and `@l`, only words count. .NET's loggers count from `0` for trace to `5`
for critical, syslog from `0` for an emergency to `7` for debug, and a bare number does not say
which of the two is meant. It stays a field.

Serilog's compact format leaves out the level of an informational event. A line that has its time in
`@t` and no `@l` is therefore `INFO`.

MongoDB writes its level as a letter in `s`: `F`, `E`, `W`, `I`, or `D1` to `D5` for debug. A line
that also has MongoDB's `c`, `id` and `ctx` and no level of its own gets its severity from that
letter. `s` is still a field. So is `t`, whose time is inside an object, and the record keeps the CRI
stamp. This rule and the one for Serilog belong to the default inference, which the
[`infer` list](format.md#detail-and-inference) of a named format replaces.

PHP's Monolog counts in hundreds of its own: its `400` is an error, Cloud Logging's is a warning.
It writes the word beside the number, in `level_name`. So if the level is a number and the object
also has a `level_name` with a word like those above, the word gives the severity. `level_name` is
still a field.

**A time from the line counts from a day before the runtime's to five minutes after.** The CRI
stamp is the node's clock as the line arrived. A time from the line (JSON's or logfmt's time keys,
a text format's own clock) is used only from 24 hours before that stamp to five minutes after it.
The day allows for a wrong zone or a line that sat in a buffer. The margin after is small: the line
is written before the runtime reads it, on the same clock, and Loki drops entries more than ten
minutes past its own clock. A later time is a wrong zone (an application on Berlin time ending its
timestamps in `Z` is an hour or two ahead). To a parser, `"t": 3` is the third second of 1970, and
milliseconds written as seconds are the year 50000.

Outside the window, the record keeps the CRI stamp, the member goes back on it as the field it
was (when fields are lifted), and `logagent_records_restamped_total` counts it. This field comes on
top of `max_fields`. A record holds 128 fields, counting those that [edit rules](#editing-fields)
may set. If it has no room, or the time is longer than `max_field_bytes`, the time is left out. The
agent logs the first one that is lost in this way.

The window is relative to the line's own CRI stamp, not the clock, so a backlog read days late is
judged by when it was written. Lines in Docker's own JSON format have no such stamp and are judged
by when they are read.

**Digits a line's time leaves out are filled in from the CRI stamp.** Many loggers write whole
seconds or milliseconds, so lines of the same second or millisecond would share one timestamp.
Loki keeps only one of several identical entries, up to version 3.6 even if their fields differ,
and Cloud Logging could not show such lines in their order. The digits in the line never change.
For whole seconds, the record gets the CRI stamp itself if it falls in that second. Otherwise the
added digits follow from how much later the runtime read the line, which keeps a container's lines
in their order. A line read again gets the same timestamp. Lines without a CRI stamp keep their
time as written.

A non-JSON line passes through untouched and cheaply: one character decides before the parser is
entered.

**A null is not a field.** With `lift_nulls` off, a member whose value is `null` is dropped at the
lift rather than carried empty. Nulls are common: an Envoy access log names every header it might
have seen. On one line from a live mesh, fifty-three of eighty-nine fields were null, half of every
entry's bytes on sinks billed by the byte.

Turn it on when a fixed downstream schema needs every entry in the same shape, whatever headers a
request carried. Cloud Logging and Elasticsearch write a real `null`. Null request fields
stay in the payload as ordinary fields. Cloud Logging also keeps null labels, trace IDs
and span IDs in the payload. Loki and OTLP omit the field. With `body: message`, OTLP
keeps the original line if no message was selected.

The decision is made at the lift, the last place the *type* is known: after it, a null and the
string `"null"` are the same four bytes. So the setting is passed to the sinks, not guessed there.
With it off, `null` can only be a string a service logged, and rendering it as a null would invent
something the line does not contain.

**`max_fields` is 32 by default and cannot exceed 128.** Keys past it are not lifted. A
wide line still ships, message intact, with only its first `max_fields` keys as fields. The record
is marked as missing some, so an OpenTelemetry sink that leaves out a line its fields repeat still
sends this one. The default suits an
application line. An Envoy access log configured as JSON is set up by whoever runs the mesh. It
often carries thirty to sixty keys with tracing and mesh identity, so raise the limit on a mesh
cluster.

The cost is linear in the keys a line has, not in the setting, so a higher ceiling costs nothing on
narrow lines. `bench_text`'s `json-envoy` case measures a thirty-two key access log at about 640 ns
against 74 ns for a two-key application line. The key count decides: quadrupling a line's *bytes*
at the same key count adds about a tenth of a nanosecond each.

128 is also the width of the mask the sinks use to mark which fields an `httpRequest` already
carries and which became labels, so the mask covers a field at any position.

### Multiline

A stack trace is one event the runtime wrote as forty lines. As forty records it is forty rows in
Loki, unreadable in both backends.

The agent starts with `default: none`. Choose a built-in mode below, set
boundary globs, or select a [named join program](join.md#group-a-report) with
`use`. Local file rules inherit the default settings. A rule that selects a
different mode or supplies its own boundaries replaces the inherited join
program. [Pushed rules](#parser-precedence) have separate precedence.

| mode | joins |
|---|---|
| `none` | nothing (default) |
| `indented` | lines starting with whitespace |
| `java` | `\tat …`, `Caused by:`, `Suppressed:`, `… 3 more` |
| `python` | `Traceback (most recent call last):` through the exception line. A Python exception chain stays together. Independent tracebacks start new records |
| `go` | `panic:` and the goroutine dump under it |
| `timestamp` | a new record wherever a line starts with a date or a time |
| `pattern` | your own globs, via `start` and/or `continuation` |
| `node` | a V8 stack frame (`    at f (file:1:2)`) continues the record before it. Under an Error-led head, the object literal Node appends for an error's own properties (`  code: 'ENOENT',` ... `}`) joins too; under a pino-pretty clock head (`[20:18:42.698] INFO`), the indented field lines do. A console-printed stack or record stays one event |
| `postgres` | PostgreSQL's and Pgpool-II's DETAIL, HINT, STATEMENT, CONTEXT, QUERY and LOCATION lines continue a PostgreSQL message. Different process IDs in comparable prefixes start separate records. Indented statement lines also join |
| `auto` | Chooses a mode for each file and stream. A dated line selects `timestamp`, a PostgreSQL or pgpool header takes precedence and selects `postgres`. An Error-led line, a V8 frame or a pino-pretty clock selects `node`. A klog header selects `indented` and a runtime dump such as `panic:`, `fatal error:` or `SIGQUIT:` selects `go`. The selection survives restarts in `<checkpoint.path>.voices`. Python tracebacks join for the duration of the trace alone. Other lines stay separate until the agent recognises a format |

With `auto`, a stream that starts with timestamped messages can also carry standalone logfmt
records. For example, Istio writes timestamped startup messages before its first
`start_time=… method=GET path="/ok" response_code=200` access log. An unindented line starting
with a letter or underscore and made up of at least two space-separated pairs closes any open
timestamp group and ships immediately, with either LF or CRLF line endings. Go runtime
registers directly under a signal header stay in the dump. Later timestamped messages still
collect their trace lines.
Use explicit `timestamp` mode if unindented pairs are part of the preceding record.

On a timestamped stream, `auto` also recognises NGINX, HAProxy and bracketed Envoy access
logs, klog headers, PostgreSQL details and Node error stacks. HAProxy traffic lines
can start with an IPv4 or IPv6 client address. A klog header includes a date,
clock and caller. If the process ID is absent, the caller must include a filename and line
number. An application error code such as `E1001` alone cannot select klog.

A bare exception can continue a timestamped error or a line introducing the stack with a
colon. A standalone Python traceback ending in an exception gets level `ERROR` if no
other level was parsed. A second independent traceback starts a new record.

Single-line JSON objects normally ship on their own, even when indented. A tabbed value
inside a klog block in `auto` mode and a dictionary shown as source code in a Python
traceback stay with their record. In `pattern` mode your globs decide the boundaries.
A named join program applies its own ordered rules, including to JSON lines.
Without an explicit mode, either `start` or `continuation` selects `pattern`.
Setting either glob in a rule replaces the inherited pair. If both are set, `start` wins.
An optional local `single` glob takes priority over all of these rules. A
matching line closes any open group and ships separately without changing
the stream's remembered mode.

There is no regex engine, on purpose: a lot of code with pathological backtracking, run once per
line on every node. A glob that would cost more than a few line reads to backtrack (`*aaa…ab`
against a long line of `a`s) is matched as an automaton instead. So no pattern, a LogConfig's
included, costs more than a small multiple of reading the line. Bracket expressions cover the case
that matters:

```yaml
parse:
  multiline:
    start: "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*"
    single: 'AUDIT *'
```

A group closes at the next line that starts one, or by `flush_timeout` when the container falls
silent. CRI partial fragments from the same stream refresh the timer. Changing the mode or
effective pattern on reload closes the current group. A timeout change alone applies to
the open group, measured from its last activity. When a full sink holds
up the next line, the group waits with it. It also waits for lines written but still unread.
`max_lines` and `max_bytes` close a runaway group, as does `input.max_record_bytes` when smaller.
The line that would overflow one record opens the next group, so a long trace arrives as several
records with every line in one.

When a file rotates, a complete group ships as soon as the drain reaches the end of the file.
If the last CRI fragment or physical line is incomplete, the agent allows a late write to
finish it during `input.rotated_linger`. When a crashed container has a new instance, the
agent delivers the previous instance's last group before the new instance's lines. A final
partial line such as the output of `echo -n` ships as it is, without `log.truncated`.

Groups never span `stdout` and `stderr`.

`logagent_multiline_cut_total` counts groups of more than one line closed by the timeout or a cap
instead of their next entry. A one-line group closed that way is complete and moves no counter.

On a file still being written, a stop leaves the open group for the next start to read in
full. If partial lines on one stream overlap a group on the other, the checkpoint stays at
the earliest record still needed to reconstruct them. After a crash this can replay an
already delivered record in full. It keeps a stack trace and its frames together.

## Feeding itself

As a DaemonSet, the agent's own container log is in `/var/log/pods` like any other. Reading it is a
feedback loop, unbounded with a file sink (every record written becomes a line to read), so it is
skipped by default. Two independent guards:

- **By identity.** `POD_NAMESPACE` and `POD_NAME` from the Downward API name the agent's pod, whose
  logs are skipped unless `input.collect_self: true`. When Kubernetes metadata identifies both
  owners, this also skips other pods of the same DaemonSet in the same namespace.
- **By inode.** The device and inode of the agent's stdout, stderr and any local-file sink are
  compared with every candidate. This needs no configuration and catches a sink pointed into the log
  tree, however redirected.

The watcher marks each file skipped by identity in the positions file. A replacement agent can
then skip the old contents, including shutdown lines, even if the old pod has disappeared from
Kubernetes. If the file becomes eligible for collection, reading starts at its current end.
On the first upgrade from a version that left no mark, identifying an old pod requires its owner
metadata. A similar pod name alone never excludes a file.

## Restarts

`checkpoint.path` holds one line per file: the device and inode that identify it, the offset
reached, and the path it was last seen at. An offset is written only once every sink has
acknowledged the records below it, so a position covers only delivered lines. A file longer than
that when the positions were written gets a second line, `seen`, with its length, which a later
start uses if the file is gone (see [Restart recovery](#restart-recovery)).

The directory must exist at startup and be writable by the agent; the chart mounts one from the
node. Otherwise the agent stops at once, before reading, with
`checkpoint: <directory>: <why>; checkpoint.path <path> needs a directory the agent can write in, such as a volume mounted there`.
`logagent -t` checks the configuration, not the node, and does not look.

Only one agent uses a position file at a time. A running agent holds an exclusive lock on
`<checkpoint.path>.lock`. An agent that finds the lock held logs at `warn` and waits, reading
nothing, until the other stops. A DaemonSet update with `maxSurge` causes this. A stop signal ends
the wait. Two agents side by side would send every line twice and overwrite each other's positions.
So the chart refuses `maxSurge`: a surge deletes the old pod only after the new one is ready, which
a waiting agent never is.

On a stop (SIGTERM), the agent opens no new files and reads each open one to where it ended when the
stop began, while the sinks send. The agent stops after the workloads it reads, so their last lines
are written by then. On a node that does not return, this is the only chance to send them. A
multiline group read to that end is the container's last record, and its `flush_timeout` closes it
as usual, so it goes with the rest. It is kept instead, and read whole at the next start, if the
timeout falls outside the reading's share of the stop, or if the file grew after the stop began
(what follows may be more of the group).

A sink that is waiting after a failed request sends again as soon as the stop begins, since its
destination may be back. If that fails too, it tries again every half second. The same applies to a
missing access token. A time the destination named itself (`Retry-After`) still holds.

A connection that is not established after two seconds is tried anew, and so is a TLS handshake that
takes that long, but only once: the next one gets its usual ten seconds. A name that could not be
resolved is looked up again on every attempt. If there is no answer within half a second, or the
lookup fails, the sink connects to the addresses it last had for that name.

Reading gets three quarters of `shutdown.drain_timeout`, and the sinks get the rest to send. If they
finish sooner while lines are still unread, reading goes on. It then leaves the sinks a little more
than twice the time they took last. What they still hold at the end is dropped
(`dropped{reason="shutdown"}`) for the next start to read again. Then the positions are written.
Lines written after the stop began, or not read in time, wait on disk for the next start.

At the next start, each file the scan finds is compared with the position file's entry for its
inode:

| the file is | read from |
|---|---|
| longer than its position | the position: the usual case, collecting lines written while the agent was down |
| longer than its position, and not holding what was read from it | byte zero: another file got its inode number at its name, or the file was cut and rewritten in place; none of it was read |
| exactly at its position | its end; nothing is replayed |
| **shorter** than its position | **its end**: the position outlived the bytes it describes |
| shorter than its position, with no birth time recorded or none to be read | byte zero: only inode number and name matched, and a rotation while the agent was down gives both to a new `0.log` |
| named by no position, on a node whose position file exists | byte zero, whatever `start_position` says: a new container, or one being read when the agent was killed |
| still waiting for its pod's metadata since the first start, or not opened yet (more files than `input.max_open_files`, a full descriptor table) | where its backlog ended at that start: under `start_position: end` that place is recorded while the file waits, so neither the scan that opens it nor an earlier restart reads the backlog |
| named by no position, on a node with no position file at all | per `start_position`: `end` skips the backlog already on the node, `beginning` reads it |
| rotated away: `0.log.<timestamp>` whose inode a position names, with bytes past it | its position to its end, then closed: the tail not yet read at rotation, while the agent was down or behind |
| rotated away, and no position names it at all | byte zero: written and rotated while nothing watched, as two rotations in one outage leave behind |
| rotated away, and marked rather than positioned | nowhere: the rules discarded all of it while it was the log, or it was on the node at the first start, when nothing can say whether it was read. Nothing in it is still to be sent |
| a compressed copy, `0.log.<timestamp>.gz`, that a position names | its position to its end: what was unread when the kubelet compressed it |
| a compressed copy no entry names, on a node whose position file records copies | byte zero: written, rotated and compressed while nothing read |
| a compressed copy that is marked, or that no entry names on a node with no position file or one that does not record copies | nowhere: it was read, or nothing can say whether it was, and it is marked so |
| stopped by the rules with read lines not yet delivered (a stop entry), live, rotated away or compressed since | where the undelivered lines begin, up to where reading stopped; then where the rules let it go on, or nowhere while they discard it. Like any file, it first waits for its pod's metadata, so lines read again are routed with it |

A position can lie inside a line. A line longer than `input.max_line_bytes` yields its head as a
record and the rest is discarded. If the agent stops before the newline is written, the position
stays at the cut. On return the agent discards the rest instead of shipping it as a line of its own.
A record the runtime wrote in pieces works the same. Once a piece is cut, the record ends at the
cut. Later pieces are discarded with the line, not glued on past the gap: the discarded part may
hold a key or a token's start that redaction relies on.

A line with no CRI time of its own (bytes the runtime did not write) takes the time of the last line
before it that had one. After a restart that time is read back from the 16 KB before the position,
so a line read again carries the time it was first sent with, which destinations that drop repeats
rely on. A torn line at the start of a file takes the file's creation time, which does not change
either. All others take the time at which they are read: further lines before the first CRI time,
lines in Docker's own JSON format (cri-dockerd), and the first line of a file that was truncated and
written again. A destination may already have that file's earlier first line. With JSON parsing on,
a Docker line's own `time` replaces the time of reading in the record, but not in its ID.

A rotated file is read only for a container that would be read now; the input filter and the rules
judge it as a live log. A container the filter excludes keeps its position, untouched until the
filter readmits it. One whose records the rules discard has its position replaced by a mark, as a
live log does. A rotation is the log's name plus the kubelet's timestamp: `0.log.20260821-120000`.
The `.tmp` the kubelet compresses an older rotation into is not a log and is not opened. The
resulting `.gz` is not a log either. It is read only for what a position says is unread, as the
table above shows.

The kubelet renames a log rather than copying it, so the inode is the same file under a new name.
The position follows it, and a restart reads the unread rest. The drained position stays, at the
end reached, until the kubelet deletes or compresses the file. This is deliberate: a rotated file
with no position is one never read, and a container rotating twice in one outage leaves such a file
in the middle. Dropping the position after the drain would make the two look alike and skip the
whole middle file.

A file **shorter** than its position is what an unclean shutdown leaves. The position file is
fsynced and renamed into place; the kubelet's appends to a container log are neither. So after a
power loss the log comes back *behind* the offset taken from it. Everything left in it was
delivered, and reading it again would ship it twice. Worse, Loki refuses entries older than
`reject_old_samples_max_age` with HTTP 400: replaying hours of a file ends as rejections and a drop
count, not duplicates.

A position file that exists but cannot be opened does not mean a fresh node; only a missing one
means nothing was collected here. An unreadable one (a changed permission, a descriptor table full
at that moment) holds positions this start cannot use. The agent logs it at `error`, reads every
file from its start rather than its end, and leaves the position file as it is for a later start.

Resuming a shorter file at its end holds only for a file the position is known to be about. To
know it, each position keeps a guard in
`<checkpoint.path>.guards`: a hash of the 32 bytes its run read before some offset of the file.

- An append-only file keeps those bytes as long as it exists. So a file at least that long is
  identified by them, longer or shorter than its position. With those bytes it is the recorded
  file (if shorter, it lost its tail and resumes at its end). With others it is another file, read
  from byte zero.
- If the file is shorter than the guard's offset, the birth time recorded beside the inode decides.
- Without a birth time (a position file from before births were recorded, a filesystem that keeps
  none), only inode number and name matched. The filesystem gives freed numbers to new files, and a
  rotation while the agent was down does so at this very name. Such a file shorter than the old
  position is read from byte zero, the choice that loses nothing.

Only a run that reads a file gives its position a birth and a guard, never one that just finds a
file at its name. The guard is taken again when the run finds the file cut and rewritten in place,
or follows its inode number to another name, because the guarded bytes are gone. Each guard names
its file and is read back only for that file's position.

`logagent_file_shrinks_total` counts every file found shorter than its position, and each is logged
at `warn`:

    checkpoint for /var/log/pods/… is 4096 byte(s) past its end: that much was delivered
    and is no longer in the file, resuming at 8473742
    checkpoint for /var/log/pods/… is 4096 byte(s) past its end and nothing says it is
    the same file: reading it from the start
    checkpoint for /var/log/pods/… is 4096 byte(s) past its end and what it holds before
    its guard is not what was read there: reading it from the start

A rising count is the node losing writes, not the agent losing records. A file that is not shorter
but not the one its position came from is logged too, and is not a shrink:

    checkpoint for /var/log/pods/… was taken from another file: what it holds before byte
    8473742 is not what was read there, reading it from the start

It and the two from-the-start cases above count in
`logagent_files_reread_total{why="another_file"}`.

Positions match on the device number, but not on it alone; otherwise a disk renumbered by a reboot
would leave every position naming no file, and every file read from byte zero. When both sides know
the birth time, it identifies the file whatever its device number, and the position is written back
under the new number. Without a birth time, another device is another file.

**The cost: a log truncated in place.** One truncated *while the agent runs* is noticed at the next
read and read again from the start (`logagent_file_truncations_total`). Its size does not show it:
the file may be written past the old position again before that read, and a sink holding the agent
back allows all the time needed. So every read starts 32 bytes early and must find the bytes it last
read there; otherwise the file was cut and rewritten.

One truncated while the agent is *down* is detected the same way once it is written past its guard's
offset. It is then read from byte zero, whether or not it has grown past its old position. Until
then it looks like a file that lost its tail and resumes at the end of what is there, so lines
written between the truncation and the first scan are not collected. That loss is bounded by one
guard's offset; a replay is unbounded and hits every sink at once. The kubelet does not truncate
container logs in place (it rotates by rename, and a renamed file keeps every byte), so the case
does not arise on the files this agent reads.

A position is dropped when the agent looks and finds its file gone, but only while it can see the
file's tree. If `input.pods_dir` is missing, unreadable or empty (a volume not mounted, a path
mistyped in a rollout), every position is kept and the agent logs it once. Otherwise all positions
would go, and the next start with the tree back would read every file from byte zero. A file whose
directory is unreadable for another reason than its absence is also kept until a look can tell.

These are counted, since otherwise each is only a log line nobody reads when it matters:

- `logagent_checkpoint_write_failures_total{cause}`: the positions file could not be written. The
  cause is the failed step's error (`no_space`, `read_only`, `permission`, `missing`, `io`,
  `memory`, `descriptors`, `other`), or `unread` for a file present at startup that could not be
  read, left as it is for a later start. The documents kept beside it (pushed overrides and app
  config, pod metadata) count here too, for writes and reads. The agent keeps running and retrying.
  What it delivers meanwhile is delivered again after a restart. With `start_position: end` and no
  file at all, a restart skips what was written while the agent was down.
- `logagent_files_held_after_rotation`: rotated or deleted files still open because a sink has not
  taken all of them. They count against `input.max_open_files`. Deleted ones keep their bytes on
  disk; `logagent_deleted_bytes_held` is how many, logs the kubelet believes it removed.
- `logagent_deleted_bytes_abandoned_total{cause}`: bytes of those files closed unread, by cause:
  `budget` (below), `read_failed` (reads failed; such a file is closed once quiet, with what it held
  past the failure), `undecided` (deleted while it waited to be decided, see
  `logagent_files_deferred`), `shutdown` (the agent stopped before sending them). A file closed
  while still on the node and deleted before a scan finds it again counts here too. A rotation
  compressed while it waited is read from its copy once decided.
  `input.max_deleted_bytes` (1GB by default) caps the deleted files held open. Past it, at the next
  checkpoint (`checkpoint.interval`), the agent closes the oldest, whose lines are furthest behind,
  with its unread rest, and logs at `warn`. A rotation whose compressed copy holds the rest is
  exempt: the rest is read from the copy once what was read is delivered, and nothing is counted.
  In an outage of hours this trades the oldest logs for the node's disk: a node in disk pressure
  evicts pods, the agent too, and loses the backlog anyway. `0` keeps them all.
- `logagent_k8s_metadata_cut_total`: labels and annotations left out of a pod's cache entry; see
  [Pod metadata](#pod-metadata).

Successful writes count too. `logagent_checkpoint_writes_total` counts writes of everything that had
changed, `logagent_checkpoint_write_ms_total` their time, the disk sync included. The agent does
nothing else meanwhile, so the ratio is what a slow disk costs it every `checkpoint.interval`.
`logagent_checkpoint_positions` is the number of positions held. `logagent_checkpoint_stale_seconds`
is how long the file has been behind. It is zero after a complete write, otherwise the time since a
write first left something unwritten: what a restart now would read again, as a time.

### Restart recovery

A restart that goes as it should resumes where the last run stopped, silently. Anything else it
finds is counted in files and bytes, so a rollout or a returning node shows on a dashboard instead
of in every pod's log:

| counter | a start found |
|---|---|
| `logagent_rotated_files_read_total{from}`, `logagent_rotated_bytes_read_total{from}` | a rotated file with undelivered bytes and no reader (it rotated while the agent was down or could not hold it open), and read them: `from="plain"` under the rotated name, `from="compressed"` from the kubelet's `.gz` copy. The bytes are what it held past its position, which a restart would otherwise lose |
| `logagent_files_reread_total{why}`, `logagent_reread_bytes_total{why}` | a file read from byte zero on a node that had positions. `why="another_file"`: the position came from another file, or nothing shows it did not. `why="no_positions"`: the positions file could not be read at this start (unreadable, not a positions file, or written by a later version before a rollback), so every file on the node is read again. The bytes are what those files held; what was delivered before is delivered again, so this is the most a start can have sent twice for that reason |
| `logagent_files_gone_undelivered_total`, `logagent_bytes_gone_undelivered_total` | a gone file (deleted while no agent ran, or under one killed before delivering it, and in no rotated or compressed copy) that held more than was delivered when positions were last written. The bytes are what it held past its position then |

The last pair reports lost logs, as a lower bound. It relies on the previous run's `seen` line, so
it misses lines a surviving container wrote after that run's last look, and files the agent never
had a position for. It is also as old as the positions on disk (`checkpoint.interval`): what was
delivered between their last write and a kill counts though it arrived.

It covers files that went while no agent ran, and files an agent was killed with. A file deleted
under a running agent is read to its end through the agent's descriptor, or counted in
`logagent_deleted_bytes_abandoned_total` when released; its position stays until all of it is
delivered. An agent that stops with such a file (its destination down) moves the position to the
kubelet's compressed copy if one exists, and otherwise counts what the file takes with it. A killed
agent leaves the position as last written; the next start reads the rest from the copy or counts it
here.

Each is counted once, by the start that found it. A version that does not know the `seen` line reads
the positions around it as usual, logs `skipped … malformed line(s)` once, and writes the file
without it. A rollback loses the count, not a position.

At startup, and when a reload raises the setting, the agent requests enough file descriptors for
`input.max_open_files` plus everything that is not a log. It warns if the process is not allowed
that many. A control plane does the same for `control_plane.max_subscribers`: each subscribed agent
is a connection.

## Backpressure

Nothing in the agent grows without bound. It refuses rather than buffers.

Each sink's queue is capped by both `queue_records` and `queue_bytes`: record sizes vary by three
orders of magnitude, and only a byte bound really caps memory. A record that not every sink on its
route can accept goes to none of them: the tailer stops mid-file and keeps its read offset. Nothing
is dropped, and no sink gets a duplicate. Files whose records all go to other sinks are read on, and
the requests to those sinks stay as large as they were.

From outside:

- `logagent_backpressure_total{reason="sink_queue_full"}` climbs
- `logagent_records_live` and `logagent_records_live_bytes` stop growing
- `logagent_bytes_read_total` stops growing
- `logagent_unread_bytes` climbs for as long as the containers keep writing
- `logagent_records_dropped_total` stays where it was

The last one is the point: reading stops so nothing is thrown away.

`logagent_sink_delay_seconds{sink}` shows the same from the sink: how long its oldest record
(queued, or in a batch sent but not acknowledged) has waited since it was read, or zero if it holds
none. A destination that is down, slow, or refusing a batch the agent keeps sending shows here
first. The `LogagentLogsLate` alert reads it.

`logagent_unread_bytes` is how far behind that leaves the agent: bytes in the files it reads not yet
turned into records. It is zero on a node keeping up, apart from the moment between a line's write
and read. A value that stays or grows means the agent is behind. Against the kubelet's rotation (ten
megabytes a file, five files, unless the node says otherwise), it tells how long until the oldest
of those lines is rotated away unread. Files skipped on purpose, filtered out or routed nowhere, are
not counted.

## Throughput

The defaults suit containers that log at about human speed. A node producing
tens of thousands of lines a second needs more batches in flight per sink, or
larger batches. Neither is the setting people try first.

### What follows the load, and what is a ceiling

Most of what the agent holds is not a setting. It follows what each container
does at each moment:

| | follows |
| --- | --- |
| how much of a file is read at a time | the room downstream, split among the files with something to read, in that file's bytes per line |
| what a file has in flight | its share of that room; the ring that counts it is as large as the most the file had in flight recently, and is freed when it has nothing |
| a file's buffers, and its table of metric series | whether the file is written: both are freed when it stops |
| when a file is looked at | steady writing: once an interval; occasional writing: at once |
| how many batches are out | how many are ready, up to `batches_in_flight` |
| how many connections a sink has | how many batches are out; one when one is |
| a sink's request buffer | the last batch, and nothing after five quiet seconds |

Take a node where three containers log heavily, fifty a little, and the rest
logged five lines at startup and nothing since. The agent holds exactly that.
The three share the room. One of the fifty takes a line's worth when it has a
line. A quiet container costs about a kilobyte
and a half (name, file position, counters), and nothing is kept ready for it.

Measured: three containers writing 30,000 lines a second, behind a sink fifty
milliseconds away with four batches in flight, peak at 2.5 MB. Beside a
hundred and seven quiet containers they peak at 2.9 MB. When all hundred and
ten write 60,000 lines a second into a sink that takes 19,000, each has a few
dozen lines in flight. The agent then holds 2.6 MB, which is 0.8 MB less than
when the room goes to one file at a time and the queue is two batches deep.

The ceilings are set, or follow another setting when unset:

| ceiling | when it is not set |
| --- | --- |
| `input.inflight_per_file`, the most one file may have in flight | what the sinks can have in flight, at least 1024 |
| a sink's `queue_records` (`buffer.max_records` for all sinks) | one of that sink's batches |
| `batches_in_flight` | 1 |
| `batch_entries`, `batch_bytes` | 1000, 1MB |

Ceilings never move on their own. One that rose as the destination slowed
would hold more at exactly the moment the destination is in trouble. What an agent may
hold must be known in advance, even with its sink down for an hour.

### A container that keeps writing is read once an interval

A line written after a pause is read at once, and so are the few lines of a
burst. Read line by line, a container that writes continuously costs a wakeup
per line: two thousand a second for two thousand lines. Each such line also costs a quarter
more to process than a line read in a run, because the line before it came
from another container.

`input.read_interval` (default `100ms`) sets how often such writing is looked at. After the fourth
wakeup in a row within one interval of the last, the agent stops listening for changes. It reads
once an interval instead, a run of lines from each file. An interval with no writes switches back to
reading at once. So a line waits at most one interval, and only while lines arrive faster than that.
The sink holds a batch for up to `batch_timeout` anyway.

This saves processor time more than instructions. A wakeup costs about
twenty-five microseconds before any line is read. A line read as one of a few
costs half as much again as one read in a run. Whatever ran in between has
pushed the agent's code and data out of the caches. Measured with the settings
of `deploy/gke/agent.yaml`, each line its own `write()`, as a container runtime
writes them:

| how the lines arrive | | `read_interval: 0` | `100ms` |
|---|---|---:|---:|
| one container, 2,000 lines/s | wakeups a line | 0.99 | 0.01 |
| | `read()` calls a line | 1.98 | 0.01 |
| | instructions a line | 7,630 | 6,090 |
| | microseconds of processor a line | 18.7 | 1.1 |
| ten containers, 200 lines/s each | wakeups a line | 0.11 | 0.01 |
| | `read()` calls a line | 1.22 | 0.06 |
| | instructions a line | 8,520 | 6,320 |
| | microseconds of processor a line | 8.1 | 1.8 |
| one container, a line every 50 ms | wakeups a line | 1.42 | 0.89 |
| | microseconds of processor a line | 58 | 42 |
| one container, a line every 250 ms | wakeups a line | 2.69 | 2.89 |
| | microseconds of processor a line | 137 | 125 |

The microseconds are the scheduler's count of the agent's processor time, on the test machine; the
other rows hold anywhere. The last row is why the rule waits for four quick wakeups: a container
that logs now and then is not affected.

The saving levels off at the interval. One container writes 3,500 lines a
second to three sinks (`scripts/fleetdrill.sh`). It costs 7.6 thousandths of a
core read every 20 ms, 6.5 every 50 ms, 5.3 every 100 ms, and no less every
200 ms.

`read_interval: 0` reads every line as it lands. The maximum is one second.

While the agent is not listening, the kernel queues change notifications; the
lines stay in their files. The queue is bounded by
`fs.inotify.max_queued_events` (16,384 by default). After an overflow the agent
looks at every file: correct, but not cheap. `logagent_inotify_overflows_total`
counts overflows. `logagent_inotify_watches` counts the agent's watches, one
per directory of pod logs and one per log being read. The agent skips
watches on private decompressed copies. The limit is
`fs.inotify.max_user_watches`, shared by all of a user's processes.

### One container on its own

A file can have at most `input.inflight_per_file` lines read and not yet
acknowledged by every sink they went to. This bounds what a crash replays, and
how much of one file a request carries. Many containers fill a batch together.
A container that is most of a node's traffic cannot fill a batch larger than
its allowance. It is read at that many lines per round trip, whatever
`batch_entries` says.

When a busy file reaches its allowance, the agent can still read other files
while the shared sink queue has room. If that queue fills, all files feeding
it can fall behind. Watch `logagent_unread_bytes` to see whether the agent
catches up after a burst.

A file at its allowance does not wait for a batch to fill. Every sink that holds lines
of it and has no request out sends what it has, before `batch_entries` and
`batch_timeout`. Sinks that hold none of its lines go on filling their batches. So a
busy container, or one that waits for a sink that is down, does not make the requests
to other sinks smaller.

Left unset, the allowance follows the sinks: `batch_entries` times `batches_in_flight` of the
sink that can carry the most, and at least 1024. That covers a batch of a
thousand with nothing else set, or four thousand behind a sink with four
batches in flight. Each file's limit is rounded up to a power of two. A value
you set is used as is. The agent logs at startup if that value is less than a
sink could carry. A reload applies it to every file, including those being read.

Lines delivered per second, for one container writing 60,000 lines a second,
with the settings of `deploy/gke/agent.yaml` and a Cloud Logging that responds
after a fixed delay:

| the sink responds after | `inflight_per_file: 256` | `1024` (what one batch in flight gives) |
| ---: | ---: | ---: |
| under a millisecond | 60,000 | 60,000 |
| 20 ms | 11,900 | 44,200 |
| 50 ms | 5,000 | 19,000 |
| 100 ms | 2,500 | 9,800 |

The right-hand column is the batch divided by the round trip. With the
allowance out of the way, the sink is the ceiling (the next two sections). No
cell drops anything. An agent that cannot keep up stops reading, the lines wait
in the file, and the agent catches up when the writing slows.
`scripts/ratedrill.sh` is the measurement.

The allowance costs what it lets one file hold. When one or a few containers
carry most of the traffic, that is the peak. Behind a sink fifty milliseconds
away, one container at 20,000 lines a second peaks at 1.5 MB, and three at
30,000 at 1.9 MB. That is 0.3 to 0.5 MB more than with an allowance of 256.
With many containers it is not reached, because they share the room and their
common queue bounds it. Twice and four times the default deliver two to four
lines in a hundred more. They hold a quarter and three quarters of a megabyte
more. So the default is no larger than a batch.

### The sink is the ceiling, and it is arithmetic

A sink has one batch in flight unless allowed more (the next section). It
waits for a batch's acknowledgement before starting the next. That makes
"delivered" and "safe to forget" one event, which gives the checkpoint its
meaning. The sustained rate is therefore

    batch_entries / round-trip time

and nothing else. Measured against a server that responds after a fixed delay,
with forty containers of lifted JSON:

| `batch_entries` | Loki 30 ms away | Loki 200 ms away |
| --------------: | --------------: | ---------------: |
| 1000 (default)  |    31,800 rec/s |       5,000 rec/s |
| 5000            |               - |      25,000 rec/s |
| 10000           |    77,300 rec/s |      47,800 rec/s |
| 20000           |               - |      93,300 rec/s |

Every figure is `batch_entries` divided by the round trip, within measurement
error. For a rate not in the table, divide.

At 200 ms the default delivers five thousand a second, with the queue always
full and the tailer always refused. Backpressure loses nothing, but the node
falls behind its logs and stays behind. `queue_records` does not fix this.

### Several batches in flight

The other way past one batch per round trip is more batches out.
`batches_in_flight` is the most a sink may have sent without a response. It
works on every sink that sends over a network:

```yaml
sinks:
  - name: gcp
    type: cloud_logging
    batches_in_flight: 4
```

It is a ceiling, and the load decides how much is used. A sink starts with one
connection and one batch at a time, as without the setting. When a batch is
ready and every connection has one out, the sink opens another connection, up
to the limit, and sends at once. A connection idle for half a minute is
closed. A new connection reuses what the first one has, so it sends at once:
Cloud Logging's access token, the push ceiling learned from Loki and the limit
Loki named, and the resolved address.

So a quiet node cannot tell the setting is there, and a busy one gets what its
lines need. Afterwards the sink is back to one connection and the memory of one.
Nothing needs measuring: the number in use settles at lines per second times
the round trip, divided by the batch.

Lines delivered per second and peak memory, for one container writing 60,000
lines a second with the settings of `deploy/gke/agent.yaml`:

| `batches_in_flight` | response after 50 ms | after 100 ms | peak, at 100 ms |
| ---: | ---: | ---: | ---: |
| 1 | 19,000 | 9,700 | 1.6 MB |
| 2 | 37,800 | 19,500 | 2.0 MB |
| 4 | 59,900 (all of it) | 38,800 | 3.1 MB |
| 8 | | 59,800 (all of it) | 5.4 MB |

The last column is the cost. Each batch out is a thousand records plus their
request, about half a megabyte at these lines. The cost lasts only while
batches are out. Forty seconds after these runs, the agent held 1.0, 1.1 and
1.2 MB with one, four and eight allowed. An unreached ceiling costs nothing:
sixteen allowed and one in use measures the same at rest as one allowed. The
number of requests does not change; they overlap instead of queueing.

`logagent_sink_batches_in_flight{sink}` is the most batches out at once in the
last second. If it stays at the setting while `logagent_unread_bytes` grows,
the ceiling is too low. If it never reaches the setting, the ceiling is high
enough.

**When the destination is down**, the setting does not become that many
batches held. While any batch is retried, the sink hands out no more batches
and opens no connection. What was out is retried, the queue fills, and reading
stops, as with one batch in flight. The exception is a retry only for
documents Elasticsearch refused for a privilege while accepting others.

Measured: three containers write 20,000 lines a second for forty seconds, and
the destination refuses everything for twenty-five of them. At the end of the
outage the agent held 1.9 MB with one batch in flight and 1.9 MB with four. It
read nothing in the outage's last five seconds either way. Four batches pay
off afterwards. When the writing stopped, ten seconds after recovery, one batch at
a time had delivered 265,000 of the 800,000 lines and needed fourteen seconds
more. Four had delivered 784,000 and needed one, peaking at 3.8 MB while
catching up and back to 0.9 MB at rest. `scripts/ratedrill.sh` with `OUTAGE` is
the measurement.

**One slow batch holds its own file back.** A file is never read more than its
allowance past its oldest unconfirmed line. That bounds what a crash replays.
So while a batch waits long for its response, its files are read no further,
however many lanes are free. Other files are not held.

**Entries arrive out of order.** Batches out together can complete in either
order, and a retried batch lands after batches read later. Nothing is lost or
read twice: acknowledgement is per record, and the saved position always stays
behind every unconfirmed line. Whether order matters depends on the
destination:

- Cloud Logging orders entries by their timestamps, whenever they arrive.
- Loki accepts out-of-order entries within a stream by default since 2.4. One
  configured with `unordered_writes: false`, or older, refuses them, and a
  refused entry is dropped: `logagent_sink_dropped_total{reason="rejected"}`.
  Leave the setting at 1 for such a Loki.
- Elasticsearch has no order to disturb.
- OTLP depends on whatever is behind the collector.

### Fifty thousand lines a second

```yaml
sinks:
  - name: loki
    type: loki
    url: "http://loki:3100/loki/api/v1/push"
    batch_entries: 10000
    # Ten thousand lifted JSON lines is around 2.5 MB. The 1MB default would
    # cap the batch long before the entry count did, and the table above would
    # then be describing a batch_entries you are not actually getting.
    batch_bytes: 8MB
    # So a node that goes quiet still ships within half a second.
    batch_timeout: 500ms
```

That is all: the sink's queue and the per-file in-flight limit are unset, so
they follow the batch. The cost is the deeper queue. Catching up on
twenty-five files' backlog peaks at 6.1 MB with these settings, against 2.1
with the defaults (`BATCH_E=10000 BATCH_B=8MB sh scripts/backlogdrill.sh`).

If your Loki is more than 200 ms away, or you want margin,
`batch_entries: 20000` doubles the ceiling and the queue. Before going much
higher, check Loki's `ingestion_burst_size_mb`: the agent's `batch_bytes`
counts records in memory, and Loki counts them decompressed on arrival. The
encoded push never exceeds `max_push_bytes` (see [Loki](#loki) for why). So a
batch of large lines closes there, not at `batch_entries`, unless you raise
`max_push_bytes` along with Loki's limit.

### Where the memory actually goes

It is not where the settings suggest, and it differs between keeping up and
catching up.

Everything below is catching up, on the binary the image ships:
`scripts/backlogdrill.sh` with `BIN=build/arm64/logagent`, N container logs
already on disk, read from the start as fast as the sink takes them. A memory
request must cover this state. An OOM kill happens while an agent works
through a backlog after a restart or a sink outage, not while it idles.
`scripts/memdrill.sh` measures the idle state, where forty containers take
3.1 MB.

The binary matters. The image is `FROM scratch` around a static musl build;
this repository's `make` builds a development binary linked to glibc. The same
hundred files take 2.4 MB with the first and 3.7 MB with the second. Most of
the difference is a mapped libc and its loader, which the image does not have.

| | peak RSS |
| --- | ---: |
| 1 file, everything stock | 1.8 MB |
| 25 files | 2.1 MB |
| 100 files | 2.4 MB |
| 25 files, `inflight_per_file` 1024 → 8192 | +0.1 MB |
| 25 files, `max_records` → 32768 | +5.0 MB |
| 25 files, `batch_entries` 1000 → 10000, `batch_bytes` 1MB → 8MB | +4.0 MB |

The last two rows are both the queue. Its records are bytes read and not yet
handed over, and it does fill: twenty-five files that are behind may have
25,600 lines in flight. The queue is a smoothing buffer, not a backlog. When it
is full the tailer stops reading, and the kubelet's files hold the rest, where
a backlog belongs. So the queue only needs the batch that gathers while
another is out. That is its default: one of its sink's batches, in records and
in bytes.

- A smaller queue caps the batch at its depth. At `max_records: 512` the same
  work took 3,132 pushes averaging 510 entries, against 1,600 of a thousand by
  default.
- A larger queue reads ahead of a sink that goes no faster for it.
- A batch ten times larger makes a queue ten times deeper (the last row). Its
  request buffer is a large *allocation* but barely any resident memory,
  faulted in only as used.

On a 64-bit build each queued record takes 32 bytes plus the message and
fields, before allocator rounding. Multiline records add 16 bytes. For a
single line sent to Cloud Logging or Elasticsearch with `document_ids: true`,
add four bytes if the file offset fits in 32 bits and the input timestamp
is unchanged, otherwise 16. A record shared by several destinations stores
this information once.

For fields stored separately, the longest field name or value in the record
determines the space for each pair of lengths. It takes two bytes per field
up to 255 bytes, four up to 65,535 and eight beyond that. Records that
share a table of field names store each value and its one-byte length.
The source file holds the table pointer once. A repeated last value, such as a
logger name, can also live in the table. If the values and lengths take
up to 95 bytes after any such saving, a matching record can store a single
byte for all its fields. A pipeline allocates up to five tables as records
need them: for Spring, for logfmt, for large JSON objects, for JSON objects
with names such as `log.level` or `statusCode`, and for everything else. Each
reserves 3 KiB for combinations. Short rows
leave room for 16 to 56 bytes of a repeated message prefix when the record
goes to a single Loki sink.

For logfmt and JSON that keep the original message, the record can store
offsets into the line instead of copying fields. When logfmt keys, separators
and values reproduce the exact line, the record can keep only the values and
layout information. All destinations can read this packed form. Queue limits
count the bytes held in the record. For packed logfmt, Elasticsearch, Cloud
Logging and OTLP count at least the record header and the full message
toward `batch_bytes`. Loki separately limits the size of the complete push.

An individual source adds eight bytes per record once its sequence number
reaches 16,777,215. If all data after the message totals 255 bytes or more,
add four bytes for its length. The message itself can be long without
incurring this charge.

When a queue drains, the next burst reuses the start of its array of record
pointers.

With long lines the bytes matter. Twenty containers write 5,000 lines of eight
kilobytes a second (stack traces) into a sink that takes half of that. The
peak is 5.1 MB with the queue unset, and 20.1 MB with `queue_records: 2048` and
`queue_bytes: 16MB`, for the same lines delivered. Setting the depth asks for
that. A queue whose `queue_records` (or `buffer.max_records`) is set and whose
bytes are not is bounded at 16 MB. So a queue someone deepened is not silently
cut back to a batch.

`inflight_per_file` also does two things. It bounds one file's unacknowledged
records. That is also one of the limits on how much of the file is worth
reading at a time (below).

`read_chunk` does *not* move the peak:

| `read_chunk` | peak RSS | throughput |
| ---: | ---: | ---: |
| 4KB | 2.5 MB | 1,250,000 lines/CPU-s |
| 16KB | 2.5 MB | 1,194,000 |
| 64KB (default) | 2.4 MB | 1,222,000 |
| 256KB | 2.4 MB | 1,240,000 |

Both columns are flat across a sixty-four-fold range, because a read is sized
to what can be *emitted*, not to the chunk. Its size is the smallest of these,
times the file's recent bytes per line:

- the room left in the file's in-flight ring
- the room left in the fullest sink queue
- this file's share of that room among the files with something to read

Every line read then has somewhere to go, and no remainder is held.

A read sized any other way leaves one. The pipeline refuses a line when its
file has its `inflight_per_file` records outstanding, or a sink queue is full.
The split stops there, and the rest of the chunk waits in the file's buffer.
It is kept, not re-read, because re-reading behind a slow sink doubles the
reads. So every backed-up file holds a remainder at once. On a node tracking
hundreds of files, that is most of what the agent holds.

All three limits are needed:

- The ring is per file. It refuses when one container outruns the rest.
- A sink queue is shared. It refuses when the *destination* is behind, when
  every ring has room and every file is refused anyway.
- The share keeps the queue's room from going to whichever file a pass reaches
  first. Giving one file a queue's worth means a thousand lines in flight and a
  ring to count them, for every busy file in turn. A few dozen lines from each
  file fill the same batch. A share is at least sixty-four lines, so it is
  never a system call for a handful.

`read_chunk` still sets the most one `read(2)` brings: 105,574 calls at 4KB
against 56,000 at the default, for the same 242 MB. It needs a restart, not a
reload, because the buffer is already sized. It is not a memory setting.

### What is left is the allocator, not the settings

Beyond that, the footprint is memory the agent has freed and the C library has
not returned. Two mechanisms deal with it, and little is left. On
`scripts/memdrill.sh` the glibc build measures 5.5 MB three seconds after the
load stops. A minute later, once the trim below has run, it measures 4.9 MB.

The gap is small for a reason upstream of the allocator: read sizing. A read whose
lines cannot be emitted leaves its remainder waiting per file. Allocating and
freeing such chunk-sized blocks leaves a heap wide and mostly free. Reads sized
to what can be emitted make no such blocks, so far less needs returning.
Neither mechanism affects throughput: no drops, no retries, no read pauses.

**Trimming the sink's batch buffers.** A request is compressed as it is
encoded. So the compressed request grows with the batch, or the request itself
for a sink sending uncompressed. Untrimmed, one unusual batch would pin its
size for the life of the process: a backlog drained at startup, say, or the
queue emptying after an outage. After every push the buffer is trimmed to
twice what recent pushes needed, so a spike decays over the next few. A sink
idle for five seconds frees its buffers and the compressor's window.
Otherwise a node that goes quiet would keep a burst's last batch, which is as
large as any, for the whole quiet. Every batching sink does both.

**One compressor for the process.** A request is encoded and compressed in one
go, on the agent's one thread. So the compressor parts used only then are made
once and shared by every sink and every lane of one (see `batches_in_flight`).
These are gzip's and lz4's match tables, and the window a request's bytes are
written into, which the Loki sink's protobuf also uses. A sink keeps only what
outlives an encode: the compressed request, which is in flight and which a
retry sends again. On a replica of a development node with Loki, gzipped
Elasticsearch and gzipped OTLP, this lowers the heap's peak from 1.84 MB to
1.49 MB.

**A quiet file holds nothing for records.** The first record allocates eight
in-flight slots, 64 bytes in all. A busy file doubles its ring as needed up to
its `inflight_per_file` allowance. With an allowance of 1024, the largest ring
uses 8 KiB. Once a burst drains, a quieter run can shrink the ring again.

After two checkpoint intervals with nothing in flight, the agent frees the
ring. With it go the hundred bytes naming the file's metric series, and the
file's empty buffers. A buffer holding half a line or an open multi-line group
stays. The tailer's read buffer is freed after the same time with nothing
read. The next record recreates them.

**Returning memory to Linux.** In a glibc build, `free()` makes heap space
available for reuse. The agent calls `malloc_trim(0)` on the first checkpoint
tick at or after 60 seconds of housekeeping time. With the default five-second
checkpoint interval this happens once a minute. The control plane also trims
once a minute.

The agent makes an extra attempt when one checkpoint observes more than
1 MiB of live record storage and a later checkpoint sees less than 64 KiB.
These extra attempts are at least 30 seconds apart. A short burst between
checkpoints can miss this trigger entirely.

Trimming can return whole free pages to Linux. Live allocations can keep
partially occupied pages resident. The heap's free blocks can still include
pages Linux has reclaimed, so `logagent_heap_bytes{state="free"}` can stay
high after RSS drops. The `releasable` series estimates space at the top of
the heap and overlaps with `free`. Watch `logagent_resident_memory_bytes`
for the same pod to see the effect on RSS.

The static image uses musl, which returns memory on its own. It has neither
these explicit trims nor glibc's heap gauges.

Every build of the agent and the control plane also gives back the pages of
its own program file and the unused part of its stack, once a minute. Starting
up runs through most of the program and handling lines needs a fraction of it.
Linux maps a page again when its code next runs, 64 KiB around it at a time.
So the resident size of a busy agent grows back, while program pages it no
longer uses leave the working set. Two kinds stay there until Linux reclaims
them: pages Linux read ahead and the process never used, and pages that
another process of the same program file uses, such as a control plane on the
agent's node. A software breakpoint in the agent goes with the page it is on.
That holds for a debugger's breakpoint and for a uprobe of `bpftrace` or
`perf probe`, which stays attached and counts nothing more. Use a hardware
breakpoint, as `perf stat -e mem:<address>:x` and bpftrace's
`watchpoint:<address>:4:x` do, or sample with `perf record`.

**File cache and the Kubernetes working set.** On cgroup v2, the agent and
control plane read `active_file` and `inactive_file` from the same
`memory.stat` sample. The working set subtracts only inactive file pages
from `memory.current`. Compare `logagent_cgroup_active_file_bytes` with
`logagent_cgroup_working_set_bytes` for the same pod. The former already
contributes to the latter. Both appear in *Memory, as Kubernetes sees it*.

After an agent reads a backlog, Linux can keep file pages active even
after the agent closes the files. Heap trimming cannot evict them. Linux
manages these pages according to access patterns and memory pressure.
For compressed rotations the agent tells Linux it reads the archive
sequentially. This can keep a one-time read out of the active file cache
while leaving the pages available to other readers.
The gauges read zero where the corresponding cgroup counters are unavailable.

### Per-workload metrics do not scale to a busy node

`enrich.workload_metrics` costs **17 metric series per container**, measured,
in a table of 4096. The agent's own series take about 300, more with every
sink. The last 256 places are reserved for series of no workload. A sink or
destination that a reload adds creates its series once. With a full table, it
would count nothing for its whole life. That gives a ceiling of about **200
containers** on the node at once. This includes containers whose files left in the last five
minutes; after that, their series are retired and the room is reused. A rollout of
every pod on a node of a hundred containers briefly holds both generations:
that is the node size it fits.

When the table fills, the agent logs it once and the affected counters stop
moving. Logs keep shipping; their metrics do not. On a node dense enough for
50,000 lines a second, leave `workload_metrics` off. That is the default, for
this reason.

- `logagent_metrics_series`: the series the table holds now.
- `logagent_metrics_series_refused_total`: times a series was requested and
  could not be created.
- `logagent_metrics_series_refused`: series missing now. A workload's stays
  missing until it is created or the workload leaves the node. The workload
  asks again whenever the table frees room, a quiet one at its next line. Any
  other stays missing until the table next has room.

Above zero, counts are missing, and `LogagentMetricsIncomplete` fires for as
long as that lasts.

### A series that begins with a count

A workload's or a level's series is created when its first event is counted.
A scrape first sees it at that count, so `rate()` and `increase()` see only
what follows. For throughput that misses one line in many. For a loss it can
miss everything. Seven records dropped for lack of memory at once make a
`logagent_records_dropped_total{reason="out_of_memory"}` series that starts at
seven and never moves. To sum such a loss, add what each series new in the
window started at, which is its lowest value there:

    sum(
        increase(logagent_records_dropped_total{reason="out_of_memory"}[1h])
      or
        label_replace(
            min_over_time(logagent_records_dropped_total{reason="out_of_memory"}[1h])
          unless logagent_records_dropped_total{reason="out_of_memory"} offset 1h,
          "born", "1", "", ""))

`LogagentRecordsLostToMemory` and *Lost* on both dashboards use this query.
Destination drops need none of it: every reason of
`logagent_sink_dropped_total` has its series from the start, at zero.

### Where the time went

`logagent_phase_ms_total{phase="..."}` shows which part of the loop the agent
was in. The loop is one thread doing one thing at a time, so the phases are
sequential and **they sum to the wall clock**. That makes them trustworthy, and
the integration suite asserts it.

| phase | |
|---|---|
| `idle` | waiting in `epoll_wait`, so no CPU at all |
| `io` | the fd callbacks the wait wakes: sockets, and all TLS work in them |
| `timers` | timer callbacks |
| `work` | the work function, until it names what it is doing; all of the control plane's time |
| `read` | the `read()` syscall, and buffering what it returned |
| `watcher` | everything done with those bytes: lines, the CRI envelope, multiline, lifting fields, routing, the record |
| `sinks` | encoding a batch and driving the client that sends it |
| `metadata` | the apiserver watch, or the control-plane client |
| `scan` | re-walking the log tree for files held back by a filter |

Note `io`. A sink hands its batch to a non-blocking client and returns, so
encryption and writing happen later in a callback. The cost of TLS is
therefore in `io`, not in `sinks`.

Divided by the records processed, each phase is its part of a log line's cost:

```
rate(logagent_phase_ms_total{phase="watcher"}[5m])
  / rate(logagent_records_emitted_total[5m])
```

This is not a profiler: it names a part of the loop, never a function. But
unlike a flame graph, it works on every node without a PMU, a privileged pod
or an eBPF agent. It aggregates across a fleet and compares between releases.
**It costs nothing measurable**: each boundary is crossed once per turn of the
loop or once per 64 KB read, never once per line. Over 1.6 million lines the
drill takes 0.44 CPU seconds either way, four runs each.

**It stops at `watcher` on purpose.** The next split, the CRI envelope against
lifting fields and routing, is crossed once per *line*. On the same drill that
costs 0.48 CPU seconds against 0.44, about eight per cent, for one number on a
dashboard. Two clock reads take 29 ns, and a line around 270 ns. Reading the
counter register directly takes a few nanoseconds, still one per cent, and
needs inline assembly for two architectures. callgrind already has that
detail: deterministic, per function, and free because it does not run in
production. The recipe is under "allocdrill" in `tools/perf/README.md`.

### When the loop did not come round

Everything waits its turn on the one thread: a destination's response, a
scrape, the kubelet's probe. Two counters show when a turn came late.

| metric | |
|---|---|
| `logagent_loop_slow_turns_total{over}` | times the loop ran longer than `over` (`100ms`, `1s`) between two waits for events; a turn past a second counts under both |
| `logagent_loop_stalled_ms_total` | milliseconds the process was not running when the loop expected to be: each gap of over a second that neither its work nor its wait explains |

A slow turn is the loop's own doing: reading, parsing and sending that did not
yield, or a call that blocked. `logagent_phase_ms_total` over the same minutes
shows its phase. Past `1s`, a probe with the kubelet's default timeout gets no
response. So `over="1s"` rising where the pod restarts on its liveness probe is
the cause, and `over="100ms"` rising alone shows the margin left.

Stalled time covers slow turns too. It also covers what was done to the
process: stopped, frozen by its cgroup, or given no CPU by a node that had
none. Slow turns miss such time while the loop was waiting, since nothing was
due then. Stalled time without slow turns points at the node; with them, at
the agent.

### What a log line costs

Two counters show what the agent spends. They answer different questions.

| metric | |
|---|---|
| `logagent_cpu_ms_total` | milliseconds of CPU, user and system together |
| `logagent_instructions_total` | instructions retired in user space, from the CPU's own performance counter; the kernel's work in the agent's system calls is in the first counter, not this one |

Divided by the records processed, either is the cost of a log line. That
number shows whether a change was worth making:

```
rate(logagent_cpu_ms_total[5m]) / rate(logagent_records_emitted_total[5m])
```

At each scrape, logagent reads its own Linux process clock with
`clock_gettime(CLOCK_PROCESS_CPUTIME_ID)`. This counts user and system CPU time
across the process's threads. It excludes other processes in the container.
No extra exporter, Metrics Server or hardware performance counter is needed.

The rate of `logagent_cpu_ms_total` is already in millicores (mCPU). Using
10 milliseconds of CPU per second means 10 mCPU, or 1% of one core. Take
the rate before summing so a process restart resets only its own counter.

```promql
sum by (node, role) (rate(logagent_cpu_ms_total[5m]))
```

**Instructions are the one to compare.** CPU time changes with the clock
speed: a busy neighbour, a thermal cap, another instance type. Two
measurements of the same work can then disagree. Instructions do not. The
profiling drills count them under callgrind; this counter is the same
measurement on a running agent, without the fifty-times slowdown.

**It is usually absent, and that is not a fault.** The counter comes from the
CPU itself through `perf_event_open`, and two ordinary conditions refuse it:

| what the kernel returns | what it means |
|---|---|
| `ENOENT` | the machine has no performance counters to read, as on most virtual machines |
| `EPERM` | the sandbox does not allow the syscall, which is the container default |

Either way the agent logs the reason once, at startup, and does not define the
metric. A counter stuck at zero would look like an agent that ran no
instructions, and a dashboard would believe it.

Set `telemetry.instructions: false` to skip the request, for a node whose
policy prefers that `perf_event_open` is not attempted. Where it simply fails,
leaving it on costs one syscall and one log line. The request happens once, at
startup, and the kernel's response decides whether the metric exists. So a
reload that changes the setting is refused by name, rather than leaving a
series that nothing writes to.

### What the node gives the process

The kernel's own account of the process shows whether a cost above is the
agent's or the node's.

| metric | |
|---|---|
| `logagent_loop_turns_total` | turns of the event loop: each is one wait for events and the work on what arrived |
| `logagent_context_switches_total{kind}` | times the process gave up the CPU: `voluntary`, to wait, and `involuntary`, taken from it while it had work |
| `logagent_page_faults_total{kind}` | `minor`, served from memory (the heap growing, a page touched for the first time or since the process last gave its program's pages back), and `major`, read from disk |
| `logagent_cgroup_cpu_periods_total` | enforcement periods of the container's CPU limit that have passed |
| `logagent_cgroup_cpu_throttled_periods_total` | of those, the ones in which the container used up its quota and was stopped until the next |
| `logagent_cgroup_cpu_throttled_ms_total` | milliseconds it was stopped for |

Lines read per turn is how many lines one wakeup carries, and a wakeup costs
more than reading a line:

```
rate(logagent_lines_read_total[5m]) / rate(logagent_loop_turns_total[5m])
```

Near one on a busy node means the agent is woken line by line.

Throttling does not show in a graph of the container's CPU. A container far
below its limit on average is still stopped when a burst uses a period's quota
in part of the period. Examples are a rollout's new files, or the backlog after
an outage. Nothing is then read, sent or answered until the next period. No
single stop is long enough to count in `logagent_loop_stalled_ms_total`. The
three cgroup counters come from cgroup v2's `cpu.stat`, and stay at zero where
no limit is set or the file is missing. Involuntary switches rising without
throttling mean the node is short of CPU; with throttling, the limit.

The process gives its program's pages back once a minute and takes 20 to 30
minor faults to map the ones it still uses. A major fault means a page of the
program was read from disk, because the node's file cache no longer held it. A
few are normal on a node that reads many files. A rate that stays up means the
node is short of memory, or a memory limit is close to what the process uses.

## Reload

`SIGHUP` or a change to the file reloads it. The agent watches the file's *directory*:
Kubernetes updates a ConfigMap by swapping a `..data` symlink, which a watch on the file would
never see. For a file at its own path in the ConfigMap
(`items: [{ key: config.yaml, path: agent/config.yaml }]`), every update replaces its directory,
so the agent watches the mount. A 500 ms debounce keeps the agent from reading mid-swap. A file
that changes during a reload (truncated, then written in place) is read again once it settles.

A reload refuses a file of only blanks: as the built-in defaults, it would send every record to
standard output with no rules. A file of only a comment, such as `# defaults`, selects the
defaults. Without a file at the default path, the agent runs on the built-in defaults, watches
the directory the file would be in, and reads the file when it appears. If that directory did
not exist at startup, it is outside the sandbox, and the file is read only after a restart.

A reload is all-or-nothing. The new file is parsed and validated separately first. On any error
the running configuration stays as it is, and the error names the line. File positions and open
descriptors are never disturbed.

Local parser definitions and their selectors can change on reload. A changed
join boundary closes the old group before the next line. A timeout-only
change recalculates the deadline from the group's last activity. The pipeline
selects the format when it emits the event, so an open group can receive
new formatting rules. See [join recovery](join.md#reload-and-recovery).

`logagent_config_reloads_total{outcome}` counts `applied` and `rejected` attempts.
`logagent_config_last_reload_successful` is 1 at start and after an applied reload, and 0 from a
refused reload until the next applied one. At 0, the process runs an older configuration than its
file, and the log gives the reason at the time of the refusal. The `LogagentConfigNotApplied`
alert reads it.

`logagent_config_reload_refused{cause}` is 1 under the refusal's cause until a reload is applied:

- `invalid`: the file does not load. The next restart cannot start from it either.
- `restart_needed`: a valid file changes something only a start can set.
- `conflict`: a valid file cannot apply yet. Sinks an earlier reload removed are still
  delivering, or rules the control plane pushed would not apply under it.
- `unreadable`: the process's sandbox does not let it read the file.

`logagent_config_hash{document}` is a number computed from the text a process runs: `file` for
the configuration file and, on an agent, `overrides` and `logconfig` for the documents a control
plane sends. The number means nothing, but equal texts give equal numbers. So

```
count(count_values("hash", logagent_config_hash{document="file", role="agent"}))
```

is how many different files the agents run: one, except during a rollout. It is zero with no
text (built-in defaults, or no document). After a refused reload, it keeps the active file's
number.

These settings need a restart. Each sizes something that already exists (a buffer, an open
socket, the scanned tree), which cannot be rebuilt under work in flight. A reload that changes
one is refused whole, naming the setting:

`input.pods_dir` · `input.read_chunk` · `input.max_line_bytes` · `input.max_record_bytes` ·
`input.skip_unrouted` · `parse.json.lift_nulls` · `checkpoint.path` · `telemetry.listen` ·
`telemetry.instructions` · `security.landlock` · `security.seccomp`

So do all of `enrich.kubernetes.*` (`enabled`, `source`, `resync`, `startup_grace`,
`max_labels_per_pod`, `max_pods`, `namespaces`, `endpoint`, `ca_file`, `token_file`,
`insecure`, `plaintext` and the whole `control_plane` block) and every `control_plane.*`
setting, including all of `control_plane.overrides`,
`control_plane.agent_config` and `control_plane.logconfigs`. The pod-metadata client is built
once at startup, copies what it needs, and cannot be reconfigured. Without this list, a reload
would accept such a change and silently ignore it.

`max_pods` bounds the pod cache: 512 on an agent, which caches its node's pods, and 32768 on a
control plane, which caches every pod in the cluster. It is a ceiling against a runaway, not a
budget. At the ceiling, a pod that has not ended replaces one that has. A pod with none to
replace is refused:

- the first refusal is logged, and each is counted in `logagent_k8s_pods_refused_total`;
- the pod counts in `logagent_k8s_pods_refused` until it is deleted or cached after all;
- no filter or route knows its labels.

That is why a control plane does not default to a node-sized number.

Overrides and the LogConfig document are on neither list. They arrive over the subscription,
not in the file, and apply at once. A reload binds them to the new sinks again by name, so their
rules still reach a sink the reload changed. A reload that removes a sink an override names is
refused, naming the override: an operator's override that drops a workload's logs must not
silently stop applying. A LogConfig resource that names a removed sink is left out with a
warning and counted in `logagent_logconfig_resources_left_out`. The rest of the document stays
active, as if the agent had started that way.

Everything else applies in place:

- routes, filters, parsing, multiline, redaction, the log level and the sinks (below);
- `input.collect_self`, `input.termination_records`, `input.scan_interval`,
  `input.read_interval`, `input.rotated_linger`, `input.max_deleted_bytes`,
  `input.max_open_files`, `input.inflight_per_file`, `input.iteration_budget`,
  `checkpoint.interval` and `shutdown.drain_timeout`;
- the four parts of `enrich` not about the watch: `sink_annotation`, `workload`, `fields` and
  `workload_metrics`.

`input.start_position` is accepted but decides nothing more. It applies only to what a node's
first start finds (see [Restarts](#restarts)), and that start is over.

A control plane reloads only on `SIGHUP` and applies only `telemetry.log_level`. Everything else is
on the restart list. As on an agent, a file that does not load is logged as an error and counted
in `logagent_config_reloads_total{outcome="rejected"}`, because the next start reads it.

### Sinks

A reload compares each sink, setting by setting, with the old sink of the same name. The
`buffer.*` sizes count too, since they seed its queue.

- **Unchanged**: kept, with its queue, connections and records in hand.
- **New**: created. It receives what is read from then on, not the past.
- **Removed**: receives nothing more. It delivers what it holds (queued and in hand), then
  closes its connections or file.
- **Changed**: created anew with the new settings. The new sink takes as much of the old queue
  as fits, at once, and everything read after. The old sink delivers what it has in hand and
  what did not fit, under the old settings, then closes. Counters continue under the name.

When a replacement sink uses Elasticsearch document IDs or Cloud Logging, some queued
records may lack a file position because no previous destination needed it. These records
get a temporary ID ending in `q<time>-<sequence>`. Retries in the same process reuse
that ID. A restart that replays one of those records from disk can produce a duplicate.
Newly read records use the usual file position.

A leaving sink that is waiting after a failed request sends again at once, and then every half
second, unless the destination named the time itself (`Retry-After`). If its destination accepts
nothing for `shutdown.drain_timeout`, it releases what it holds and logs a warning. The
records go to the sink that took its name, while it has room. The rest are counted in
`logagent_sink_dropped_total{reason="removed"}`. File positions then move on instead of waiting
on a removed destination. Time the agent was not running (stopped, frozen by its cgroup, given
no CPU) does not count. An agent stopped while a sink is leaving drains it with the rest. The
next start reads again whatever it could not deliver, and sends it where the configuration then
says.

When a reload changes the set of sinks, the agent subscribes to the control plane again to send
their names. A reload is refused, with the reason, if:

- more than eight sinks would be leaving at once. Reload again when earlier ones finish.
- a new sink would write, or read a CA, password, key or header file, where the startup
  sandbox does not allow it. This needs a restart.
- a new sink would write to a file the agent reads.

A removed sink's series stay for about five minutes, so a scrape sees its last counts. Then they
are dropped.

A sink that has left releases everything: connections, timers, memory and, after those five
minutes, its series. So do a refused reload and a removed route, filter or rule. After any number
of reloads, the agent holds only what the active configuration needs. Anything kept would show
in `logagent_loop_timers` and `logagent_loop_fds`, the event loop's timers and descriptors, in
every build. The glibc image (`Containerfile.glibc`) also has `logagent_alloc_blocks_live`, the
live allocations, and `logagent_heap_bytes{state="in_use"}`. The static image publishes
neither: a static link hides some of libc's frees from the block count, and musl's allocator
keeps no accounting. The heap is also not published where another allocator is preloaded in
place of glibc's.

There is no third category. A setting neither refused by name nor applied would be accepted and
ignored, a failure that costs an afternoon.

## Sandbox

Before it starts work, the agent enters a sandbox it cannot leave. By then it has read the
configuration, opened the position file, built every sink, bound every listener and adopted the
files already under the pods directory. It has two layers, both on by default:

```yaml
security:
  landlock: true
  seccomp: true
```

Turning either off logs a warning at startup. A reload cannot change them. A layer the kernel or
container runtime does not offer is skipped with a warning saying why. Any other failure stops
the agent before it reads anything. The startup log shows what is active:
`sandbox: landlock:v5+seccomp`, part of that, or `off`.

`logagent_sandbox_info{layer, state}` has one series per layer, always 1. `state` is
`in_force`, `off` (turned off in the configuration) or `unavailable` (requested, but this kernel
or container runtime does not offer it). An active Landlock layer adds its ABI as `abi`.
`count by (layer, state, abi) (logagent_sandbox_info)` shows which nodes run without a layer,
and whether by choice. The chart's `LogagentSandboxUnavailable` alert fires on `unavailable`.

**Landlock** (Linux 5.13 and later, with `landlock` in the kernel's `lsm=` list) limits the file
system to what the configuration needs after startup. It handles every file system right the
kernel knows, so whatever no rule grants is refused, for any uid:

| access | path | why |
|---|---|---|
| read, list | `input.pods_dir` | log files appear, rotate and are listed for the agent's whole life |
| read, list, write | the directory of `checkpoint.path` | the position file and documents beside it are written to a temporary and renamed over it |
| read | the directory of the configuration file | reloads; a ConfigMap swaps a `..data` symlink |
| read | the directories of every sink's `ca_file`, `password_file`, `api_key_file` and `header_file` | trust anchors load per connection; credentials are re-read so a rotated Secret is picked up |
| read | the directories of `enrich.kubernetes.ca_file` and `token_file`, or the pod's service-account mount | the apiserver watch; the projected token rotates |
| read | `/etc/resolv.conf`, `/etc/hosts`, `/etc/services`, `/etc/nsswitch.conf`, `/etc/host.conf`, `/etc/gai.conf` | name resolution re-reads them on lookups |

A rule on a file's directory also covers the directory its symlink leads to, if that is
elsewhere. A target in a mounted Secret or ConfigMap gets the rule on the mount, because every
update replaces the directory the resolved name passes through. A file in the root directory
gets a rule on itself and on its target. A file at its own path in a Secret or ConfigMap
(`es/password`) has its rule on the mount, because every update replaces its directory.

"Write" is writing, truncating, creating and deleting regular files, and renaming them within the
directory. Executing, making a directory, link, device, fifo or socket, removing a directory,
renaming between directories and device ioctls are never granted. A path that does not exist
gets no rule, except the checkpoint's directory, which must exist. A reload that needs such a
path (a sink's credential, the configuration file) is refused with a message to restart the agent.

The control plane gets the configuration's directory, the resolver's files and the apiserver's
trust anchors and token, and writes nothing.

With Landlock ABI 4 or later, binding a TCP port is refused; all listeners are bound before.
With ABI 6 or later and the kernel's fix for its signal-scoping erratum, the agent can neither
connect to an abstract unix socket nor signal a process outside its sandbox. Outgoing TCP and
UDP are open: sinks, the apiserver and DNS are wherever the configuration says.

The memory gauges read `/proc/self/statm` and the cgroup's `memory.current` and `memory.stat`
through descriptors opened at startup, so `/proc` and `/sys` need no rule.

Log files that the runtime symlinks outside `input.pods_dir`, as cri-dockerd does into
`/var/lib/docker/containers`, cannot be read in the sandbox. Such a node needs
`security.landlock: false`.

**seccomp** installs a filter that refuses, with `EPERM`, the calls the agent never makes once
running:

- `execve`, `execveat`;
- `fork`, `vfork`, `clone`, `clone3`: no process, and no thread but the one that looks up host
  names. It starts after the Landlock rules and before the filter, so both bind it;
- `ptrace`, `process_vm_readv`, `process_vm_writev`;
- `unshare`, `setns`;
- `listen`: on an unbound socket, `listen` binds a port the Landlock rule does not see;
- `io_uring_setup`: io_uring acts without system calls a filter sees;
- `bpf`, `perf_event_open` (the instruction counter is opened before), `userfaultfd`,
  `add_key`, `request_key`, `keyctl`;
- `socket` or `socketpair` with `IPPROTO_MPTCP`, which Landlock's TCP rules do not cover.

Calls through another architecture's convention (i386 on amd64, AArch32 on arm64, the x32 ABI)
are refused too: their numbers are not the ones the filter checks. Everything else is allowed.
The filter is built for amd64 and arm64.

Both layers need the process to have no way to gain privileges. The agent sets `no_new_privs`
itself; `allowPrivilegeEscalation: false` in the pod spec already does. The runtime's own
seccomp profile applies first, and the agent's filter only narrows it. Under `RuntimeDefault`
the profile must allow the three Landlock calls, as containerd 2.3's does.

A sanitizer build keeps the write rules but leaves reading, executing and starting processes
open for the sanitizer's reports. It logs this at startup.

## Log levels

`telemetry.log_level` is `error`, `warn`, `info` or `debug`. `-l` overrides it, also across
reloads. The agent logs one JSON object per line on stderr, rate-limited so a failing sink
cannot turn one bad batch into a flood. `logagent_log_messages_total{level}` counts messages per
level, including those the rate limiter held back but not those below the level. When `error`
or `warn` rises, read the log around that time.

Run `info` in production. It logs startup, configuration, sink endpoints, reloads, files
retired by a filter, and every failure.

`debug` also logs what the agent does with each workload, to answer "is it reading this
container at all, and where is it sending it". The table also lists the `info` messages that
answer the same question after a restart:

| message | level | says |
|---|---|---|
| `watcher: tailing <ns>/<pod>/<container> from offset N (<path>)` | debug | a file entered the set, and where reading began; a non-zero offset is a checkpoint honoured |
| `watcher: <path> excluded by a filter` | debug | why an expected container is missing |
| `watcher: ... rotated away at offset N, draining what is left` | debug | the kubelet renamed the file; the agent keeps the fd until drained |
| `watcher: stopped tailing <ns>/<pod>/<container> after N byte(s)` | debug | the file is finished and closed |
| `tailer: <ns>/<pod>/<container>: read N byte(s), now at offset M` | debug | one read(2), for throughput questions |
| `route: <ns>/<pod>/<container>: dropped by the rule on config line N` | debug | which rule discarded a record, by its line; `override line N` for a pushed override, and `dropped by the LogConfig rule from <namespace>/<name>` for a LogConfig's |
| `sink <name>: pushing N of M record(s), X byte(s) -> Y compressed` | debug | a batch left: its size and compression |
| `sink <name>: Loki took N record(s) with HTTP 204 after Zms` | debug | the batch was acknowledged, and the server's time |
| `checkpoint: wrote N position(s) to <path>` | debug | offsets reached disk; a restart resumes here |
| `checkpoint: loaded N position(s), M skip mark(s) and K stop(s) from <path>` | info | what the last run left. Marks: files the rules discarded everything from. Stops: files the rules stopped with lines not yet acknowledged. Without stops, only positions and marks are listed |
| `watcher: reading N byte(s) of <path> again: read before the rules stopped it, and not acknowledged` | info | a stop found after a restart: that much is read again, nothing past it |
| `watcher: reading <path> again: the rules can deliver from it now, starting at its end (N)` | info | a marked file was picked up, at its end, not its start |
| `watcher: the rules can deliver from <path> again: reading it from N once what it sent before the stop is acknowledged` | info | a rule was lifted while its stopped file still waited on a sink; reading resumes at N, the file's end when the lift was seen |

The read and route lines come per read or per record, so on a busy node `debug` writes more than
the node's own logs. Use it to diagnose, not to run.

## The listeners

`telemetry.listen` serves `/metrics`, `/healthz` and `/readyz`, including the kubelet's probes,
sixteen connections at a time. A control plane adds `control_plane.listen`, where its agents
subscribe. Each serves one request per connection. It closes a
connection after ten seconds without progress, or thirty in total. A subscription stays open
while it drains, and closes when its output has not moved for a minute.

Every pod on the node can reach the telemetry listener, so expect it to fill up. When all
connections are taken, a new connection replaces the one that has waited longest without a
request. Failing that, it replaces the one whose response has waited longest on a peer that does
not read it. When every connection is being answered or held as a stream, the new one is closed
unanswered. `logagent_server_connections_closed_total{listener, reason}` counts each case;
`listener` is `telemetry`, `control_plane` or `ui`:

| `reason` | the connection |
|---|---|
| `silent` | made way for a new one: it had sent no request |
| `unread` | made way for a new one: its peer was not reading the response |
| `turned_away` | was new, and every connection was being answered or held |
| `deadline` | did not finish its request, or get its response, in time |
| `stalled` | was a subscription its peer stopped reading |

Alert on `turned_away` for `telemetry`: every connection was busy, so a probe arriving then was
turned away too. Connections answered and closed, or closed by the peer, are not counted.

## Alerts and dashboards

The chart has alert rules and two Grafana dashboards, both off by default.
`prometheusRule.enabled` installs the rules as a PrometheusRule. `grafanaDashboard.enabled`
installs the dashboards as ConfigMaps for Grafana's sidecar. Without the chart, use
`charts/logagent/files/prometheus-rules.yaml`, an ordinary rule file, and the JSON in
`charts/logagent/files/dashboards/`.

Every alert is a `warning` and carries the `pod` it is about, where there is one. Its
description says what it means and what to check. An alert with several possible causes names
the cause:

- in a `cause` label, when the cause is what the alert is about, so you can route and group by
  it;
- in the summary and description, when the cause can change while the problem lasts (an outage
  that refuses connections, then answers 503) or comes from other facts about the pod.

Prometheus treats other labels as another alert, which waits out its `for` from the start. So a
changing cause is not a label, and the alert keeps firing as one while the problem lasts.

| Alert | Fires when |
|---|---|
| `LogagentEnrichmentStale` | a pod watch is unconfirmed for five minutes, so records ship with old labels; the text names the cause: how most of its requests failed in the last ten minutes, or `silent` |
| `LogagentLogConfigStale` | the same for the control plane's LogConfig watch, where the CRD exists; cause in the text likewise |
| `LogagentControlPlaneStale` | an agent has received nothing from the control plane for five minutes; the text names the cause: how most subscribe attempts failed in the last ten minutes, or `silent` |
| `LogagentControlPlaneRefusing` | a control plane has refused subscribing agents for ten minutes, or in each of two quarter-hours where a long `reconnect_max` makes them retry rarely; `cause` is why. Not for `unknown_pod`, which every starting agent meets; an agent that keeps meeting it fires `LogagentControlPlaneStale` |
| `LogagentNamespacesNotRead` | a namespace watch is unconfirmed for five minutes, or its first list refused for five; cause in the text, as for the pod watch |
| `LogagentPodCacheFull` | existing pods have no room in a pod cache (`max_pods`), while they exist and are not held |
| `LogagentRecordsDropped` | a sink discarded records its destination will never accept; `cause` is the `reason` they are counted under |
| `LogagentRecordsLostToMemory` | records were discarded for lack of memory |
| `LogagentSinkFailing` | for five minutes, a sink has held a batch its destination does not accept for more than half of ten minutes, whatever the failure; the text names what it waited on more than half the time ([What a sink is waiting for](#what-a-sink-is-waiting-for)), or `several` |
| `LogagentSinkSlow` | for ten minutes, a sink's queue has been full behind a responding destination more than half of fifteen minutes |
| `LogagentLogsLate` | a sink's oldest record has waited over five minutes, for five minutes; the description says where the sink's time went |
| `LogagentBacklog` | over 64 MiB has been written and unread for fifteen minutes, growing or not, while it lasts; the description says what holds reading back: a sink, the CPU limit, or the agent's single core |
| `LogagentBacklogAbandoned` | deleted files were released unread; `cause` is `budget`, `read_failed`, `undecided` or `shutdown` |
| `LogagentPositionsNotWritten` | the positions file could not be written, or a document beside it not read at startup; `cause` is the error: `no_space`, `read_only`, `permission`, ... |
| `LogagentLogsGoneUndelivered` | a start found undelivered log files gone; for the hour after |
| `LogagentPositionsNotRead` | a start found no positions and is sending files again; for the hour after |
| `LogagentFileLimitReached` | scans have left files unopened at `input.max_open_files` for ten minutes; the description says whether they are the node's files or held for a sink |
| `LogagentLogFilesUnreadable` | for five minutes, log files could not be opened or read, or their directories listed; `cause` is the open's error, or `read` |
| `LogagentWatchesFailing` | for ten minutes, inotify watches could not be set; `cause` is `limit`, `memory`, `permission` or `other` |
| `LogagentFilesWaiting` | files have waited unread fifteen minutes for their pod's metadata or the control plane's rules; the description says which is behind |
| `LogagentRestarting` | a process started three times in half an hour; the description gives the kubelet's reason for the last exit, where kube-state-metrics is scraped |
| `LogagentStalled` | a process was not running for over ten seconds of ten minutes, or returned from a longer stop; the description says whether its CPU limit or the node stopped it |
| `LogagentMetricsIncomplete` | a process has no room for metric series it should publish, while that lasts |
| `LogagentConfigNotApplied` | a reload was refused five minutes ago, with none applied since; `cause` is `invalid`, `restart_needed`, `conflict` or `unreadable` |
| `LogagentLogConfigRejected` | the control plane has found a LogConfig resource invalid for ten minutes |
| `LogagentPushedRulesRefused` | agents refused the overrides or LogConfig document the control plane sends, and run without it for as long as they do; `document` is `overrides` or `logconfig` |
| `LogagentLogConfigLeftOut` | agents have left out LogConfig resources for ten minutes |
| `LogagentSandboxUnavailable` | a requested sandbox layer has been missing for five minutes |

No alert fires for a node whose agent is not running, or exits each time before its first scrape
(say, on a configuration it cannot start from). A scrape that finds nothing is the scraper's to
report, as `up == 0` or a DaemonSet with fewer ready pods than nodes. The process counts "the
hour after a start" in `logagent_uptime_seconds`, not between two clocks.

### From an alert to its cause

Each alert's description explains its causes and what to do. This section collects them in one
place, with the metric that counts each. A cause, in a label or the text, comes from a counter
with the same word. Its history is that counter by `cause`, which the *logagent* dashboard
draws. An alert that names no cause comes from a process that counts none.

**Logs are late, or a sink does not deliver**: `LogagentSinkFailing`, `LogagentSinkSlow`,
`LogagentLogsLate`, `LogagentBacklog`. The cause is where the sink's time goes,
`logagent_sink_wait_ms_total{sink, cause}`; see
[What a sink is waiting for](#what-a-sink-is-waiting-for):

| `cause` | what is wrong | what to do |
|---|---|---|
| `resolve`, `connect` | the destination's name has no address, or nothing accepts the connection | the sink's `url`, DNS, the destination's Service and pods, NetworkPolicies |
| `tls` | no TLS session | the sink's `ca_file` against the destination's certificate, and the name in `url` |
| `timeout`, `connection` | the destination accepts the request but does not respond in time, or drops the connection | the destination is overloaded or restarting: its health, then the sink's `timeout` |
| `auth`, `token` | credentials refused (`401`, `403`, `407`), or no access token can be obtained | the sink's credentials and their rights at the destination |
| `throttled` | the destination asks to slow down (`429`, `Retry-After`) | its ingestion limits for this tenant, or its capacity |
| `server` | the destination responds `5xx` | the destination's own logs |
| `several` | no cause has half the time | a destination that is restarting or overloaded |
| none, queue full (`LogagentSinkSlow`) | the destination responds, slower than the node writes | `batches_in_flight`, larger batches, or more destination capacity |
| none of these (`LogagentBacklog`) | the agent itself: its CPU limit, or its single core | `resources.limits.cpu`; a node that writes more than one core reads |

**Records were dropped**: `LogagentRecordsDropped`, from `logagent_sink_dropped_total{reason}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `rejected` | the destination refused them for good | the agent's log quotes the response: a mapping conflict, entries too old or out of order |
| `too_large` | a record exceeds any request the destination accepts | the destination's size limit, or `input.max_line_bytes` |
| `labels_too_long` | a Loki stream's labels exceed the cap, or are all empty | the sink's `labels` and `label_fields` |
| `unencodable` | no memory to build the request | the container's memory limit |
| `unwritable` | the stdout sink's file could not be written | its path, volume and permissions |
| `removed` | a reload removed the sink while it was behind, and its destination accepted nothing for `shutdown.drain_timeout` | bring the destination back before removing a sink |

**The view of the cluster is old**: `LogagentEnrichmentStale`, `LogagentNamespacesNotRead`,
`LogagentLogConfigStale`, from `logagent_k8s_errors_total{cause}`,
`logagent_k8s_namespace_errors_total{cause}` and `logagent_cp_logconfig_errors_total{cause}`:
how most of the watch's requests failed in the last ten minutes.

| `cause` | what is wrong | what to do |
|---|---|---|
| `silent` | no request fails: the watch is open, but nothing arrives | a proxy or load balancer in between that holds an idle connection open |
| `resolve`, `connect` | the apiserver's name has no address, or nothing accepts the connection | `enrich.kubernetes.endpoint`, the cluster's DNS, NetworkPolicies |
| `tls` | no TLS session with the apiserver | `enrich.kubernetes.ca_file` |
| `timeout`, `connection` | the apiserver does not respond in time, or the connection is lost | the apiserver's load; a load balancer that cuts long requests |
| `token` | the service-account token file cannot be read | `enrich.kubernetes.token_file`, the pod's token mount |
| `unauthorized` | `401`: the token is not accepted | an expired, unrenewed token, or another cluster's |
| `forbidden` | `403`: the role does not allow it | get, list and watch on pods, namespaces or logconfigs in the ClusterRole; the chart grants them |
| `not_found` | `404`: the apiserver does not serve the resource | for LogConfigs, the CRD is not installed |
| `throttled` | `429`: priority and fairness hold the client back | the apiserver's flow-control configuration |
| `server` | `5xx` | the apiserver's own trouble |
| `answer`, `rejected`, `local` | an unusable response, or a request that could not be made | the process's log quotes it |

**An agent receives nothing from the control plane**: `LogagentControlPlaneStale`, from
`logagent_cp_client_failures_total{cause}`, and `LogagentControlPlaneRefusing`, from
`logagent_cp_connects_denied_total{cause}` on the control plane:

| `cause` | what is wrong | what to do |
|---|---|---|
| `silent` | the subscription is open, but nothing arrives | whatever sits between the agent and the control plane |
| `resolve`, `connect` | the control plane's name has no address, or no replica accepts the connection | the agent's `control_plane.endpoint`, the Service, its ready pods, NetworkPolicies |
| `tls` | no TLS session | the agent's `ca_file` against the control plane's certificate; one side speaking plain HTTP |
| `timeout`, `connection` | no response in time, or the stream closed before its snapshot was complete | the control plane's CPU, its restarts, `logagent_cp_subscriber_drops_total` |
| `unauthorized`, `forbidden` at the agent; `token` at the control plane | the bearer token does not match the control plane's | the secret both mount, and that a rotation reached both |
| `conflict` at the agent; `unknown_pod` counted at the control plane | no pod in the control plane's cache has the agent's source address | a cache that is behind (`LogagentEnrichmentStale`) or full (`LogagentPodCacheFull`); something in between that hides the agent's address. Every agent is refused so at start, until its pod's address reaches the cache, so the control plane's alert leaves it out; an agent refused longer fires its own `LogagentControlPlaneStale` |
| `other_node` | the pod with the agent's address is on another node | an address reused from a node that went down: delete its pods |
| `server` at the agent; `not_ready` at the control plane | the replica has not listed the cluster yet | what it waits on: its own stale alerts |
| `server` at the agent; `slots` at the control plane | `control_plane.max_subscribers` slots are all taken | raise it: more nodes than slots |

**Log files are not read**: `LogagentLogFilesUnreadable`, from `logagent_files_unreadable{cause}`
for files and `logagent_dirs_unreadable{cause}` for their directories, and
`LogagentWatchesFailing`, from `logagent_watches_unset{cause}`. Each shows what the last scan
could not do, until a scan can. Under `read`, it shows open files whose last read failed. The
attempts are counted in `logagent_file_open_errors_total{cause}`,
`logagent_dir_read_errors_total{cause}`, `logagent_read_errors_total` and
`logagent_watch_errors_total{cause}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `permission` | the agent's user, or a security profile, blocks the file or directory | the pod's securityContext, the hostPath mount, SELinux or AppArmor |
| `permission` (watches) | a security policy allows reading but not watching (a separate permission under SELinux) | the node's audit log names the denial |
| `missing` | `input.pods_dir` does not exist: this agent collects nothing | the path, and that the host's `/var/log/pods` is mounted into the pod |
| `descriptors` | the process or node has no file descriptor left | `input.max_open_files` against what the container may open; `fs.file-max` |
| `memory` | the kernel had no memory for it | the node's memory, the container's limit |
| `io` | the disk or its file system returns errors | the node's kernel log |
| `no_space` | a compressed copy cannot be decompressed: the positions disk has no room for it | that disk (`checkpoint.path`); retried once a minute |
| `read` | the files open, but reads fail | a disk returning errors; `LogagentBacklogAbandoned` counts what is lost |
| `limit` (watches) | `fs.inotify.max_user_watches` is used up, by all of the user's processes on the node | raise the sysctl |
| `other` | an error with no name here | the agent's log names the path and error |

`LogagentFileLimitReached`, from `logagent_files_over_limit` (files the last scan left
unopened), says which case applies. Either the open files are rotated ones held for a sink that
is behind, and the cause is delivery (above), or the node simply has more log files than
`input.max_open_files`. `LogagentFilesWaiting` says what the files wait for: the control plane
(`LogagentControlPlaneStale`), the apiserver (`LogagentEnrichmentStale`), a namespace's labels
(`LogagentNamespacesNotRead`), or none of them. In the last case, the agent receives nothing
about their pods, because a pod cache has no room or the apiserver no longer has them.

**Logs were lost on the node**: `LogagentBacklogAbandoned`, from
`logagent_deleted_bytes_abandoned_total{cause}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `budget` | a sink accepted nothing for so long that the deleted files held for it passed `input.max_deleted_bytes` | the sink's own alert; a larger budget covers a longer outage with disk |
| `read_failed` | reads of the file failed, and it was deleted | `LogagentLogFilesUnreadable`, the node's disk |
| `undecided` | the file was deleted while waiting for a decision | `LogagentFilesWaiting`: what the agent did not receive |
| `shutdown` | the agent stopped before sending a deleted file in full | a sink behind when it stopped; `shutdown.drain_timeout` |

**Positions are not written**: `LogagentPositionsNotWritten`, from
`logagent_checkpoint_write_failures_total{cause}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `no_space` | the volume under `checkpoint.path`, or its quota, is full | free space on the node |
| `read_only` | it is mounted read-only | the hostPath in the pod spec; a file system remounted after errors |
| `permission` | the directory or a file in it is not writable | its owner and mode against the pod's securityContext |
| `missing` | the directory is gone | a restart creates it again |
| `io` | the disk returns errors | the node's kernel log |
| `unread` | the file could not be fully read at startup and is not overwritten | the startup log says why; move the file away once its contents are not needed |
| `memory`, `descriptors`, `other` | the process ran out, or an error with no name here | the container's limits; the agent's log |

**A process is unwell, or runs an old configuration**:

| Alert | cause | what to do |
|---|---|---|
| `LogagentRestarting` | `OOMKilled`: over its memory limit | `resources.limits.memory`; `logagent_resident_memory_bytes` and `logagent_sink_queue_bytes` for what uses it |
| | `Error`: it stopped itself, or failed its liveness probe | `kubectl logs --previous`; `LogagentStalled` |
| `LogagentStalled` | its CPU limit stopped it (`logagent_cgroup_cpu_throttled_ms_total`) | raise `resources.limits.cpu`, or keep only the request |
| | the node stopped it | an overloaded or swapping node, a frozen cgroup, a disk that blocks writes |
| `LogagentConfigNotApplied` | `invalid`: the file does not load | `logagent -t -c` on it; the next restart cannot start from it either |
| | `restart_needed`: it changes what only a start can set | restart the pods |
| | `conflict`: sinks an earlier reload removed still deliver, or pushed rules name a sink the file lacks | wait for that, then touch the file |
| | `unreadable`: the process may not read where the file is | restart the pod |
| `LogagentPushedRulesRefused` | `overrides`: the document names a sink those agents lack, or they are older than the control plane | add the sink to the agents' configuration or remove it from the overrides; finish the rollout |
| | `logconfig`: the agents are older than the control plane | finish the rollout |
| `LogagentMetricsIncomplete` | the metrics registry is full | turn `enrich.workload_metrics` off on nodes with very many containers |

*logagent operations* fits thirteen numbers, three charts and a table on one screen.
It shows what the agents read and each sink delivered, what was lost, and how late
and how far behind the agents are. It also shows how many agents are unwell, have an old view of
the cluster, have trouble with files, or run a configuration that is not applied. Both
dashboards show deliveries per sink and never sum them: a line routed to three sinks is
delivered three times. A number is green when all is well, and amber or red on the alerts'
conditions, mostly without their wait. Its description says what it counts and which alerts are
its own. Every alert's condition is behind one of the numbers, so the screen shows problems even
where no rules are loaded. The table at the bottom lists firing alerts, but only where the rules
are loaded into the Prometheus the dashboard reads. *CPU, top agent* shows the busiest
agent on the selected nodes. It has no alert threshold.

*logagent* is the dashboard to go to next: every metric the agent has, in rows by subject. Each
panel's description says what it means and what to do. The two link to each other and keep the
time range and the selected node. *CPU usage* totals millicores by role. *CPU usage
by node* under *CPU and the event loop* shows how the work is distributed over time.

## Testing a parser locally

Start with a small local configuration saved as `example.yaml`.

```yaml
parse:
  multiline:
    rules:
      - {match: {container: app}, start: 'APP *', single: 'AUDIT *'}
  text:
    rules:
      - {match: {container: app}, format: 'APP {level} {message}'}
```

The following commands validate the file, inspect the compiled plans and replay
three physical CRI records. Use sanitized fixtures. **Trace output contains the
message and fields before redaction.**

```sh
logagent -t -c example.yaml
logagent --explain-parse -c example.yaml
printf '%s\n' \
  '2026-12-18T14:31:06Z stdout F APP WARN queue full' \
  '2026-12-18T14:31:07Z stdout F   at checkout' \
  '2026-12-18T14:31:08Z stdout F AUDIT done' > sample.log
logagent --trace-parse sample.log \
  --trace-source /var/log/pods/demo_orders_uid/app/0.log -c example.yaml
```

Expect a two-line warning with the message `queue full\n  at checkout`,
then an independent `AUDIT done` event. A line can trigger emission of the
preceding group before its own action appears in the trace.

- `--parser-presets` prints an editable version 1 library and exits. It
  renames the reserved `builtin.` prefix to `preset.` throughout. Select the
  copied programs with `use` after adding them to the agent configuration.
- `--explain-parse` lists compiled parser tables, boundary globs, captures,
  rule IDs, guard branches and step counts. Native modes need no custom
  plans. Combine it with `--trace-parse` to print the plans before the trace.
- `--trace-parse FILE` reads a regular file from the beginning with fresh
  stream state. It exercises CRI reassembly, joining, formatting and the
  end-of-file flush. It reports actions and emitted events with byte offsets,
  timestamps, levels, messages and fields. It does not simulate elapsed time
  between writes, live rotation, retries, or recovery from a checkpoint.
- `--trace-source PATH` supplies the Kubernetes log path for file selectors.
  It requires `--trace-parse`. If omitted, the agent uses the fixture path
  when it has the pod log layout, otherwise
  `/var/log/pods/default_preview_uid/app/0.log`.

The trace runs offline with local rules only. It has no pod cache or pushed
LogConfigs, so label-dependent selections can differ from a live cluster.
It bypasses file discovery, filtering, edits, routing and sink delivery.
It reads no checkpoints and advances no live file positions.

## Command-line overrides

Flags override the file and survive reloads, as someone debugging with `-l debug` expects.

| flag | overrides |
|---|---|
| `-c PATH` | which file to read |
| `-t` | check the configuration and exit |
| `--parser-presets` | print the [editable parser library](#local-parser-library) and exit |
| `--explain-parse` | inspect the compiled parser plans and exit |
| `--trace-parse FILE` | [trace local CRI records](#testing-a-parser-locally) before redaction and exit |
| `--trace-source PATH` | the Kubernetes path used to match rules during a trace |
| `-d PATH` | `input.pods_dir` |
| `-p PATH` | `checkpoint.path` |
| `-o PATH` | the first stdout sink's `path` |
| `-b end\|beginning` | `input.start_position` |
| `-a ADDR` | `telemetry.listen` |
| `-l LEVEL` | `telemetry.log_level` |
