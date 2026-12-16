# Configuration

logagent reads one YAML file, by default `/etc/logagent/config.yaml`. Every setting has a
working default, so the file only has to mention what you want to change — and an empty file
is a valid one.

```sh
logagent -c /etc/logagent/config.yaml
logagent -t -c /etc/logagent/config.yaml   # check it and exit
```

**Unknown keys are a startup error.** A misspelled setting that is silently ignored is the
configuration bug that takes longest to find, so `pods_dirr` fails the same way a missing file
does — with the line number.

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
  json:
    enabled: true
    lift_fields: true
    severity_keys: [level, severity, lvl]
    time_keys: [time, ts, timestamp, "@timestamp", t]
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

Supported: `key: value` maps and `- item` sequences by indentation, single-line flow
collections (`{a: 1}`, `[x, y]`), single- and double-quoted scalars, `#` comments, sizes
(`64KB`, `4MB`, `1GiB` — binary multipliers), durations (`250ms`, `5s`, `10m`, `2h`), booleans
(`true`/`yes`/`on` and their opposites) and integers with `_` separators.

Not supported: anchors and aliases, tags, block scalars (`|`, `>`), multiple documents, and
multi-line flow collections. **Tabs used for indentation are rejected** rather than guessed at,
because a file that parses successfully but differently from what its author is looking at is
worse than an error.

## Parsing lines that are not JSON

JSON logging is a choice somebody has to make, and plenty of workloads have not
made it. `parse.text` says what format a container's lines are in, so that a
message, a timestamp, a severity and some fields can be lifted out of them the
same way they are lifted out of JSON:

```yaml
parse:
  text:
    default: logfmt
    rules:
      - { match: { container: istio-proxy }, mode: istio }
```

Rules are consulted in order and the first match wins; `default` applies to
everything else. A rule chooses a parser for a whole file, before any line has
been read, so it may not test stream, severity or fields -- but it may test the
path, and it may test pod labels and annotations, resolved against the pod
cache. A rule whose label cannot be answered yet simply does not apply, and the
default does: a parser choice never holds a line hostage to enrichment. (Label
conditions on these rules were accepted and silently ignored before; they are
honored now.)

| mode | for | lifts |
|---|---|---|
| `logfmt` | Grafana, Loki, Prometheus, most of Go | every `key=value` pair, with the timestamp, severity and message keys becoming the record itself |
| `envoy` | Envoy's default access log, its own [ts][pid][level][component] lines, and [LEVEL]-led consoles (CoreDNS's, notably) | the access side lifts method, path, protocol, response code, byte counts, duration, user agent, authority and upstream; the other two carry the level they name and the prose after it |
| `istio` | the Istio sidecar | all of the above, plus Istio's own tab-separated lines and Go's standard logger -- told apart per line |
| `spring` | Spring Boot's default console format | the timestamp, the severity, and the pid, application, thread and logger as fields, with the message freed of all of it |
| `nginx` | nginx's access ("combined") and error logs, told apart per line | the access side lifts the address, method, path, code, bytes and agent with the severity the status implies; the error side reads its own [level] and lifts the client/server/request context nginx appends, in nginx's own order -- and none of it from a line that spells ", client: " twice, as a request's decoded path can: no client rather than a forged one |
| `nextjs` | Next.js's own logger, and Node consoles generally | the glyph-led framework lines (✓ ⚠ ⨯) carry the severity the glyph means, and an Error-led line -- the head of a V8 stack, joined behind it by `node` mode -- is an error by its own admission |
| `varnish` | varnishd's console, identical from the 6.0 LTS through 9 | each line's leading Debug/Info/Error/Security/Cli is its severity, with a relayed child line ("Info: Child (27) said Warning: ...") read at the level it carries inside; the access log is varnishncsa's NCSA output, which `nginx` already reads |
| `klog` | Kubernetes' klog text: cert-manager's binaries, kubelets, most controller-runtime era operators | the leading I/W/E/F letter is the severity; a structured payload's quoted message and key="value" context are lifted, the older "msg"="..." form (trust-manager before v0.11) included; the header's clock has no year and no zone, so the CRI timestamp is believed instead |
| `nats` | nats-server's console, which argo-events' eventbus pods run verbatim | the three-letter [INF] tag is the severity; aligned continuation values stay prose; the clock is local and zoneless, so the CRI timestamp is believed instead |
| `redis` | redis-server's console, running beside every Argo CD | the one-character level maps . and - to debug, * to notice and # to warn; the clock is local and zoneless, so the CRI timestamp is believed instead |
| `zerolog` | zerolog's console, Traefik v3's default voice | the three-letter INF/WRN/ERR token is the severity; the RFC3339 clock carries a zone and is believed; trailing key=value context is lifted and ANSI colors -- on by default even piped -- are stripped; Traefik's CLF access log is `nginx` with a longer tail, which that parser reads, extras included |
| `haproxy` | haproxy's console voices: the padded [NOTICE]-style diagnostics, httplog and tcplog traffic lines, and the kubernetes-ingress controller's own log | the bracketed label or the response code decides the severity (ALERT reads as fatal, the syslog way); the traffic clock is local and zoneless, so the CRI timestamp is believed instead |
| `node` | the Node ecosystem's console voices: NestJS's ConsoleLogger, pino-pretty, morgan's dev format, winston's simple and cli lines, the debug package, and the runtime's own warnings and stack heads | NestJS, morgan and winston's cli color even piped, so escapes are stripped first; under auto only the distinctive voices claim a file -- winston's "info: ..." is a shape prose can wear, and waits for the lock; every clock here is partial or local except the debug package's, which carries a zone and is believed |
| `go` | Go's standard logger: what a binary writes when nobody chose a logging library, the istio sidecar's stderr voice, the haproxy ingress controller's log | the slash-dated clock is local and zoneless, so the CRI timestamp is believed instead; a level is read when the line carries one -- "INFO" bare the way slog's default handler writes it, or any-case "error:" the way log.Printf conventions do, never a lower-case bare word that may just open a sentence; the file:line is lifted as `caller` from either seat (a Lshortfile flag puts it before the message, the ingress controller after the level); trailing key=value context is lifted; a line of some other shape falls through to `logfmt` only when it is pairs through and through |
| `postgres` | PostgreSQL's stderr log, and Pgpool-II's, whose elog is PostgreSQL's with a different default prefix | the tag is the severity (LOG reads as info, PANIC as fatal); `log_line_prefix` is read by the shapes operators configure -- `[%p]` as `pid`, `%u@%d` as `user` and `db`, `key=value` pairs by their own names, pgpool's `%a pid %p` as `process` and `pid`, separated by spaces or joined by colons the way `%t:%r:%u@%d:[%p]:` writes them -- and whatever else it carried is kept whole as `prefix`; a `[unknown]` is not lifted; the `duration: 1.234 ms` of a slow-query line is lifted as `duration`; the clock is believed under UTC, GMT or a numeric offset, and not under an abbreviation like CEST or pgpool's zoneless stamp, and a line whose date does not exist or lies past what a timestamp can hold is not read as this format; a DETAIL, HINT, STATEMENT or CONTEXT line on its own keeps its tag as the head of its message and no severity, and joined behind its message by `postgres` joining each such part sheds the prefix it repeats |
| `auto` | when nobody wants to say | probes lines against the parsers above, most specific first, and remembers the winner per stream -- a memo, not a verdict, because a container can change its voice at any time: each line tries the remembered parser first (one probe, the price a lock would pay) and goes back through detection when it declines. A line nothing recognises ships as a plain message |
| `none` | the default | nothing; a non-JSON line is a message |

**logfmt is a format, not a bag of pairs.** `t=`, `level=` and `msg=` are the
record's timestamp, severity and message -- resolved through the same
`parse.json.time_keys`, `severity_keys` and `message_keys` lists -- and
everything else becomes a field. Without that, a Grafana line arrives with the
whole `logger=... t=... level=... msg=...` string as its message and no level
at all, which is exactly how such logs look in a viewer that does not know the
format.

A key is a name: letters, digits, `_`, `.` and `-`, with at least one letter
or digit among them. `bytes -= n` in a program's output is a line of code and
not a pair whose key is `-`, and is not lifted as one -- a field no
destination can name, and one of them refuses the whole request it is in.

**An access log gets the severity its status code implies.** Neither Envoy nor
nginx writes one: `5xx` becomes `ERROR`, `4xx` becomes `WARNING`, `2xx` and
`3xx` become `INFO`. It is done because the alternative is every access log
line showing as "unknown" forever.

The same map runs once more, at the end, for any record still without a
severity whose parser lifted fields: a `level` or `severity` field whose value
spells a level is believed first, else a `status` or `response_code` carrying
exactly three digits is mapped as above. That is what gives a JSON access log
-- Envoy's `accessLogEncoding: JSON`, say, which carries `response_code` and
no level -- the same severity its text twin gets. Three digits exactly, so a
duration or a gRPC code can never pass as a status.

**A crash is fatal by its own admission.** A record that opens the way a Go
runtime dump does -- `panic:`, `fatal error:`, `SIGQUIT:` -- ships as `FATAL`
when no parser read a level off it. With `go` joining (which `auto` locks onto
at the first such head), the whole dump is one fatal record. These two -- the
status code and the dump head -- are the only places where a severity is
inferred from something other than the application naming one. An
[edit rule](#editing-fields) can give one to a record that has none, by its stream
or anything else a match block tests, or replace the one it has.

**Nothing is ever dropped for failing to parse.** JSON is tried first, then the
container's text mode, and if neither recognises the line then the line is the
message. A parser that declines leaves the record untouched for the next one.

## Match blocks

One match language does three jobs, so there is only one to learn.

| key | matches against |
|---|---|
| `namespace`, `pod`, `container` | the log file's path |
| `label`, `annotation` | pod metadata from the apiserver, as `key` (presence) or `key=value` |
| `namespace_label` | a label of the pod's namespace, in the same forms -- see [A namespace's labels](#a-namespaces-labels) |
| `owner` | the workload the pod belongs to, as a glob over `Kind/name`: `Deployment/checkout`, `StatefulSet/db-*`, `Rollout/*` -- see [Matching a workload](#matching-a-workload) |
| `field` | a field lifted out of the log line, same three forms |
| `message` | the record's message, as a glob -- `"*pattern*"` is how "contains" is spelled. For a joined multiline record the message is the whole block, newlines and all, so `"*Caused by*"` finds a line deep in a stack trace |
| `stream` | `stdout` or `stderr` |
| `min_severity` | the entry's severity, after parsing |

Each of `label`, `annotation`, `namespace_label` and `field` takes three forms:

| form | true when |
|---|---|
| `key` | the key is present |
| `key=glob` | the key is present and its value matches |
| `key!=glob` | the value does not match **or the key is absent** |

That last row is the one worth reading twice. `response_code!=2*` is true of a
line with no response code at all, which is the reading that does not silently
swallow records -- a rule meaning "everything except the successful requests"
should not quietly exclude the lines that never were requests.

Values are **globs**, not regular expressions: `*`, `?`, bracket expressions (`[a-z]`,
`[!0-9]`) and `\` escapes. An empty match block matches everything, which is how you write a
catch-all.

Where a block is evaluated decides what it may test:

- **`routes`** run per record and can use everything.
- **`input.include` / `input.exclude`** decide whether to open a file at all, so `stream`,
  `min_severity`, `field` and `message` are rejected at load time — a whole file has none of
  them.
- **`parse.multiline.rules`** are consulted per line from the tailer, which cannot wait for
  anything, so they are restricted to the path components.

### Matching a workload

`owner` is the workload a pod belongs to, written `Kind/name`, and a rule that names it applies
to that workload's pods whatever their labels, and to the next pods it makes:

    routes:
      - { match: { namespace: payments, owner: "Rollout/checkout", min_severity: warn }, sinks: [gcp] }
      - { match: { namespace: payments, owner: "Deployment/*" }, sinks: [loki] }

It is the pod's controller -- the one `ownerReferences` entry with `controller: true` -- with one
step further for the two controllers that make their pods through a ReplicaSet. A Deployment
names each ReplicaSet `<deployment>-<pod-template-hash>` and an Argo Rollout `<rollout>-<hash>`,
and both put that hash on every pod they make, as `pod-template-hash` and
`rollouts-pod-template-hash`: so the pod of a Deployment `web` is `Deployment/web`, not
`ReplicaSet/web-7d9f8b6c4`, read off the pod and nothing else -- no ReplicaSet is fetched and no
permission beyond the pods' is needed. Every other controller is the owner its reference names:
`StatefulSet/db`, `DaemonSet/node-exporter`, `Job/backup-29412840`, `Node/<node>` for a static
pod's mirror, `CloneSet/web` for an operator's own kind. A pod nobody's controller made has no
owner, which no `owner` pattern matches and `where: "owner != Deployment/web"` does.

The kind is spelled as the apiserver spells it, and the pattern is a glob as everywhere else:
`owner: "*/checkout"` is every workload called checkout. Like a label, an owner is pod
metadata, so the places that cannot wait for the pod cache refuse it -- `parse.multiline.rules`
and `redact.rules` -- and a rule that tests it waits on a pod the cache does not know yet.

Changing what a workload's logs do is then a change to a rule -- a `LogConfig` with
`selector.owner` is the per-team way (see [LogConfigs](#logconfigs-per-application-configuration-by-custom-resource))
-- and not to the pods: an annotation in a pod template is a rollout of the workload, a rule is
not.

### Expressions

A match block is an AND of fixed conditions. That covers most rules and cannot say "either of
these", so a rule that needs an OR, a range or a grouping carries a `where:` alongside them:

    - match:
        namespace: payments
        where: "severity >= info && severity <= warn || response_code = 2*"
      action: drop

Both have to hold: `where` narrows a match block, it does not replace one. `namespace: payments`
stays the way to say `namespace: payments`.

**What it can name.** `namespace`, `pod`, `container`, `stream`, `severity` (spelled `level` if
you prefer), `msg` (also `message`, the record's message text), `owner` (the pod's workload,
`Kind/name`), `label.<key>`, `annotation.<key>`, `namespace_label.<key>`, `field.<key>` — and a bare name that is none of
those is a lifted field, which is what makes `response_code = 2*` read the way it looks. Use the
bracket form (`label["app.kubernetes.io/name"]`) for a key the bare form cannot hold.

**Operators.** `||`, `&&`, `!` and parentheses, in that precedence order (`!` binds tightest,
`||` loosest) — so `a && b || c` is `(a && b) || c`. Comparisons are `=` (or `==`), `!=`, `<`,
`<=`, `>`, `>=`. A name with no operator is a presence test, as a bare key is everywhere else.

**Comparison follows the rest of the file rather than inventing rules.** `=` is a glob, because
every other pattern here is. Ordering is numeric when both sides are numbers and lexicographic
otherwise, so `response_code >= 500` means what it looks like. `severity` compares on the
severity ordering rather than on the spelling, and a literal that is not a severity name is a
load-time error rather than a rule that can never fire.

**Absence satisfies a negated test.** `response_code != 2*` is true of a line carrying no
response code at all — the same reading the fixed conditions take, and the one that does not
silently swallow records.

**Undecidable propagates.** A term about a pod label cannot be answered until the cache knows
that pod, so evaluation is three-valued and `unknown` travels through the operators the way it
must: `unknown && no` is `no`, `unknown && yes` is `unknown`, `unknown || yes` is `yes`. Filters
then wait on `unknown` and routing treats it as "does not match", exactly as they already do for
a plain match block.

**Scope is checked at load time.** `severity`, `stream` and any field are properties of one
record, and a filter decides about a whole file before any record exists — so an expression using
them is refused in `input.include`/`exclude` and in a multiline or text rule, naming the setting.

## Pod metadata

The log file's path gives a namespace, a pod, a pod UID and a container name.
Labels and annotations live only in the apiserver, and everything that wants
them -- routing on `label`, filtering on `annotation`, and the application name
on every record -- needs it to be reachable:

```yaml
enrich:
  workload:
    app: [app, app.kubernetes.io/name, k8s-app, app.kubernetes.io/component, component]
  kubernetes:
    enabled: true
    resync: 10m
```

The agent LISTs the pods on its own node and then WATCHes them, which is one
connection per agent rather than a poll per pod. `$NODE_NAME` is what it
selects on, so the DaemonSet has to set it from the Downward API; without it
enrichment stays off and says so once at startup. The service account needs
`get`, `list` and `watch` on pods.

**Enrichment never blocks and never buffers.** If the apiserver is unreachable,
records ship with what the path said and nothing waits. That is why the filters
distinguish "no" from "not yet": a rule that asks about a label the agent
cannot see yet holds the *file* aside -- unread, its offset remembered -- while
routing never waits for anything.

**A restart routes by labels it can see.** Until the first pod list of a run
arrives, no pod's labels are known -- not even those of a pod the last run
knew, which may have changed while the agent was down. A file whose records
only a rule that asks about its pod would deliver -- a label route ahead of a
drop, or ahead of no rule at all -- waits unread, its position kept, until the
list says what the pod is. Read before it, the lines the pod wrote while the
agent was down would be routed as if it had no labels, and dropped. A file
the rules settle without the pod -- a path that is dropped, a route that
takes everything -- is read or left at once, as ever. So is one that a route
behind the label's delivers from, once `startup_grace` is over, as enrichment
never blocks.

With neither an apiserver nor a control plane answering by the end of
`startup_grace`, a pod the last run knew is taken to be what it knew of it,
until the list: its labels and annotations route its lines -- a label route
takes them rather than the route behind it, and a pod annotated to ship
nowhere ships nothing. That knowledge never discards: a file of such a pod
that the rules would not collect, or deliver nothing from, waits unread for
the list, its position kept. A pod the last run did not know -- one started
while the agent was down -- is routed as one with no labels.

**What is kept of a pod is bounded, and what is left out is chosen.** A pod's
labels and annotations are held up to `max_labels_per_pod` of each (32) and
four kilobytes of each -- annotations are whatever a controller writes, and
some write a great deal. When a pod has more than fits, what the
configuration reads by name is kept before anything else -- the annotation
named by `enrich.sink_annotation`, the labels of `enrich.workload`, and the
labels and annotations `enrich.fields` reads -- then the pairs with short
values in the order the apiserver gives them, then the long ones: what a rule
asks about is a team or a tier, and what fills the space is a sidecar's
status. A key that only a rule names -- a `label:`, an `annotation:`, a term
of a `where:` -- is not among those kept first. A pair that is longer than
the four kilobytes by itself is left out whole, whoever reads it: a field
read from such an annotation is absent, not cut short. Anything left out is
counted in `logagent_k8s_metadata_cut_total` and said once per pod, because a
rule that names a key that was cut simply does not match. Under a control
plane an agent knows of a pod what the control plane kept of it: the control
plane's own `max_labels_per_pod` bounds every agent's, and the names it keeps
first are the agents' -- what their configuration reads by name -- taken from
their ConfigMap (see
[Seeing what is being overridden](#seeing-what-is-being-overridden)), which
it reads before it lists the pods; its own where that cannot be read.

**A deleted pod is remembered for as long as its files are read.** The
apiserver lets go of a pod before the agent has necessarily read the last of
its log: the kubelet keeps the files for a minute or so, and an agent that is
behind, or whose sink is down, reads them later than that. Those last lines are
routed, parsed and joined by the labels and annotations the rest were, because
the agent keeps the deleted pod -- found by its UID, never by its name, which a
StatefulSet's next pod takes -- until none of its files is open and its log
directory is gone. At most `max_pods` deleted pods are kept; past that the
longest deleted is let go, and the rest of its files is read as a pod the cache
does not know.

**A pod that has ended makes way for one that has not.** A pod whose phase is
`Succeeded` or `Failed` -- a finished Job's -- stays in the apiserver until
somebody deletes it, which can be days, and a node that runs many Jobs can hold
more of those than of running pods. A cache at `max_pods` gives up an ended pod
for one that has not ended, so the pods that can still write are the ones whose
labels are known; the pod given up is let go as a deleted pod is, kept by its
UID while its files are read. A control plane says which pods have ended and
which containers have terminated, so its agents make the same choices, and
tells them when it gave a pod up itself.

Room is counted wherever it ran out: `logagent_k8s_pods_refused_total` for the
pods the cache had no room for, whose lines go without their labels --
`logagent_k8s_pods_refused` is how many of them there are now -- and
`logagent_k8s_pods_let_go_total{reason}` for the pods it let go of to make
room -- `ended` for an ended pod given up for one that has not ended, whose
files keep their labels, and `deleted` for a deleted pod past `max_pods` of
them whose files were still being read, and are read on without.

The same holds across a restart or a crash. What the agent knows of its node's
pods is written down beside the checkpoint, as `<checkpoint.path>.pods`,
whenever it changes and at most once a second, and taken back when the agent
starts, before the first pod list: a pod the list still has is updated from it,
and one it no longer has -- deleted while the agent was down, or before the
agent had read the last of it -- is kept as a deleted pod for as long as its
files are there. Only a pod whose files are still on the node is taken back.
What of its status cannot change again goes with it: a pod that has ended, and
a container instance that has terminated, whose files are then read to their
end and closed rather than held open. Without that, a pod deleted across a restart is one the agent
never learns the labels of, and a filter that asks for one holds its files
unread until the kubelet removes them.

A relisting every `resync` reconciles the cache even if the watch silently
misses an event; the watch itself is re-established whenever the apiserver
closes it, which it does routinely.

### Rotation

The kubelet rotates a container's log by renaming `0.log` aside and starting a
new one at the same path. The agent holds the old file open by descriptor, so
the rename itself loses nothing.

Reaching the end of that file is not the same as nobody writing to it again.
The process that owns it still has the descriptor, and a line written a moment
after the rename is ordinary. `input.rotated_linger` (default 2s) is how long a
rotated-away file is held open after it last produced anything. Closing it on
the first empty read would drop the inotify watch along with the descriptor,
and anything written afterwards would land on an inode nothing watches and no
scan finds again, because the rotated name is not a `*.log`.

The cost of waiting is one descriptor and one inotify watch per rotated file,
for that long after it goes quiet.

At each rotation the kubelet also compresses the rotation before it, into
`0.log.<timestamp>.gz`, and deletes the plain file. What the agent had not
read of that file by then -- it was down, or behind because a sink was, and
then stopped or was killed -- is only in the compressed copy. At the next
start, or the next time it looks for files whose name is gone, the agent finds
the copy: by the rotated name the file had, which its position has from the
first look that found it there, or, for a file it never saw under one, as the
copy that holds, at the position's guard, the bytes it read there, in a line
whose time as the runtime stamped it is no later than when it read them, and
no earlier than the file was made (with a second's slack either way): an
earlier or a later rotation of a container whose lines are all one length and
end alike can hold the same bytes at the same place. A copy whose
rotated name another position has is that file's copy, and no other position
takes it for its own. It reads the rest from it. A file the agent still has open, or has lines of that a sink
has not confirmed, is read through what it holds, and its copy is left alone
until a start needs it. The copy is decompressed into a file in the positions' directory
(`checkpoint.path`), unlinked at once, so it takes as much disk as the plain
file did while it is read, and none after. What the copies being read take so,
with the deleted files held open, is kept within `input.max_deleted_bytes`: past
it a copy waits on the node, compressed, until one is done with -- one is read
whatever its size -- and the container's files after it are not held back for
it. One that cannot be decompressed, for want of room or otherwise, is tried
again once a minute, and counted meanwhile in `logagent_files_unreadable`.

A copy that was read keeps a mark in the position file for as long as it is on
the node: the position of a file read to its end follows the file into its copy
as a mark, and so does the position of a copy once all of it is delivered. That
is what lets a start tell the copies apart. One no entry names was never read --
written, rotated and compressed while the agent was down, however long that
was and whatever became of the files before it -- and is read whole. Copies are
read before the container's uncompressed files, in the order of the stamps in
their names. Only a start does this: a copy that appears under a running agent
is of a file that agent had, and is read through the file. A directory the
start's first scan cannot list has its copies judged so by the first scan that
can.

The first agent on a node reads no copy. Nothing says whether what it finds was
read by something else, so the copies there are marked, as the plain rotations
beside them are. So are the copies a version that kept no such marks leaves
behind, at the first start of one that does, except those written after a copy
that still owed, which were certainly not read. And where the position file is
there but cannot be used, every copy is read, as every other file is.

Two things can make a start read a copy that was read before, and neither
skips one that was not: a file the agent never saw under its rotated name, of
which nothing was read after the agent started -- there is then nothing to tell
its copy by -- and a position file lost or set aside.

A file nothing will write to again is let go of the same way: an instance's
`N.log` once its container has a later one or its status says it has terminated
-- an init container that has run -- and every file of a pod that has ended
(`Succeeded` or `Failed`). Read to its end, its records acknowledged and quiet
for `input.rotated_linger`, it is closed, and the scans that find it again, or a
restart, leave it closed. The kubelet keeps such files for as long as the pod
stays -- a finished Job's for days -- and held open they would take places of
`input.max_open_files` that the node's running containers need. Should one grow
after all, the next scan finds it longer than where it was read to, and reads
the rest.

A container's files are read one after another, in the order they were
written: each instance's `N.log` (`N` is its restart count) after the instance
before it, and a log after its own rotations. Within an instance the order is
when each file was created, which a rename does not change, so a file keeps its
place whatever name it has by then; on a filesystem that records no creation
time, the stamps in the rotated names decide. A file waits until the one before
it has been read to its end and every record of it acknowledged. Reading in
order is not enough on its own, because several batches in flight can be
answered out of order. At that point the sinks are asked to send what they hold
rather than wait out `batch_timeout`. On a busy container the cost is about one
round trip at each rotation. After an outage, the wait keeps the backlog ahead
of what the container wrote since; see *A stream is shared across nodes* under
the Loki sink.

At `input.max_open_files` the same order decides which of a container's files
is opened: the earliest with anything owed takes the place there is, and the
ones after it wait for it.

### The application name

A workload has three parts, and one label cannot name them. `enrich.workload`
says which pod labels carry each, as an ordered list; the **first label a pod
actually carries wins**.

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
| `instance` | which deployment of it — the release | `prometheus-prod` |
| `component` | which piece of that | `alertmanager` |

Those are the defaults, and they were chosen by surveying what pods in a real
cluster carry rather than what they ought to. Of the pods with no `app` label,
`k8s-app` named the add-ons (`kube-dns`, `kube-proxy`, `metrics-server`) and
`component` named the entire static control plane (`etcd`, `kube-apiserver`,
`kube-controller-manager`, `kube-scheduler`) with exactly the right values.
Before the fallbacks, every one of those shipped as `app="unknown"`.

**`tier` is deliberately not in any list.** Five pods in that cluster carry it
and it looks useful until you read the values: four distinct control-plane
workloads all say `tier=control-plane`. Admitting it would file etcd and the
apiserver under one name, which is worse than leaving them unnamed — it merges
their metric series and their log streams. A fallback label has to *identify*,
not *categorise*.

`app` stays first in the app list even though `app.kubernetes.io/name` is the
recommended spelling. Reordering renames every workload in every cluster that
already resolved, and where a pod carries both the two nearly always agree. Put
the recommended one first yourself if your cluster is consistent about it:

```yaml
enrich:
  workload:
    app: [app.kubernetes.io/name, app]
```

A dimension takes a single name as well as a list, and `enrich.app_label` is
still accepted as the older spelling of `workload.app`:

```yaml
enrich:
  app_label: app          # the same as workload.app: app
```

A label that is present but empty counts as carried and stops the search. A
workload that set `app: ""` said something, and naming it from the next label
would report an application its own manifest does not mention.

### Static pods

A static pod's log directory is named after the hash of the manifest the
kubelet created it from, not after the UID the apiserver gives the mirror pod.
The two never match, and every pod in a node's control plane is a static pod —
so when the UID misses, the pod cache is asked by that hash, which the mirror
pod carries in its `kubernetes.io/config.mirror` annotation, and then by
namespace and name for a mirror pod that does not say. Without that, none of
the above resolves for the control plane, and neither do label filters or
metadata routing. A static pod deleted while its files are still read — its
manifest removed while the agent was behind — is kept by the hash as any pod
is by its UID, across a restart too; and when a manifest is edited, the old
pod's last lines keep the old pod's labels, not the new manifest's.

Whatever it resolves to travels with every record from that pod:

| sink | where it appears |
|---|---|
| stdout | `"app"`, `"instance"` and `"component"` fields |
| Loki | `app` as a stream label by default; `instance` and `component` as structured metadata, and as stream labels if named in `labels` |
| Cloud Logging | `labels.app`, `labels.instance`, `labels.component` on the entry |

Only `app` becomes a metric label. Every label is one more way for a family's
series to multiply, and instance and component are exactly what a rollout
churns. On records they cost nothing, which is where they stay.

A pod without that label contributes nothing -- the field, the label and the
entry label are all left out rather than sent empty, because an empty label
value is a real one to Loki and a real one to Prometheus.

### More of a pod on every record

The three dimensions say what a pod is. What else a cluster writes on its
pods -- the version they run, the commit they were built from, the team that
answers for them -- goes on their records by name:

```yaml
enrich:
  fields:
    version: [app.kubernetes.io/version, version]
    commit:  { annotations: [example.com/git-commit] }
    team:    { labels: [team], annotations: [example.com/team] }
```

Each entry is a name for the records and where on the pod its value is. A
list, or a single name, is pod labels, tried in order as a workload
dimension's are. The map form says which: `labels`, `annotations`,
`namespace_labels`, or any of them together -- the pod's labels tried first,
then its annotations, then the labels of its namespace (see
[A namespace's labels](#a-namespaces-labels)), so that a pod can say for
itself what its namespace says for all of them. A pod that carries none of
them, or carries one empty, has no such field, and nothing is sent in its
place.

| sink | where it appears |
|---|---|
| stdout | a member of the line, `"version":"1.4.2"`, beside `app` |
| Loki | structured metadata, `version="1.4.2"`; a stream label instead when the sink's `label_fields` names it |
| Elasticsearch | `kubernetes.labels.version` |
| OpenTelemetry | the Resource attribute `k8s.pod.label.version` |
| Cloud Logging | `labels.version` on the entry |

The place is the same whether the value was read from a label or from an
annotation: a query asks for the version, not for how a manifest spelled it.

A Loki stream label is the one that costs something, and the rule for
`label_fields` holds here as it does for a field out of a line: a version or
a team has a handful of values and is worth it, a commit has one per build
and is not. Named there, the pod's value is the label even on a line that
has a field of the same name.

At most eight fields. A name is lowercase letters, digits and underscores,
starting with a letter, and may not be one a record already has -- `app`,
`namespace`, `cluster`, `severity` and the like -- nor one a sink was given
for something else: a Loki sink's `static_labels`, a Cloud Logging sink's
`label_fields`. A value travels up to 256 bytes of it, and a byte that is not
UTF-8 or is a control character goes as an underscore: a label's value has
neither, an annotation's is whatever was written.

The fields are read from the pods: with `enrich.kubernetes.enabled: false`
the setting is refused, and an agent that has no node to ask about
(`$NODE_NAME` unset) says at its start that no record carries them.

The value follows the pod. A pod that is relabelled says the new value from
the next line on; the lines of a pod that has been deleted keep what it said
last. The labels and annotations named here are among those a pod with too
many keeps (see [Pod metadata](#pod-metadata)), and the setting is taken on a
reload: a record read before it and sent after says the fields its file has
then, and never one the new configuration no longer has.

### A namespace's labels

What a cluster says of a team is usually said once, on the namespace: who
owns it, which environment it is, whether its logs are wanted at all. With
`enrich.kubernetes.namespaces: true` the labels of a pod's namespace can be
asked about wherever the pod's own can:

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

A `namespace_label` condition takes the three forms a `label` does, a `where`
expression names `namespace_label.<key>`, and an entry of `enrich.fields`
lists `namespace_labels` -- which is also how a namespace's label becomes a
Loki sink's tenant (see [A tenant per namespace](#a-tenant-per-namespace)).
The `kubernetes.io/metadata.name` label every namespace carries is among
them.

The setting is off unless it is set, and a configuration that asks about a
namespace's label without it is refused when it is read, naming the line: the
answer would be "not known" for ever. On, the agent holds one more watch, on
the cluster's namespaces, and its service account needs `list` and `watch` on
namespaces beside the pods' three verbs. Under a control plane it is the
control plane that watches them and needs the permission, set in its own
configuration as well as the agents'; each pod is sent to its agent with its
namespace's labels, and a control plane serves no agent before it has listed
the namespaces, so no pod goes out as one of a namespace without labels. The
Helm chart does both from the one setting in `config`. A control plane whose
agents ask and which watches none itself says so in its log, when it reads
their ConfigMap: their rules about a namespace's label would wait for ever.
A rule of an override or of a `LogConfig` that asks about a namespace's
label matches nothing where no namespace is known, as any rule about
metadata that is not known does.

A namespace's labels are held as a pod's are, up to `max_labels_per_pod` of
them and four kilobytes -- those `enrich.fields` reads before the others --
once per namespace however many pods it has, for up to 16384 namespaces.

**A namespace that is not known yet is "not yet", as a pod is.** A filter
that asks about its label holds the file unread, its position kept, until the
namespace is listed; a route that asks does not match, and the record goes to
the next rule; a field has no value. That is the state of every namespace
until the first list of a run arrives, and of all of them for as long as the
permission is missing -- `logagent_k8s_namespace_errors_total` counts the
refusals, `logagent_k8s_namespace_lists_total` stays at zero and the files a
filter holds show in `logagent_files_deferred`. A restart begins from what the
last run knew of each pod, its namespace's labels included, as it does for the
pod's own.

**A namespace that is relabelled changes its pods.** The pods that are there
follow from the next line each of them writes: a filter lets their files in or
stops reading them where they are, a route takes their records elsewhere, a
field says the new value. A namespace that is deleted takes its pods with it,
and what is still read of their files keeps the labels it had.

### How a container ended

A container that is killed for its memory writes nothing about it: its log
stops, and the reason is in its pod's status. With

```yaml
input:
  termination_records: true
```

the log of every container instance that has ended is followed by one record
more, made from what the status says of that instance:

```
container terminated: OOMKilled (exit code 137, restart 2)
```

It is a record of that container like any line it wrote: it has the pod's
labels and fields, the rules route, drop and mask it as they do the lines,
and the sinks count it. It is an `error` on `stderr` when the exit code is
not zero or the status names a signal, and an `info` on `stdout` for a clean
exit. Its fields are

| field | |
|---|---|
| `event` | `container_terminated`, on every such record and on nothing else the agent makes |
| `reason` | the status's word for it -- `OOMKilled`, `Error`, `Completed`, `ContainerCannotRun`, ... -- where it gives one |
| `exit_code` | the exit code |
| `signal` | the signal's number, where the status names one |
| `restart_count` | which instance it was: 0 for the first, and the number in the name of its log file |

and its time is the last nanosecond of the second the status's `finishedAt`
names -- the status gives no fraction -- so it sorts after everything the
instance wrote in that second. What the container left in its termination
message is not in it. A route can tell these records by the field:
`where: 'field.event = "container_terminated"'` sends them somewhere of
their own, or drops them for a workload that ends all day.

The setting is off by default: it is a record the container did not write.
It needs the pods (`enrich.kubernetes.enabled`), from the apiserver or from
a control plane, and no permission beyond theirs; a reload applies it.

**When it is made.** Once the instance's log is read to its end and the
status says how the instance ended, which the kubelet reports within a second
or two of the exit: after a container that exits and is started again, as
its previous state; while one waits to be started again in its back-off,
`CrashLoopBackOff` included; after one that will not be started again; and
when its pod ends. The record follows the file the instance was writing when
it ended, not one the kubelet rotated away before. A pod that is deleted
takes its logs with it, often sooner than its last status arrives: a log
that is deleted while it is read is read to its end as any deleted file is,
and its record follows it. An instance that could not be started --
`StartError`, `ContainerCannotRun` -- leaves an empty log, and that is
followed by its record too. The lines of the next instance do not wait: they
are read and sent as they come, and a status that arrives after some of them
puts the record behind them, with the earlier time it has.

**When there is none.** A status says how two instances of a container ended
at most, the one its restart count names and the one before -- and only the
first of these while the container waits to be started again. So a log whose
instance the status has moved past gets no record -- the backlog of a
container that restarted several times while no agent ran, or while no sink
took what it wrote -- and nor does one whose pod was deleted before its status
said, or whose status gives no exit code or no time, which is what the
kubelet reports of a container the runtime lost track of. A status that has
not said yet is waited for, for thirty seconds from the file's end, and no
longer. `logagent_termination_records_total` counts the records made and
`logagent_termination_records_unknown_total` the logs that went without.
Under a control plane, the control plane is what tells an agent the status:
one from a version that does not know the setting says nothing of how
instances ended, and every log goes without.

**Across a restart of the agent.** A log read and acknowledged to its end is
not opened again by the next start, so which files still owe their record is
written beside the positions, in `<checkpoint.path>.ends`, before a position
reaches a file's end. An agent that stops, or is killed, between a
container's last line and the acknowledgement of the record makes the record
when it starts again; so does one that was not running when the container
ended, for as long as the log is still on the node -- a log deleted while no
agent ran has nothing left to follow. The record is delivered at least once,
as lines are, and is the same whenever it is made -- its time and its text
come from the status, and its identity from the file -- so a destination that
tells a repeat by what a record is takes one made twice as one: the `_id` in
Elasticsearch, the `insertId` in Cloud Logging, and Loki, which keeps one of
two entries of a stream with the same time and text.

**Turned on, it is about the logs read from then on.** A log that was read
to its end before the setting was on is not opened for it, and nor is an
empty one that was there before -- every init container that ever finished
without a word -- so turning it on replays nothing; a log that is still being
read, or still has lines to read, gets its record when it ends. Since when
the setting has been on is kept in the same file beside the positions.
Turned off, nothing is owed any more, also not by a later start with it on
again.

### Per-workload metrics

`enrich.workload_metrics: true` labels every counter that belongs to one
container's log with the workload it came from:

```
logagent_bytes_read_total{namespace="prod",pod="api-0",container="server",app="checkout"}
logagent_records_emitted_total{namespace="prod",pod="api-0",container="server",app="checkout"}
logagent_records_dropped_total{reason="routing_rule",namespace="prod",...}
```

Everything on the read and route path carries them: lines and bytes read,
malformed lines, truncated records, multiline joins and cuts, records emitted
and dropped, and backpressure. A pod with no application label is counted under
`app="unknown"` rather than under an absent label, because a series that
sometimes has a label and sometimes does not is worse than one that always says
so.

**What is not labelled, and why.** Sink counters -- batches, retries, bytes
accepted -- are per sink, and a batch spans workloads; attributing one to a
single container would be a lie. Process-level gauges -- resident memory,
uptime, DNS timings -- have no workload at all.

**Every series carries `role`.** The agent and the control plane are the same
binary exposing the same families, and telling their series apart by pod-name
pattern is how a control-plane reading gets mistaken for an agent's. So every
metric the process renders -- the allocator gauges, the apiserver watch either
mode can hold, all of it -- carries `role="agent"` or `role="control_plane"`,
stamped once at start-up.

**It is off by default because it is not free.** It multiplies about a dozen
families by the number of containers on the node, and `pod` is the expensive
half: a pod name changes on every rollout. A container's series are retired
about five minutes after its last file leaves the node -- long enough for a
scrape to see its last counts -- so what the table holds is the containers on
the node now and those of the last few minutes, not every one it has ever
had. On a node running a dozen services this is nothing. On one running two
hundred, think first. The series table holds 4096, the last 256 of them kept
for series that are no workload's; past that the affected counters stop
moving, the agent says so once, and `LogagentMetricsIncomplete` for as long
as it lasts.

### Routing by content: a worked example

The rule that motivates `field`. A mesh sidecar produces more log volume than
the application it fronts, almost all of it successful requests nobody will
ever read -- and the few that failed are worth keeping expensively:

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

First match wins, so order is the whole design: the specific rule is above the
general one, and a rule below a catch-all is dead code.

Exceptions work the same way -- they go above the rule they are an exception
to. "Every sidecar's 5xx goes to both, everything else from a sidecar goes to
Loki only, *except* the ingress gateways, which always go to both":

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

A record goes to every sink the matching rule lists, so "5xx to Cloud Logging
*and* Loki" is one rule naming both rather than two rules -- only the first
would ever run.

### A pod may name its own destinations

The routing table is cluster-wide; the knowledge of what a workload's logs are
worth usually is not. `enrich.sink_annotation` -- `logagent.dev/sinks` by
default -- lets a pod override whatever the table decided:

```yaml
metadata:
  annotations:
    logagent.dev/sinks: "loki"     # this workload, cheap destination only
    # logagent.dev/sinks: "none"   # or nowhere at all
```

The value is a comma-separated list of sink names, and it stands in for the
table's whole verdict -- a rule that would have dropped the records, a rule
that would have delivered them, or no matching rule at all. `none` or an empty
value means the records are dropped -- deliberately, and counted as a routing
drop. A name that is not a configured sink is ignored with a warning that says
which pod asked for it; a value naming *only* such names is a typo rather than
a request, so the table decides as if the annotation were absent, and a second
warning says so. A misspelt annotation must not switch a workload's logs off.

Set `enrich.sink_annotation` to something else to change the key, and to the
empty string to turn the mechanism off entirely on a cluster where that
delegation is not wanted. A reload that changes the key has every pod read
again -- listed, or sent again by the control plane -- so that the new key is
the annotation a pod keeps before any other.

## Sinks

A sink is a destination with its own queue, its own retry schedule and its own
idea of what "delivered" means. Records are refused rather than buffered when a
queue is full, which is what turns a slow destination into backpressure instead
of into memory -- see [Backpressure](#backpressure).

| setting | applies to | meaning |
|---|---|---|
| `name` | all | how routes refer to it: letters, digits, `.`, `_` and `-`, shorter than 32 characters, and not `none` |
| `type` | all | `stdout`, `loki`, `cloud_logging`, `elasticsearch` or `otlp` |
| `queue_records`, `queue_bytes` | all | the bound on what may wait; one batch when neither is set here or under `buffer` |
| `batch_bytes`, `batch_entries`, `batch_timeout` | the network sinks | when a batch goes |
| `batches_in_flight` | the network sinks | the most batches sent and not yet answered, 1 to 16; see [Several batches in flight](#several-batches-in-flight) |
| `timeout` | the network sinks | how long the server may go quiet before the attempt fails |
| `idle_timeout` | the network sinks | how long a connection may go unused before the agent closes it, 100ms to 1h, 30s unless set; shorter when an HTTP/1.1 server's `Keep-Alive: timeout=` says it keeps connections for less. Set it below the idle timeout of anything between the agent and the destination that closes idle connections without saying so, so that the agent is always the side that closes one |
| `ca_file`, `insecure` | the network sinks | TLS trust |
| `path` | stdout | `-` for standard output, or a file |
| `url` | loki, elasticsearch, otlp | the push endpoint, the Elasticsearch base URL, or the OTLP endpoint: `http://` or `https://`, a host, an optional port and path. Credentials before the host (`user:password@`) are refused when the configuration is read: no sink sends them from a url, and the url is written into the agent's log; Elasticsearch takes them as `username` and `password_file`, OTLP as a header |
| `tenant` | loki | sent as `X-Scope-OrgID` |
| `tenant_from` | loki | `namespace`, or a name of `enrich.fields`: each record goes under its own tenant, and under `tenant` when it has none -- see [A tenant per namespace](#a-tenant-per-namespace) |
| `max_push_bytes` | loki | where the push ceiling starts; Loki's message limit, with room to spare |
| `labels` | loki | which facts become stream labels |
| `label_fields` | loki, cloud_logging, elasticsearch | lifted fields to promote to a field of their own |
| `structured_metadata` | loki | attach lifted fields and severity |
| `cluster` | loki, elasticsearch, otlp | the cluster's name, on every record: what tells two clusters apart in a destination they share |
| `static_labels` | loki, elasticsearch | labels of your own on every record, each with one value: which environment, which region |
| `project`, `cluster`, `location` | cloud_logging | override what the metadata server says |
| `sink_annotation` | (enrich) | the pod annotation that overrides sink selection |
| `metadata_endpoint` | cloud_logging | where the metadata server is, for testing |
| `transport` | cloud_logging | `rest` (default) or `grpc` |
| `transport` | otlp | `http` (default) or `grpc` |
| `index` | elasticsearch | the index name, with placeholders |
| `pipeline` | elasticsearch | an ingest pipeline to run server-side |
| `username`, `password_file` | elasticsearch | HTTP basic auth |
| `api_key_file` | elasticsearch | `Authorization: ApiKey`, instead of basic |
| `document_ids` | elasticsearch | `true`: every document carries an `_id` made from where its record is, so one sent twice is one document; `false` leaves the ids to Elasticsearch |
| `headers` | otlp | request headers, from the ConfigMap |
| `header_file` | otlp | request headers, from a Secret |
| `resource_attributes` | otlp | attributes added to every record's Resource |
| `body` | otlp | `line` (default), `message` or `none` |
| `compression` | otlp | `gzip` (default), `lz4` (HTTP only, for a receiver that takes it) or `none` |
| `compression` | elasticsearch | `gzip` or `none` (default) |

### Loki

```yaml
sinks:
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
```

Records are grouped into streams, encoded as protobuf, compressed with snappy
and posted. A batch goes when it reaches `batch_entries` or `batch_bytes`, or
when `batch_timeout` has passed since its first record -- whichever comes
first, so a busy node batches for throughput and an idle one still ships
promptly.

The push is compressed as it is encoded, and is never held whole
uncompressed: a stream's entries go as StreamAdapters of about 16 KB each,
every one carrying the stream's labels -- Loki appends them all to the one
stream -- and every 64 KB of them is compressed and the buffer emptied. What
the sink holds for a push is the compressed push; the protobuf is written
into the process's stream window, at most about 80 KB of it at a time (see
[What is left is the allocator](#what-is-left-is-the-allocator-not-the-settings)).

It also goes, whatever `batch_bytes` says, when the encoded push would reach
`max_push_bytes`, 3 MB by default. Loki refuses a push larger than its gRPC
message limit -- `server.grpc_server_max_recv_msg_size`, 4 MiB unless you
raised it -- on every attempt, so a push that could exceed it is a push that
would never land. The sink stops admitting records on an estimate of the
encoded size instead. The estimate errs high, so the setting can sit at three
quarters of Loki's limit:

```yaml
    max_push_bytes: 12MB      # Loki runs with grpc_server_max_recv_msg_size: 16777216
```

**The setting is where the ceiling starts, not where it is held.** When Loki
refuses a push as larger than it accepts, its answer names the limit -- the
second number of `larger than max (5242880 vs. 4194304)` -- and the sink reads
it: the ceiling moves to three quarters of what Loki said, and below the push
that was refused whatever it said, and the batch in hand is re-cut into pushes
that fit and sent. A `413`, which names nothing, halves the ceiling from the
push's own size until one fits. Nothing is lost either way, unless one record
alone is more than Loki takes, which Loki's refusal of a push of that one
record settles: it is dropped and counted, once with a line saying which
container it came from. Every refusal either shortens the push or drops it,
so a proxy that answers `413` to everything cannot keep the sink going round:
a push already under 4 KB that is still refused is dropped as any other `4xx`
is. A lowered ceiling climbs back: after five seconds of pushes accepted
without a refusal it doubles, and again every five seconds, towards three
quarters of what Loki said it takes, or the setting when the refusal named no
limit. A proxy that answered `413` for a while therefore cannot leave the sink
at the floor for the life of the process; one that always refuses past a limit
it never names costs a refused push every few seconds, and the warning that
comes with it is the sign to set `max_push_bytes` to that limit.
`logagent_loki_max_push_bytes` shows where the ceiling is and
`logagent_loki_configured_push_bytes` where it started, so the gap between
them is a query rather than a number to remember.

So a `max_push_bytes` that is too high costs a refused push and a warning --
once, when Loki names its limit -- and one that is too low costs nothing but
smaller pushes: a record larger than it goes in a push of its own, which only
Loki can refuse. Raise it with Loki's
limit and nothing else; `batch_bytes` above the ceiling still bounds what is
held, it just stops being what closes a batch, and the agent says so at
startup.

**Stream labels are the expensive part.** Every distinct combination is a
separate stream in Loki, with its own index and its own chunks. The default is
therefore the smallest set worth indexing:

```yaml
labels: [app, container]
```

Everything else the agent knows -- namespace, pod, node, stream, pod UID --
travels as **structured metadata** instead, so narrowing `labels` narrows the
index rather than losing information. "Which pod was that" is still answerable;
it just does not open a stream of its own.

`pod` is deliberately not in the default: a pod name changes on every rollout,
and indexing it means a new stream per deploy, forever.

**A stream is shared across nodes.** With the default labels every replica of an
application writes to one stream, `{app, container}`, whichever node it runs on,
and so every agent that collects one of them writes to it too. Loki takes a
stream's entries out of order only within a window behind the newest entry it
holds — half of its `max_chunk_age`, an hour by default — and refuses anything
older with a `400` ("entry too far behind"), which the agent drops like any other
refusal and counts in `logagent_sink_dropped_total`. Agents that keep up never meet
it. One that falls more than the window behind while the others go on writing —
catching up after an outage only it saw, or on a node that was down — has the part
of its backlog older than that refused. Adding `node` to `labels` gives each node
streams of its own, at the price of one stream per node for every combination.
A node that was down then delivers its backlog in full: the containers that
started again on it write new files, and a container's files go out in the order
they were written (see *Rotation*). Raising Loki's `max_chunk_age` widens the
window. The default stays as it is, because the shared stream is what makes
`{app="checkout"}` one stream rather than one per node.

`labels` accepts a closed set rather than anything you like:

| | from |
|---|---|
| `namespace`, `pod`, `container`, `pod_uid` | the log file's path |
| `app` | the pod's `app` label, via the apiserver |
| `node` | `$NODE_NAME`, via the Downward API |
| `stream` | `stdout` or `stderr` |

**Which cluster, and whatever else is true of all of it.** No agent can ask a
cluster what it is called, and a Loki that several clusters write to holds
`{app="checkout"}` from all of them as one stream unless a label says which
is which:

```yaml
sinks:
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
    cluster: prod-eu
    static_labels: { env: live, region: eu-west }
```

`cluster` becomes the stream label `cluster`, and each entry of `static_labels`
a stream label of that name, on every stream the sink writes. They have one
value for the whole agent, so they add no streams: every stream is the one it
was, with a longer name. Up to eight static labels, named in lowercase letters,
digits and underscores and starting with a letter, each with a value of at
most 63 bytes. A name the sink writes already -- one of `labels`' own, `cluster`,
`severity`, a `label_fields` entry -- is refused when the file is read, and so
is a value Loki would not take: on every record, either would be every push
refused. Together they may take 192 bytes of a stream's label set.

Loki takes 15 label names on a stream unless its
`max_label_names_per_series` says another number, and refuses every push
that holds a stream with more. `labels`, `label_fields`, `cluster` and
`static_labels` can come to 22 between them; a sink whose streams can carry
more than 15 says so in a warning when it is made, and is not refused: the
limit is the server's. `service_name` is the one name Loki does not count.

### A tenant per namespace

A Loki that several teams share keeps them apart by tenant, the
`X-Scope-OrgID` of a push. `tenant` is one for everything the sink sends;
`tenant_from` takes it from the record:

```yaml
sinks:
  - name: loki
    type: loki
    url: http://loki.monitoring:3100/loki/api/v1/push
    tenant_from: namespace
    tenant: unsorted
```

`namespace` is the pod's namespace, read from the log file's path: it needs
no pod metadata and is never unknown. Any other value is the name of an entry
of `enrich.fields`, so that the tenant is whatever the cluster already writes
on its namespaces:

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

Where the tenant is the isolation between teams, read it from the namespace,
as above: a namespace's labels are set by whoever may edit the namespace, a
cluster administrator as a rule. A field that also reads the pod's own
`labels` or `annotations` reads them first, so whoever may create a pod in a
namespace chooses its tenant -- another team's, to write into it, or one a
gateway in front of Loki refuses, whose pushes are retried ahead of every
other tenant's records on the node as long as the pod is there.

`tenant` is required beside it, and is where a record goes that has no tenant
of its own: a namespace without the label, a pod the agent does not know yet, or a
value Loki would not take as a tenant -- up to 150 letters, digits and
`!-_.*'()`, and neither `.` nor `..`. The first such value is said once, with
the container it came from. Enrichment does not hold a record back, so the
lines of a pod that are read before the agent has been told of the pod go
under `tenant` too; `tenant_from: namespace` is the one that cannot.

A push is of one tenant. Records of several that arrive together are batched
together and sent a tenant at a time, the tenant of the oldest record first,
each file's lines in their order; a batch holds up to 32 tenants and goes
when a thirty-third arrives. Tenants share the sink's connection, its queue
and its retries, and so a push Loki keeps refusing for one tenant -- its rate
limit reached, a gateway that does not know it -- is retried ahead of the
other tenants' records as any refused push is. Tenants that must not wait for
one another are a sink each, and a route by `namespace` or `namespace_label`
to each.

### Indexing a field

`labels` covers the facts the agent knows about a container. A value out of the
log line itself can be indexed too:

```yaml
labels: [app, container]
label_fields: [response_code]
```

Now `{app="checkout", response_code="503"}` is an index lookup rather than a
scan of every line the sidecar produced.

**This is the setting to be careful with.** A stream label's cost is its
cardinality, and these values come from the log line rather than from the
cluster. A status code has twenty or so distinct values and is worth indexing;
a request id, a duration or a URL with an id in it has one value per request,
and indexing it would give Loki one stream per request. At most four are
allowed, names are validated the way Loki validates label names -- it rejects
the whole push for a malformed one -- and a record that does not carry the
field is left without the label rather than given an empty one.

A name in `enrich.fields` can be listed here as well, and then the label is
the pod's: `label_fields: [version]` with a `version` field read from the
pod's labels gives `{app="checkout", version="1.4.2"}`, one stream per
version of the application rather than one per value some line carries.

A label whose value is unknown is left out rather than sent empty, because an
empty label in Loki is a real value and would become its own stream. That is
what `enrich.kubernetes.startup_grace` is for: the agent waits briefly for the
first pod list before reading anything, so a container's first records are not
labelled `app="unknown"` and stranded in a stream that never merges with the
right one. The wait is bounded and never fatal -- if the apiserver is slow or
absent the agent starts anyway. It counts toward the agent's start: `/readyz`
answers once the wait and the first scan of the node are over, so a startup
probe on it has to allow more than the grace. The chart's allows two minutes,
and refuses one shorter than the grace and thirty seconds.

Everything else goes to **structured metadata**, which is indexed but not part
of the stream identity: the identity facts `labels` left out, the fields lifted
out of the log line, the derived `severity`, and -- only when they are true --
`truncated`, `reassembled` and `joined_lines`. Keys are folded into Loki's label alphabet (anything outside
`[a-zA-Z0-9_]` becomes `_`), because a key Loki considers malformed fails the
whole push rather than just itself. A key with no letter or digit left in it
-- a JSON member called `_`, or one of punctuation that folds to that -- is in
that alphabet and is still not a name Loki takes: it answers the push that
carries one with a `500`, every time it is sent. Such a pair is left out, and
`label_fields` refuses such a name when the configuration is loaded.

A push Loki will never take is dropped rather than held: any `4xx` but `408`
and `429`, and a `500` whose body says the push itself is invalid, which is
how Loki spells that refusal. Everything else is an outage and is retried,
and the line that says an attempt failed quotes the first line of what Loki
answered -- `HTTP 500` alone does not tell an outage from a refusal.

Structured metadata needs schema `v13` with `allow_structured_metadata: true`.
Against an older Loki, set `structured_metadata: false`; a 400 whose body
mentions it will say so.

#### The identity is the agent's answer

Everything that is not a stream label travels as structured metadata, and so do
the fields lifted out of the log line -- in the same list, which can hold the
same name twice. Applications log fields called `pod`, `node` and `container`
constantly, so this is not a corner case.

**The agent's values are written last, and Loki resolves a repeat by taking the
last one.** So a container cannot rename its own pod by logging one, and an
application that happens to log a `node` field does not make every one of its
lines appear to come from somewhere else. Nothing is dropped to achieve it --
the workload's own value is still on the wire, it is simply not the one a query
sees. `scripts/loki-check.sh` asserts it against a real server, because it rests
on how Loki collapses a repeat rather than on anything Loki promises.

The Elasticsearch sink has no equivalent exposure: lifted fields go under
`labels.` there, and a lifted key cannot contain a dot, so it can never reach
`kubernetes.pod.name`.

### What happens when a push fails

| response | what the agent does |
|---|---|
| `2xx` | the records are acknowledged, and their offsets can be checkpointed |
| `4xx` (not 401/403/408/413/429) | the push is dropped and counted, loudly, with the server's reason |
| `401`, `403` | the batch is held and retried; the log says so once, with what to check |
| `3xx` | the batch is held and retried; the log names where the server redirected to |
| `413`, or any answer saying the message was larger than Loki's limit | the ceiling is lowered and the batch is re-cut into pushes that fit; see above |
| `5xx` saying `invalid name` | dropped and counted, as a `4xx` is: Loki answers a push naming a label or metadata key it will not have with a `500`, and answers the same push the same way for ever |
| `429`, any other `5xx`, no response | the same push is retried, with backoff and jitter |

Retries do not give up. A batch is held until it is delivered, its queue fills,
the pipeline starts refusing, and the tailer stops reading -- at which point
the unread bytes stay in the kubelet's files, which is a buffer that is already
sized and already rotated. Dropping after some number of attempts would trade a
bounded delay for unbounded loss, which is the trade this design exists to
avoid. `Retry-After` is honoured when the server sends one.

Every sink logs its retries the same way: the first attempt and every tenth
after it, at warning level, with the reason -- the status, the connection
error, or for a redirect the `Location` the server answered with, which is
what the `url` should have said. An outage therefore reads as one line every
few minutes saying what is wrong, not as a counter climbing in silence.

A `4xx` is different because it is the server saying *never*: retrying would
fail identically for as long as the agent runs and would block everything
behind it. `401` and `403` are the exception, on every sink: a credential is
fixed by a configuration change or a Secret rotation, and the records should
still be here after it. Loki itself has no credential to refuse -- a `401`
from it is a missing tenant header, or whatever sits in front of it saying no.

An answer is judged by its status even when the rest of it cannot be read:
a body longer than the sink reads -- 64 KB, 1 MB for Cloud Logging, 8 MB for
Elasticsearch -- headers longer than 64 KB, or a body cut short by the
connection closing or failing under it, or by `timeout`. A `4xx` not read in
full is still a refusal and a `2xx` still a delivery: sent again, the one
would be refused for ever and the other stored twice. What is lost is only
what the body said, such as which records a partial success refused; the log
line says the answer was not read in full, and why. Such a `2xx` is no
failed attempt; the records it took are counted as sent, and also in
`logagent_sink_sent_unverified_total{sink}`, since any refused among them
were not seen. So is an OTLP `2xx` whose body is not an export response at
all -- a proxy's `OK`, say -- which is said once, until an answer can be read
again. Elasticsearch holds a `2xx` it cannot read, as it holds one it
cannot match against the batch: its body is the verdict on each document.

`timeout` bounds the server's silence rather than the whole exchange. It
counts from the last byte the server accepted, so a large batch over a slow
link is not cut off mid-upload; a server that stops reading, or that takes
longer than `timeout` to answer once it has everything, fails the attempt.
A connect or TLS handshake gets ten seconds, or `timeout` when that is
shorter; one that does not finish in time is the address's failure, and
the next attempt goes to the name's next address. A timeout found passed
with the answer already waiting in the socket is put off once, for the
agent to read it: an agent that was not running for a while -- stopped,
frozen by its cgroup, given no CPU -- finds its timeouts passed before it
has read what came in meanwhile, and failing the attempt then sends the
batch again.

### What a drop was

`logagent_sink_dropped_total` carries a `reason` beside the sink, and the
vocabulary is the same on every sink:

| reason | what it says |
|---|---|
| `rejected` | the destination said no, for good: a `4xx` about the batch, a mapping conflict, the refusals in a partial success; the log has the server's words |
| `too_large` | a record no request can carry: past the limit Loki named in a refusal, or refused as too large in a push of its own; an Elasticsearch document refused on its own, or over 1 MiB with no message left to cut; a Cloud Logging entry over 256 KB with no message left to cut, or refused as too large on its own; an OTLP record refused on its own |
| `labels_too_long` | a Loki stream label set past the cap, or one in which every label resolved to nothing; shorten `labels` or `label_fields`, or name one the pod carries |
| `unencodable` | the request body could not be built, or a batch refused as too large could not be set aside to go again in halves: memory, either way |
| `unwritable` | the stdout sink's write or flush failed |
| `shutdown` | still queued or in flight when the sink was torn down; not acknowledged, so read again from the files at the next start |
| `removed` | held by a sink a reload took away or changed, whose destination then took nothing for `shutdown.drain_timeout`; see [Reload](#reload) |

A drop is counted only when the destination will never take the record.
Anything recoverable -- a `429`, a `5xx` the sink's own rules call recoverable,
a held `401`, a document Elasticsearch refused for load -- is retried and never
reaches this counter; it is visible as `logagent_sink_errors_total`, by
[kind](#what-a-failure-was), and the per-sink retry counters. Each sink's section says which answers those are
(OTLP over HTTP, as its specification says, retries only `502`, `503` and
`504` of the `5xx`). Neither is a request refused as too large whose records went again
in smaller requests, which every HTTP sink does: those are counted in
`logagent_sink_requests_split_total{sink}`. Elasticsearch's `logagent_es_items_rejected_total` counts documents
refused for load and sent again, which are not drops; OTLP's
`logagent_otlp_records_rejected_total` counts what a partial success refused,
which the specification says not to retry, so those are drops as well and
appear here as `rejected`.

A record that went without part of what it carried is not a drop either: a
destination's limits cut a label or field short, or leave it out, and the
record is sent. `logagent_sink_fields_cut_total{sink}` counts each one -- a Loki stream label
value, or a structured metadata name that is not a label name already, past
127 bytes; an Elasticsearch field value past a kilobyte, or an index name past
255 bytes; an OTLP attribute key or value past a kilobyte; a Cloud Logging
label past the 32 an entry carries, or with a name past 512 bytes. Each is
counted once, when the request that carried the record is answered for good,
taken or refused: a record written again -- for a retry, in the halves of a
request refused as too large, or beside the next batch while Elasticsearch
holds it for a privilege -- counts nothing more, and one never sent counts
nothing.

`shutdown` is the one reason that is not a loss: those records were never
acknowledged, so their offsets were never checkpointed, and the next start
reads them again -- unless their file was deleted, which no next start finds:
what a deleted file still held unsent at the stop is counted in
`logagent_deleted_bytes_abandoned_total` under `shutdown`, in bytes.

Every series exists from the first scrape, at zero, so a `rate()` over one
begins with the loss rather than with the climb to it.

### What a failure was

Every attempt that did not deliver is counted in
`logagent_sink_errors_total{sink, kind}`, retried or not, and `kind` is the same eleven on every
sink, over HTTP and gRPC alike. It says what there is to do about it, which a count alone does
not: a credential that was rotated away and a destination that is restarting are the same
number of failures.

| `kind` | the attempt | look at |
|---|---|---|
| `resolve` | the destination's name gave no address, or none in time | the `url`, cluster DNS |
| `connect` | no TCP connection: refused, unreachable, not made in time | whether the destination is up; a NetworkPolicy or firewall in between |
| `tls` | no TLS session: no CA, a certificate refused, no protocol agreed, a handshake not finished in time | `ca_file`, the certificate's names and dates; `http://` against a TLS port and the reverse |
| `timeout` | connected, and no answer, or not all of one, within the sink's `timeout` | a destination that is overloaded; `timeout` against how long it takes, below |
| `connection` | connected, and the connection was lost before the answer was whole | a proxy or load balancer closing connections; the destination restarting |
| `auth` | answered `401`, `403` or `407`; gRPC `UNAUTHENTICATED` or `PERMISSION_DENIED` | the credential and what its role may write |
| `throttled` | answered `429`; gRPC `RESOURCE_EXHAUSTED` | the destination's ingestion limits against what this cluster logs |
| `server` | answered `5xx`; gRPC `UNAVAILABLE`, `INTERNAL`, `UNKNOWN`, `DEADLINE_EXCEEDED`, `ABORTED`, `CANCELLED` or `DATA_LOSS` | the destination's own health and log |
| `rejected` | any other answer that is not a success, and records refused within one that is | the agent's log, which quotes the answer; `logagent_sink_dropped_total` for what it cost |
| `answer` | an answer that could not be used: not the protocol, longer than is read, a success that does not match what was sent | whether something between the agent and the destination is answering in its place |
| `local` | never sent: the request could not be built or started, or a write to a local file failed | the agent's memory limit; the stdout sink's file |

The first five got no answer, and say how far the attempt came. All eleven series exist from
the first scrape, at zero, so a rate over any of them begins before the first failure.

How long the destination takes is two counters: `logagent_sink_requests_total{sink}`, the
requests that have ended, answered or not, and `logagent_sink_request_ms_total{sink}`, the
milliseconds from each one's start to its end. Their rates divided are the time of a request,
with the connect and the TLS handshake of those that needed one:

```
rate(logagent_sink_request_ms_total[5m]) / rate(logagent_sink_requests_total[5m])
```

A request starts where it leaves the agent, with its batch read, encoded and compressed, and
ends where the agent reads the answer: the agent's own work on the batch is not in its time,
however busy the agent is. What is in it besides the destination is the part of a turn of the
agent's loop that lies between an answer arriving and the loop coming to it: one turn's work
at most, the reading of which `input.iteration_budget` bounds. A request that could not be
started is none of these requests; it is `logagent_sink_errors_total{kind="local"}` alone.

A mean, not a distribution: enough to tell a destination that answers in two seconds from one
that answers in twenty milliseconds, which is the question when `logagent_sink_delay_seconds`
grows with no errors beside it. A request is counted when it ends, so one that is still being
waited on is in neither.

What a mean hides is counted beside it. `logagent_sink_slow_requests_total{sink, over}` is the
requests that took longer than `over` -- `100ms`, `1s`, `10s` -- one past a longer bound under
each shorter one too, so its rate against the requests' is the share of them that were slow.

Under the requests are the connections they travel on, counted for every client the process
has -- a sink's, the subscription to a control plane, the API server's -- by the peer's host and
port as they are configured:

| metric | |
|---|---|
| `logagent_connections_total{peer, result}` | attempts to open a connection that have ended: `opened`, or `failed` -- a name that did not resolve, a connect or a TLS handshake refused or out of time, or one the process could not begin; an attempt its owner gives up on the way is neither |
| `logagent_connect_ms_total{peer, step}` | milliseconds the attempts that opened one took: `connect`, from the start to the TCP connection, the name's lookup included, and `tls`, the handshake |

A connection is kept, so `opened` moves as a process starts and after an idle close, and not
with the requests. Where it does move with them, the destination or something on the way to it
closes after each one, and every request pays again what a connection costs. That is the two
counters as they stand, a mean since each process started, in which the connection a process
opened before anything scraped it is counted too:

```
sum by (peer, step) (logagent_connect_ms_total) / on (peer) group_left () sum by (peer) (logagent_connections_total{result="opened"})
```

A peer's series are there while a connection is for it, open or not, and go about five minutes
after the last one is: a sink that a reload points at another host does not keep the old
host's.

### What a sink is waiting for

A count of failures does not say how much they cost: one failed attempt among thousands is
made again and holds nothing up, and a sink waiting out a quarter of an hour the destination
asked for fails nothing in all that time. What a sink's time went to is counted by itself.
Every millisecond a sink holds records that are not delivered is added to
`logagent_sink_wait_ms_total{sink, cause}`, under what the sink is waiting for:

| `cause` | the sink is waiting |
|---|---|
| `batch` | for a batch to fill, for `batch_timeout`, or for its turn: nothing of it has been sent |
| `request` | for the destination's answer to a request sent for the first time |
| `token` | for an access token to send with (Cloud Logging) |
| a `kind` of the table above | for a batch the destination did not take: from the failed attempt, through the wait before the next and that attempt itself, until the batch is taken |

A sink that holds nothing counts nothing, so the rates over an interval add up to the share of
it the sink held records at all, and each rate is the share that cause had:

```
sum by (sink, cause) (rate(logagent_sink_wait_ms_total[10m])) / 1000
```

A sink that keeps up is nearly all `batch` with some `request`. A share under a failure's
kind is an outage of that kind, and how long it lasted. A sink with several
`batches_in_flight` counts once, under what the request furthest from delivering waits for.
Documents Elasticsearch refuses one by one while it takes the request count too: `throttled`
for those it asks for again, `auth` for those held for a privilege.

`logagent_sink_full_ms_total{sink}` is the milliseconds the sink's queue was full. Reading of
the files routed to a sink waits while its queue has no room, so its rate is the share of the
time this sink held the node back:

```
sum by (pod, sink) (rate(logagent_sink_full_ms_total[15m])) / 1000
```

Full with a failure's kind beside it is that outage. Full with nearly all of the sink's time
under `request` is a destination that answers, and slower than the node writes: more requests
at once (`batches_in_flight`), larger ones, or more capacity at the destination. These two are
what the alerts `LogagentSinkFailing` and `LogagentSinkSlow` go by, and what `LogagentLogsLate`
and `LogagentBacklog` read to say in their text what holds things up.

### TLS

An `https://` url brings in the vendored mbedTLS. There is no system trust
store in a `FROM scratch` image, so a trust anchor has to be named:

```yaml
sinks:
  - name: loki
    type: loki
    url: https://loki.example.com/loki/api/v1/push
    ca_file: /etc/ssl/certs/ca.pem
```

The file may hold any number of certificates, a whole system bundle among
them. One the library cannot read -- in an algorithm or a form this build does
not take -- is left out and said once in the log, and the rest are trusted.

`insecure: true` skips verification. It exists for a self-signed test server
and says what it is in the log every time the agent starts.

The agent speaks TLS 1.3, and TLS 1.2 with an ephemeral elliptic-curve key
exchange (ECDHE with an RSA or ECDSA certificate) -- what the apiserver, Google's
endpoints and anything maintained in this decade negotiate. A server that offers
1.2 with only an RSA or a finite-field key exchange is one the handshake cannot
complete with: the library has neither, the server answers with an alert, and
the sink says so on every attempt:

    TLS handshake with loki.example.com: SSL - A fatal alert message was received from our peer

A binary built with `make TLS=0` refuses an `https://` url at configuration
time rather than sending logs to it in the clear.

### Elasticsearch

```yaml
sinks:
  - name: es
    type: elasticsearch
    url: http://elasticsearch.es-dev:9200
    index: "logs-k8s-%{namespace}"
```

Records are encoded as NDJSON and posted to `_bulk`: for each document, a line
saying where it goes and then the document itself. A batch goes when it reaches
`batch_entries` or `batch_bytes`, or when `batch_timeout` has passed since its
first record -- whichever comes first, so a busy node batches for throughput and
an idle one still ships promptly.

The action is always `create`, never `index`. That is the only one a **data
stream** accepts, so one spelling works for both a data stream and a plain
index.

**Every document carries its own `_id`**, made from where its record is and
which record it is: the node, the file's inode and creation time, the
runtime's time on the record's first line, and the record's offset in the
file. The same record sent again is therefore the same document, and another
record is another document even where it ends at the same offset -- a file cut
back in place and written again, or a file given an inode an earlier one had. A request whose answer never arrived, a proxy
that answered `504` for a write that happened, a batch replayed after a
restart -- each is a `create` Elasticsearch answers with "already there"
(`409 version_conflict_engine_exception`, counted as delivered) rather than a
second copy. The node is `$NODE_NAME`; without it the host's own name stands
in, which in a pod is the pod's, so a replay by the *next* agent pod is then
not recognised.

```yaml
    document_ids: false    # let Elasticsearch assign them
```

turns it off. An id of the cluster's own choosing is a little cheaper to
index -- there is no existing document to look for -- and is what every
request sent twice duplicates under.

#### Name the index so Elastic's own template maps it

**`index` is a template**, and the placeholders come from the same closed
vocabulary `labels:` uses:

| | from |
|---|---|
| `namespace`, `pod`, `container`, `pod_uid` | the log file's path |
| `app`, `instance`, `component` | the pod's labels, via the apiserver |
| `node` | `$NODE_NAME`, via the Downward API |
| `stream` | `stdout` or `stderr` |

A placeholder that resolves to nothing becomes `unknown` rather than dropping
the record -- a pod without an `app` label is ordinary. Substituted values are
folded into what Elasticsearch accepts in an index name: lowercase, and
anything outside `[a-z0-9._-]` becomes `-`. The literal parts are *not* folded;
an index name with a capital letter in it is a configuration error, because
correcting it silently would hide the typo rather than report it.

**The default worth using is `logs-<dataset>-<namespace>`**, as in
`logs-k8s-%{namespace}`. Elasticsearch ships an index template named `logs`
matching `logs-*-*`, and it composes `ecs@mappings` -- which types the entire
ECS field set. Every field this sink sends is then mapped without you writing
anything: `@timestamp` as a date, `http.response.status_code` and
`event.duration` as longs, `client.ip` as an ip, `labels.*` as keywords,
`message` as `match_only_text` and `url.original` as `wildcard`. To add to that
rather than replace it, define the component template `logs@custom`; the
built-in composes it and tolerates it being absent.

Two consequences. The name needs two dashes in it or it does not match
`logs-*-*`, and what gets created is a data stream rather than an index -- which
is why the action above is `create`.

**Splitting by namespace is not free.** Every distinct index is at least one
shard, and a shard is a Lucene index with its own files, its own heap and its
own place in the cluster state. This is the same warning the Loki section gives
about streams, for the same reason. `%{pod}` in particular is a trap: a pod name
changes on every rollout, so it means a new index per deploy, forever.

#### The document

Field names are ECS, because that is what Kibana's index templates, saved
searches and dashboards read. They are written with dots rather than nested,
which Elasticsearch expands at index time.

| field | from |
|---|---|
| `@timestamp` | the record's timestamp, RFC 3339 |
| `message` | the log line |
| `log.level` | the severity, in ECS's lower case; absent when unknown |
| `stream` | `stdout` or `stderr` |
| `log.file.path` | the file it was read from |
| `kubernetes.namespace`, `.pod.name`, `.pod.uid`, `.container.name`, `.node.name` | the path, and `$NODE_NAME` |
| `container.name`, `host.name` | the same two facts, in ECS's own spellings |
| `service.name` | the pod's `app` label -- the ECS field for "which software is this", and what Kibana groups by |
| `kubernetes.workload.app`, `.instance`, `.component` | the three workload dimensions, under the names the rest of the agent uses |
| `kubernetes.labels.<name>` | each of `enrich.fields` the pod has a value for, where Filebeat writes a pod's labels |
| `orchestrator.cluster.name` | the `cluster` setting, when given: the ECS field for which cluster |
| `fields.<name>` | each entry of `static_labels`, where Filebeat's own `fields:` setting writes |
| `log.truncated`, `log.reassembled`, `log.joined_lines` | what the agent had to do to produce the entry, and only when it did any of it |
| `labels.<key>` | every field lifted out of the log line |
| `<key>` | a field named in `label_fields`, promoted to the top level |

**A promoted field cannot be given a name this sink already writes.** `message`,
`stream`, and the ECS parents (`log`, `http`, `url`, `client`, `kubernetes`,
`container`, `host`, `service`, `event`, `user_agent`, `labels`, `orchestrator`,
`fields`) are refused in the configuration, because a document with the same field twice is one
Elasticsearch refuses whole -- and refuses the same way every time, which by
this sink's own rules is a drop rather than a retry. `label_fields: [message]`
would have lost every record the sink ever handled. Names that merely resemble
them -- `logger`, `messages` -- are fine; the check is exact.

`app` appears twice on purpose. ECS has a home for exactly one of the three
workload dimensions -- `service.name` -- and none for a release or a component.
Leaving `app` renamed while its two neighbours were somewhere else would mean a
query moved from the Loki sink finds two of the three where it left them, so
all three are written together as well. Same trade as `container.name` beside
`kubernetes.container.name`, and the same cost: a few bytes in a string that is
memcpy'd rather than built.

**Nothing the agent writes shares a name with anything a log line can produce.**
That is why those rows are `kubernetes.workload.*`, `log.*` and `fields.*` rather
than `labels.*`: `labels.` is where every lifted field goes, and an application that
logs its own `app` would land on top of ours. A lifted key can never contain a
dot -- one is folded to an underscore -- so a name of the agent's that has one
is out of reach by construction rather than by a list somebody has to keep.

`joined_lines` is a count rather than a flag, and named as the Loki sink names
it: its presence already says the entry was joined, and "out of how many lines"
is the part somebody asks.

**A repeated key is dropped, not sent twice.** Elasticsearch answers a document
that carries the same field twice by refusing the document -- all of it, not
the field -- and a log line whose JSON repeats a key is ambiguous rather than
rare. Two keys that differ only by a dot (`a.b` and `a_b`) collide the same way
once the dot is folded. In both cases the first value is sent and the repeat is
dropped, which is what every JSON reader does with an ambiguous object and is a
great deal better than losing the line.

**Everything is a string except the fields ECS types.** Elasticsearch infers a
field's type from the first document that carries it and holds that type for the
life of the index, so a `response_code` that arrives as `"200"` on Monday and
`200` on Tuesday makes every later document fail with a mapping conflict. The
set of keys an application can lift is open, so those travel as text -- and
Elasticsearch will coerce them into whatever your template declares. The one
place values go out as numbers is the access-log mapping below, where the set of
fields is closed and this sink always sends the same type for the same name.

#### An access log

A record carrying a method or a status is recognised as an HTTP request and
mapped into ECS's own fields, so Kibana renders it as a request and
`http.response.status_code >= 500` is a query rather than a substring match.
It is the same recogniser the Cloud Logging sink uses for `httpRequest`, and it
is gated the same way: without a method or a status it is not a request,
whatever else the line happens to carry, which is what keeps an application's
own `duration=` out of a latency it never meant.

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

That last row matters more than it looks. ECS types `client.ip` as an `ip`, and
Elasticsearch refuses the whole *document* when a field typed that way is not
one -- and what a proxy logs is as often `10.0.0.1:53124` or a hostname. The
value is checked, and what is not an address goes to `client.address` instead,
which is ECS's own answer for exactly this.

Fields that became part of the request are not repeated under `labels.`, unless
`label_fields` named one, which is a request to have it where you asked for it.

#### What happens when part of a batch is refused

`_bulk` answers `200` and then says, document by document, which ones it took.
Under load Elasticsearch refuses a *subset* with `429` -- that is its
backpressure signal, not an outage -- so the response is read one document at a
time:

| the server said | |
|---|---|
| `200`, `201` | delivered, and the record is released |
| `409` `version_conflict_engine_exception` | delivered: the document is already there, which with its own `_id` is a document sent before |
| `429`, `502`, `503`, `504` | held, and sent again after a backoff |
| any other `5xx` | held and sent again, five times -- each document's own tries, whatever the documents beside it are on: a node that left with the request in its hands answers `500` for the documents it held. Dropped after that, because it may be the document -- one that breaks an ingest pipeline must not hold the sink |
| `401`, `403` | the role does not cover that document's index. Held, see below |
| anything else, any other `409` | dropped and counted, with the error type in the log |

A document refused for load is **not lost and not counted as dropped**; it leads
the next attempt, alone.

**A document refused for a privilege does not keep the others waiting.** The
index comes from the namespace, so one namespace the role does not cover is
`403` for its documents in a request whose others are taken. Those documents
are held and sent again beside whatever follows, at the batch's own pace, for
five minutes -- long enough for a role that is on its way -- and dropped
after that, they and every document refused the same way, until none has
been for an hour. With several batches in flight, a connection that holds
some is handed the next batch to send beside them, and the others go on
being handed theirs: documents held for a privilege are not a destination
that is down. That the others *are* taken is what says the credential
works: when nothing is taken at all it is the credential, and every document
is held for as long as it takes, as when the whole request is refused.

That distinction between held and dropped is why there are two counters:

| metric | |
|---|---|
| `logagent_es_items_rejected_total` | documents Elasticsearch asked for again |
| `logagent_sink_dropped_total{reason="rejected"}` | documents that will never be accepted |

A rising rejection rate with a flat drop rate is a cluster asking for less load
and getting it. A rising drop rate is a mapping conflict, and the log names the
`error.type` that says which.

**A request called too large is halved, not dropped.** A `413` is about the
request -- a proxy, an ingress, `http.max_content_length` -- and not about
any document in it, as long as it holds more than one. The same documents go
again in requests half the size, and half again, until they are taken, and
the size is remembered for the requests after. A refusal only ever lowers it;
requests taken with none refused that way raise it again, one doubling every
five seconds, back to where it started, so a proxy that refused for a while
does not hold requests small for the life of the process. Only a document
refused on its own is too large itself, and is dropped under
`reason="too_large"`.

**A document above 1 MiB is cut to fit, and says so.** Elasticsearch takes a
request up to `http.max_content_length`, 100 MB unless it was changed; the
limit on a document is the sink's, so that a request of them never comes near
that. Over it is a line of bytes JSON spells with six characters each, or a
line or a joined record longer than the default caps let through. Such a
document is sent with as much of its message as fits, to within a few hundred
bytes, and with `log.truncated: "true"`, the field a line cut at
`input.max_line_bytes` carries; it is counted in
`logagent_es_documents_cut_total{sink}` and named in a warning with its
namespace, pod and container. Lifted fields are kept, each cut to a kilobyte
as always. One still over the limit with no message at all is dropped under
`reason="too_large"` and named the same way.

A response that cannot be lined up with the batch at all -- unreadable, or naming
a different number of documents than were sent -- settles nothing and the whole
request goes again. With document ids that does not duplicate; without them it
can, which is the at-least-once contract, and the
alternative is releasing records the server may never have indexed. The retry
line quotes the first bytes of what came back, because when a `200` is not a
bulk response the body is the whole clue: a proxy answering in Elasticsearch's
place is recognisable from the first line of its HTML and from nothing else.

#### Compression

```yaml
    compression: gzip
```

**Off by default, and worth turning on.** An ECS document repeats its field
names on every one of them, which is the same redundancy an OTLP request has
and compresses just as hard. Measured on the development cluster under load,
the same 68,000 records in one minute:

| | bytes/record | per minute |
|---|---|---|
| uncompressed | 1,299 | 89.6 MB |
| gzip | 64 | 4.4 MB |

Twenty times, on what was comfortably the largest wire consumer in that
cluster -- but read that as an upper bound rather than a typical figure. It was
taken while the cluster's gateway was failing every request, so the log mix was
long, near-identical Envoy error lines, which is unusually compressible. Once
the same cluster was healthy the sink sent 51 bytes a record compressed; the
uncompressed figure for *that* traffic was never captured, so the honest
statement is that the saving is large and that its size depends on how alike
the lines are.

The default is `none` rather than `gzip`, which is the opposite of the OTLP
sink's, and the reason is the failure mode rather than the saving.
Elasticsearch's `http.compression` defaults to `true` only on plain HTTP; with
TLS on, which is how a production cluster runs, it defaults to `false`, and a
server with it off answers a compressed body with a 4xx, which this sink
treats as permanent and drops the batch. Check the cluster's setting before
turning this on against an `https://` URL.
Turning it on is a saving somebody chose; defaulting it on would be a batch
somebody never sees again. A rejection while compression is on says so in the
log rather than leaving the cause to be guessed at.

Compressed, the request is also never held whole: each document is encoded
straight into the compressor's 128 KB window and compressed where it lies, so
what the sink holds is the compressed request -- the window is the process's,
shared with every other sink (see [What is left is the
allocator](#what-is-left-is-the-allocator-not-the-settings)). Uncompressed, the request is held
whole, because that is what goes on the wire.

#### Credentials

```yaml
    username: elastic
    password_file: /var/run/secrets/es/password
```

or, for an API key, which is what Elastic recommends over the `elastic` user:

```yaml
    api_key_file: /var/run/secrets/es/apikey
```

The file holds the `encoded` value the create-API-key call returns -- the
base64 form of `id:api_key` -- on its first line; that is what goes on the
wire after `ApiKey`. The `id:api_key` pair itself is refused by the cluster
with a 401.

Files rather than values, so the credential arrives from a Secret and never sits
in the ConfigMap beside the routing rules. **The file is re-read whenever the
server rejects it**, and a read that fails leaves the credential in hand alone:
Kubernetes swaps a Secret by moving a symlink, so a read can catch it mid-swap
and that is not a reason to start sending nothing. Rotating a Secret is a Secret
update and not a rollout --
and a `401` is retried rather than dropped for the same reason. A password that
is simply wrong therefore backs the sink up rather than losing anything, and says
so in the log every attempt or so.

#### Looking at what arrived

`deploy/dev/elasticsearch.yaml` and `deploy/dev/kibana.yaml` bring up a
single-node Elasticsearch and a Kibana over it, with a data view on
`logs-k8s-*` already made and marked default -- so Discover opens on the logs
rather than on a setup page. Grafana has an Elasticsearch datasource pointed at
the same indices, with `message` and `log.level` named, which is what makes its
Explore view render them as logs rather than as rows of JSON.

Two dashboards come with it, loaded by `sh scripts/kibana-load.sh` from
`deploy/dev/kibana-dashboards.ndjson`:

| | |
|---|---|
| **Logs: overview** | volume over time by application, by level and by namespace; the busiest applications and noisiest containers; and which containers are logging errors |
| **Logs: HTTP requests** | requests, 4xx and 5xx; status over time; median and 95th-percentile duration; the most requested paths, and which application is serving -- and failing -- them |

The file is in Kibana's own export format, so the round trip works both ways:
change a dashboard in the UI, export it from Stack Management, and commit what
comes out.

#### OpenSearch

OpenSearch speaks the same `_bulk` and the same `filter_path`, so this sink
should work against it unchanged. It is not tested against one, and none of the
index-template behaviour above applies -- OpenSearch does not ship Elastic's
`logs-*-*` template, so the mapping is yours to define.

### Cloud Logging

```yaml
sinks:
  - name: gcp
    type: cloud_logging
```

That is the whole configuration on GKE. There is only one Cloud Logging, so the
endpoint has a correct default, and everything the entries have to say about
*where* they came from is either in the log file's path or available from the
GCE metadata server.

Each entry is stored with:

| field | from |
|---|---|
| `logName` | `projects/<project>/logs/stdout` or `.../stderr` |
| `resource` | type `k8s_container`, labelled with project, location, cluster, namespace, pod and container |
| `timestamp` | the container runtime's timestamp for the line |
| `severity` | the derived severity, in Cloud Logging's spelling; absent when unknown |
| `insertId` | `<node>-<inode>-<offset>` |
| `labels` | the node, as `compute.googleapis.com/resource_name`, whichever of `app`, `instance` and `component` the pod carries, each of `enrich.fields` it has a value for, whatever the agent had to do to the entry (`truncated`, `reassembled`, `joined_lines`), and any lifted field named in `label_fields` |
| `httpRequest` | an access log's method, url, protocol, status, sizes, latency, user agent, remote address and referer -- when the record is one |
| `trace`, `spanId`, `traceSampled`, `sourceLocation`, `operation` | the line's own `logging.googleapis.com/...` members, when it is JSON and carries them; see below |
| `textPayload` or `jsonPayload` | the message, or the message plus the fields lifted from it |

**An application's structured-logging members are the entry's.** A service written for
Cloud Logging's own agent says things about itself in members of its JSON line that Google
documents for the purpose, and expects them where that agent puts them:

| member of the line | becomes |
|---|---|
| `logging.googleapis.com/trace` | `trace`. An id on its own is written as `projects/<project>/traces/<id>`, which is the name that opens the trace; one already written in full is left as it is |
| `logging.googleapis.com/spanId` | `spanId` |
| `logging.googleapis.com/trace_sampled` | `traceSampled` |
| `logging.googleapis.com/sourceLocation` | `sourceLocation`: its `file`, `line` and `function` |
| `logging.googleapis.com/operation` | `operation`: its `id`, `producer`, `first` and `last` |
| `logging.googleapis.com/labels` | entry `labels`, beside the agent's own |

Each leaves the payload, so nothing is stored twice. The application's labels do not restate
one the agent gave the entry: the workload's `app`, `instance` and `component`, a name in
`enrich.fields`, a marker like `truncated`, and a name in `label_fields` keep the agent's value, since a map holds a key once
and the API refuses the whole request over a repeat. At most 32 are taken, with keys up to 512
bytes. A member that is not the shape its name promises -- a `sourceLocation` that is not an
object, a `trace_sampled` that is neither `true` nor `false`, a value cut at
`max_field_bytes` -- stays in the payload as the field it is. `logging.googleapis.com/insertId`
is not among them: the agent's own `insertId` is what makes a line read twice one entry.

**What entries share, the request says once.** `entries.write` takes a log name, a resource
and labels beside its entries, and gives them to every entry that carries none of its own --
the log name and the resource whole, the labels key by key, an entry's own value standing.
On a node, most of what an entry says its neighbours say too: the node label is every
entry's, the log is one of two, and the resource is the same two hundred bytes for every
line of a container. So each request names the resource of the container most of its
entries came from and the log most of them were written to, and carries the node label; an
entry states its own log or resource only where it differs from the request's. What Cloud
Logging stores is the entry in the table either way -- it is how Google's own client
libraries send a batch -- and the request is smaller for it: 265 bytes an entry rather than
571 when the batch is one busy container's Spring Boot lines, 423 rather than 536 when it is
drawn evenly from a hundred and ten containers. Every byte not sent is a byte not encrypted
as well. An entry is still held to the API's
256 KB limit as the entry that is stored, not as the bytes it was written in.

**The transport is `rest` or `grpc`, and the entries are the same either way.**

    sinks:
      - name: gcp
        type: cloud_logging
        transport: grpc

`rest` is the default: a JSON POST to `entries:write`, over HTTP/1.1. `grpc` is the API's
native transport -- protobuf over HTTP/2, which is what Google's own client libraries speak and
what the REST endpoint is transcoded into on their side. Nothing about *what* an entry says
changes: the same resource, the same labels, the same `insertId`, the same rules about which
fields become an `httpRequest` and which values are numbers.

What changes is the spelling, and in three places the protobuf one is more exact. `int64`
fields -- `httpRequest.requestSize` and `responseSize` -- are numbers rather than the strings
proto3's JSON mapping makes of them. `httpRequest.latency` is a real `Duration` rather than the
text `"1.500s"`. And the timestamp is seconds and nanoseconds rather than an RFC 3339 string the
server parses back, which is one rendering per record that no longer happens.

The verdict arrives differently too, and this is the part worth knowing when reading logs: over
gRPC a refused write is HTTP 200 with a status code in a *trailer*. A batch Cloud Logging cannot
accept comes back as `INVALID_ARGUMENT` rather than as `400`, and the agent's own messages name
the gRPC code. Which codes are retried is the same policy by another name -- `UNAVAILABLE`,
`RESOURCE_EXHAUSTED` and `DEADLINE_EXCEEDED` are retried, `UNAUTHENTICATED` and
`PERMISSION_DENIED` fetch a fresh token first, and `INVALID_ARGUMENT` or `NOT_FOUND` end the
batch because the same bytes would be refused the same way forever.

The transport is fixed when the sink is built, so a reload that changes `transport` makes the
sink anew, as one that changes any of its settings does (see [Reload](#reload)). A build without
HTTP/2 support refuses a `grpc` sink at
load rather than falling back to REST, for the same reason a build without TLS refuses an
`https` url: a sink that quietly used the other transport would still be delivering, and
impossible to notice.

The three markers are only present when they apply, because a label is billed
volume on every entry that carries one -- and `joined_lines` is a count rather
than a flag, since its presence already says the entry was joined. They are the
names the Loki and Elasticsearch sinks use, so "which of these was truncated"
is one question wherever it is asked.

**`label_fields` decides what is indexed.** Cloud Logging indexes `labels.*`
by default and leaves `jsonPayload.*` to a custom index on the log bucket that
nobody has configured, so a field you filter on every day is worth promoting:

```yaml
sinks:
  - name: gcp
    type: cloud_logging
    label_fields: [response_code]   # labels.response_code, indexed
```

It is the same setting the Loki sink uses and it is deliberately not a
default: labels are the indexed space, and putting a request id or a trace id
there is how an index stops being cheap. A promoted field leaves the payload
rather than appearing twice, and a field can be both a label and part of the
request below -- `response_code` indexed and `httpRequest.status` compared are
two different questions.

**A number is sent as a number.** A lifted value that plainly is one goes into
`jsonPayload` unquoted, so `jsonPayload.free_pct < 10` compares rather than
matching text; `true` and `false` go the same way. The rules are narrow on
purpose, because being wrong here changes what a value *is*: a leading zero
stays a string, since `007` is an identifier; more than fifteen integer digits
stays a string, since Cloud Logging holds a number as a double and a trace id
would come back a different number than it went in as; and anything with an
exponent, a unit or a second dot -- `1e5`, `31.2ms`, `1.2.3` -- is text. Labels
are unaffected: Cloud Logging's labels are a map of strings, so a promoted
`response_code` is `"503"` there and `503` in the payload.

**An access log is sent as a request.** Cloud Logging models one natively:
the viewer renders it as a request rather than as prose, and
`httpRequest.status >= 500` is a query rather than a string match. The
access-log parsers already lift every part, so the sink only has to say which
lifted name means which field -- and then leaves those fields out of the
payload rather than saying them twice, which is free because the message is
still the whole raw line.

Each value is checked before it is believed: a status is three digits, sizes
and latencies are whole numbers, a method is a short run of capitals. The
whole mapping is gated on a method or a status being present, which is what
keeps an application's `duration=31.2ms` out of a latency it never meant --
a line with neither is not an access log, whatever else it carries. Latency
is read as milliseconds, which is what the parsers that produce it write.

**`insertId` is what makes at-least-once delivery survivable.** Delivery
guarantees mean a record can be sent twice -- after a restart, or after a retry
whose response was lost. The identifier is built from the node, the file's
inode and the record's end offset, so the second copy carries the same one and
Cloud Logging discards it. That is also why it is a byte offset rather than a
counter: a counter starts again, a file position does not.

**Credentials come from the metadata server.** On GKE with Workload Identity,
the pod's Kubernetes service account maps to a Google service account and
`http://metadata.google.internal` hands out an access token already scoped to
it -- no key file, no JWT signing. The token is refreshed at 80% of its
lifetime. The service account needs `roles/logging.logWriter`.

While there is no token the sink **holds its records rather than dropping
them**: nothing is sent unauthenticated, and a cluster where Workload Identity
has not been set up yet backs up rather than loses data. It says so once, at
warning level, and again when a token arrives.

`project`, `cluster` and `location` override what the metadata server reports,
which is what makes the sink usable from a cluster that is not GKE -- there is
no `cluster-name` attribute to read on a plain Compute Engine instance, and
none at all off Google's infrastructure.

Failures are handled as in the table above. A `401` or `403` also discards the
token it was about and fetches another before the retry: tokens expire and IAM
bindings are edited while the agent is running, and a rejected token re-sent
until its own expiry would be an hour of failing for a binding that has
already been repaired.

Requests are capped at 1000 entries and just under 10 MB, which are the API's
own limits; `batch_entries` is clamped to the first.

**An entry above the API's 256 KB is cut to fit, and says so.** The limit is
on the entry as it is stored -- message, labels, resource and all -- so a line
as long as `input.max_line_bytes` allows by default is over it by its
envelope, and so is a much shorter line of bytes that JSON spells with six
characters each. Such an entry is sent with the `truncated` label, the one a
line cut at `max_line_bytes` carries, and with as much of itself as fits:

- the message gives way first, when it is large enough to: it keeps what the
  limit leaves, to within a few hundred bytes;
- otherwise lifted fields are left out, the largest first and each one whole,
  until the rest fits -- a value cut in the middle is a number or an object
  that no longer is one -- and the message gives up what they could not.

Each is counted in `logagent_gcp_entries_cut_total{sink}` and named in a
warning with its namespace, pod and container. An entry that is still too
large with no message and no fields -- its labels or its `httpRequest` alone
are past the limit -- is dropped, counted under `reason="too_large"` and
named the same way: the server would reject it, and there is nothing to be
done about it on the next attempt either.

The response is requested with `partialSuccess`, so an entry the server
dislikes does not fail the batch it happens to share a request with. Entries
refused that way are reported and are not retried. The answer wears the
status of one refused entry and lists the others; whichever status that is,
a list naming fewer entries than were sent is a write of the rest and is
counted as one. The list may be long -- a batch is up to a thousand entries
and each one refused is named. Over REST it is read up to a megabyte, and an
answer longer than that still settles its batch: the status says it would be
refused again, so every entry is counted as refused, and said to have been.
Over gRPC the list is one trailer, read whole up to 1 MiB as sent -- several
times what a thousand refusals come to. A header longer than that is an
answer that cannot be read at all, which is no verdict: the batch is held and
sent again, and the log says that the server's headers could not be decoded.

**What is sent again and what is not.** A batch is held and retried for as
long as the answer is about the moment, the credential or the call, and
given up when it is about the entries:

| | sent again | given up |
|---|---|---|
| `rest` | no answer at all, `3xx`, `408`, `409`, `429`, `499`, `5xx`; `401` and `403` behind a fresh token | every other `4xx` but `413` |
| `grpc` | no answer or no `grpc-status`, `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, `INTERNAL`, `UNKNOWN`, `CANCELLED`, `ABORTED`; `UNAUTHENTICATED` and `PERMISSION_DENIED` behind a fresh token | `INVALID_ARGUMENT`, `NOT_FOUND`, `FAILED_PRECONDITION`, `OUT_OF_RANGE`, `UNIMPLEMENTED` and the rest |

**A request called too large is halved, not dropped.** The API takes ten
megabytes in a request and the sink stays well under that, so a request
refused as too large was refused by something on the way that takes less --
an egress proxy, a gateway. Over REST that is a `413`; over gRPC a proxy's
HTTP `413`, which reads as `UNKNOWN`, or a server's `RESOURCE_EXHAUSTED` with
a message about size and no time to come back at. As long as the request
holds more than one entry it is not the entries' fault: they go again at
once, in requests of half the entries and half the bytes, and the bytes are
remembered. Requests taken with none refused that way raise the ceiling
again, one doubling every five seconds, back to where it started, so a proxy
that refused for a while does not hold requests small for the life of the
process. Each refusal is a warning, and each climb is said at info. An entry
refused on its own is too large itself, and is dropped under
`reason="too_large"` with an error naming its namespace, pod and container --
the first in a minute in full, the rest of that minute as a count.

A line the runtime did not write as CRI -- torn by a crash, usually -- has
no timestamp of its own and is given that of the last line of its file that
had one, so the entry carries the same `timestamp` and `insertId` whenever
and however often the file is read. The `insertId` is built from the node,
the file's inode and creation time, the runtime's time on the record's first
line, and the record's offset -- the same as an Elasticsearch document's
`_id`, and the same whichever run reads the record.

#### Trust anchors

`logging.googleapis.com` is HTTPS and nothing else, so the sink needs a trust
anchor and there is no system trust store in a `FROM scratch` image. Google's
own roots -- Google Trust Services R1 to R4 and the GlobalSign roots that
cross-sign them -- are therefore **compiled into the binary**: `src/cacerts.pem`,
written from the build host's Mozilla bundle by `scripts/mkcacerts.sh` and
embedded as it is.

`ca_file` replaces them, which is the escape hatch for a proxy that re-signs
TLS. `insecure: true` skips verification entirely and exists for pointing the
sink at a local stub.

**A note on cost.** If this sink is enabled on GKE, turn off the managed
logging agent for workloads (`--logging=SYSTEM`), or every line is ingested and
billed twice.

### OpenTelemetry

```yaml
sinks:
  - name: otlp
    type: otlp
    url: http://otelcol.observability:4318
```

That is the whole configuration for a collector in the same cluster. The path
defaults to `/v1/logs`, the transport to OTLP/HTTP, and the body is gzipped.

This is the sink with the widest reach, and that is the reason to choose it:
OTLP is what a collector speaks and what every vendor behind one accepts, so
one sink is Grafana Cloud, Honeycomb, Datadog, Splunk, New Relic, Elastic or
ClickHouse depending only on where you point it.

#### Two transports, one message

`transport: http` posts an `ExportLogsServiceRequest` to `/v1/logs` as
`application/x-protobuf`. `transport: grpc` sends the identical bytes to
`LogsService/Export`. Nothing about the message differs — only the envelope.

```yaml
    url: http://otelcol.observability:4317
    transport: grpc
```

HTTP is the default because it is the transport every build can speak. gRPC
needs the HTTP/2 support that `H2=1` compiles in; without it `transport: grpc`
is refused at load rather than quietly downgraded, because a sink that used the
other transport would still be delivering and would be impossible to notice.

Collectors listen on 4317 for gRPC and 4318 for HTTP by convention. If the URL
names a path, it is used as given; if it names only a host and port, `/v1/logs`
is appended.

#### What a record becomes

A request is grouped: `ResourceLogs` carries one `Resource` and the records
that share it, so a batch spanning two containers is two groups and the pod
identity is written once per group rather than once per record.

The `Resource` — what is true of the file:

| attribute | from |
|---|---|
| `k8s.namespace.name`, `k8s.pod.name`, `k8s.pod.uid`, `k8s.container.name` | the log file's path |
| `k8s.node.name` | `$NODE_NAME` |
| `k8s.cluster.name` | the `cluster` setting, when given |
| `service.name` | the pod's `app` label, falling back to the container name |
| `service.namespace`, `service.instance.id` | the namespace and the `instance` label |
| `k8s.workload.component` | the pod's `component` label |
| `k8s.pod.label.<name>` | each of `enrich.fields` the pod has a value for |
| whatever `resource_attributes` lists | you |

A Resource has each attribute once. A `resource_attributes` entry by one of
the names above is refused when the file is read -- `k8s.cluster.name` only
beside `cluster`, which is the same attribute said twice.

The `LogRecord` — what is true of the line:

| field or attribute | from |
|---|---|
| `time_unix_nano` | the record's timestamp, unrounded |
| `severity_number`, `severity_text` | the severity, when one was determined |
| `body` | the message; see `body:` below |
| `log.iostream`, `log.file.path` | `stdout`/`stderr`, and the file |
| `log.record.truncated`, `.reassembled`, `.joined_lines` | what the agent had to do to the entry |
| `trace_id`, `span_id` | promoted out of the lifted fields; see below |
| every other lifted field | as a string attribute |

`log.iostream` and `log.file.path` are *record* attributes and not resource
ones. The semantic conventions say so and they are right: two streams of one
container share a `Resource` and differ by exactly these.

Every attribute value is a string. A lifted field arrives at a sink as text —
the parser records a key and a value and no type — so emitting `int_value` for
something that looks like a number would be the sink guessing.

The severity mapping is the specification's own, which is why `NOTICE` is
`INFO2` rather than something invented:

```
UNKNOWN 0 · TRACE 1 · DEBUG 5 · INFO 9 · NOTICE 10 · WARN 13 · ERROR 17 · FATAL 21
```

#### Trace correlation

A lifted field called `trace_id` or `traceId` becomes `LogRecord.trace_id`, and
`span_id` or `spanId` becomes `LogRecord.span_id`. That is what makes a log
line clickable from a trace in Grafana Tempo, Jaeger or Honeycomb, and it is
the strongest single reason to ship OTLP rather than JSON.

A value that is not one — the wrong length, not hex, or all zeroes, which OTLP
defines as *unset* — stays an ordinary string attribute. It is neither dropped
nor written as a link to a trace that does not exist.

#### `body`: what to do about a line that repeats itself

```yaml
    body: message
```

An access log lifted into thirty fields has a problem: it has no `message` key,
so the whole line stands in for one, and the record then carries the same text
twice — once as the body and once as thirty attributes.

| value | meaning |
|---|---|
| `line` | the record's text, always. The default, and what the other sinks do. |
| `message` | the text, unless it would repeat the attributes |
| `none` | no body at all |

`message` is careful about the case that matters: it drops the body only when
fields were lifted *and* no parser named a message *and* the fields hold all of
the line. A line nobody recognised keeps its text, because that text is the
only thing it has — dropping it there would turn "send less" into "lose the
record". So does a line whose fields hold less than it says: a value cut at
`max_field_bytes`, members past `max_fields`, a key that is repeated, empty or
over 128 bytes, a second `msg` or `time`.

#### Compression

```yaml
    compression: gzip     # the default
```

On by default, because an OTLP request repeats every attribute key on every
record -- which makes it bulky raw and extremely compressible.

How much it saves depends almost entirely on **how full the batches are**, and
the two measurements below are far apart for that reason alone. Both are real;
neither is the number to quote on its own.

Twenty thousand Envoy-shaped JSON lines, arriving fast enough to fill batches:

| | bytes/record |
|---|---|
| raw input | 564 |
| OTLP, uncompressed | 647 |
| OTLP + gzip | 30 |

The development cluster's own mixed traffic -- nginx, varnish, Java stack
traces, Istio access logs across several namespaces -- on nodes quiet enough
that `batch_timeout` closes a batch after about seven records:

| | bytes/record |
|---|---|
| OTLP, uncompressed | 450 |
| OTLP + gzip | 147 |

Twenty-one times against three. Seven records is very little for deflate to
work with: the gzip wrapper alone is eighteen bytes, and the match finder has
almost no history behind it before the member ends. A busy node sits nearer the
first table than the second, because its batches fill rather than time out --
so if the ratio matters more than delivery latency, `batch_timeout` is the
setting to reach for, not this one.

For comparison the Loki sink, whose format writes labels once per stream and is
already dense, manages 56 bytes a record with snappy on the first workload.

gzip is the default because every OTLP receiver accepts it: the specification
names no other. `compression: lz4` is the one worth asking for when the
receiver takes it -- the OpenTelemetry Collector does, and so does Loki's OTLP
endpoint -- because the compressor is most of what this sink costs. On the
development cluster's captured requests, compressed as the sink compresses
them and measured with the compiler the release is built with:

| | of the request | per second |
|---|---|---|
| gzip, mixed workloads | 6.4 -- 8.1% | 1.9 -- 2.9 GB |
| lz4, mixed workloads | 7.7 -- 9.7% | 6.3 -- 7.4 GB |
| gzip, one workload | 3.2% | 5.0 -- 5.2 GB |
| lz4, one workload | 4.2 -- 4.4% | 10.6 -- 11.0 GB |

Two to three times quicker for a fifth to two fifths more bytes. It is a
Content-Encoding, so it is OTLP/HTTP's alone: over gRPC the compression is
named in gRPC's own frames, where receivers take gzip, and `transport: grpc`
with `lz4` is refused at load, as is `lz4` on any other sink. Loki's OTLP
endpoint answers 400 to a snappy body, which is why the Loki sink's codec is
not offered here. `compression: none` turns it off, which is worth doing only
when something between here and the receiver is already compressing.

The request is compressed as it is encoded, and is never held whole
uncompressed. Records are encoded straight into the compressor's window and
compressed where they lie, a group's records going as ResourceLogs of 24 KB
each with gzip and 48 KB with lz4, every one carrying the group's Resource --
a receiver reads several with the same Resource exactly as it reads one. Each
is as large as it can be with the Resource before it still in the
compressor's reach, which keeps the cost on the wire to under one per cent
with lz4 and nothing measurable with gzip. So what the sink holds for a
request is the compressed request. The window -- 128 KB for gzip, and 256 KB
for lz4, whose blocks are linked so that each one's matches reach into the 64
KB before it -- is the process's, shared with every other sink (see [What is left is
the allocator](#what-is-left-is-the-allocator-not-the-settings)). With
`compression: none` the records are encoded into the request itself, which is
held whole, because that is what goes on the wire.

#### Credentials

OTLP has no header of its own for authentication — every backend names one.
So there are two settings, and which to use depends on whether the value is a
secret:

```yaml
    headers:
      x-scope-orgid: tenant-a          # in the ConfigMap
    header_file: /etc/otlp/headers     # from a Secret
```

`headers` holds literals and belongs in the ConfigMap beside the routing rules.
`header_file` names a file of `Name: value` lines, one per header, mounted from
a Secret — which is where an API key belongs:

```
x-honeycomb-team: hcaik_01j...
```

Blank lines and lines beginning with `#` are ignored. The file is re-read when
the receiver refuses the credential, so rotating one is a Secret update and not
a rollout. Both sets are sent on either transport; over gRPC they are metadata,
which is the same thing on the wire.

Nothing from either is ever logged. The file's *name* is, because that is what
an operator has to go and look at.

#### What happens when an export fails

The specification names four retryable HTTP statuses — 429, 502, 503 and 504 —
and calls everything else permanent, 400 in particular, on the grounds that a
request the receiver could not parse will not become parseable by being sent
again. A permanent refusal drops the batch, counts it, and logs what the
receiver said. `408` is held and sent again too: no receiver says it, a proxy
in front of one does when the request came too slowly to be read, and nothing
of it reached the receiver. Over gRPC a proxy's `408` reads as `UNAVAILABLE`.

Over gRPC the retryable set is `CANCELLED`, `DEADLINE_EXCEEDED`, `ABORTED`,
`OUT_OF_RANGE`, `UNAVAILABLE`, `DATA_LOSS`, and `RESOURCE_EXHAUSTED` only when
the server attached a retry delay. This is deliberately *not* the set
the Cloud Logging sink uses; the two APIs disagree about several codes and
each is right about its own. A call that came back with no `grpc-status` at
all is not on either list because it is not a status: the receiver did not
say the batch was bad, something between here and it ended the call, and the
batch is held and sent again.

**A record heavier than a request may be is cut to fit, and says so.** A
request is kept to 3 MiB, under the 4 MiB a collector takes by default, and a
record up to that goes whole, in a request of its own if it must. Only
`input.max_line_bytes` or `input.max_record_bytes` raised well past their
256 KiB let through one heavier: some 3 MiB of line or joined record, or 1 MiB
of bytes that are not UTF-8, which go as three each. That one goes alone, with
as much of its body as fits and with `log.record.truncated: "true"`, the
attribute a line cut at `input.max_line_bytes` carries. It is counted in
`logagent_otlp_records_cut_total{sink}` and named in a warning with its
namespace, pod and container.

**A request called too large is halved, not dropped.** An ingress with a
megabyte's patience in front of a collector that would take four answers
`413`; a gRPC server says `RESOURCE_EXHAUSTED` with a message about size and
no time to come back at. Neither is the records' fault as long as there is
more than one of them: they go again in requests of half the weight, in the
order they were taken and ahead of anything read since, and the weight is
remembered until requests have been taken with none refused that way: then
it climbs back, one doubling every five seconds, to where it started. A
record refused on its own is the one thing too large, and is dropped under
`reason="too_large"`.

`401` and `403` are one departure from the specification's list. It calls them
permanent, and for a request that is genuinely wrong it is right — but the
request is not what is wrong here, the header is, and a header is fixed by a
Secret rotation or a configuration change. The sink holds the batch and
retries, on both transports and whichever setting the headers came from: with
`header_file` it re-reads the file before every attempt, so the rotated value
is picked up without a restart; with `headers` it simply waits, and says so
once. That is the same trade the Elasticsearch and Cloud Logging sinks make:
logs dropped over a credential that has already been fixed do not come back.

A `3xx` is the other. It is not a verdict on the batch at all but on the url —
an ingress answering `http` with "go to `https`" — so the batch is held like an
outage and the retry line names where the receiver pointed. Over gRPC there is
no such thing; a proxy that redirects a gRPC call has already failed it.

#### A partial success is final

A receiver may take the request and refuse some of the records in it. It says
*how many* and never *which*, and the specification is explicit that a partial
success must not be retried — so those records are gone.

They are counted as dropped, never as sent, and
`logagent_otlp_records_rejected_total` counts them separately. A rising
rejection rate is the receiver telling you it will not take what it is being
given; the message it gave is in the agent's log. A partial success too long
to read (past 64 KB) cannot say how many: the batch is counted as sent, with
a warning that says so.

#### Sending straight to Loki

Loki 3 accepts OTLP natively, so the collector is optional:

```yaml
    url: http://loki.loki-dev:3100/otlp/v1/logs
```

Worth knowing before doing it: Loki promotes OTLP resource attributes to
*labels*, including `k8s.pod.name` and `k8s.pod.uid`. That is the per-deploy
stream cardinality the native Loki sink's `labels` setting exists to avoid — a
new stream per rollout, forever. A collector in between can drop or demote
attributes before Loki sees them; going direct, Loki's own `otlp_config` is the
only place to do it. For Loki and nothing else, the `loki` sink is the better
choice.

#### Which keys do not apply

`labels`, `label_fields`, `tenant`, `structured_metadata`, `index` and the
Elasticsearch credentials are accepted on any sink — the configuration binder
is type-blind — and this sink ignores all of them. OTLP has no index and no
distinction between an indexed field and an unindexed one: every lifted field
is already an attribute.

## Routing

Rules are ordered and **the first match wins** — the rule firewalls and ingress controllers
use, and unlike "most specific wins" it can be read top to bottom. Each rule either names
`sinks` or sets `action: drop`.

```yaml
routes:
  - { match: { annotation: "logagent.dev/exclude=true" }, action: drop }
  - { match: { namespace: "prod-*", min_severity: warn }, sinks: [loki, gcp] }
  - { match: { namespace: "prod-*" }, sinks: [loki] }
  - { match: {}, sinks: [loki] }
```

A record that matches nothing is dropped and counted under
`logagent_records_dropped_total{reason="no_matching_route"}`. Dropping by default is a
defensible choice; doing it by accident is not, so watch that counter if you leave out the
catch-all.

### A container nothing can deliver is not read

`action: drop` still costs the read, the parse and the copy before the record is thrown away,
which for a chatty sidecar nobody collects is the largest thing the agent does for no result. So
when the rules can be *proved* to discard every record a container could produce, its log file is
not opened at all — no descriptor, no inotify watch, no reads.

It is a proof, not a guess. The merged rule table is walked in evaluation order: a rule that
cannot apply to the file is skipped; a rule that could apply and does not drop settles it, because
some record might be delivered; only a rule that *certainly* applies and drops proves the case.
Anything undecidable counts as "could apply" — a label the pod cache cannot answer for, and every
rule testing something that varies per record, since `min_severity: error` discards only some of
what a container writes. So does the sink annotation of a pod the cache cannot answer for, which
could name a destination whatever the table says: a pod deleted while its file is still being read
keeps being read, and the rest of the file goes where its annotation last sent it.

    routes:
      - { match: { container: istio-proxy }, action: drop }   # not read at all
      - { match: { container: envoy, min_severity: error }, action: drop }   # still read
      - { match: {}, sinks: [loki] }

A pod annotated `logagent.dev/sinks: none` is the same proof by another route, and the one that
saves the most: it asks for nothing to be shipped.

**Two things it deliberately does not do.** Falling off the end of the table is *not* treated as
proof, even though such records are dropped as unrouted: "I told you to discard this" and "you
forgot to write a rule" look identical to the engine and mean opposite things to an operator, and
`logagent_records_dropped_total{reason="no_matching_route"}` is what makes the second visible. And
`logagent_files_unrouted` is a gauge of its own rather than a reason on the filter counter,
because "not read" has two very different explanations and the answer to "why isn't my file being
read" has to say which.

**The position is replaced by a mark, and re-matching starts at the end.** Lines produced while
the rules discarded them were explicitly not wanted, so no resume point is kept: the recorded
position is dropped when tailing stops, and when the rules match the container again reading
begins at the end of the file as it is then. Lifting a rule therefore gives you what the container
writes from that moment on, never a backlog of what you had asked to throw away. The one gap that
follows is the window between the rule changing and the next scan (`input.scan_interval`), whose
lines are not collected. A rule lifted while the agent is down widens it to the restart: the mark
records that the file was being discarded, not when that ended, so reading begins at the end of
the file as the restarted agent first finds it, and what the container wrote between the lift and
then is not collected.

What was read before the rule is still delivered, and until a sink has acknowledged it the file's
entry says what is owed: a *stop*, holding where those records begin and where the reading
stopped. An agent that stops in between — or is killed, or loses its node — reads that much again
when it is back, and nothing after it: none of what the rule discarded while the agent ran. What
is read again is routed by the routes in force then, as any line read again after a restart is,
so while they still discard the container it is dropped again, counted under
`logagent_records_dropped_total{reason="routing_rule"}`; a collection switched off
([`collect: false`](#logconfigs-per-application-configuration-by-custom-resource)) holds none of
it back. A rule lifted while those records are still on their way is noticed by the next scan all
the same: reading resumes where the file ended then, as soon as they are acknowledged — or, after
a restart, as soon as they are read again — so a sink outage that holds them up does not stretch
the gap.

These decisions — a file stopped, a stop that has nothing left to owe, a rule lifted — are written
to the position file the moment they are made, not at the next `checkpoint.interval`: a kill in
between would otherwise come back to the file as the decision before found it, and read what the
rule discarded or skip what its lifting let through.

What takes the position's place in the file is a *skip mark* — the same identity with the word
`skip` where an offset would be — and, while something is still owed, a *stop*. A file's identity
is its device, inode, creation time and path; the creation time is what tells a file from the
next one the filesystem hands its inode number, at the same path the next `0.log`, and is 0 where
the filesystem does not report one:

    logagent-positions 2 copies
    64516 148437036 3493974 1756886400123456789 /var/log/pods/prod_api-0_1f2e.../app/0.log
    skip 64516 148437400 1756886411000000000 /var/log/pods/prod_istio-0_2a3b.../istio-proxy/0.log
    stop 64516 148437512 20480 24576 0 1756886420000000000 /var/log/pods/prod_web-0_3c4d.../app/0.log

A stop is device, inode, where what is owed begins and ends, where the reading goes on once it is
delivered — 0 while the rules still discard the container — creation time and path. Once nothing
is owed it becomes what it comes to: a mark, or a position where the reading goes on.

It is written because the decision has to outlive the process. Deleting the entry and nothing more
would leave a restart facing an inode it has no record of, which under `start_position: beginning`
is read from byte zero — the whole backlog the rule existed to discard, arriving by the one door
the decision did not cover. The mark closes it: a marked file is adopted at its end, whether the
rule was lifted a second ago or across a reboot. Reading it again turns the mark back into an
ordinary position, and the mark is collected like any other entry once the file is gone. A version
1 file, without the creation times, is still read, every time unknown; an older agent reads only
version 1 and treats a version 2 file as no position file at all, and one that reads version 2 but
does not know the word `stop` passes over the line and reads that file from byte zero — either
costs a replay and never a silent skip.

The word `copies` after the version says that the file keeps a mark on every
[compressed copy](#rotation) that was read. A version that does not know the word reads the
number and ignores the rest, and writes the line back without it; the next start of one that
does know it then marks the copies it finds rather than read them.

**A rule that discards only *some* of a file's lines changes none of this.** `min_severity`,
a `message` glob, a field or expression condition — anything decided per record — is not proof
about the file, so the file is opened and read as usual, the records are dropped one at a time
after parsing, and what the position file holds is an ordinary offset. Such a file resumes exactly
where it was, and lines written while the agent was down are still collected.

Set `input.skip_unrouted: false` to turn the whole thing off and go back to reading and
discarding, which is what the drop counters measure.

### What routing costs

The table is not walked as it is written, rule after rule, for every record. It is made into a
small program, as the [edit rules](#what-the-rules-cost) are, and a record is run through that.

- **A program for each file, with its pod as a constant.** What a rule says of the namespace,
  the pod, the container, the labels, the annotations, the owner and the namespace's labels is
  decided when the program is made. A rule the pod cannot meet is not in the file's program, and
  one it always meets has no test left in it. For most files that settles everything: one rule
  takes every record, and a record is asked nothing at all.
- **One program for every file, where no rule names a pod.** A table that routes by severity,
  by fields and by the message alone is made once when it changes, and no file keeps a copy.
- **Made again only for a reason.** When the table changes: a reload, pushed overrides, a
  LogConfig. And, for a program whose making asked the pod cache anything, when that pod
  changes, not when some other pod on the node does. `logagent_route_programs_built_total`
  counts the makings.

Inside a program a record pays for what it can still decide, and a long table is not a long
walk:

- **Stream and severity** are one comparison, whatever the rules ask of them.
- **Rules for a text are found, not tried.** A rule for a field's value (`tenant=acme`), for how
  a field or the message begins (`path=/api/*`) or ends (`logger=*.PaymentService`), or for a
  phrase either holds (`message: "*connection refused*"`) is looked up by that text, and the
  record goes straight to the first rule, in the table's order, that it can be the rule's.
  Rules for different fields are looked up together. What such rules cost does not grow with
  how many there are: five hundred tenants cost a record what five do.
  - A *value* is one lookup.
  - *Beginnings* may be of any lengths -- `/api/*`, `/api/v1/*`, `/api/v1/orders/*` -- and the
    value is read once for all of them, with a lookup at each length some rule has; *ends* the
    same, read from the end. A value under several of the rules' beginnings is put to those
    rules alone, earliest first.
  - *Phrases* are found in one reading of the text, whatever their number: by a few bytes of
    each that the other phrases do not have, with most of the text passed over a byte at a
    time on the word of a small filter of bits.
- **The rest are tried in their turn**: a number against a bound (`where: "code >= 500"`), a
  pattern with a `?`, a phrase of fewer than three bytes, and rules that test the severity
  alone. A number is read once however many bounds it is compared with, and what an earlier
  rule settled is not asked again: after `code >= 500` failed, `code < 500` is known. A handful
  of phrases -- fewer than eight for one field -- are tried in turn too, which is cheaper than
  reading the text for them, and so is a run of fewer than four rules that could be found.
- **The first match still wins.** A rule that is found is the first the record can be the
  rule's; where its other tests fail, the record goes on to the next, in order, and a rule
  written between two that are found keeps its place.

Measured as instructions a record, under callgrind with the builder's compiler, on records of
twelve fields from a pod in `payments`:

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

Making a program costs one to three hundred instructions for each rule the pod settles and two
to four thousand for each it does not -- the ranges of one number the most, some seventeen
thousand each -- paid when the table or the pod changes, not for a record. A program has room
for some 65,000 steps, three for a rule of one test; a table too long for one -- twenty thousand
rules and more -- is tried as it is written, with the same answers.
`tools/perf/bench/route/cg.sh` is the measurement.

## Redaction

The agent is the last chokepoint on the node: past `pipeline_emit` a record is immutable, shared
by every sink that routed it, and on its way into systems whose whole point is to remember. A
password that reaches Loki is a password with a retention period. `redact:` masks sensitive
values before that record exists, replacing each one with the fixed marker `[REDACTED]`.

```yaml
redact:
  keys: [password, secret, token, api_key, authorization]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
  rules:
    - match: { namespace: vault }   # path identity only, like multiline rules
      keys: []                      # empty lists are the opt-out: this
      shapes: []                    # workload's operational log stays readable
```

Detection is two mechanisms, both fixed-shape scanners in the house style — there is no regex
engine here, for the reason the parsing sections give.

**Keys** mask the value of any pair whose key names a secret, wherever pairs appear: a lifted
JSON or logfmt field, and `key=value`, `key: value` or `"key":"value"` spelled out inside
message text -- also where that text is a string somebody serialised, a request body logged as
a member of a JSON line, and every quote wears a backslash: `\"key\":\"value\"` and
`key=\"value\"`, through three rounds of escaping. A key matches case-insensitively, as the whole token or as its tail after a `-`,
`_` or `.` — so `password` covers `DB_PASSWORD` and `user.password`, and `api_key` covers
`X-Api-Key` (`-` and `_` match each other) — but never as a bare substring: `auth` does not fire
inside `oauth`. Masking the lifted fields matters as much as the message: the sinks serialise
them, and a `password=` pair the parser lifted would otherwise leave through the side door.

A pair is not always written tight, and a key is not always a bare word. These are all pairs:

| spelling | where it comes from |
|---|---|
| `"key" : "value"`, `key = value` | blanks round the separator: Jackson's pretty printer, INI, TOML, HCL |
| `"key"=>"value"`, `:key => 'value'` | a rocket: Ruby, PHP, Elixir |
| `'key': 'value'` | apostrophes round the key: Python's `dict` repr |
| `user[key]=value`, `{"user[key]":"value"}` | a form body's brackets: Rails, PHP; also as a JSON key, and as a lifted field's name |
| `\nKEY=value`, `\t"key":"value"` | an escape's letter against the key, in text that was serialised |
| `\u0026key=value` | a JSON `\uXXXX` escape in front of the key: Go's encoder writes `&`, `<` and `>` so, and a query string in a JSON line has its pairs behind `\u0026` |
| `\x1b[36mkey=\x1b[0mvalue` | a terminal colour code in front of the key, the separator or the value: loggers colour what they write when it is piped too |
| `key:` and the value on the next line | a value past a line break and its indentation, or a YAML block scalar (`key: \|`) whose every line is the value; an escaped break (`\n`) with nothing indented behind it is part of the value |
| `some.long.property.name.key=value` | a name longer than a key may be, whose last segment is the key |

**How far a value reaches.** A quoted value ends at its closing quote. An unquoted one ends at
white space or a line break, at a quote, at a closing brace or parenthesis -- and at a comma, a
semicolon or an ampersand only where that character separates: `password=p@ss,w0rd!` is one
value, while `a=1, b=2`, `a=1&b=2` and `name=bob, password=x` are lists of pairs. Beyond that:

- **what comes wrapped is taken whole** -- `["a","b"]`, `{"k":"v"}`, `Some("x")`, `b'x'` --
  to the closer that balances it, so a list of header values or a nested object under a
  secret's name is masked as one;
- **a header's value is everything the header says**: `Authorization: Token …`,
  `ApiKey …`, `Negotiate …` are masked with their scheme as `Bearer …` is; a `Cookie` and a
  `Set-Cookie` with every cookie and attribute behind the first; a `Digest` with its fields.
  The next header -- a name and a colon -- is where it ends.

**A match hides nothing.** The text of a masked value, and whatever is glued on behind it, is
scanned like any other: `token=x_db_password: "y"` is a value and then the pair that follows
it, and both values are masked; a credential glued into a key, or a key glued to the end of
a credential, is each found as what it is.

**Shapes** recognise credentials that carry their own evidence, no key name in sight:

| shape | what it recognises |
|---|---|
| `bearer` | `Bearer <token>` and `Basic <token>` — the scheme word survives, the token goes, however many spaces or tabs stand between them and with a `/`, `+` or `=` an encoder escaped (`\/`, `\u002B`) inside it; a token under 16 bytes is prose, not a credential, unless it follows `Basic` and decodes to a user, a colon and a password (`cm9vdDpyb290` is `root:root`) |
| `jwt` | a compact JWT — both leading segments must open with `eyJ`, which is what keeps ordinary base64 out; a truncated two-segment token still matches |
| `aws_key` | an AWS access key ID: `AKIA` plus exactly sixteen of `[A-Z0-9]`, word-bounded |
| `gcp_key` | a GCP API key (`AIza` + 35), an OAuth access token (`ya29.` + a long run), a GCS HMAC access ID for the S3-interoperable API (`GOOG1` + 20 or more) |
| `pem` | `-----BEGIN … PRIVATE KEY-----` through its END armor, a PGP block's `PRIVATE KEY BLOCK-----` included — certificates are left alone; a GCP service-account JSON key is caught here, via its `private_key` value. Recognising a block spelled across lines needs the joiner: with no multiline joining, only the BEGIN line itself is masked, and the body lines carry nothing a scanner can recognise |

A shape is recognised wherever no letter or digit stands in front of it: at the start of a
token, behind any `-`, `_` or `.` inside one, however long the token is and wherever in it
the separator falls, and behind a colour code, a `\uXXXX` escape or an escaped line break or
tab (`\n`, `\r`, `\t`) -- a private key after a certificate in a serialised bundle, a token on
the line after a word. A credential glued onto an identifier -- `trace-<sixty hex digits>-AKIA…`,
`prefix.eyJ…` -- is found at its own boundary.

**Every ambiguity resolves toward masking.** An unterminated quote masks to the end of the
text; a PEM block whose END armor was cut off by a size limit masks everything after BEGIN;
more than 64 hits in one record mask from the last one through to the end; an allocation
failure mid-rewrite replaces the whole value. Over-masking costs a reader a value; the other
direction costs a credential rotation.

**Routing runs after redaction.** A `message:` glob or a `where:` expression sees what the
sinks will see, so a rule cannot match on a secret — and a rule that globbed for one stops
matching, which is the point. The same goes for a sink's `label_fields`: a redacted field named
there becomes a `[REDACTED]` stream label, collapsing its cardinality to one, which is what
should happen to a label that was leaking.

**Rules match on path identity only** — namespace, pod, container — like multiline rules and
for the same reason: the answer is memoised per file, before pod metadata is guaranteed to
exist. An override inherits the default's lists and replaces whichever it restates; restating
one as empty is how a workload opts out.

The cost is one gated linear scan per record — first-byte gates, bounded walks, no
backtracking — and a record with nothing to mask allocates and copies nothing. It is linear
whatever the line says: a quarter of a megabyte of near-misses, each opening like a credential
and none of them one, costs the same walk as a quarter of a megabyte of anything else. With
the thirteen keys and five shapes of `deploy/gke/agent.yaml` that walk is about a seventh of
the instructions a JSON line costs on its way to Cloud Logging and a quarter of a Spring Boot
line's, TLS not counted. The masked
values are counted by `logagent_redactions_total`, which carries the workload labels when
`enrich.workload_metrics` is on: "which workload is leaking secrets into its logs" is the
question this section exists to make answerable. Per-application redaction through LogConfig
resources is a planned follow-up; today the section lives in the ConfigMap alone.

## Editing fields

`edit:` changes the fields of a record before it is routed: a field is removed, renamed, or
set. It is for the fields nobody wants to pay to store, the ones two teams spell differently,
and the constant a dashboard wants on every record of one workload. A rule can also give a
record its severity.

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
| `match` | a [match block](#match-blocks), with everything a route can test: the pod's names, its labels, annotations, owner and its namespace's labels, the record's stream, severity, fields and message, and a `where:` expression. Left out, the rule applies to every record |
| `remove` | a list of field names, or of globs over names: `"debug_*"` removes every field whose name begins so |
| `rename` | `old: new`. A record with no field `old` is left as it is. One that already has a field `new` loses it to the renamed one: no record has two fields of one name |
| `set` | `name: value`. The value is the text written, not an expression, and a field already there has its value replaced |
| `severity` | a severity, spelled as `min_severity` takes one: the record's severity from here on, whatever it had -- written in the line, or [inferred](#parsing-lines-that-are-not-json) from a status code |
| `default_severity` | the same, for a record that has none: a severity the line gave, or the agent inferred, stays |

A rule has at least one of `remove`, `rename`, `set`, `severity` and `default_severity`, and
not both of the last two.

**A severity for the lines that name none.** The agent gives a record a severity only where the
line says one, or where a status code or a crash says it (see
[Parsing lines that are not JSON](#parsing-lines-that-are-not-json)); it never takes one from
the stream, because a great many programs write all they have to stderr -- Go's `log`
package, klog, Python's default handler -- and every one of those lines would be an error.
Where a workload is known to use the streams that way, a rule says so:

```yaml
edit:
  - match: { namespace: payments, stream: stderr }
    default_severity: error
  - match: { namespace: payments, stream: stdout }
    default_severity: info
  - match: { where: "status >= 500 || response_code >= 500" }
    severity: warn        # an upstream's 5xx is not this service failing
```

The third rule replaces what a status code gave, and the severity an application wrote as
well: the match decides which records. nginx lifts the code as `status` and Envoy as
`response_code`. The severity is set after the rule's fields are changed; the rules after it,
the routes' `min_severity` and `where`, the sinks and the `level` label of the agent's own
metrics all see the severity the rules left. It is not a field, and is not counted in
`logagent_fields_edited_total`.

**Every rule that matches is applied, in the order written**, each to the record as the rules
before it left it. So a rule can test a field an earlier rule set, and a field an earlier rule
removed is gone for the rules after it. Within one rule the order is fixed: `remove`, then
`rename`, then `set`; and the renames of a rule are made in the order they are written, so
`{ a: b, b: c }` leaves what `a` held under `c`. A rename that brings a value back to the
name it had -- `{ a: b, b: a }` -- moves nothing and loses what `b` held, and is refused; a
swap takes a spare name, `{ a: spare, b: a, spare: b }`.

**The fields are the ones lifted out of the line** by a parser (see [Parsing](#parsing)), and
whatever a rule before set. The message, the severity, the timestamp and what the sinks write
about the pod -- its namespace, its labels,
[`enrich.fields`](#more-of-a-pod-on-every-record) -- are not fields in this sense, and of them
only the severity is changed here, by `severity` and `default_severity`. With `parse.json.lift_fields: false` there is nothing to edit but what the rules
themselves set.

A member the parser takes as the severity, the time or the message -- one of
`parse.json.severity_keys`, `time_keys` and `message_keys`, so `level`, `lvl`, `ts`, `msg` and
the like -- is never a field, whatever it held. A rule that removes or renames a field of such
a name would find none on any line, and is refused, unless a rule of the section makes a field
of that name with `set` or as the new name of a `rename`.

**The message is not edited, and a line with no message key is its own message.** A JSON line
that has none of `parse.json.message_keys` is sent whole as the record's text, beside the
fields lifted out of it: a field removed here is then gone from the fields and still in that
text, at every sink. Where the value itself must not be stored, mask it with
[redaction](#redaction), which works on the text as well as on the fields.

**Edits run after redaction and before routing.** A rule sees a masked value as `[REDACTED]`
and never the secret. A route's `field:` condition, its `where:` and a sink's `label_fields`
see the fields as the rules left them, which is what makes "mark it here, route on the mark
there" work:

```yaml
edit:
  - match: { message: "*healthz*" }
    set: { probe: "1" }
routes:
  - { match: { field: "probe=1" }, action: drop }
  - { match: {}, sinks: [loki] }
```

**A condition about a pod that is not known yet does not hold.** A rule that names a label, an
annotation, an owner or a namespace's label applies to a pod's records once the pod cache
knows the pod -- as a route does -- and until then the record goes on without that rule's
changes. Rules that name only the record, or the namespace, pod and container names, wait for
nothing.

**The limits are checked when the file is loaded.** At most 1024 rules, and at most 64
removals, renames and sets in one of them. A name is 1 to 128 bytes with no control character
in it -- what is removed or renamed as much as what a field is called -- and a value that is
set is no longer than `parse.json.max_field_bytes`. A record holds 128 fields, so the fields
the rules can add to one record and `parse.json.max_fields` have to come to 128 at most
together -- which is what lets a `set` always find room. A `set` adds a field where the record
has none of that name: each name once, and once more for each time a `rename` has moved the
field away before the name is set again.

`logagent_fields_edited_total` counts the fields removed, renamed and set on records that went
on to a sink, and carries the workload labels when `enrich.workload_metrics` is on. The section
is read again by a reload, and applies from the next line of a file already being read.
LogConfig resources carry edit rules too, which apply after these: see
[LogConfigs](#logconfigs-per-application-configuration-by-custom-resource).

### What the rules cost

The rules are not walked as they are written, one after another, for every record. They are
made into a small program, and a record is run through that.

- **A program for each file, with its pod as a constant.** What a rule says of the namespace,
  the pod, the container, the labels, the annotations, the owner and the namespace's labels is
  decided when the program is made. A rule the pod cannot meet is not in the file's program,
  and one it always meets has no test left in it. Of 300 rules written for thirty teams, a file
  runs its own few; a file no rule is about runs nothing.
- **One program for every file, where no rule names a pod.** `remove: [trace_flags]` for
  everybody is made once when the configuration is loaded, and no file keeps a copy.
- **Made again only for a reason.** When the rules change. And, for a program whose making
  asked the pod cache anything, when that pod changes -- its labels, its annotations, its
  namespace's labels -- and not when some other pod on the node does. A file in `shop` whose
  only label rules are `payments`' never asked, and is never made again for a pod.
  `logagent_edit_programs_built_total` counts the makings, and `logagent_edit_rules` the
  rules they are made from: a count that rises with nothing changing is programs made over
  and over, which is what the rules then cost.
- **Rules that fit no program are walked as written.** A program holds 4096 distinct field
  names and some 65,000 steps, which rules within the limits below can still exceed. The
  agent then says so once, in a warning, counts no program as made, and takes each record
  through the rules one after another: the same result, for more work. The routing table is
  treated the same way.

Inside a program, a record pays for what it can still decide:

- The record's fields are gone through once, for every name any rule asks about; what is
  removed from every record is removed in that same pass. A field no rule names is passed by
  the length of its name alone, most of the time; one of a length some rule's name has is
  compared with that name eight bytes at a time.
- Where the rules begin by asking about one field -- `level=error`, a `logger` -- that field
  alone is looked for first, and a record it sends away has its other fields left unread. That
  pays for a file whose records are mostly sent away and costs a second look for the others, so
  each file keeps count: where it does not pay, the file's records are read the ordinary way,
  and one in sixty-four tries again.
- A field compared with one value after another -- a hundred rules, each for one `logger` --
  is looked up among them once. A number compared with one bound after another is read once.
- The names one rule removes are taken out by one step, however many they are.
- What an earlier test settled is not asked again. After `code >= 500` held, `code >= 400` is
  not tested and `code < 300` is known to fail; after `path=/api/*` failed, `path=/api/v1/*`
  is passed over. The same goes for a field a rule before removed or set.
- Rules for another stream or severity cost one comparison together, and a record they all
  pass over is not looked at beyond that.

Measured as instructions a record, under callgrind with the builder's compiler, on records
of twelve fields:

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

Making a program costs from two thousand instructions to a few hundred thousand, the long
tables of rules about one field the most, and it is paid when the rules or the pod change, not
for a record. `tools/perf/bench/edit/cg.sh` is the measurement.

## Filtering which files are read

`input.exclude` wins over `input.include`, and an empty include list means "everything".

```yaml
input:
  include:
    - { namespace: "prod-*" }
    - { label: "logging=enabled" }
  exclude:
    - { container: istio-proxy }
    - { annotation: "logagent.dev/exclude" }
```

An excluded container costs nothing at all: no descriptor, no inotify watch, no reads. Filters
are re-evaluated on every directory scan, so editing a pod's labels takes effect without a
restart.

A file that *starts* failing the filter stops there: no more of it is read, and the descriptor and
the watch are released. It is not drained to the end first: the filter is a pause, not a
discard. The file keeps its position, what the container writes meanwhile stays in it, and a
filter that lets the file back in resumes it at that position. A multiline entry already being
joined is emitted as far as it goes; a line whose newline has not been read yet, or a record the
runtime split that has not ended, is let go of instead and read again whole when the file
resumes — shipped now, it would arrive cut short, with its rest a record of its own.

### Where pod metadata comes from

```yaml
enrich:
  kubernetes:
    enabled: true
    source: apiserver        # apiserver | control_plane
```

**`apiserver`** (the default) is one LIST and WATCH per agent, selected on this node. That is
the same shape the kubelet on the node already runs, and `spec.nodeName` is an indexed trigger,
so the watches themselves are cheap. The list is the part that costs, and what keeps it cheap
is `resourceVersion=0`: without it the apiserver treats the list as a consistent read, goes to
etcd, and range-scans *every pod in the cluster* before applying the field selector. With it the
list is served from the apiserver's watch cache and costs etcd nothing.

**`control_plane`** points the agent at a `logagent --control-plane` deployment that watches the
whole cluster once and streams this node its slice.

```yaml
enrich:
  kubernetes:
    source: control_plane
    control_plane:
      endpoint: logagent-control-plane.logagent-dev:9551
      token_file: /etc/logagent-cp/token
```

`endpoint` is required with this source: a configuration that chooses it without one is refused,
by `-t` too, rather than start agents with no pod metadata.

Three things are worth understanding before choosing it.

*It is not mainly a load fix.* The apiserver cost of the `apiserver` source is the list, and
`resourceVersion=0` is what makes that cheap. What the control plane buys is that agents need no
pod RBAC at all — two pods may list every pod in the cluster instead of two hundred — and that
there is somewhere to put a watch on a resource an agent cannot watch for itself. It costs a
component, a dependency on the agent's startup path, and a second thing that can be down.

*An outage degrades, it does not stop.* The agent keeps its cache and keeps shipping; it never
falls back to the apiserver, because every agent doing that at once is the thing being avoided.
A pod that appears during an outage is genuinely unknown, so a filter that asks about its labels
defers the file — lossless, since the offset is remembered, but nothing ships from it until the
control plane returns. Watch `logagent_cp_client_stale_seconds`: serving stale metadata for ever
while looking healthy is the failure this arrangement introduces, and it is invisible without it.

*Roll the binary before the ConfigMap.* An unknown key is a fatal startup error, so a ConfigMap
carrying `source:` in front of an older binary stops log collection rather than degrading it.

The control plane's own settings live under a top-level `control_plane:` block, which is ignored
in agent mode — one configuration shape serves both roles, so a typo fails on both.

### The subscription the agents connect to

    control_plane:
      listen: 0.0.0.0:9551        # where agents subscribe; this is the default
      token_file: /etc/logagent-cp/token
      max_subscribers: 256        # slots; 1-8192
      keepalive: 20s              # 1s-1m; an agent gives up on 90s of silence
      subscriber_buffer: 1MB      # per subscriber; 64KB-64MB

`token_file` holds the bearer token an agent must present: its first line, read again for each
subscription — by the control plane to check it, and by an agent, from its own
`enrich.kubernetes.control_plane.token_file`, to present it. A Secret rotated in place is
therefore taken up without restarting anything. A subscription is checked when it is made, so
connected agents stay connected through a rotation; one that reconnects while the two mounts
disagree is refused and retries until the kubelet has updated both, which takes up to its sync
period, about a minute. The fan-out is plain HTTP, so the token crosses the pod network in the
clear on every subscription; a NetworkPolicy that keeps
the port to the agents, such as `deploy/dev/controlplane-networkpolicy.yaml`, is what stands
between it and anything else on the network. Without it the endpoint accepts
anyone who can reach the port, and reaching it is enough to be told which pods run where.

**The agents do not authenticate the control plane in turn.** Whatever answers on the
address they are given is taken for it, and what it pushes is applied: the overrides, the
compiled LogConfig rules — what is collected, how it is parsed and joined, which of the
configured sinks it goes to and what is dropped — and the pod metadata records are enriched
with. It cannot add a destination: a route names sinks, and the sinks are only ever the
agent's own configuration. It can drop or misfile what the agents collect, and label records
with pods that are not theirs. What stands in the way is who can make something answer on
that address — RBAC on Services, EndpointSlices and pods carrying the control plane's labels
in its namespace — and the same NetworkPolicy, which keeps the pod network between the two.

A node that goes without closing its connection — power lost, a partition — gives its slot
back within about a minute: the control plane probes a quiet connection, and what it sends on
one may go unacknowledged for a minute at most, its keepalive frames included. (The same holds
for every connection the agent's own listener accepts.)

**`max_subscribers` × `subscriber_buffer` is a memory number, not just a capacity one.** It is
what an entirely unresponsive fleet can cost this process: four hundred nodes at the default
buffer is 400 MB held on behalf of peers that have stopped reading. Set the slot count to the
node count with room for a rollout overlapping itself, and size the request from the product.

**`subscriber_buffer` bounds what has *not* drained, not what is sent.** Every write goes to the
socket immediately; only the part the kernel would not take is held. So it does not have to fit
a node's whole slice — sixty pods and 130 KB of frames go through a 64 KB buffer without
touching it — and sizing it against the largest node in the cluster is the mistake it invites.
Past the ceiling the subscriber is dropped rather than queued for: it reconnects and takes a
fresh snapshot, which is bounded, where buffering for a peer that has stopped reading is not.
The one way to get this wrong is downward. A buffer too small for a *snapshot* is a subscriber
dropped on every reconnect, for ever, and the log line says so by name:

    control plane: could not send 10.244.1.7 the snapshot for node kind-worker: it does not
    fit in 65536 byte(s), reached 41 pod(s). Raise control_plane.subscriber_buffer.

A single frame does have to fit, and the two document frames are the large ones: the override
document and the compiled LogConfig document each travel whole, up to 256 KB of text and more
once escaped. One that is larger than the whole buffer can be sent to nobody. It is not sent,
the agents keep the document they have and their subscription with it, and every attempt says
so at `error`, by the same name:

    control plane: the LogConfig document is 181304 byte(s), 190112 as a frame, and a
    subscriber's whole buffer is 65536: it cannot be sent to any agent, and they keep the
    rules they have. Raise control_plane.subscriber_buffer.

An agent reads a frame of up to 1 MiB, whatever the buffer, and a document whose frame is
longer is held back the same way — which takes control characters: each escapes to six
bytes in a frame, where a quote, a backslash or a line break takes two, a byte that is not
UTF-8 three, and anything else one. The line names the limit instead of the setting:

    control plane: the override document is 200454 byte(s), 1200735 as a frame, and an
    agent reads a frame of at most 1048576: it cannot be sent to any agent, and they keep
    the rules they have. Shorten the document.

**`keepalive` is what makes a silent connection legible.** A node whose pods are not changing
produces no traffic at all, so the interval re-arms the agent's idle deadline; and a write that
fails is how a peer that vanished without a FIN is noticed at all. The agent gives up on a
silent subscription after 90 seconds, which is compiled in rather than configured, so keep
this well under it.

All five need a restart, like everything else under `control_plane`.

The agent's side of the same connection has two more, bounding the reconnect backoff:

    enrich:
      kubernetes:
        source: control_plane
        control_plane:
          reconnect_min: 250ms    # 50ms-1m
          reconnect_max: 30s      # 1s-10m

Doubling from the floor to the ceiling, and jittered at every step — which is not cosmetic.
The stampede this architecture takes off the apiserver reappears against the control plane
the moment a replica restarts: every agent notices within one round trip and would otherwise
come back in lockstep.

### Asking to be restarted

    control_plane:
      restart_when_stale: 15m    # 0, the default, never fails /healthz

Past this long without reaching the apiserver, `/healthz` answers 503 and the kubelet replaces
the pod. `/readyz` is unaffected and answers the question it always did.

**Careful what you expect from it.** A liveness probe restarts the *container*, inside the same
pod sandbox, on the same address — measured, with a fault injected and a container restarted in
place. So it escapes nothing that lives in the pod's network namespace; only replacing the pod
does that, and a probe cannot.

Whether the failure it was written for lives there is unknown. A control plane's apiserver
connections can start timing out while a pod beside it on the same node reaches the same address
in under a millisecond, and replacing the pod always cures it — but a Chaos Mesh partition lives
in the namespace by construction, so watching a container restart fail to escape one proves
nothing about the real thing, and the obvious explanation does not hold either: conntrack keys on
the source port and every retry gets a fresh one.

One command settles it, from inside the failing pod rather than beside it — `wget` the apiserver
through `kubectl exec`. If that succeeds the namespace is fine and the fault is the process's,
which a restart would cure; if it fails, it is not and would not.

It is worse than neutral there, too. A control plane that has already synced goes on serving a
stale cache and stays in the Service endpoints, which is the better of the two bad answers.
Killing it drops it into the startup probe's restart loop instead — `/readyz` cannot pass
without a first list — so it leaves the endpoints and the fleet has nothing to subscribe to.

What actually shows that failure is `logagent_k8s_stale_seconds` and an alert on it; what fixes
it is deleting the pod, which is a person's or a controller's job and not a probe's.

**Off by default, and that is the careful answer rather than the timid one.** A restart only
helps when the trouble is one pod's alone. When the apiserver is down for everybody it helps
nothing and costs plenty: a replica that has restarted has not listed, so it fails `/readyz`,
leaves the Service endpoints, and takes the fleet from *enriching from a stale cache* to *no
control plane to subscribe to at all*. A stale answer beats no answer.

Set it well past `enrich.kubernetes.resync`. Anything shorter replaces a replica that was about
to repair itself, since a resync is exactly the thing that would have.

## Overrides, and the web interface

Routes and filters come from the ConfigMap, which means changing where one workload's logs go is
a pull request, a merge and a rollout. That is the right shape for a policy and the wrong shape
for three in the morning. The control plane therefore serves a page that can push **overrides**:
routing rules that every agent evaluates *before* its own table.

    control_plane:
      ui:
        listen: 0.0.0.0:9552      # empty, or absent, turns the page off entirely
        hosts: []                 # names it answers to besides localhost and addresses
      overrides:
        configmap: logagent-overrides
        key: overrides.yaml
        poll: 5s

An override document is the `routes:` syntax under a different key, because it is the same
binder:

    overrides:
      - match: {namespace: payments, container: istio-proxy}
        action: drop
      - match: {label: "tier=debug", min_severity: error}
        sinks: [loki]
      - match: {namespace: demo, field: "response_code=5*"}
        sinks: [loki, gcp]

Four things about it are load-bearing:

**Everything is one order.** Configured rules and overrides are merged into a single list and
evaluated first-match-wins. A configured rule is numbered by position — the first is 100, the
second 200 — and an override takes the `priority:` it asks for, defaulting to 0: ahead of
everything, which is what "override" means unless it says otherwise. So `priority: 150` puts a
rule between the first two configured ones, and an override sharing a number with a configured
rule is evaluated immediately before it.

    overrides:
      - match: {pod: noisy-*}
        priority: 150          # after configured rule 1, before configured rule 2
        action: drop

An override that matches nothing falls *through* to the rules after it rather than dropping the
record, so one can only ever redirect what it names. That is what makes it safe to hand to a web
page — and it is why the page shows the merged order rather than the overrides alone: a priority
number means nothing without the list it is a position in.

Positions are positional, with what that implies: inserting a rule at the top of the ConfigMap
shifts every number after it, and an override's place relative to its neighbours moves with them.
The merged view on the page is where that is visible.

**No rule may match everything.** A rule with an empty match block would sit in front of the
configured table and shadow all of it, and it is exactly what an unfilled form produces. Reaching
every record is still possible, by saying so with a pattern (`namespace: "*"`), which is a
deliberate act and legible as one in the stored document.

**A document that does not apply changes nothing.** An agent that cannot parse what it was sent,
that is sent a sink it does not have, or that has no memory to put the rules in force keeps the
rules it is already running, counts `logagent_overlay_errors_total` once, and shows
`logagent_pushed_document_refused{document="overrides"}` at 1 until it is sent a document it
can apply. A save on the page is
checked against the sinks the control plane knows of, when it knows of any — the agents'
ConfigMap and what the connected agents report — but a node can run an older configuration, and
a ConfigMap edited by hand is checked by nobody. Dropping the rules in force instead would start
shipping what somebody explicitly asked not to ship.

**An agent remembers.** The document is written beside the checkpoint, so a node that reboots
while the control plane is down comes back doing what it was last told to do. It is read only in
`source: control_plane` mode: overrides exist exactly when the thing that pushes them does, and
switching back to `apiserver` leaves the file on disk and ignores it.

**A remembered rule discards nothing until the control plane says it still holds.** The
documents an agent comes back with are the last it heard, and the control plane may have moved on
while it was down — or the copy on disk may be unreadable, leaving the ConfigMap's routes alone.
A document counts as heard once it is put in force and its replica has said it reads what the
document is made of; one held back as older than the agent's says only that its replica is behind,
and one from a replica that cannot read says only what it last read — so does one sent after the
replica's LogConfig reads failed, until it has compiled what it read since. Until the agent has heard
both documents and the pod list in this run, a file the rules it holds
would not collect, or would deliver nothing from — a drop, a rule that needs a label nobody can
answer for yet, or no rule at all — waits unread, its position kept, and counts in
`logagent_files_deferred`. Read under those rules, its records would be dropped; decided by them,
the file would be stopped, and reading would resume at its end once the control plane's rules let
it be read, past every line written while the agent was down. A file they deliver from is read,
and its records are routed by them as they are: routing never waits. A file the configured input
filters exclude does not wait either: it is excluded as before, and should the control plane's
collect rules take it in, it is read from its first byte — or, on a node's first start, from where
that start began. One deleted before then is not counted in any metric.

**An older document does not roll an agent back.** Two control-plane replicas are not at the same
point in what the apiserver has told them, and an agent that reconnects or restarts goes to
whichever one the Service picks. Each document carries the `resourceVersion` it was built from —
the remembered one too, on its first line — and one older than the document in force is held back
and counted in `logagent_cp_client_documents_ignored_total`: a replica behind catches up in
seconds, and its next document is applied. The LogConfig document is stamped with where its
replica's watch has got to, which moves at each replica's own times even when nothing changed; the
agent says when it subscribes which version it holds, and a replica that sent it an older one
sends the document again once its watch passes that version. A deleted ConfigMap leaves an empty
document that carries one past the last version its replica read: a replica that still holds that
version, not having seen the deletion yet, does not bring the overrides back, and a ConfigMap made
again is newer than both. A LogConfig document with no version at all, from a replica that takes
the CRD for not installed, is held back the same way while the agent holds a stamped one. One that
stays behind is a history that went back — etcd restored from a
snapshot without `--bump-revision` — and after five minutes on one subscription in which every
document was older, the newest of them is put in force, with a warning. Not while the replica cannot
read the apiserver: one cut off from it stays ready, since a stale answer beats none, and goes on
sending what it last read. Its keepalives say so, the agent logs it, and the five minutes start
again for as long as it lasts. Nor while no replica answers: what a subscription held back ends
with it, and the agent stays on the document in force however long it hears nothing; the next
subscription sends its documents again, and the five minutes are counted from those. Whether it can read is measured by the override store's reads, which run every `poll`; for
the LogConfig document, by its watch, which can fail while those reads work, and is said apart.
The control plane itself takes on what a restored etcd says at once, the override ConfigMap and
every LogConfig, and saves from the page are made against the restored versions.

The ceilings are 1024 rules and 256 KB. A record is not tested against every override: each
file's routing program holds only the rules its pod can meet, and finds those by what they ask
for ([what routing costs](#what-routing-costs)). But every agent makes that program for each
file it reads, again whenever the overrides change — and unlike a reviewed ConfigMap, "add one
more override" has no natural stopping point.

### Where a change is kept

In a ConfigMap, which answers three questions at once: it outlives a rolling restart, both
control-plane replicas read the same object so they converge without talking to each other, and
`kubectl get cm logagent-overrides -o yaml` is a record of what the fleet is doing that exists
whether or not the control plane is running.

A save is a merge patch of that one key, carrying the resourceVersion: whatever else the
ConfigMap holds -- other keys, a chart's labels and annotations -- is left as it was, and two
operators with the page open produce a 409 and a message rather than a silent overwrite. The
page sends, with every save, the version its editor was filled from, and a save that names a
version the control plane no longer holds is refused -- however long ago the other change was
made, and whether it came from the other replica's page or from `kubectl edit`. While an edit is
open and the document moves underneath it, the line under the editor says so before Save does.

    curl -X PUT --data-binary @overrides.yaml -H 'If-Match: "48213"' \
        http://127.0.0.1:9552/api/overrides

is the same save from a script, through a port-forward to the page: `resourceVersion` under
`overrides` in `/api/state` is the number, and the answer to a save carries the new one. Without
the header a save is unconditional.

Reads are a poll rather than a watch: one object that changes when a human clicks a button does
not earn a streaming watch, and `poll` is also the window in which the replica that did *not*
take the edit is still serving the previous rules. A save that arrives while one of those reads
is in flight waits for it and is then sent; it is not refused for the coincidence.

The control plane needs `create` on configmaps in its own namespace, and `get`/`patch` on that
one name. It needs `$POD_NAMESPACE`; without it there is nowhere to write, and it says so at
startup and serves the page read-only rather than refusing to start. It then sends agents no
override document at all, and they keep the one they have -- where a control plane with no
override ConfigMap configured sends the empty one, which lifts every override. The LogConfig
resources are the same: unwatched for want of `$POD_NAMESPACE`, they leave the agents' rules
alone.

### Seeing what is being overridden

The control plane reads the DaemonSet's own ConfigMap so the page can show the rules an override
is being placed among, each with the priority it occupies:

    control_plane:
      agent_config:
        configmap: logagent
        key: config.yaml
        poll: 60s

Read-only, and it is not what any agent is told — every agent reads that file itself. It also
gives the page enough to check a sink name before storing a document, which it cannot otherwise
do: it knows what the agents' sinks are called from this file and from what the connected agents
report, and refuses a name that appears in neither. And it says which annotation the agents name
their sinks by: a pod with more annotations than the control plane keeps keeps that one first,
because what an agent knows of a pod is what the control plane sent it, and a change to it has
the pods listed again. Leave the block out and the page still works; it just cannot show the
configured order or check a sink name, and says so, and pods keep first the annotation the
control plane's own file names.

### What the page does not do

**It does not authenticate.** Reaching the port is authority to change what the whole cluster
collects. What stands in front of it is the NetworkPolicy and, in practice, `kubectl
port-forward` — and on a cluster whose CNI does not enforce NetworkPolicy, nothing at all. Leave
`ui.listen` unset on a cluster where changes should only ever arrive by a reviewed ConfigMap.

**It answers to localhost and addresses, and to nothing else unless told.** A port-forward puts
the page on the operator's own machine, where any web page the operator has open can reach it
too: a name of the other page's own that resolves to `127.0.0.1` makes its requests
same-origin with this one — DNS rebinding — and the browser would read the state and save an
override document for it. Such a request names that page's host. So a request whose `Host` is
not `localhost` or an IP address is refused with `403`, counted in
`logagent_cp_ui_foreign_hosts_total`, and said once in the log. A proxy in front of the page
that reaches it by a name of its own lists that name in `ui.hosts`. A Service's
`.svc.cluster.local` name is not answered by default: a name in `.local` is anybody's on the
operator's network to answer for.

**Nor to a page elsewhere that asks without its own host.** A browser sends a page's POST to
another origin without asking first when its type is one a form could send, and explaining walks
every pod in the cluster on the control plane's one thread. So `/api/explain` and
`/api/validate` take `Content-Type: application/yaml` only — the page's own type, and one a
browser asks about first, with an `OPTIONS` this server does not answer — and refuse anything
else with `415`. And no answer may be shown inside another site's page: a framed page's buttons,
hidden under one elsewhere, are clicks that save.

Watch `logagent_overlay_rules` (what each agent is running), `logagent_overlay_matched_total`
(whether those rules are matching anything, as opposed to merely being present) and
`logagent_pushed_document_refused` (nodes that run other rules than they were sent, for as long
as they do; `logagent_overlay_errors_total` counts each refusal). An override that every
agent holds and none of them matches is the failure that is otherwise invisible.

### Metadata that is not known yet

This is the interesting case, and the design is deliberate. "Does this pod carry that label?"
has three answers, not two: yes, no, and *not yet* — the pod cache is empty at startup and can
go stale if the watch drops. Conflating the third with "no" would make an opt-in filter
silently collect nothing forever; conflating it with "yes" would collect logs you explicitly
asked not to.

So an undecidable filter **defers** the file. The offset it would have started from is recorded
at that moment and used when the file is finally adopted, so a late decision reads what an early
one would have: a file already on disk at startup still begins at its end, and one that appeared
while we were running still begins at byte zero. A container's rotated logs wait with it. Watch
`logagent_files_deferred` to see how many are waiting. The kubelet does not wait: a file it
deletes while it waits — the oldest rotation of a busy container, or a deleted pod's — takes what
it held unread with it, and that is said at `warn` and counted in
`logagent_deleted_bytes_abandoned_total` under `undecided`.

Routing does the opposite and never waits: an undecidable route rule simply does not match, so
a record falls through to the next rule instead of being held up by enrichment. The one wait is
at startup, before the first pod list and the control plane's documents of the run: a file only
such a rule would deliver from is held then (see "A restart routes by labels it can see"
under [Pod metadata](#pod-metadata), and "A remembered rule discards nothing" under
[Overrides](#overrides-and-the-web-interface)).

## LogConfigs: per-application configuration by custom resource

A team configures logging for its own services with a `LogConfig` resource in its own
namespace, under its own RBAC, and never touches the central ConfigMap:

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

**One workload, by its owner.** The selector names pods by `matchLabels`, by `owner` -- one
workload of the resource's namespace, by kind and name -- or by both, when a pod has to satisfy
both:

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

The owner is what [Matching a workload](#matching-a-workload) describes -- a Deployment's or a
Rollout's pods, not their ReplicaSet's -- and the kind and name are exact, as the apiserver
spells them. A route's match takes `container`, `stream`, `minSeverity`, `message`, `field`
(`"key"`, `"key=glob"` or `"key!=glob"` over a lifted field) and `where` (an
[expression](#expressions)), each as the agents' own routes take it, and every one of them is
narrowed by the selector. A `where` the agents could not parse, or a `field` with no name before
its `=`, refuses the resource with the reason on its status rather than reaching them.

**Edit rules.** `edit:` takes the rules of the ConfigMap's [edit section](#editing-fields) --
`remove`, `rename`, `set`, `severity`, and `defaultSeverity` for what the ConfigMap spells
`default_severity` -- with the match a route takes, narrowed by the selector the same way. Where
the first route that matches decides, every edit rule that matches applies, each to the record as
the rules before it left it; so they apply in the reverse order of the routes: the ConfigMap's
first, then the cluster tier's, the namespace defaults' and the applications' last, and the most
specific resource has the last word on its own records. A resource whose edit rule the agents
would refuse is refused itself, with their reason on its status. The apiserver keeps a
resource's maps with their names sorted, not as written, so a `rename` whose result would
depend on its order is refused: a new name that is also a name renamed -- a chain, a swap --
or one new name for two fields. A chain or a swap takes one rule for each step, in the order
of the list: `[{rename: {a: spare}}, {rename: {b: a}}, {rename: {spare: b}}]`.

Changing a LogConfig changes what the agents do within seconds: the pods are not restarted, and
the workload is not rolled out.

The CRD lives in `charts/logagent/crds/logconfigs.yaml`, which the Helm chart installs, and the
examples in `deploy/dev/logconfig-examples.yaml`.
`kubectl get logconfigs -A` (short name `lc`) shows every resource with its tier and verdict.

**Placement is the whole precedence story.** A LogConfig in the control plane's own namespace
is a cluster-wide default. One in any other namespace is that namespace's default. One with a
`selector` is application-specific and outranks both. There are no priorities to choose and
nothing to coordinate between teams: the control plane compiles the resources into one ordered
document, application tier first (priority 40), then namespace defaults (60), then cluster
defaults (80) — all ahead of the ConfigMap's own `routes:`, which start at 100. The operators'
override document outranks everything a LogConfig says, and wins ties: the emergency lever
stays an emergency lever. The pod's own `logagent.dev/sinks` annotation still outranks the
whole table, exactly as before.

A LogConfig names sinks; it cannot define them. Sink definitions, credentials, buffers and
limits stay in the platform's ConfigMap on purpose — a team that could point logs at an
arbitrary endpoint would be a much larger grant than routing its own records among the sinks
the platform provides. At most one selector-less LogConfig per namespace is in force; extras
are rejected, and the lexicographically-first name wins, the same winner on every replica. A
`selector` in the control plane's namespace is rejected outright: whether a platform-wide
application rule should beat or lose to the team's own has no answer anyone agreed to yet.

**Verdicts are per resource.** The control plane validates each one and writes the answer onto
its status — `Accepted`, or the reason it is not: an invalid selector or edit rule, a sink no
agent has, edit rules a record has no room for, a duplicate default, the compiled document at
its ceiling. One team's broken resource is skipped
with its reason on it; every other team's stays in force. `logagent_cp_logconfigs_rejected`
counts them, and the web interface lists them with their reasons. Writing a verdict needs
`patch` on `logconfigs/status`; `logagent_cp_logconfig_status_writes_total` counts the writes
taken and `logagent_cp_logconfig_status_errors_total` the ones that failed, which the log says
too, naming the permission when it is the one missing.

Two things are checked against the agents' ConfigMap, which the control plane reads only when
`control_plane.agent_config` names it: the sinks a resource names, and what its edit rules ask of
a record. The fields the rules can add to one record -- the ConfigMap's and the resources' together,
in the order they apply -- have to fit beside `parse.json.max_fields`, as the ConfigMap's alone do
(see the limits under [Editing fields](#editing-fields)), and a value a rule sets can be no longer
than `parse.json.max_field_bytes`. A resource naming a sink no agent has is left out with
`UnknownSink` on its status, and one whose edit rules would not fit, with `EditDoesNotFit`: the
first that fit are kept, and every one after that fits too. When the ConfigMap is named, the first
verdicts wait for that read, or for it to fail. Without it, or while it fails, such a resource
reaches the agents — and each agent leaves it out, every rule of it, in the same way, says so in
its log, and counts it in `logagent_logconfig_resources_left_out`; the rest of the document is in
force. Its status cannot say so: only the control plane writes it.

The compiled document has room for 512 routes, 512 rules in each other section and 256 KB.
When the resources together want more, the cluster tier is served first, then the namespace
defaults, then the applications, in name order within each; a resource that does not fit is
left out with `Overflow` on its status, and every one that does fit stays in force, whatever
order they are in. The room a record has is judged on the edit rules these ceilings keep: a
resource left out with `Overflow` takes none of it, and one left out with `EditDoesNotFit`
leaves its place under the ceilings to the next that fits.

**What the agents do with it.** The compiled document is pushed whole beside the override
document, with the same rules: an agent that cannot apply it keeps the previous one, counts
`logagent_logconfig_errors_total` and shows
`logagent_pushed_document_refused{document="logconfig"}` at 1 until one applies; one older than
the document in force is held back as an
older override document is; the document in force is remembered beside the checkpoint
and replayed at startup, so a node that reboots while the control plane is down comes back
doing what the fleet was told; deleting the last resource pushes the empty document, which is
a real state and reverts everything. The document has an `edit` section only while some resource
has edit rules, and an agent that does not know that section refuses the document whole and keeps
the one before: the agents are upgraded before the first resource with edit rules is created.

Three behaviours are worth knowing exactly:

- **`collect: false` is a decision, not a wait.** The file's recorded position is discarded
  and, if the rule lifts, reading resumes at the end of the file — replaying the window nobody
  wanted would be the opposite of what turning collection off meant. What was read before the
  rule is still delivered, across a restart too: the file is *stopped*, as a route that discards
  a container stops it (see
  [A container nothing can deliver is not read](#a-container-nothing-can-deliver-is-not-read)).
  An explicit `collect: true` from a more specific resource re-includes what a broader
  exclusion turned off, which the ConfigMap's include/exclude sets cannot express.
- **Selector-targeted multiline and parser rules may wait.** A join rule needs an answer
  before the first line, and a selector is a question about pod labels — so a file whose rule
  cannot be decided yet is deferred, losslessly, until the pod's metadata arrives (pushed
  proactively in control-plane mode, so the window is small). Routing never waits; parsing
  must, briefly, or it would join wrongly forever. `logagent_logconfig_unresolved_total`
  counts the rare case where the window was pierced anyway and the configured fallback decided
  instead; it should sit at zero.
- **Label changes apply within a bounded delay.** Records route by the new labels immediately.
  Files waiting on a label answer re-evaluate within about a second of it arriving. A live
  tail that a label change should now stop is caught by the periodic scan, within
  `input.scan_interval`.

**Nobody has to name a format.** Both `parser` and `multiline` accept `mode: auto`, and one
cluster-default resource saying so is what lets every team's resource say nothing at all:

```yaml
apiVersion: logagent.dev/v1alpha1
kind: LogConfig
metadata: {name: default, namespace: logagent-dev}
spec:
  multiline: [{mode: auto}]
  parser:    [{mode: auto}]
  routes:    [{sinks: [loki]}]
```

Parser detection is per stream: lines are probed against the parsers, most specific first,
and the winner is remembered -- a memo, not a verdict, so a container that changes its voice
is re-detected on the first line the remembered parser declines. Joining arms itself the
moment a file shows its evidence -- a timestamp-led line, a Node stack's voice, a klog
header, a PostgreSQL or pgpool line, or the `panic:` head of a Go runtime dump. An explicit *rule* anywhere -- a team's
resource, the ConfigMap's `rules:` -- always wins over `auto`; the ConfigMap's *default*
does not, because one cluster-wide `auto` exists to replace exactly that. A file nothing
recognises ships plain messages, exactly as it would have with no configuration at all.

The control plane's side is configured under `control_plane.logconfigs`:

```yaml
control_plane:
  logconfigs:
    enabled: true        # watch logagent.dev/v1alpha1 LogConfigs, cluster-wide
    resync: 10m          # periodic re-list, like the pod watch's
    status_updates: true # write each resource's verdict onto its status
```

All three need a restart, like everything else under `control_plane`. The group and version
are compiled in: they are the wire contract with the CRD, not a deployment choice. A cluster
where the CRD is simply not installed is a working cluster — the control plane takes a 404 that
persists, three answers in a row over a couple of seconds, as "no resources", is ready, checks
again within seconds and then less and less often, every five minutes in the end, and says so on
`logagent_cp_logconfig_available`. A 403 to a control plane that has not listed them yet is taken
the same way. One that does not persist — an apiserver restarting, an authorization webhook not up
yet — is asked again, and a control plane starting meanwhile is not ready until it has the answer,
rather than hand its agents a document with none of the cluster's LogConfigs in it. A control plane
that holds LogConfigs believes a 404 only once it has lasted a minute: a CRD uninstalled in the
open takes its resources with it first, and the watch sees each go, so a 404 while some are held is
an apiserver that has not registered the CRD again yet; believed, it would take every team's
routes, parsers and collect rules from every agent. A control plane that starts while the
apiserver restarts holds none, and can take a 404 that lasts longer than its three answers for
"not installed"; the document it then sends carries no `resourceVersion`, and an agent that holds
one that does holds it back as it holds back an older one (below): the document stamped by the
next list, a moment later, is the one it applies, and with the CRD really gone the empty one is
applied after five minutes. The RBAC is a ClusterRole of its own, bound only to the
control plane: the agents' role stays pods-only.

Watch `logagent_logconfig_rules` (what each agent holds, by section),
`logagent_logconfig_matched_total` (whether the routing rules are deciding records, as opposed
to merely being present) and `logagent_pushed_document_refused` (nodes that run without the
document they were sent) — the same trio the overrides have, for the same reasons — and
`logagent_logconfig_resources_left_out`, which is above zero while a resource names a sink the
agent does not have, or has edit rules a record has no room for.

## Parsing

### JSON lifting

A line that parses as a JSON object has three things taken out of it: a timestamp (which
overrides the CRI one — the application knows better than the runtime), a severity, and a
message. Everything else becomes a field on the record.

```
{"time":"2026-08-21T10:11:12Z","level":"error","msg":"disk full","disk":"/dev/sda","pct":97}
                ↓
ts=2026-08-21T10:11:12Z  severity=ERROR  message="disk full"  fields={disk, pct}
```

Candidate keys are tried in the order you configure them, regardless of the order the
application serialised its object in. A key that is a candidate for one of the three roles is
consumed even when its value is unusable, so a malformed `time` does not quietly reappear as a
field. Severity understands the spellings that occur in the wild: names (`warn`, `WARNING`,
`err`, `critical`, `panic`), syslog's `0`–`7`, bunyan and pino's `10`–`60`, and Cloud Logging's
hundreds. Anything else leaves the severity unset rather than guessing `INFO`.

**A time is believed from a day before the runtime's to five minutes after it.** The
CRI stamp is the node's clock as the line arrived, and a time read out of the line —
JSON's or logfmt's time keys, or a text format's own clock — is the record's only while
it is no more than 24 hours before that stamp and no more than five minutes after it.
Before, the day is room for a zone written wrong and for a line that sat in a buffer.
After, there is little room, because a line is written before the runtime reads it and
on the same clock: a time later than its stamp is a zone written wrong (an application
on Berlin time that ends its timestamps in `Z` is an hour or two in the future), and
Loki drops an entry more than ten minutes past its own clock. `"t": 3` is the third
second of 1970 to a parser, and milliseconds written where seconds were meant are the
year 50000. A record whose time is outside the window keeps the CRI stamp, the member
goes back on it as the field it was (when fields are lifted), and it is counted in
`logagent_records_restamped_total`. The comparison is with the line's own CRI stamp,
not with the clock, so a backlog read days late is judged by when it was written.

A line that is not JSON passes through untouched, and that path stays cheap — one character
decides it before the parser is entered.

**A null is not a field.** `lift_nulls` is off, so a member whose value is
`null` is dropped at the lift rather than carried as an empty one. It is not a
rare shape: an Envoy access log names every header it might have seen, and on a
line measured from a live mesh fifty-three of its eighty-nine fields were null
— half the bytes of every entry, on sinks billed by the byte.

Turn it on when something downstream reads these entries with a fixed schema
and needs the shape of one not to vary with which headers a request carried.
Each sink then says what it can: Cloud Logging and Elasticsearch a real `null`,
Loki nothing at all, because its label and metadata values are strings by
protocol and the only null it could send is the text of one.

The decision is made at the lift, which is the last place the *type* is known —
further down, a null and the string `"null"` are the same four bytes. That is
also why the setting travels to the sinks rather than being guessed there: with
it off, four bytes spelling `null` can only be a string a service logged, and
rendering that as a null would invent something the line never said.

**`max_fields` is 32 by default and cannot exceed 128.** Anything past it is not lifted, and
it is not lifted *silently* — a wide line still ships, with its message intact, carrying only
the first `max_fields` of its keys. That default suits an application line; an Envoy access log
configured as JSON is written by whoever runs the mesh and routinely carries thirty to sixty
keys once tracing and mesh identity are in it, so a mesh cluster wants this raised.

The cost is linear in the keys a line actually has rather than in the setting, so raising the
ceiling on a fleet whose lines are narrow costs nothing. `bench_text`'s `json-envoy` case is
the measurement: a thirty-two key access log parses in about 640 ns against 74 ns for a
two-key application line, and it is the key count that decides it — quadrupling the *bytes* of
a line at the same key count adds about a tenth of a nanosecond each.

128 is also the width of the mask the sinks use to say which fields an `httpRequest` already
carries and which were promoted to labels, so a field at any position can be described by it.

### Multiline

A stack trace is one event that the runtime happened to write as forty lines. Shipping it as
forty records makes it forty rows in Loki and unreadable in both backends.

| mode | joins |
|---|---|
| `none` | nothing (default) |
| `indented` | lines starting with whitespace |
| `java` | `\tat …`, `Caused by:`, `Suppressed:`, `… 3 more` |
| `python` | `Traceback (most recent call last):` through the exception line |
| `go` | `panic:` and the goroutine dump under it |
| `timestamp` | a new record wherever a line starts with a date or a time |
| `pattern` | your own globs, via `start` and/or `continuation` |
| `node` | a V8 stack frame (`    at f (file:1:2)`) continues the record before it; under an Error-led head the object literal Node appends when the error carries own properties (`  code: 'ENOENT',` ... `}`) joins too, and under a pino-pretty clock head (`[20:18:42.698] INFO`) the indented field lines do -- a console-printed stack or record stays one event |
| `postgres` | PostgreSQL's and Pgpool-II's DETAIL, HINT, STATEMENT, CONTEXT, QUERY and LOCATION lines continue the message before them, and so does a tab-led line, which is how a statement that spans lines is written -- an error and everything the server said about it stay one record |
| `auto` | nothing, until the file shows a timestamp-led line -- then like `timestamp`: traces, banners and wrapped output join the timestamped line before them. A file whose stream instead shows an Error-led line, a V8 frame or a pino-pretty clock head locks to `node` joining; one led by a klog header (`E0824 ...`) locks to `indented`, for the tab-led continuation detail klog writers append; one led by a PostgreSQL or pgpool line locks to `postgres`, ahead of the timestamp lock that line would also take; one that opens a Go runtime dump (`panic:`, `fatal error:`, `SIGQUIT:`) locks to `go`, so the goroutine dump under it is one record. One that shows none of these never joins, which is the safe answer. Decided per file and per stream, and kept across a restart in `<checkpoint.path>.voices`: a file read again from its position is grouped as the run before grouped it, not by what the line it resumes on suggests. |

There is no regex engine, on purpose: it is a large amount of code with pathological
backtracking cases, running once per log line on every node. A glob has none: one that would
cost more than a few times reading the line to backtrack through -- `*aaa…ab` against a long
line of `a`s -- is matched as an automaton instead, so no pattern, a LogConfig's included, makes
a line cost more than a small multiple of reading it. Bracket expressions cover the case that
actually matters:

```yaml
parse:
  multiline:
    default: pattern
    start: "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*"
```

A group is normally closed by the next line that starts one. `flush_timeout` closes it when a
container falls silent instead; a full sink is no silence, and a group whose next line has been
read and waits for room waits with it — and so does one whose next lines are written and not
read yet, by a loop that stalled or a file that is behind. `max_lines` and `max_bytes` close it when something runs
away, and so does `input.max_record_bytes` when it is the smaller: the line that would take a
group past what one record may hold opens the next group, so a long trace arrives as several
records with every line in one of them. A file that rotates away closes its last group the
moment the drain reaches end of file — the next line lives in the successor file, so there is
nothing to wait for. So does a crashed container's file once its next instance has a file of
its own: the trace it died in is shipped whole, at once, and the new instance's lines follow
it. So does its last line when that output had no newline -- a prompt, a progress bar, an
`echo -n` -- which the runtime writes as a partial line nothing will complete: it goes out as
the line it is, ahead of the new instance's, and not marked `log.truncated`. Groups never span
the boundary between `stdout` and `stderr`.

`logagent_multiline_cut_total` counts the joins these limits end: a group of more than one
line closed by the timeout or by a cap rather than by its next entry. A group of one line
closed the same way is a complete record that lost nothing, and moves no counter.

Lines held in an open group are safe across a crash: a group's bytes always sit after the end
offset of every record that has been acknowledged, so the checkpoint cannot advance past them.
A stop leaves them there too, on a file that is still being written to: the next start reads
the group again whole, with the lines the container wrote to it in between, where shipping it
at the stop would send a trace's head alone and its frames as records of their own.

## Feeding itself

As a DaemonSet, the agent's own container log sits in `/var/log/pods` like any other. Reading
it is a feedback loop — with a file sink an unbounded one, since every record written becomes a
line to read — so it is left alone by default. Two independent guards:

- **By identity.** `POD_NAMESPACE` and `POD_NAME` from the Downward API name our own pod, whose
  logs are skipped unless `input.collect_self: true`.
- **By inode.** Our own stdout, stderr and any sink writing to a local file are compared by
  device and inode against every candidate. This one needs no configuration and catches a sink
  pointed into the log tree however the redirection was set up.

## Restarts

`checkpoint.path` holds one line per file: the device and inode that identify it, the offset
reached in it, and the path it was last seen at. An offset is only written once every sink has
acknowledged the records below it, so everything a position covers has been delivered. A file
that was longer than that when the positions were written has a second line, `seen`, with how
long: what a later start goes by if the file is gone by then, see
[Restart recovery](#restart-recovery).

Its directory has to be there when the agent starts, and the agent has to be able to write in
it; the chart mounts one from the node. Otherwise the agent stops at once, before it reads
anything, with `checkpoint: <directory>: <why>; checkpoint.path <path> needs a directory the
agent can write in, such as a volume mounted there`. `logagent -t` checks the configuration,
not the node, and does not look.

One agent reads from a position file at a time. Each holds an exclusive lock on
`<checkpoint.path>.lock` for as long as it runs, and one that finds it held -- an agent still
stopping beside it, which a DaemonSet update with `maxSurge` makes -- says so at `warn` and
waits, reading nothing, until the other has stopped; a stop signal while it waits stops it. Side
by side, the two would send every line twice and write their positions over each other's. The
chart refuses `maxSurge`: a surge deletes the old pod only once the new one is ready, which a
new agent waiting for the old one never is.

A stop (SIGTERM) takes up no more files and reads each open one to where it ended when the stop
began, with the sinks sending: the agent stops after the workloads it reads, so their last lines
are in the files by then, and on a node that does not come back this is the one chance to send
them. A multiline group read to that end is the container's last record, and its `flush_timeout`
closes it as it would have, a moment later, for it to go with the rest — unless the timeout falls
outside the reading's share of the stop, or the file went on after the stop began, when what
follows may be the group's next frames: then it is kept, and the next start reads it again,
whole. The reading has three quarters of `shutdown.drain_timeout` at most; the sinks then have the
rest to send what was read, and what they still hold at the end is put down
(`dropped{reason="shutdown"}`) for the next start to read again. Then the positions are written.
What was written after the stop began, or not read in time, waits on disk for the next start.

Coming back up, each file the scan finds is measured against what the position file says about
its inode:

| the file is | read from |
|---|---|
| longer than its position | the position — the ordinary case; the lines written while the agent was down are collected |
| longer than its position, and not holding what was read from it | byte zero — another file handed its inode number at its name, or the same file cut and written again in place; nothing in it was read |
| exactly at its position | its end, and nothing is replayed |
| **shorter** than its position | **its end** — the position outlived the bytes it describes |
| shorter than its position, with no birth time recorded or none to be read | byte zero — the inode number and the name are all that matched, and a rotation while the agent was down hands both to a new `0.log` |
| named by no position, on a node whose position file exists | byte zero, whichever way `start_position` is set: a new container, or one being read when the agent was killed |
| still waiting on its pod's metadata from the first start, or not yet opened — more files than `input.max_open_files`, a descriptor table that was full | where its backlog ended at that start: under `start_position: end` the place is written down while the file waits, so the look that opens it, or a restart before that, does not read the backlog after all |
| named by no position, on a node with no position file at all | `start_position` decides — `end` leaves the backlog already on the node alone, `beginning` reads it |
| rotated away — `0.log.<timestamp>` whose inode a position names, with bytes past it | its position to its end, then closed: the tail the agent was owed when the file rotated, whether it rotated while the agent was down or while it was behind |
| rotated away, and no position names it at all | byte zero — a file written and rotated entirely while nothing was watching, which is what two rotations in one outage leaves behind |
| rotated away, and marked rather than positioned | nowhere: the rules were discarding everything from it when it was the log, or it was already on the node at the first start, where nothing can say whether it was ever read — and nothing in it is owed |
| a compressed copy, `0.log.<timestamp>.gz`, that a position names | its position to its end: what was owed of the file when the kubelet compressed it |
| a compressed copy no entry names, on a node whose position file records copies | byte zero — a file written, rotated and compressed entirely while nothing was reading |
| a compressed copy that is marked, or that no entry names on a node with no position file or one that does not record copies | nowhere: it was read, or nothing can say whether it was, and it is marked so |
| stopped by the rules with lines it had read still owed — a stop, live, rotated away or compressed since | where what is owed begins, and no further than where the reading stopped; then where the rules have let it go on, or nowhere while they still discard it. It waits for its pod's metadata first, like any file, so that what is read again is routed with it |

A position can rest inside a line. The head of a line longer than `input.max_line_bytes` is a
record, the rest of the line is thrown away, and an agent stopped before the line's newline was
written leaves its position at the cut; coming back, it throws the rest away as it would have,
rather than shipping it as a line of its own. A record the runtime wrote in pieces is the same:
once one piece is cut, the record is what came before the cut, and the pieces after it are
thrown away with the rest of that line rather than glued on past the gap -- where a key or a
token's opening that redaction goes by may be what was thrown away. A line with no CRI time of
its own -- bytes the runtime did not write -- takes the time of the line before it, and after a
restart that time is read back from the file, so a line read again carries the time it was sent
with the first time, which is what a destination that drops repeats goes by.

A rotated file is read for a container that would be read now, and only for one. The input
filter and the rules are asked about it what they are asked about a live log: a container the
filter excludes keeps its position and is left alone until the filter lets it back in, and one
whose records the rules discard has the position replaced by a mark, the same trade a live log
makes. A rotation is the log's name and the kubelet's timestamp — `0.log.20260821-120000`. The
`.tmp` the kubelet compresses an older rotation into, and the `.gz` it becomes, are not logs
and are not opened.

The kubelet renames a log rather than copying it, so the inode is the same file under a new
name; the position follows it there, and a restart drains what was owed. The position is kept
once it is drained, at the end it was drained to, and goes when the file does — the kubelet
deleting or compressing it. That is deliberate: the absence of a position for a rotated file is
what says the file was never read, and a container that rotates twice during one outage leaves
exactly such a file in the middle. Dropping the position on the drain made those two cases look
alike, and the whole middle file was skipped.

The third row is what an unclean shutdown leaves behind. The position file is fsynced and
renamed into place; the kubelet's appends to a container log are neither, so a machine that
loses power comes back with the log *behind* the offset taken from it. Everything that survived
in the file has already been delivered, so reading it again ships all of it a second time — and
a replay is not merely duplication. Loki refuses entries older than `reject_old_samples_max_age`
with HTTP 400, so replaying a file that spans hours arrives as a batch of rejections and a drop
count, not as duplicates.

A position file that is there and cannot be opened is not a fresh node. Only a missing file
says nothing was ever collected here; one that exists and is unreadable — a permission somebody
changed, a descriptor table that was full at that moment — holds positions this start cannot
have. The agent says so at `error`, reads every file from its start rather than skipping to its
end, and leaves the file as it is, so that a later start can still read it.

That holds for a file the position is known to be about. Each position keeps a guard, the 32
bytes the run that took it read before some offset of the file, hashed, in
`<checkpoint.path>.guards`. A file only ever appended to holds those bytes there for as long as
it exists, so a file as long as that offset says what it is, longer than its position or
shorter: holding them, it is the file recorded — one shorter than its position lost its tail and
is resumed at its end — and holding others it is not, and is read from byte zero. Where the
guard cannot say — a file shorter than the offset it was taken at — the birth time recorded
beside the inode does. Without one — a position file from before births were recorded, a
filesystem that keeps none — the inode number and the name are all that matched, and the
filesystem hands a freed number to the next file it makes: a rotation while the agent was down
does that at this very name. Such a file shorter than the old one's position is read from byte
zero, which is the half of the trade that loses nothing. A position is given a birth, and
a guard, by a run that reads its file, never by finding a file at its name — and the guard again
when the run finds the file cut and written again in place, or follows its number to another
name, because what it was taken from is not there any more. Each guard names its file, and is
read back for that file's position only.

`logagent_file_shrinks_total` counts every file found shorter than its position, and every
such file says so at `warn`:

    checkpoint for /var/log/pods/… is 4096 byte(s) past its end: that much was delivered
    and is no longer in the file, resuming at 8473742
    checkpoint for /var/log/pods/… is 4096 byte(s) past its end and nothing says it is
    the same file: reading it from the start
    checkpoint for /var/log/pods/… is 4096 byte(s) past its end and what it holds before
    its guard is not what was read there: reading it from the start

A rising count is the node losing writes, not the agent losing records. A file that is not
shorter, and not the one its position was taken from, says so too, and is not a shrink:

    checkpoint for /var/log/pods/… was taken from another file: what it holds before byte
    8473742 is not what was read there, reading it from the start

It is counted, with the two above that are read from the start, in
`logagent_files_reread_total{why="another_file"}`.

The device number is part of what a position is matched by, but not the whole of it: a disk
that comes back from a reboot under another number would otherwise have every position on it
name no file, and every file read from its first byte. Where the birth time is known on both
sides, it says the file is the one recorded whatever its device is called now, and the position
is written back under the new number. Without a birth, another device is another file.

**The cost is on the other side of the same rule.** A log truncated in place *while the agent is
running* is noticed at the next read and read again from the start — `logagent_file_truncations_total`.
Its size is not what says so: written past the old position again before that read, which a
sink holding the agent back gives all the time it needs, the file is only longer. Every read
starts 32 bytes early and finds again the bytes it last read there, or the file is one that was
cut and written again.
One truncated in place while the agent is *down* is told apart the same way once it is written
past where its guard was taken, and is read from byte zero, whether it has grown past its old
position by then or not. Until then it cannot be told apart from one that lost its tail, and is
resumed at the end of what is there: whatever was written between the truncation and the first
scan is not collected. That loss is bounded by one guard's
offset, where a replay is bounded by nothing and lands on every sink at once. The kubelet does
not truncate container logs in place — it rotates by rename, and a renamed file keeps every byte
it had — so on the files this agent reads the case does not arise.

A position is dropped when its file is gone, which the agent finds out by
looking -- and it believes "gone" only while it can see the tree the file was
in. With `input.pods_dir` missing, unreadable or empty (a volume that was
not mounted, a path mistyped in a rollout) every position is kept, and the
agent says so once: collected then, they would all go, and the next start
with the tree back would read every file from its first byte. A file whose
directory cannot be read for some other reason than its absence is likewise
kept until a look that can tell.

Three things are counted, because each is otherwise only a line in a log
nobody is reading when it matters:

- `logagent_checkpoint_write_failures_total{cause}` -- the positions file
  could not be written, by why: `no_space`, `read_only`, `permission`,
  `missing`, `io`, `memory`, `descriptors` or `other` for the error of the
  step that failed, and `unread` for a file that was there at startup and
  could not be read, which is left as it is for a later start. The documents
  kept beside it -- the pushed overrides and app
  config, the pod metadata -- are counted here too, written or read. The agent keeps running and keeps trying; what it delivers
  meanwhile is delivered again after a restart, and with
  `start_position: end` and no file at all, a restart skips what was written
  while the agent was down.
- `logagent_files_held_after_rotation` -- rotated or deleted files the agent
  still has open because a sink has not taken everything in them. They count
  against `input.max_open_files`, and a deleted one keeps its bytes on disk:
  `logagent_deleted_bytes_held` is how many, the logs the kubelet believes it
  removed.
- `logagent_deleted_bytes_abandoned_total{cause}` -- what was let go of those
  files unread, by why: `budget`, below; `read_failed`, reads of the file
  failed; `undecided`, it was deleted while it waited to be decided;
  `shutdown`, the agent stopped before it was sent. `input.max_deleted_bytes` (1GB by default) is the most the deleted
  files held open may come to; past it, at the next checkpoint
  (`checkpoint.interval`), the oldest of them, whose lines are furthest
  behind, is closed with whatever was not read of it, and the agent says so at
  `warn` -- unless it is a rotation whose compressed copy holds the rest,
  which is read from there once what was read is delivered, and counts
  nothing. Through an outage of hours that is the choice between
  the oldest logs and the node's disk: a node in disk pressure evicts pods,
  the agent among them, and loses the backlog anyway. `0` keeps them all.
  A deleted file whose reads fail is closed too, once quiet, with what it held
  past the failure, and that is counted here as well -- as it is for one
  closed while still on the node and deleted before a scan finds it again, and
  for one deleted while it waited to be decided (logagent_files_deferred); a
  rotation compressed while it waited is read from its copy once it is decided.
- `logagent_k8s_metadata_cut_total` -- labels and annotations left out of a
  pod's entry in the cache; see [Pod metadata](#pod-metadata).

The writes that work are counted too. `logagent_checkpoint_writes_total` is the
times everything that had changed was written, and
`logagent_checkpoint_write_ms_total` the time every write took, the sync to
disk included: the agent does nothing else in that time, so one over the other
is what a slow disk costs it every `checkpoint.interval`.
`logagent_checkpoint_positions` is how many positions are held.
`logagent_checkpoint_stale_seconds` is for how long the file has been behind:
zero while the last write was complete, and otherwise the time since a write
first left something unwritten -- what a restart now would read again, as a
time.

### Restart recovery

A restart that went as it should reads on where the run before stopped, and says nothing. What
it found otherwise is counted, in files and in bytes, so that a rollout or a node that came back
can be read off a dashboard instead of out of every pod's log:

| counter | a start found |
|---|---|
| `logagent_rotated_files_read_total{from}`, `logagent_rotated_bytes_read_total{from}` | a rotated file with bytes not delivered and nobody reading it -- it rotated while the agent was down, or while it could not have it open -- and read them: `from="plain"` under the rotated name, `from="compressed"` out of the kubelet's `.gz` copy. The bytes are what the file held past its position: what a restart would lose without it |
| `logagent_files_reread_total{why}`, `logagent_reread_bytes_total{why}` | a file read from its first byte on a node that had positions. `why="another_file"`: the position was taken from another file than the one found, or nothing says it was not. `why="no_positions"`: the positions file could not be read at this start -- unreadable, not a positions file, or written by a later version after a roll back -- and every file on the node is read again. The bytes are what those files held then; what of it was delivered before is delivered again, so this is the most a start can have sent twice for that reason |
| `logagent_files_gone_undelivered_total`, `logagent_bytes_gone_undelivered_total` | a file that is gone -- deleted while no agent ran, or under one that was killed before it had delivered it, and in no rotated or compressed copy -- and that held more than had been delivered of it when the positions were last written. The bytes are what it held past its position then |

The last pair is the one that says logs were lost, and it says the least that were. It goes by
the `seen` line the run before wrote, so it knows what that run saw: lines written to the file
after its last look, by a container that outlived the agent, are not in it, and neither is a
file the agent never had a position for. It is as old as the positions on disk, too
(`checkpoint.interval`): what was delivered between their last write and a kill is counted
though it arrived. It is about files that went while no agent ran, and about those an agent was
killed with. One deleted under a running agent is read to its end through the descriptor the
agent holds, or counted in `logagent_deleted_bytes_abandoned_total` when it is let go; its
position stays in the positions file for as long as anything of it is not delivered. An agent
that stops with such a file -- its destination down -- leaves the position on the kubelet's
compressed copy of the file where there is one, and counts what the file takes with it where
there is none. An agent that is killed leaves the position as it was last written, and the next
start reads the rest out of the copy, or counts it here.

Each is counted once, by the start that found it. A version that does not know the `seen` line
reads the positions around it as it always did, says `skipped … malformed line(s)` once, and
writes the file without it: rolling back costs the count, and no position.

The agent asks for as many file descriptors as `input.max_open_files` needs,
with room for everything that is not a log — at startup, and again when a
reload raises the setting — and warns when the process is not allowed that
many. A control plane does the same for `control_plane.max_subscribers`: each
subscribed agent is a connection.

## Backpressure

Nothing in the agent grows without a bound, and the way that is enforced is
refusal rather than buffering.

Each sink's queue is capped by both `queue_records` and `queue_bytes` -- both,
because log records vary in size by three orders of magnitude and only a byte
bound actually caps memory. When a record cannot be accepted by every sink its
route names, it is not accepted by any of them: the tailer stops mid-file and
leaves its read offset alone. Nothing is dropped, and nothing is duplicated
into a sink that already had it.

What that looks like from outside:

- `logagent_backpressure_total{reason="sink_queue_full"}` climbs
- `logagent_records_live` and `logagent_records_live_bytes` stop growing
- `logagent_bytes_read_total` stops growing
- `logagent_unread_bytes` climbs for as long as the containers keep writing
- `logagent_records_dropped_total` stays where it was

The last one is the point. Reading stops so that nothing has to be thrown away.

`logagent_sink_delay_seconds{sink}` is the same story told by the sink: how
long the oldest record it holds -- in its queue, or in a batch it is sending
and has not had acknowledged -- has waited since it was read, and zero when it
holds none. A destination that is down, slow, or refusing a batch the agent
keeps sending shows here first; it is what the `LogagentLogsLate` alert reads.

`logagent_unread_bytes` is how far behind that leaves the agent: the bytes
that are in the files it is reading and have not been turned into records.
It is zero on a node that is keeping up, apart from the moment between a line
being written and being read; a value that stays, or grows, is an agent that
is behind, and the size of it against the kubelet's rotation -- ten megabytes
a file and five files, unless the node says otherwise -- is how long that can
go on before the oldest of those lines is rotated away unread. Files that are
not read on purpose, filtered out or routed nowhere, are not counted.

## Throughput

The defaults are sized for a node whose containers log at something like human
speed. A node producing tens of thousands of lines a second needs one of two
things changed: how many batches its sink may have in flight, or how large
they are. Neither is the setting people reach for first.

### What follows the load, and what is a ceiling

Most of what decides how much the agent holds is not a setting. It follows
what the containers are doing, container by container and from one moment to
the next:

| | follows |
| --- | --- |
| how much of a file is read at a time | the room there is downstream, divided among the files that have something to read just then, in that file's own bytes to a line |
| what a file has in flight | what it was given of that room; the ring that keeps count is as large as the most the file has had in flight lately, and is gone when it has nothing |
| a file's buffers, and its table of metric series | whether it is saying anything: both are given back when it stops |
| when a file is looked at | whether it is written steadily -- once an interval -- or now and then -- at once |
| how many batches are out | how many are ready, up to `batches_in_flight` |
| how many connections a sink has | how many batches are out; one, when one is |
| a sink's request buffer | the last batch, and nothing after five quiet seconds |

So a node on which three containers log a great deal, fifty a little, and the
rest said five lines when they started and nothing since is held as exactly
that. The three share the room between them. One of the fifty takes a line's
worth when it has a line. A container that has gone quiet costs about a
kilobyte and a half -- its name, where the agent is in its file, its counters
-- and nothing is kept ready for it. Measured: 30,000 lines a second from
three containers, behind a sink fifty milliseconds away with four batches
allowed in flight, is 2.5 MB at its peak on their own and 2.9 MB with a
hundred and seven such others beside them. And when all hundred and ten
write 60,000 lines a second between them into a sink that takes 19,000, each
has a few dozen lines in flight and the agent holds 2.6 MB -- 0.8 MB less
than the same lines cost when the room goes to one file at a time and the
queue is two batches deep.

What is set, or follows another setting when it is not, is the ceilings:

| ceiling | when it is not set |
| --- | --- |
| `input.inflight_per_file`, the most one file may have in flight | what the sinks can have in flight, and at least 1024 |
| a sink's `queue_records` -- `buffer.max_records` for all of them | one of that sink's batches |
| `batches_in_flight` | 1 |
| `batch_entries`, `batch_bytes` | 1000, 1MB |

They stay where they are put. A ceiling that rose by itself when the
destination slowed would hold more exactly when the destination is in
trouble, and what an agent may hold has to be a number that is known on the
day its sink is down for an hour.

### A container that keeps writing is read once an interval

A line written after a pause is read the moment it is written, and so are the
few lines of a burst. A container that keeps writing is another matter. Read
line by line, each of its lines is a wakeup of its own -- the agent sleeps, is
woken, reads one line from one file and goes back to sleep, two thousand times
a second for two thousand lines -- and each costs a quarter more to process
than a line read in a run, because the line before it was some other
container's and nothing remembered about that one applies.

`input.read_interval` (default `100ms`) is how often such writing is looked at.
When the agent has been brought back for the fourth time running, each time
inside one interval of the last, it stops listening for changes and reads what
has been written once an interval instead: a run of lines from each file. An
interval in which nothing was written ends that, and the next line is read at
once again. So a line waits to be read for at most the interval, and only
while lines are arriving faster than that -- in front of a sink that holds a
batch for up to `batch_timeout` anyway.

What it saves is processor time more than instructions. Being woken costs the
agent some twenty-five microseconds before it has looked at a line, and a line
read as one of a few costs half as much again as a line read in a run: the
agent's code and data have been pushed out of the caches by whatever ran in
between. Measured with the settings of `deploy/gke/agent.yaml`, each line a
`write()` of its own as a container runtime writes them:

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

The microseconds are the scheduler's own count of the time the agent was on a
processor, on the machine these were taken on; the other rows are the same
anywhere. The last row is the point of the rule about four looks running: a
container that logs now and then is not what this is for, and is left as it
was.

The interval is where the saving levels off. One container writing 3,500
lines a second, every line to three sinks (`scripts/fleetdrill.sh`), costs
7.6 thousandths of a core read every 20 ms, 6.5 every 50 ms, 5.3 every 100 ms,
and no less every 200 ms.

`read_interval: 0` reads every line as it lands. The setting stops at one
second. What is held back while the agent is not listening is the kernel's
queue of change notifications, not the lines -- those are in their files
either way -- and that queue is bounded (`fs.inotify.max_queued_events`, 16,384
by default). A queue that overflows is recovered from by looking at every
file, which is correct and is not cheap.
`logagent_inotify_overflows_total` counts the times it has, and
`logagent_inotify_watches` the watches the agent holds -- one for each directory
of pod logs and one for each file being read -- against
`fs.inotify.max_user_watches`, which is on all of a user's processes together.

### One container on its own

A file can have at most `input.inflight_per_file` lines read and not yet
acknowledged by every sink they went to. That bounds what a crash replays, and
it is also the most of one file that a request can carry. Many containers fill
a batch between them. One that is most of a node's traffic cannot fill a batch
larger than its own allowance, and is read at that many lines for each round
trip to the sink whatever `batch_entries` says.

So when it is left out it follows the sinks: it is what the sink that can
carry most may have in flight, `batch_entries` times `batches_in_flight`, and
never less than 1024 -- a batch of a thousand with nothing else set, four
thousand behind a sink told to keep four batches in flight. (Whatever the
number, a file is held to the next power of two above it.) Set, it is what it
was set to, and the agent says so at startup when that is less than a sink
could carry. A reload applies it to every file, those already being read as
well. Measured with one container writing
60,000 lines a second, the settings of
`deploy/gke/agent.yaml`, and a Cloud Logging that answers after a fixed delay
-- lines delivered a second:

| the sink answers after | `inflight_per_file: 256` | `1024` (what one batch in flight gives) |
| ---: | ---: | ---: |
| under a millisecond | 60,000 | 60,000 |
| 20 ms | 11,900 | 44,200 |
| 50 ms | 5,000 | 19,000 |
| 100 ms | 2,500 | 9,800 |

The right-hand column is the batch divided by the round trip: with the
allowance out of the way the sink is the ceiling, which is the next two
sections.
Nothing is dropped in any of these cells. An agent that cannot keep up stops
reading, and the file it is not reading is the buffer -- it is behind, and
catches up when the writing slows. `scripts/ratedrill.sh` is the measurement.

What the allowance costs is what it lets one file hold. Where one or a few
containers are most of the traffic that is what the peak is made of -- 1.5 MB
for one container at 20,000 lines a second and 1.9 MB for three at 30,000,
behind a sink fifty milliseconds away, 0.3 to 0.5 MB more than an allowance
of 256 holds. With many containers it is not reached: what there is room for
is shared among them, and it is the queue they fill between them that bounds
all of it. Twice and four times the
default deliver two to four lines in a hundred more and hold a quarter and
three quarters of a megabyte more while they do, which is why the default is
no larger than a batch.

### The sink is the ceiling, and it is arithmetic

A sink has one batch in flight at a time, unless it is told it may have more
-- the section after this one. It fills a batch, sends it, and
waits for the acknowledgement before starting the next -- which is what makes
"delivered" and "safe to forget" the same event, and what lets the checkpoint
mean anything. The consequence is that the sustained rate is

    batch_entries / round-trip time

and nothing else. Measured against a server that answers after a fixed delay,
forty containers of lifted JSON:

| `batch_entries` | Loki 30 ms away | Loki 200 ms away |
| --------------: | --------------: | ---------------: |
| 1000 (default)  |    31,800 rec/s |       5,000 rec/s |
| 5000            |               - |      25,000 rec/s |
| 10000           |    77,300 rec/s |      47,800 rec/s |
| 20000           |               - |      93,300 rec/s |

Every figure is `batch_entries` divided by the round trip, to within the
measurement. That is the useful part: if the rate you need is not on this
table, divide.

Note what the default does at 200 ms -- five thousand a second, with the queue
permanently full and the tailer permanently refused. Nothing is lost, because
that is what backpressure is for, but the node falls behind its own logs and
stays behind. The setting that fixes it is not `queue_records`.

### Several batches in flight

The other way to raise a ceiling of one batch for each round trip is to have
more than one batch out. `batches_in_flight` is the most a sink may have sent
and not yet had answered, and it works on every sink that sends over a
network:

```yaml
sinks:
  - name: gcp
    type: cloud_logging
    batches_in_flight: 4
```

It is a ceiling, and the load decides what is under it. A sink starts with one
connection and sends one batch at a time down it, exactly as it does without
the setting. When a batch is ready and every connection there is has one out,
another is opened -- up to the number given -- and the batch goes at once.
One that has had nothing to send for half a minute is closed. A connection
opened later starts with what the first one already has -- Cloud Logging's
access token, the push ceiling a Loki has taught it and the limit it named,
the address the name resolved to -- so it sends at once, without asking for
any of them again.

So a node that is not in a hurry cannot tell the setting is there, a node
that is gets what its lines need, and when the hurry is over it is back to
one connection and the memory of one. Nothing has to be measured to make
that come out right: the number in use settles at the lines a second times
the round trip, over the batch.

One container writing 60,000 lines a second, the settings of
`deploy/gke/agent.yaml`, lines delivered a second and the most the agent held
while it did:

| `batches_in_flight` | answered after 50 ms | after 100 ms | peak, at 100 ms |
| ---: | ---: | ---: | ---: |
| 1 | 19,000 | 9,700 | 1.6 MB |
| 2 | 37,800 | 19,500 | 2.0 MB |
| 4 | 59,900 (all of it) | 38,800 | 3.1 MB |
| 8 | | 59,800 (all of it) | 5.4 MB |

The cost is in the last column: each batch that is out is a thousand records
and the request that carries them, about half a megabyte at these lines. It is
paid while the batches are out and not after -- forty seconds past the end of
those runs the agent held 1.0, 1.1 and 1.2 MB with one, four and eight allowed
-- and a ceiling that is never reached costs nothing at all: sixteen allowed
and one in use measures the same at rest as one allowed. The number of
requests does not change; they overlap instead of queueing.

`logagent_sink_batches_in_flight{sink}` is the most that were out at once in
the last second. Sitting at the setting while `logagent_unread_bytes` grows is
a ceiling that is too low; never reaching it is one that is high enough.

**When the destination is down** the setting must not turn into that many
batches held, and it does not. While any batch is being tried again nothing
more is handed out and no connection is opened -- unless all it is tried
again for is documents Elasticsearch refused for a privilege, beside others
it took: what was already out is kept
and retried, the queue fills behind it, and reading stops, as behind a sink
with one batch in flight. Three containers writing 20,000 lines a second
between them for forty seconds, and a destination that refused everything
for twenty-five of those: the agent held 1.9 MB by the end of the outage
with one batch in flight and 1.9 MB with four, and read nothing in its last
five seconds in either case. What four buys is afterwards. When the writing
stopped, ten seconds after the destination came back, one batch at a time had
delivered 265,000 of the 800,000 lines and needed fourteen seconds more for
the rest; four had delivered 784,000 and needed one -- at a peak of 3.8 MB
while they caught up, and 0.9 MB again at rest. `scripts/ratedrill.sh` with
`OUTAGE` is the measurement.

**One slow batch holds its own file back.** A file is never read more than
its allowance past its oldest line that has not been confirmed -- that is
what bounds what a crash replays -- so while one batch waits a long time for
its answer, the files with lines in it are read that far and no further,
however many lanes are free. The other files are not held by it.

**Entries arrive out of order.** Two batches that are out together can be
answered either way round, and a retried one lands after batches that were
read later. Nothing is lost or read twice by that: a record's place in its
file is acknowledged record by record, and the position written to disk is
always behind every line that has not been confirmed. Whether the
destination minds is its own affair:

- Cloud Logging orders entries by their timestamps, which are the
  container runtime's, whenever they arrive.
- Loki accepts out-of-order entries within a stream by default since 2.4. One
  configured with `unordered_writes: false`, or older, refuses them, and a
  refused entry is a dropped one -- `logagent_sink_dropped_total{reason="rejected"}`.
  Leave the setting at 1 for such a Loki.
- Elasticsearch has no order to disturb.
- OTLP is as particular as whatever is behind the collector.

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

That is all of it: the queue behind the sink and what one file may have in
flight are not set, so they follow the batch. What the larger batch costs is
the deeper queue that goes with it -- catching up on twenty-five files'
backlog peaks at 6.1 MB with these settings where the defaults peak at 2.1
(`BATCH_E=10000 BATCH_B=8MB sh scripts/backlogdrill.sh`).

If your Loki is further away than 200 ms, or you want margin, `batch_entries:
20000` doubles the ceiling, and the queue with it. Check it against Loki's own
`ingestion_burst_size_mb` before raising it much past that -- the agent's
`batch_bytes` counts records as they sit in memory, and Loki counts them
decompressed on arrival. The push itself never exceeds `max_push_bytes`
encoded whatever these say; see [Loki](#loki) for why, and expect a batch of
large lines to close there rather than at `batch_entries` unless that is raised
in step with Loki's own limit.

### Where the memory actually goes

Not where the settings suggest -- and not in the same place whether the agent
is keeping up or catching up.

Everything below is the second case, measured on the binary the image ships:
`scripts/backlogdrill.sh` with `BIN=build/arm64/logagent`, N container logs
already on disk, read from the beginning as fast as the sink will take them.
That is the state a memory request has to cover, because an OOM kill happens
while an agent works through a backlog after a restart or a sink outage, not
while it is idling. `scripts/memdrill.sh` measures the idling state, and forty
containers there come to 3.1 MB.

Which binary matters. The image is `FROM scratch` around a static musl build,
and the development build this repository's `make` produces links glibc: the
same hundred files read 2.4 MB through the first and 3.7 MB through the
second, most of the difference being a mapped libc and its loader that the
shipping image does not have at all.

| | peak RSS |
| --- | ---: |
| 1 file, everything stock | 1.8 MB |
| 25 files | 2.1 MB |
| 100 files | 2.4 MB |
| 25 files, `inflight_per_file` 1024 → 8192 | +0.1 MB |
| 25 files, `max_records` → 32768 | +5.0 MB |
| 25 files, `batch_entries` 1000 → 10000, `batch_bytes` 1MB → 8MB | +4.0 MB |

The queue is what the last two rows are, in both. Every record in a sink's
queue is bytes that have been read and not yet handed over, and a queue is
filled: twenty-five files that are behind have 25,600 lines they are allowed
to have in flight between them. It is a smoothing buffer and not a backlog --
when it fills, the tailer stops reading and the kubelet's files hold the
rest, which is where a backlog belongs -- so all it has to hold is the batch
that gathers while another is out, and left alone that is what it is: as deep
as one of its sink's batches, in records and in bytes. Less caps the batch at
the queue's own depth: at `max_records: 512` the same work took 3,132 pushes
averaging 510 entries where the queue left alone took 1,600 of a thousand.
More is read ahead of a sink that goes no faster for it. And a batch ten
times the size is a queue ten times as deep, which is the last row; the
request buffer a larger batch needs is a large *allocation* and barely any
resident memory, faulted in only as it is used.

The bytes are what matter when lines are long. Twenty containers writing
5,000 lines of eight kilobytes a second between them -- stack traces -- into
a sink that takes half of that: 5.1 MB at the peak with the queue left alone,
and 20.1 MB with `queue_records: 2048` and `queue_bytes: 16MB` set, for the
same lines delivered. Setting the depth is asking for that: a queue whose
`queue_records`, or `buffer.max_records`, is set and whose bytes are not is
bounded at 16 MB, so that a queue somebody deepened is not cut back to a
batch behind their back.

`inflight_per_file` is the other one that buys two things at once: it bounds
how many records one file may have unacknowledged, and that is one of the
things bounding how much of that file is worth reading at a time -- see below.

What does *not* move it is `read_chunk`:

| `read_chunk` | peak RSS | throughput |
| ---: | ---: | ---: |
| 4KB | 2.5 MB | 1,250,000 lines/CPU-s |
| 16KB | 2.5 MB | 1,194,000 |
| 64KB (default) | 2.4 MB | 1,222,000 |
| 256KB | 2.4 MB | 1,240,000 |

Flat across a sixty-four-fold range, in both columns, because a read is sized
to what can be *emitted* and not to what a chunk holds: the smallest of the
room left in that file's in-flight ring, the room left in the emptiest sink
queue, and this file's share of that room among the files that have something
to read -- times whatever a line of that file has been weighing. A read that
arrives with somewhere for every line to go leaves no remainder to hold.

A read sized any other way does. A line the pipeline refuses -- because that
file has its `inflight_per_file` records outstanding, or a sink queue is full
-- stops the split where it is, and what is left of the chunk it arrived in
waits in that file's own buffer. It is kept rather than seeked back over,
because re-reading it behind a slow sink doubles the reads. So a backed-up
file holds a remainder, every backed-up file holds one at the same time, and
on a node tracking hundreds of them that is most of what an agent carries.

All three are needed, and they are about different things. The ring is per
file, and it is what says no when one container outruns the rest. A sink
queue is shared, and it is what says no when the *destination* is behind --
the state where every file's ring has room and every file is refused anyway.
The share is what keeps the room in that queue from going to whichever file
a pass reaches first: a queue's worth to one file is a thousand lines in
flight for it and a ring to count them, for every busy file in its turn,
where a few dozen lines from each fill the same batch. Never less than
sixty-four lines to a file, so that a share is not a system call for a
handful.

`read_chunk` still decides the most one `read(2)` brings -- 105,574 calls at
4KB against 56,000 at the default, for the same 242 MB -- and it cannot be
changed by a reload, since the buffer is already sized, so it takes a
restart. It is not a memory setting.

### What is left is the allocator, not the settings

Past that point the footprint is not a setting at all -- it is memory the agent
has freed and the C library has not handed back. Two mechanisms deal with it,
and what is left between them is now small: on `scripts/memdrill.sh` the glibc
build reads 5.5 MB three seconds after the load stops and 4.9 MB a minute
later, once the trim below has run.

It used to be a much larger gap, and the reason it is not is upstream of the
allocator rather than in it. What made a spike was a read whose lines could
not be emitted: the remainder waited per file, and the allocate-and-free
churn of chunk-sized blocks is exactly the pattern that leaves a heap wide and
mostly free. Reads sized to what can be emitted do not make those blocks, so
there is much less for either mechanism to hand back. Throughput is unaffected
by either: nothing dropped, no retries, no read pauses.

**Trimming the sink's batch buffers.** A sink's request is compressed as it
is encoded, so what grows with a batch is the compressed request -- and, for
a sink sending uncompressed, the request itself. Left alone it grows to fit
the largest batch sent, so one unusual batch -- a backlog drained at startup,
or the queue emptying after the destination has been away -- would pin that
size for the life of the process. It is trimmed to twice what recent pushes
needed after every push, so a spike decays over the following few rather than
persisting. And a sink that has had nothing to send for five seconds returns
its buffers altogether, the compressor's window with them: the last batch of a
burst is as large as any, and a node that then falls quiet would otherwise
hold it for as long as the quiet lasts. Every batching sink does both.

**One compressor for the process.** A request is encoded and compressed in
one go, on the agent's one thread, so
the parts of a compressor that matter only while that happens -- gzip's match
tables and lz4's, and the window a request's bytes are written into, which
the Loki sink's protobuf uses as well -- are made once and shared by every
sink and every lane of one (see `batches_in_flight`). What a sink keeps of its
own is what outlives an encode: the compressed request, which is in flight
and is what a retry sends again. On a replica of a development node, with
Loki, Elasticsearch gzipped and OTLP gzipped, that took the heap's peak from
1.84 MB to 1.49 MB.

**A quiet file holds nothing for records.** A file's in-flight ring is made by
its first record, grows towards `inflight_per_file` while its records wait on a
sink, and is given back once the file has had nothing in flight for two
checkpoint intervals -- along with the hundred bytes in which the file
remembers which metric series its lines are counted in, and whichever of its
own buffers are empty; one holding half a line or an open multi-line group is
not, and stays.
The tailer's read buffer goes the same way when nothing at all has been read
for as long. The next record makes them again. A slot is eight bytes and a
ring is no larger than twice what its file has had in flight, so a container
logging at an ordinary rate holds half a kilobyte of it and one that is
saturating a sink at most 8 KB, at the default `inflight_per_file` of 1024;
on a node of 110 containers of which a handful are logging at any moment the
rings are a few kilobytes.

**`malloc_trim()`.** `free()` returns memory to malloc, not to the kernel, and
glibc raises its dynamic mmap threshold when a large mmap'd block is freed --
so the next batch buffer is served from the `brk` heap, where `free()` cannot
return it at all. That is why trimming the buffers alone leaves part of what
they held behind, as heap. `malloc_trim()` releases the free pages
inside the heap with `MADV_DONTNEED`, which is the only thing that hands them
back. It runs once a minute, alongside the checkpoint GC -- and immediately
after a megabyte or more of held records has drained, so the burst of records
a sink outage freed is handed back within a second of the recovery instead of
at the next minute.

Both are glibc behaviours. musl -- what `make static` links against, and what
the image ships -- returns memory on its own, and `malloc_trim` is compiled
out there. It reads lower than glibc on the same drill, 2.8 MB at rest against 4.9.

### Per-workload metrics do not scale to a busy node

`enrich.workload_metrics` costs **17 metric series per container**, measured,
against a table that holds 4096. An agent's own series take about 300 of
those, more with every sink, and the last 256 places are kept for series
that are no workload's -- a sink or a destination that a reload adds takes
its series once, and with the table full would count nothing for as long as
it lives. That is a ceiling of about **200 containers** on the node at once,
counting those whose files left in the last five minutes, after which their
series are retired and the room is the next container's. A rollout of every
pod on a node of a hundred containers briefly holds both generations: that
is the size of node it fits.

When the table fills, the agent says so once and the affected counters stop
moving. Logs keep shipping; the metrics about them do not. On a node dense
enough to produce 50,000 lines a second, leave `workload_metrics` off -- which
is the default, and this is what the default is for.

`logagent_metrics_series` is the series the table holds now,
`logagent_metrics_series_refused_total` the times one was asked for and could
not be made, and `logagent_metrics_series_refused` those missing now: a workload's
until it is made -- the workload asks again whenever the table gives room back, a
quiet one at its next line -- or the workload has left the node, any other until the
table next has room to give. Above zero, counts are missing now, and
`LogagentMetricsIncomplete` says so for as long.

### A series that begins with a count

A series of a workload, or of a level, is made as its first event is counted,
so the first a scrape sees of it is that count, and `rate()` and `increase()`
see only what comes after. For a throughput that is one line in many. For a
loss it can be all there is: seven records dropped for want of memory in one
moment are a series of `logagent_records_dropped_total{reason="out_of_memory"}`
that begins at seven and never moves. A sum of that loss adds what a series
new in the window began at, which is its least value there:

    sum(
        increase(logagent_records_dropped_total{reason="out_of_memory"}[1h])
      or
        label_replace(
            min_over_time(logagent_records_dropped_total{reason="out_of_memory"}[1h])
          unless logagent_records_dropped_total{reason="out_of_memory"} offset 1h,
          "born", "1", "", ""))

`LogagentRecordsLostToMemory` and *Lost* on both dashboards ask it so. What a
destination dropped needs none of it: every reason of
`logagent_sink_dropped_total` has its series from the start, at zero.

### Where the time went

`logagent_phase_ms_total{phase="..."}` says which part of the loop the agent
was in. The loop is one thread doing one thing at a time, so the parts are
sequential and **they sum to the wall clock** -- which is the property that
makes them trustworthy, and the one the integration suite asserts.

| phase | |
|---|---|
| `idle` | waiting in `epoll_wait`, and therefore not CPU at all |
| `io` | the fd callbacks that wait wakes -- sockets, and every byte of TLS in them |
| `timers` | timer callbacks |
| `work` | the work function, before it says what it is doing; all of the control plane's time |
| `read` | the `read()` syscall, and buffering what it returned |
| `watcher` | everything done with those bytes: lines, the CRI envelope, multiline, lifting fields, routing, the record |
| `sinks` | encoding a batch and driving the client that sends it |
| `metadata` | the apiserver watch, or the control-plane client |
| `scan` | re-walking the log tree for files held back by a filter |

`io` is the one worth knowing about. A sink hands its batch to a non-blocking
client and returns, so the encryption and the writing happen in a callback
later -- not inside `sinks`, where somebody looking for the cost of TLS would
reasonably expect to find it.

Divided by the records that went through, each phase is where the cost of a log
line actually went:

```
rate(logagent_phase_ms_total{phase="watcher"}[5m])
  / rate(logagent_records_emitted_total[5m])
```

This is not a profiler and does not pretend to be: it says which part of the
loop, never which function. What it has instead is that it works on every node
without a PMU, a privileged pod or an eBPF agent, it aggregates across a fleet,
and it is comparable between two releases -- none of which is true of a flame
graph. **It costs nothing measurable**: every boundary is crossed once per turn of the
loop or once per 64 KB read, never once per line. Over 1.6 million lines the
drill is 0.44 CPU seconds either way, four runs each.

**It stops at `watcher` on purpose.** The obvious next split is what the CRI
envelope costs against what lifting fields and routing cost -- and that
boundary is crossed once per *line*. The same drill puts it at 0.48 CPU seconds
against 0.44, about eight per cent, for one number on a dashboard: two clock
reads are 29 ns and a line is around 270 ns, so it is arithmetic rather than
bad luck. A cheaper clock only moves it -- reading the counter register
directly is a few nanoseconds, still one per cent, and costs two architectures
of inline assembly. That granularity belongs to callgrind, which has it
already: deterministic, per function rather than per phase, and free because it
is not running in production. `scripts/allocdrill.sh` documents the recipe.

### When the loop did not come round

Everything waits its turn on the one thread: a destination's answer, a scrape,
the kubelet's probe. Two counters say when a turn was long in coming.

| metric | |
|---|---|
| `logagent_loop_slow_turns_total{over}` | times the loop ran for longer than `over` -- `100ms`, `1s` -- between two waits for events; one past a second is counted under both |
| `logagent_loop_stalled_ms_total` | milliseconds the process was not running when the loop expected to be: each gap of over a second that neither its work nor its wait accounts for |

A slow turn is the loop's own doing: reading, parsing and sending that did not
yield, or a call that blocked. Its phase is in `logagent_phase_ms_total` over
the same minutes. Past `1s` is where a probe with the kubelet's default
timeout goes unanswered, so `over="1s"` moving on a node whose pod restarts on
its liveness probe is the reason, and `over="100ms"` moving on its own is the
room there is left.

Stalled time is that and what was done to the process: stopped, frozen by its
cgroup, or given no CPU by a node that had none to give -- which a slow turn
does not count while the loop was waiting, since it was owed nothing then.
Stalled time without slow turns is the node; with them, the agent.

### What a log line costs

Two counters say what the agent is spending, and they answer different
questions.

| metric | |
|---|---|
| `logagent_cpu_ms_total` | milliseconds of CPU, user and system together |
| `logagent_instructions_total` | instructions retired in user space, from the CPU's own performance counter; the kernel's work in the agent's system calls is in the first and not in this one |

Divided by the records that went through, either one is the cost of a log
line -- which is the number that says whether a change was worth making:

```
rate(logagent_cpu_ms_total[5m]) / rate(logagent_records_emitted_total[5m])
```

The container runtime already reports CPU for the whole container. These are
the process, on the same page as the record counters they have to be divided
by, and without a second scrape target to join against.

**Instructions are the one that survives being compared.** CPU time moves when
the machine's clock speed does -- a busy neighbour, a thermal cap, a different
instance type -- so two measurements of the same work disagree for reasons that
have nothing to do with the work. Instructions do not. That is why the
profiling drills count them under callgrind, and this is the same measurement
on a running agent without the fifty-times slowdown.

**It is usually absent, and that is not a fault.** The counter comes from the
CPU itself through `perf_event_open`, and two ordinary things refuse it:

| what the kernel says | what it means |
|---|---|
| `ENOENT` | the machine has no performance counters to read, which is most virtual ones |
| `EPERM` | the sandbox will not allow the syscall, which is the container default |

Either way the agent says so once, at startup, naming the reason -- and the
metric is not defined at all. A counter pinned at zero would read as an agent
that executed no instructions, and a dashboard would believe it.

Set `telemetry.instructions: false` to stop it being asked for. That is for a
node whose policy would rather `perf_event_open` were not attempted; where it
simply does not work, leaving it on costs one syscall and one log line. It is
asked once, at startup, and the metric exists or does not from what the kernel
said then — so a reload that changes it is refused by name rather than leaving
a series nothing ever writes to.

### What the node gives the process

The kernel keeps its own account of the process, and it says whether a cost
above is the agent's or the node's.

| metric | |
|---|---|
| `logagent_loop_turns_total` | turns of the event loop: each is one wait for events and what was done about what came |
| `logagent_context_switches_total{kind}` | times the process gave up the CPU: `voluntary`, to wait, and `involuntary`, taken from it while it had work to do |
| `logagent_page_faults_total{kind}` | `minor`, answered from memory -- the heap growing, a page touched for the first time -- and `major`, read from disk |
| `logagent_cgroup_cpu_periods_total` | enforcement periods of the container's CPU limit that have passed |
| `logagent_cgroup_cpu_throttled_periods_total` | of those, the ones in which the container had used its quota and was stopped until the next |
| `logagent_cgroup_cpu_throttled_ms_total` | milliseconds it was stopped for |

Lines read over turns is how many lines one wakeup carries, and a wakeup costs
more than reading a line does:

```
rate(logagent_lines_read_total[5m]) / rate(logagent_loop_turns_total[5m])
```

Near one on a busy node is an agent woken line by line.

Throttling is what a graph of the container's CPU does not show. A container
far below its limit on average is still stopped when a burst uses a period's
quota in a part of the period -- a rollout's worth of new files, the backlog
after an outage -- and nothing is read, sent or answered until the next. No one
stop is long enough to count in `logagent_loop_stalled_ms_total`. The three are
read from cgroup v2's `cpu.stat`, and stay at zero where no limit is set or the
file is not there. Involuntary switches rising without them is a node short of
CPU; with them, the limit.

A major fault is the process's own code read back from disk, which is a node
short of memory or a memory limit close to what the process uses.

## Reload

`SIGHUP` reloads the file. So does changing it: the agent watches the *directory* holding it,
because Kubernetes publishes a new ConfigMap by swapping a `..data` symlink rather than
modifying the file in place, and a watch on the file itself would never fire. A file at a path
of its own within the ConfigMap (`items: [{ key: config.yaml, path: agent/config.yaml }]`) is
named through a directory that every update replaces, so there the watch is on the mount. Events
are debounced by 500 ms so the file is never read mid-swap, and a file that changes while a
reload reads it -- one written in place, truncated and then written -- is read again once it
settles. A file of nothing but blanks is refused on a reload rather than read as the built-in
defaults, which would send every record to standard output under no rules; a file of only a
comment, such as `# defaults`, asks for them. An agent started without a file at the default
path runs on the built-in defaults and watches the directory the file would be in, reading one
when it appears; a directory that did not exist when it started is outside the sandbox, and a
file there is read once the agent restarts.

A reload is all-or-nothing. The new file is parsed and validated into a completely separate
object first; if anything is wrong the running configuration is untouched and the error names
the line. File positions and open descriptors are never disturbed.

`logagent_config_reloads_total{outcome}` counts each attempt, as `applied` or `rejected`, and
`logagent_config_last_reload_successful` is how things stand: 1 from the start and after a reload
that was applied, 0 from one that was refused until the next that is applied. At 0 the process
runs on an older configuration than its file holds, and the line that said why is as far back in
its log as the refusal is; the `LogagentConfigNotApplied` alert reads it.

`logagent_config_reload_refused{cause}` keeps the why for as long: 1 under the cause of the
refusal until a reload is applied. `invalid` is a file that does not load, which the next
restart cannot start from either; `restart_needed` is a good file that changes something only
a start can set; `conflict` is a good file that cannot be taken yet, because sinks an earlier
reload removed are still delivering what they held, or because rules the control plane pushed
would not apply under it; `unreadable` is a file where the process's sandbox does not let it
read.

`logagent_config_hash{document}` says which text a process runs, as a number made of the text's
bytes: `file` is the configuration file, and on an agent `overrides` and `logconfig` are the
documents a control plane sends. The number names nothing. Two processes on the same text show
the same one, so

```
count(count_values("hash", logagent_config_hash{document="file", role="agent"}))
```

is how many different files the agents run: one, except while a change is on its way to them.
It is zero where there is no text -- the built-in defaults, or no document -- and a reload that
was refused leaves it at the number of the file still in force.

These need a restart, and saying so is better than pretending to apply them. Each sizes
something that already exists — a buffer, an open socket, the tree being scanned — and none of
it can be rebuilt underneath work that is already in flight. A reload that changes one is
refused whole, naming the setting:

`input.pods_dir` · `input.read_chunk` · `input.max_line_bytes` · `input.max_record_bytes` ·
`input.skip_unrouted` · `parse.json.lift_nulls` · `checkpoint.path` · `telemetry.listen` ·
`telemetry.instructions` · `security.landlock` · `security.seccomp`

`max_pods` bounds the pod cache, and its default depends on which role the process is: an agent
caches the pods of its own node, so 512; a control plane caches every pod in the cluster, so
32768. It is a ceiling against a runaway rather than a budget. At the ceiling a pod that has not
ended takes the place of one that has; a pod with no such place to take is refused, the first
refusal is logged, every one is counted in `logagent_k8s_pods_refused_total`, the pod is one of
`logagent_k8s_pods_refused` until it is deleted or held after all, and its labels are
unknown to every filter and route — which is why a node-sized number on a control plane was
worth not defaulting to.

And all of `enrich.kubernetes.*` — `enabled`, `source`, `resync`, `startup_grace`,
`max_labels_per_pod`, `max_pods`, `namespaces`, `endpoint`, `ca_file`, `token_file`, `insecure`,
`plaintext` and the whole `control_plane` block — together with every `control_plane.*` setting, including
`control_plane.ui.listen`, all of `control_plane.overrides`, all of
`control_plane.agent_config` and all of `control_plane.logconfigs`. Whichever
pod-metadata client exists is built once, at startup, and copies what it needs; there is no
reconfigure for it. A reload that changed one would be accepted and then quietly ignored, which
is the failure this list exists to prevent.

Overrides and the LogConfig document are not on either list, because they are not file
settings: they arrive over the subscription and are applied the moment they do. A reload binds
whichever of them is in force to the new configuration's sinks again, by name, so a rule that
routes to a sink still routes to it after a reload that moves it. An override that names a sink
the reload removes is a reload refused, naming the override: overrides are the operators', and
one that drops a workload's logs does not quietly stop applying. A LogConfig resource that names
one is left out, said at warn and in `logagent_logconfig_resources_left_out`, with the rest of
the document in force, as it would be had the agent started that way. Everything else in the
file applies in place: routes, filters, parsing, multiline, redaction and the log level, the
sinks (below), and also `input.collect_self`, `input.termination_records`,
`input.scan_interval`, `input.read_interval`,
`input.rotated_linger`, `input.max_deleted_bytes`, `input.max_open_files`,
`input.inflight_per_file`, `input.iteration_budget`, `checkpoint.interval`,
`shutdown.drain_timeout`, and the four parts of `enrich` that are not about the watch —
`sink_annotation`, `workload`, `fields` and `workload_metrics`. `input.start_position` is taken as well
and has nothing left to decide: it applies only to what a node's first start finds (see
[Restarts](#restarts)), and that start is over.

A control plane reloads on `SIGHUP` alone and applies `telemetry.level`, nothing else:
everything else it runs with is on the restart list above. A file that does not load is said at
error and counted in `logagent_config_reloads_total{outcome="rejected"}`, as an agent's is — it
is the file the replica's next start reads.

### Sinks

A reload compares each sink with the one of the same name, setting by setting, the `buffer.*`
sizes included since they seed its queue:

- **Unchanged**: kept as it is, with its queue, its connections and whatever it has in hand.
- **New**: made, and given what is read from then on. It is not sent the past.
- **Removed**: given nothing more. It delivers what it holds — queued and in hand — and then
  closes its connections or its file.
- **Changed**: made anew under the new settings. The new one takes the old one's queue at once,
  as far as it has room, and everything read after; the old one delivers what it has in hand,
  and whatever did not fit, under its old settings, and then closes. Its counters carry on
  under the name.

A sink that is leaving whose destination takes nothing for `shutdown.drain_timeout` lets go of
what it holds, saying so at warn: to the sink that took its name, while that has room, and
otherwise counted in `logagent_sink_dropped_total{reason="removed"}`, so that the files'
positions move on rather than waiting on a destination that was taken away. Time the agent was
not running -- stopped, frozen by its cgroup, given no CPU -- is not counted: it tried nothing
then. An agent stopped
while a sink is still leaving drains it with the rest and settles nothing it could not deliver:
the next start reads those lines again and delivers them where the configuration then says.

When a reload changes which sinks there are, the agent subscribes to the control plane again
to tell it their names. Three reloads are refused instead, naming why: one that would leave
more than eight sinks leaving at once — reload again once the earlier ones are done; one whose
new sink would write, or read a CA, password, key or header file, where the sandbox did not let
the agent when it started — that needs a restart; and one whose new sink would write to a file
the agent is reading.

The series of a sink that is gone stay for about five minutes, so that a scrape sees its last
counts, and are then dropped.

A sink that has left has given back everything it took: its connections, its timers, its
memory, and after those five minutes its series. So has a reload that was refused, and so has
a route, a filter or a rule that is gone. However many reloads an agent goes through, it holds
what the configuration in force needs and nothing more. Where something kept would show:
`logagent_loop_timers` and `logagent_loop_fds`, the timers and descriptors the event loop
holds, in every build; and in the glibc image (`Containerfile.glibc`) also
`logagent_alloc_blocks_live`, the allocations the process has live, and
`logagent_heap_bytes{state="in_use"}`. In the static image neither says anything: a static link
hides some of libc's frees from the count of blocks, which is therefore not published, and
musl's allocator keeps no accounting of its own, so the heap is not published either. Nor is
it where another allocator is preloaded in glibc's place, which leaves glibc's nothing to account
for.

There is no third category. A setting that is neither refused by name nor applied would be a
setting the agent accepts and ignores, which is the failure mode that costs an afternoon.

## Sandbox

Once everything the agent sets up at startup exists — the configuration read, the position file
open, every sink built, every listener bound, the files already under the pods directory
adopted — and before it starts its work, the agent puts itself in a sandbox it cannot leave.
Two layers, both on by default:

```yaml
security:
  landlock: true
  seccomp: true
```

Either can be turned off, which the agent says as a warning at startup; neither can be changed
by a reload. A layer the kernel or the container runtime does not offer is skipped with a
warning naming why, and the agent runs without it. Any other failure stops the agent before it
reads anything. The startup log says what is in force, as `sandbox: landlock:v5+seccomp`, or
the part of that there is, or `off`.

`logagent_sandbox_info{layer, state}` says the same to a scrape, one series a layer and always
1: `state` is `in_force`, `off` for a layer the configuration turned off, or `unavailable` for
one that was asked for and that this kernel or container runtime does not offer. The Landlock
series of a layer in force carries the ABI as `abi`. Across a fleet,
`count by (layer, state, abi) (logagent_sandbox_info)` is which nodes run without a layer and
whether that was chosen; the chart's `LogagentSandboxUnavailable` alert fires on `unavailable`.

**Landlock** (Linux 5.13 and later, with `landlock` in the kernel's `lsm=` list) restricts the
file system
to what the configuration needs after startup. Every file system right the kernel knows is
handled, so whatever no rule grants is refused, whatever the process's uid:

| access | path | why |
|---|---|---|
| read, list | `input.pods_dir` | log files appear, rotate and are listed for the whole life of the agent |
| read, list, write | the directory of `checkpoint.path` | the position file and the documents kept beside it are written to a temporary and renamed over it |
| read | the directory of the configuration file | reloads; a ConfigMap replaces its files by swapping a `..data` symlink |
| read | the directories of every sink's `ca_file`, `password_file`, `api_key_file` and `header_file` | trust anchors are loaded per connection, credentials re-read so that a rotated Secret is picked up |
| read | the directories of `enrich.kubernetes.ca_file` and `token_file`, or the pod's service-account mount | the apiserver watch; the projected token rotates |
| read | `/etc/resolv.conf`, `/etc/hosts`, `/etc/services`, `/etc/nsswitch.conf`, `/etc/host.conf`, `/etc/gai.conf` | name resolution reads them again on lookups |

A rule on a file's directory also covers where the file's symlink leads, when that is somewhere
else: the directory of the target gets the same rule — and when the target is in a mounted Secret
or ConfigMap, the mount does, since the directory a resolved name passes through there is
replaced on every update. A file named at the root has a rule on itself, and one where it
leads. A file at a path of its own within a Secret or ConfigMap (`es/password`) is named
through a directory that every update replaces, so its rule is on the mount instead. "Write" is writing, truncating, creating
and deleting regular files, and renaming them within the directory. Nothing is ever granted to
execute, to make a directory, a link, a device, a fifo or a socket, to remove a directory, to
rename between directories, or to issue device ioctls. A path that does not exist gets no rule,
except the checkpoint's directory, which must; a reload that needs one such path -- a sink's
credential, the configuration file -- is refused, saying to restart the agent.

The control plane gets the configuration's directory, the resolver's files and the apiserver's
trust anchors and token, and writes nothing at all.

On kernels with Landlock ABI 4 or later, binding a TCP port is refused: every listener is bound
before. With ABI 6 or later, and the kernel's fix for its signal-scoping erratum, the agent can
neither connect to an abstract unix socket outside its sandbox nor signal a process outside it.
Outgoing TCP and UDP are not restricted: sinks, the apiserver and DNS are wherever the
configuration says.

The memory gauges read `/proc/self/statm` and the cgroup's `memory.current` and `memory.stat`
through descriptors opened at startup, so `/proc` and `/sys` are not on the list.

Log files the container runtime writes as symlinks to somewhere outside `input.pods_dir`, as
cri-dockerd does into `/var/lib/docker/containers`, are not readable inside the sandbox. Such a
node needs `security.landlock: false`.

**seccomp** installs a filter that refuses, with `EPERM`, the system calls the agent never makes
once it runs: `execve` and `execveat`; `fork`, `vfork`, `clone` and `clone3`, so no process and
no thread beyond the one that looks up host names, which is started once Landlock's rules are in
place and before the filter, and is bound by both; `ptrace`, `process_vm_readv` and `process_vm_writev`; `unshare` and `setns`;
`listen`, since `listen` on an unbound socket would bind it to a port the Landlock rule does not
see; `io_uring_setup`, since io_uring acts without system calls a filter sees; `bpf`,
`perf_event_open` (the instruction counter is opened before), `userfaultfd`, `add_key`,
`request_key` and `keyctl`; and `socket` or `socketpair` with `IPPROTO_MPTCP`, which Landlock's
TCP rules do not cover. A system call made through another architecture's convention — i386 on
amd64, AArch32 on arm64, and the x32 ABI — is refused too: its numbers are not the ones the
filter judges. Everything else is allowed. The filter is built for amd64 and arm64.

Both layers need the process to have no way of gaining privileges, so the agent sets
`no_new_privs` itself; `allowPrivilegeEscalation: false` in the pod spec already does. A
container runtime's own seccomp profile is applied first, and the agent's filter only narrows
it. Under `RuntimeDefault` the profile must allow the three Landlock calls; containerd 2.3's
does.

A sanitizer build keeps the write rules and leaves reading, executing and starting processes
open, because the sanitizer's own reports need them; it says so at startup.

## Log levels

`telemetry.log_level` is one of `error`, `warn`, `info` or `debug`; `-l` overrides it and keeps
overriding it across reloads. The agent's own output is one JSON object per line on stderr,
rate-limited so that a failing sink cannot turn one bad batch into a flood.
`logagent_log_messages_total{level}` counts the messages at each level, one the rate limiter
held back included and one below the level not; a rise under `error` or `warn` is the time to
read the log at.

`info` is the level to run in production: startup, configuration, sink endpoints, reloads, files
retired by a filter, and anything that went wrong.

`debug` adds a running account of what the agent is doing to which workload, which is what you
want when the question is "is it reading this container at all, and where is it sending it":

| message | says |
|---|---|
| `watcher: tailing <ns>/<pod>/<container> from offset N (<path>)` | a file entered the set, and where reading began -- a non-zero offset is a checkpoint being honoured |
| `watcher: <ns>/<pod>/<container> excluded by a filter` | why a container you expected is missing |
| `watcher: ... rotated away at offset N, draining what is left` | the kubelet renamed the file; the fd is still ours until it is drained |
| `watcher: stopped tailing <ns>/<pod>/<container> after N byte(s)` | the file is finished and closed |
| `tailer: <ns>/<pod>/<container>: read N byte(s), now at offset M` | one read(2), for when throughput is the question |
| `route: <ns>/<pod>/<container>: dropped by the rule on config line N` | which rule discarded a record, by where it is written |
| `sink <name>: pushing N record(s) in M stream(s), X byte(s) -> Y compressed` | a batch left, how big it was and what compression achieved |
| `sink <name>: Loki took N record(s) with HTTP 204 after Zms` | it was acknowledged, and how long the server took |
| `checkpoint: wrote N position(s) to <path>` | offsets reached disk; a restart resumes from here |
| `checkpoint: loaded N position(s), M skip mark(s) and K stop(s) from <path>` | what the last run left behind; the marks are files the rules were discarding everything from, the stops files they stopped with lines still owed (without stops the line says only the positions and marks) |
| `watcher: reading N byte(s) of <path> again: read before the rules stopped it, and not acknowledged` | a stop found after a restart: that much is read again, and nothing past it |
| `watcher: reading <path> again: the rules can deliver from it now, starting at its end (N)` | a marked file was picked up, at its end rather than from the start |
| `watcher: the rules can deliver from <path> again: reading it from N once what it sent before the stop is acknowledged` | a rule was lifted while the file it stopped still waited on a sink; reading resumes at N, where the file ended when that was seen |

The read and route lines are per record or per read, so `debug` on a busy node produces more
output than the node's own logs. It is a diagnostic level, not a running one.

## The listeners

`telemetry.listen` serves `/metrics`, `/healthz` and `/readyz` -- the kubelet's probes come
through it -- with sixteen connections at a time. A control plane has two more:
`control_plane.listen`, which its agents subscribe through, and `control_plane.ui.listen`. Each
answers one request per connection, and holds a connection for ten seconds without progress and
thirty in all; a subscription is held for as long as it drains, and ended when its output has
not moved for a minute.

The telemetry listener is open to every pod on the node, so a full one is expected sooner or
later. When every connection is taken, the one that has waited longest without asking for
anything makes way for the newcomer, and failing that the one whose answer has waited longest
on a peer that does not read it; when every connection is being answered or held as a stream,
the newcomer is closed unanswered. Each of these is counted in
`logagent_server_connections_closed_total{listener, reason}`, `listener` being `telemetry`,
`control_plane` or `ui`:

| `reason` | the connection |
|---|---|
| `silent` | made way for a newcomer: it had asked for nothing |
| `unread` | made way for a newcomer: its peer was not reading the answer |
| `turned_away` | was a newcomer, and every connection was being answered or held |
| `deadline` | had not finished its request, or been answered, in time |
| `stalled` | was a subscription its peer had stopped reading |

`turned_away` on `telemetry` is the one to alert on: every connection was being answered or
held, and a probe that came then was turned away with the rest. A connection answered and
closed, or closed by its peer, is not counted.

## Alerts and dashboards

The chart carries alert rules and two Grafana dashboards, off until asked for:
`prometheusRule.enabled` for the rules, as a PrometheusRule, and `grafanaDashboard.enabled` for
the dashboards, as ConfigMaps for Grafana's sidecar. Without the chart they are
`charts/logagent/files/prometheus-rules.yaml`, an ordinary rule file, and the JSON in
`charts/logagent/files/dashboards/`.

Every alert is a `warning`, carries the `pod` it is about where there is one, and says in its
description what it means and what to look at. An alert whose problem can have more than one
cause says which: in a `cause` label where the cause is what the alert is about, so that it is
there to route and to group by, and in the summary and description where the cause can change
while the problem lasts -- an outage that refuses connections and then answers 503 -- or is
found by asking what else is true of the pod. Prometheus takes other labels for another
alert, one that waits out its `for` from the start, so a cause that can change is not a label:
the alert goes on firing as one for as long as the problem lasts.

| Alert | Fires when |
|---|---|
| `LogagentEnrichmentStale` | a pod watch has gone five minutes unconfirmed: records ship with the labels of then; its text names the cause: what most of its requests failed as in the last ten minutes, or `silent` |
| `LogagentLogConfigStale` | the control plane's LogConfig watch has, likewise, in a cluster that has the CRD; the cause in its text as above |
| `LogagentControlPlaneStale` | an agent has heard nothing from the control plane for five minutes; its text names the cause: what most of its attempts to subscribe failed as in the last ten minutes, or `silent` |
| `LogagentControlPlaneRefusing` | a control plane has refused agents that ask to subscribe, for ten minutes -- or, where they ask as seldom as a long `reconnect_max` lets them, in each of two quarters of an hour; `cause` is why it refuses. Not for `unknown_pod`, which every agent meets as it starts: one that goes on meeting it is stale, and `LogagentControlPlaneStale` says so |
| `LogagentNamespacesNotRead` | a namespace watch has gone five minutes unconfirmed, or has been refused its first list for five; the cause in its text as for the pod watch |
| `LogagentPodCacheFull` | pods there are now have no room in a pod cache (`max_pods`), for as long as they are there and not held |
| `LogagentRecordsDropped` | a sink discarded records its destination will never take; `cause` is the `reason` they are counted under |
| `LogagentRecordsLostToMemory` | records were discarded for want of memory |
| `LogagentSinkFailing` | a sink has held a batch its destination does not take for more than half of ten minutes, for five, whatever it failed as; its text names the cause: what it waited on for more than half the time, as in [What a sink is waiting for](#what-a-sink-is-waiting-for), or `several` |
| `LogagentSinkSlow` | a sink's queue has been full behind a destination that answers, for more than half of fifteen minutes, for ten |
| `LogagentLogsLate` | a sink's oldest record has waited more than five minutes, for five minutes; the description says where the sink's time went |
| `LogagentBacklog` | more than 64 MiB has been written and unread for fifteen minutes, growing or not, for as long as it is; the description says what holds the reading back: a sink, the CPU limit, or the one core the agent has |
| `LogagentBacklogAbandoned` | deleted files were let go unread; `cause` is why: `budget`, `read_failed`, `undecided` or `shutdown` |
| `LogagentPositionsNotWritten` | the positions file could not be written, or a document kept beside it could not be read at the start; `cause` is the error: `no_space`, `read_only`, `permission`, ... |
| `LogagentLogsGoneUndelivered` | a start found log files gone that had not been delivered; for the hour after it |
| `LogagentPositionsNotRead` | a start found no positions to go by and is sending files again; for the hour after it |
| `LogagentFileLimitReached` | an agent's scans have left files unopened at `input.max_open_files` for ten minutes; the description says whether the files are the node's or held for a sink |
| `LogagentLogFilesUnreadable` | for five minutes there have been log files the agent cannot open or read, or directories of them it cannot list; `cause` is the error of the open, or `read` |
| `LogagentWatchesFailing` | for ten minutes there have been inotify watches the agent cannot set; `cause` is `limit`, `memory`, `permission` or `other` |
| `LogagentFilesWaiting` | files have been held unread for fifteen minutes, waiting for their pod's metadata or the control plane's rules; the description says which of them is behind |
| `LogagentRestarting` | a process has started three times in half an hour; the description gives the kubelet's reason for the last ending, where kube-state-metrics is scraped |
| `LogagentStalled` | a process was not running for more than ten seconds of ten minutes, or has come back from a stop longer than that; the description says whether its CPU limit stopped it or the node |
| `LogagentMetricsIncomplete` | a process has no room for metric series it was asked for, for as long as it has none |
| `LogagentConfigNotApplied` | a reload was refused five minutes ago and none has been applied since; `cause` is `invalid`, `restart_needed`, `conflict` or `unreadable` |
| `LogagentLogConfigRejected` | the control plane has held a LogConfig resource to be invalid for ten minutes |
| `LogagentPushedRulesRefused` | agents run without the override or LogConfig document the control plane sends, having refused it, for as long as they do; `document` is `overrides` or `logconfig` |
| `LogagentLogConfigLeftOut` | agents have left LogConfig resources out of what they hold, for ten minutes |
| `LogagentSandboxUnavailable` | a sandbox layer that was asked for is not there, for five minutes |

None of them fires for a node whose agent is not running at all, or for one that ends each
time before it has answered a scrape -- a configuration it cannot start from: a scrape that
finds nothing is the scraper's to report, as `up == 0` or as a DaemonSet with fewer pods ready
than nodes. "The hour after a start" is counted by the process, in `logagent_uptime_seconds`,
and not between two clocks.

### From an alert to its cause

Each alert's description says what its cause means and what to do about it. This is the same,
in one place: the causes an alert can name, the metric that counts them, and the remedy. A
cause, in a label or in the text, comes from a counter that carries the same word, so the
history of a cause is that counter by `cause` -- the *logagent* dashboard draws each -- and an
alert that names none comes from a process that counts none.

**Logs are late, or a sink does not deliver** -- `LogagentSinkFailing`, `LogagentSinkSlow`,
`LogagentLogsLate`, `LogagentBacklog`. The cause is where the sink's time goes,
`logagent_sink_wait_ms_total{sink, cause}`, described in
[What a sink is waiting for](#what-a-sink-is-waiting-for):

| `cause` | what is wrong | what to do |
|---|---|---|
| `resolve`, `connect` | the destination's name gives no address, or nothing takes the connection | the sink's `url`, DNS, the destination's Service and pods, NetworkPolicies |
| `tls` | no TLS session | the sink's `ca_file` against the certificate the destination presents, and the name in `url` |
| `timeout`, `connection` | the destination takes the request and does not answer in time, or drops the connection | the destination is overloaded or restarting: its own health, then the sink's `timeout` |
| `auth`, `token` | the credentials are refused (`401`, `403`, `407`), or no access token can be had | the sink's credentials and what they may do at the destination |
| `throttled` | the destination says to slow down (`429`, `Retry-After`) | its ingestion limits for this tenant, or its capacity |
| `server` | the destination answers `5xx` | the destination's own logs |
| `several` | no one cause has half of the time | a destination that is restarting or overloaded |
| none, queue full (`LogagentSinkSlow`) | the destination answers, slower than the node writes | `batches_in_flight`, larger batches, or more capacity at the destination |
| none of these (`LogagentBacklog`) | the agent itself: its CPU limit, or the one core it has | `resources.limits.cpu`; a node that writes more than one core reads |

**Records were dropped** -- `LogagentRecordsDropped`, from `logagent_sink_dropped_total{reason}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `rejected` | the destination refused them for good | the agent's log quotes its answer: a mapping conflict, entries too old or out of order |
| `too_large` | a record is larger than any request the destination takes | the destination's size limit, or `input.max_line_bytes` |
| `labels_too_long` | a Loki stream's labels are past the cap, or all empty | the sink's `labels` and `label_fields` |
| `unencodable` | no memory to build the request | the container's memory limit |
| `unwritable` | the stdout sink's file could not be written | its path, volume and permissions |
| `removed` | a reload removed the sink while it was behind, and its destination took nothing for `shutdown.drain_timeout` | bring the destination back before removing a sink |

**The view of the cluster is old** -- `LogagentEnrichmentStale`, `LogagentNamespacesNotRead`,
`LogagentLogConfigStale`, from `logagent_k8s_errors_total{cause}`,
`logagent_k8s_namespace_errors_total{cause}` and `logagent_cp_logconfig_errors_total{cause}`:
what most of the watch's requests failed as in the last ten minutes.

| `cause` | what is wrong | what to do |
|---|---|---|
| `silent` | no request fails: the watch is open and nothing comes over it | a proxy or load balancer on the way that holds an idle connection open |
| `resolve`, `connect` | the apiserver's name gives no address, or nothing takes the connection | `enrich.kubernetes.endpoint`, the cluster's DNS, NetworkPolicies |
| `tls` | no TLS session with the apiserver | `enrich.kubernetes.ca_file` |
| `timeout`, `connection` | the apiserver does not answer in time, or the connection is lost | the apiserver's own load; a load balancer that cuts long requests |
| `token` | the service-account token file cannot be read | `enrich.kubernetes.token_file`, the pod's token mount |
| `unauthorized` | `401`: the token is not accepted | a token that expired and was not renewed, or another cluster's |
| `forbidden` | `403`: the role does not allow it | get, list and watch on pods, namespaces or logconfigs in the ClusterRole; the chart grants them |
| `not_found` | `404`: the apiserver does not serve the resource | for LogConfigs, the CRD is not installed |
| `throttled` | `429`: priority and fairness hold the client back | the apiserver's flow-control configuration |
| `server` | `5xx` | the apiserver's own trouble |
| `answer`, `rejected`, `local` | an answer that could not be used, or a request that could not be made | the process's log quotes it |

**An agent does not hear from the control plane** -- `LogagentControlPlaneStale`, from
`logagent_cp_client_failures_total{cause}`, and `LogagentControlPlaneRefusing`, from
`logagent_cp_connects_denied_total{cause}` at the other end:

| `cause` | what is wrong | what to do |
|---|---|---|
| `silent` | the subscription is open and nothing comes over it | whatever sits between the agent and the control plane |
| `resolve`, `connect` | the control plane's name gives no address, or no replica takes the connection | the agent's `control_plane.endpoint`, the Service, its ready pods, NetworkPolicies |
| `tls` | no TLS session | the agent's `ca_file` against the control plane's certificate; one side speaking plain HTTP |
| `timeout`, `connection` | no answer in time, or the stream closed before its snapshot was whole | the control plane's CPU, its restarts, `logagent_cp_subscriber_drops_total` |
| `unauthorized`, `forbidden` at the agent; `token` at the control plane | the bearer token is not the one the control plane has | the secret both mount, and that a rotation reached both |
| `conflict` at the agent; `unknown_pod` counted at the control plane | no pod in the control plane's cache holds the address the agent asks from | a cache that is behind (`LogagentEnrichmentStale`) or out of room (`LogagentPodCacheFull`); something between that hides the agent's address. Every agent is refused so as it starts, until its pod's address reaches the cache, so the control plane's alert leaves it out: an agent refused for longer is said by its own `LogagentControlPlaneStale` |
| `other_node` | the pod holding the agent's address is on another node | an address reused from a node that went down: delete its pods |
| `server` at the agent; `not_ready` at the control plane | the replica has not listed the cluster yet | what it waits on: its own stale alerts |
| `server` at the agent; `slots` at the control plane | `control_plane.max_subscribers` are taken | raise it: more nodes than slots |

**Log files are not read** -- `LogagentLogFilesUnreadable`, from
`logagent_files_unreadable{cause}` for files and `logagent_dirs_unreadable{cause}` for the
directories they are in; and `LogagentWatchesFailing`, from `logagent_watches_unset{cause}`.
Each is what the agent's last scan could not do, which is so until a scan can -- and, under
`read`, the files that are open and whose last read failed. How often it tried is counted
beside them, in `logagent_file_open_errors_total{cause}`,
`logagent_dir_read_errors_total{cause}`, `logagent_read_errors_total` and
`logagent_watch_errors_total{cause}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `permission` | the user the agent runs as, or a security profile, keeps it from the file or directory | the pod's securityContext, the hostPath mount, SELinux or AppArmor |
| `permission` (watches) | a security policy allows reading and not watching: under SELinux a permission of its own | the node's audit log names the denial |
| `missing` | `input.pods_dir` is not there: this agent collects nothing | the path, and that the host's `/var/log/pods` is mounted into the pod |
| `descriptors` | the process or the node has no file descriptor left | `input.max_open_files` against what the container may open; `fs.file-max` |
| `memory` | the kernel had none for it | the node's memory, the container's limit |
| `io` | the disk or its file system answers with errors | the node's kernel log |
| `no_space` | a compressed copy cannot be decompressed: the disk the positions are on has no room for what it holds | that disk (`checkpoint.path`); it is tried again once a minute |
| `read` | the files open and reading them fails | a disk returning errors; `LogagentBacklogAbandoned` counts what is lost of it |
| `limit` (watches) | `fs.inotify.max_user_watches` is used up, by all of the user's processes on the node | raise the sysctl |
| `other` | an error that has no name here | the agent's log names the path and the error |

`LogagentFileLimitReached`, from `logagent_files_over_limit`, the files the last scan left
unopened, says in its description whether the open files are rotated ones
held for a sink that is behind -- then the cause is delivery, above -- or the node simply has
more log files than `input.max_open_files`. `LogagentFilesWaiting` says which word the files
wait for: the control plane's (`LogagentControlPlaneStale`), the apiserver's
(`LogagentEnrichmentStale`), a namespace's labels (`LogagentNamespacesNotRead`), or none of
them -- pods the agent is not told about, for want of room in a pod cache or because the
apiserver no longer has them.

**Logs were lost on the node** -- `LogagentBacklogAbandoned`, from
`logagent_deleted_bytes_abandoned_total{cause}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `budget` | a sink took nothing for so long that the deleted files held for it passed `input.max_deleted_bytes` | the sink's own alert; a larger budget buys a longer outage with disk |
| `read_failed` | reads of the file failed, and it was deleted | `LogagentLogFilesUnreadable`, the node's disk |
| `undecided` | the file was deleted while it waited to be decided | `LogagentFilesWaiting`: what the agent did not hear |
| `shutdown` | the agent stopped with a deleted file not sent in full | a sink that was behind when it stopped; `shutdown.drain_timeout` |

**Positions are not written** -- `LogagentPositionsNotWritten`, from
`logagent_checkpoint_write_failures_total{cause}`:

| `cause` | what is wrong | what to do |
|---|---|---|
| `no_space` | the volume under `checkpoint.path`, or its quota, is full | free space on the node |
| `read_only` | it is mounted read-only | the hostPath in the pod spec; a file system remounted after errors |
| `permission` | the directory or a file in it may not be written | its owner and mode against the pod's securityContext |
| `missing` | the directory is gone | a restart makes it again |
| `io` | the disk answers with errors | the node's kernel log |
| `unread` | the file could not be read in full at the start and is not written over | the log at startup says what was wrong; move the file away once what it holds is not needed |
| `memory`, `descriptors`, `other` | the process had none left, or an error that has no name here | the container's limits; the agent's log |

**A process is unwell, or runs an old configuration**:

| Alert | cause | what to do |
|---|---|---|
| `LogagentRestarting` | `OOMKilled`: past its memory limit | `resources.limits.memory`; `logagent_resident_memory_bytes` and `logagent_sink_queue_bytes` for what holds it |
| | `Error`: it stopped itself, or failed its liveness probe | `kubectl logs --previous`; `LogagentStalled` |
| `LogagentStalled` | its CPU limit stopped it (`logagent_cgroup_cpu_throttled_ms_total`) | raise `resources.limits.cpu`, or keep only the request |
| | the node stopped it | an overloaded or swapping node, a frozen cgroup, a disk that blocks writes |
| `LogagentConfigNotApplied` | `invalid`: the file does not load | `logagent -t -c` on it; the next restart cannot start from it either |
| | `restart_needed`: it changes what only a start can set | restart the pods |
| | `conflict`: sinks an earlier reload removed are still delivering, or pushed rules name a sink the file no longer has | wait for that, then touch the file |
| | `unreadable`: the file is where the process may not read | restart the pod |
| `LogagentPushedRulesRefused` | `overrides`: the document names a sink those agents do not have, or they are older than the control plane | put the sink in the agents' configuration or take it out of the overrides; finish the rollout |
| | `logconfig`: the agents are older than the control plane | finish the rollout |
| `LogagentMetricsIncomplete` | the metrics registry is full | turn `enrich.workload_metrics` off on nodes of very many containers |

*logagent operations* is the dashboard to keep open. It is one screen of twelve numbers, three
charts and a table: what the agents read and what each sink delivered, what was lost, how late
and how far behind the agents are, and how many of them are unwell, have an old view of the
cluster, trouble with files, or configuration that is not applied. Deliveries are shown by sink
on both dashboards and never added up: a line routed to three sinks is delivered three times. A number is green while it is as it should be and amber or
red on the conditions the alerts above fire on, mostly without their wait; each says in its
description what it counts and which alerts are its own. Every alert's condition is behind one
of the numbers, so the screen says what is wrong where no rules are loaded too. The table at
its foot lists the alerts that are firing, which it can only where the rules are loaded into
the Prometheus the dashboard reads.

*logagent* is the dashboard to go to from there: every metric the agent has, in rows by
subject, with what each means and what to do about it in the panel's description. The two link
to each other and keep the time range and the node selected.

## Command-line overrides

Flags win over the file and survive reloads, which is what someone debugging with `-l debug`
expects.

| flag | overrides |
|---|---|
| `-c PATH` | which file to read |
| `-t` | check the configuration and exit |
| `-d PATH` | `input.pods_dir` |
| `-p PATH` | `checkpoint.path` |
| `-o PATH` | the first stdout sink's `path` |
| `-b end\|beginning` | `input.start_position` |
| `-a ADDR` | `telemetry.listen` |
| `-l LEVEL` | `telemetry.log_level` |
