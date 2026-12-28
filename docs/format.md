# Formatting log events

A format turns one complete application event into a message, severity, optional
timestamp and fields. [Joining](join.md) decides which physical lines belong to
that event. The two programs can use the same [scan patterns](scan.md).

## Start with a template

For `APP WARN checkout | queue full`, this captures `service=checkout`, sets
the severity to warning and emits `queue full` as the message.

```yaml
parse:
  text:
    format: 'APP {level} {service} | {message}'
```

The template must match the whole first line. A placeholder ends at the next
literal delimiter, or at the end of the line. Use `{{` and `}}` for literal
braces and `{_}` for a value to discard. Placeholder names must be distinct
except for `_`. Separate adjacent placeholders with literal bytes.

`{level}` and `{time}` must convert successfully. Other captures become
fields. Only `{message}` may be empty. Omitting it retains the entire event.
Any continuation lines remain attached with their original line endings.
If the template fails, the event stays raw.

## Select a program

Choose one of `default`, `format` or `use` on `parse.text`. A file rule takes
`mode`, `format` or `use`. The usual [file selector precedence](config.md#parsing-lines-that-are-not-json)
applies. For example, this program recognizes HTTP access records on the
sidecar's stream, then tries the standard Istio rules for other lines.

```yaml
parse:
  library:
    version: 1
    formats:
      proxy:
        rules:
          - id: proxy_access
            pattern: builtin.access
            when: 'kv.method && kv.path && kv.response_code = "[0-9][0-9][0-9]"'
            emit:
              message: raw
              time: {from: kv.start_time, layout: rfc3339}
              severity:
                from: kv.response_code
                map: {"429": notice}
                ranges: {"400..499": warn, "500..599": error}
                default: info
              fields: {from: kv}
          - include: builtin.istio
        fallback: raw
  text:
    rules:
      - {match: {container: istio-proxy}, use: proxy}
```

With `method=GET path=/ready response_code=503`, the first rule emits all
three fields, severity error and the original message. A code of `429` uses
the exact mapping ahead of the numeric range. `builtin.access` requires at
least two complete pairs, no leading space and no tabs. Each key must have
an ASCII letter or digit and use only letters, digits, dot, underscore or
dash. A malformed quote fails the pattern. Remove the included alternatives
if this should be the only accepted syntax.

## Evaluation order

1. If `parse.json.enabled` is true, the existing whole-event JSON parser runs
   first. Set `json: explicit` on a program to place a `json` scan in its
   rule list instead. Disabling JSON also disables these scans.
2. Rules run in written order unless `prefer: last_match` is selected. Each
   rule may specify a `pattern`, a `when` condition, or both. Omitting both
   gives an unconditional rule. The default `subject: head` scans the first
   line. `subject: event` scans the entire joined event.
3. The first successful projection wins. A failed condition, scan or
   required conversion leaves no partial output. Every program declares
   `fallback: raw`, which retains the original event on a miss.
4. Severity inference runs after JSON, a text match or raw fallback. Normal
   timestamp checks, edits, redaction and routing still apply.

`include` inserts only another program's rules at that position. Use
`{include: builtin.logfmt, except: [permissive]}` to remove the permissive
fallback parser. IDs must be unique after expansion. A reference to a
missing ID, duplicate exclusion or include cycle fails configuration loading.
The enclosing program controls JSON precedence, fallback, preference and
inference.

`prefer: last_match` retries the last successful rule independently on each
stream before restarting ordered detection. `retry_when` replaces its normal
guard during that retry. The scan must still succeed. Use `remember: other_id`
to select a different rule for the next retry. A conditional selection such as
`remember: {when: 'result.fields.router', rule: zerolog}` remembers the
winning rule itself when the condition fails. A complete miss leaves the
preference unchanged. The default is `prefer: ordered`.

## Project captures

- **Messages** can use `raw`, a capture, a map entry or a list of parts.
  For example, `message: [{literal: '['}, service, {literal: '] '}, body]`
  joins four parts. An absent optional part restores the original line
  without consuming any map keys. The agent bounds rendering by the larger
  of the original event size and the configured maximum line size.
- **Ranked sources** such as `{from: [kv.msg, kv.message]}` and
  `{from: kv, keys: [msg, message]}` try candidates in order. A failed
  conversion tries the next candidate. `required: true` declines the rule if
  a result cannot be obtained. A `default` supplies a literal fallback.
  Without one, missing roles use the raw message, unknown severity and CRI
  timestamp.
- **Time** accepts a checked timestamp capture or a textual value with
  `layout: auto`, `rfc3339`, `unix`, `unix_ms`, `unix_us` or `unix_ns`.
  Checked custom date layouts belong in the scan. A clock without a usable
  date and zone leaves the CRI instant in place. Use `default: cri` to accept
  that instant even for a required time when all sources fail conversion.
  If a consumed timestamp
  falls outside the configured plausibility window, the pipeline restores
  its field unless a named projection has already supplied that key.
- **Severity** accepts a fixed level, a capture, or a `from` selection.
  Exact `map` entries take priority over inclusive `ranges` of unsigned
  decimal integers. Ranges must be disjoint. With `keys: severity_keys`, no
  `map` and no `ranges`, only words count under `Level`, `LogLevel` and
  `@l`, as in [JSON lifting](config.md#json-lifting).
- **Fields** such as `{from: kv, request_id: kv.id}` emit explicit names
  first, then import the map in input order. Explicit names win collisions.
  Use `{from: tail.4, omit: '-'}` as a field value to skip a sentinel.
  A field with `required: true` must be present and fit within the lift
  limits in full. Map entry references accept `kv.id`, `kv["trace.id"]`
  and `tail[0]`. For indexed tokens, `tail.count` gives the number of tokens.
- **Duplicates** in an imported map default to `first`. Set `duplicates`
  alongside `fields.from` to `last`, `keep` or `reject` to retain the last
  entry, preserve repeated entries, or decline the rule. A scanner can also
  filter duplicates before projection. Elasticsearch and Cloud Logging
  refuse a name that appears twice, so their sinks send the first of the
  kept entries.
- **Consumption** is opt-in. A role using `consume: true` removes its
  selected entry from the imported fields. The selectors `message_keys`,
  `time_keys` and `severity_keys` use the configured key lists. The standard
  logfmt projection consumes all three on the same map with first-only
  duplicate handling. It assigns roles in one pass, checking time, severity
  and message in that order. A higher-ranked valid key can replace an
  earlier assignment. Every key that does not keep a role is lifted as a
  field.

Field counts, value lengths and field lifting use the JSON configuration
limits. The agent marks an incomplete lift when clipping values, dropping
fields or appending details so sinks can retain the original body.

### Select part of a value

Use `call` to take a slice of a capture, map entry or `raw`. For example,
`file=/srv/api.go msg="  slow request  " trace.id=abc` produces the message
`api.go: slow request` and fields `directory=/srv` and `trace=abc`.

```yaml
parse:
  library:
    version: 1
    formats:
      service:
        rules:
          - pattern: builtin.logfmt
            emit:
              message:
                - {call: basename, from: kv.file}
                - {literal: ': '}
                - {call: trim, from: kv.msg}
              fields:
                directory: {call: dirname, from: kv.file}
                trace: {call: get, from: kv, arg: trace.id}
        fallback: raw
  text: {use: service}
```

| Function | What it returns |
|---|---|
| `trim`, `ltrim`, `rtrim` | Text with surrounding, leading or trailing whitespace removed |
| `basename`, `dirname` | The part after the final slash or the directory before it. With no slash, `basename` returns the input and `dirname` is absent. |
| `unquote` | Text inside matching single or double quotes, with escapes unchanged |
| `before`, `after`, `before_last`, `after_last` | Text on one side of the first or last non-overlapping occurrence of the literal separator in `arg` |
| `strip_prefix`, `strip_suffix` | Text remaining after removing a matching literal `arg` from the indicated end |
| `get` | A map entry with the literal key in `arg`, using the same duplicate policy as a direct key reference |

Each call takes a single `from` source. The optional second argument `arg`
is a literal string. Use calls in messages, detail messages, explicit fields,
timestamps, severity and inference. For ranked sources, put a call inside
the list, as in `from: [{call: after, from: kv.msg, arg: ':'}, kv.message]`.

A missing input, missing or empty separator, unmatched quote or missing
prefix or suffix makes that source absent. The usual fallback and
`required` rules apply. A successful empty slice is present. With
`consume: true`, a selected slice of a map entry consumes the original
entry. Predicates and numeric functions belong in conditions.

## Detail and inference

For a head match, `detail: append` is the default. A list applies the first
successful detail rule to each continuation and preserves unmatched lines.
`head.pid` reads the main rule's capture, while `pid` reads the current
detail. For example, the following rule removes a repeated database prefix
only for the originating process.

```yaml
parse:
  library:
    version: 1
    formats:
      db:
        rules:
          - pattern: builtin.pg_record
            emit:
              message: body
              severity: {from: tag, map: {ERROR: error, FATAL: fatal}}
              fields: {pid: pid}
              detail:
                - pattern: builtin.pg_record
                  when: 'same(pid, head.pid) && (tag = DETAIL || tag = HINT)'
                  message: body
        infer:
          - {subject: last, when: 'raw = "panic:*"', severity: fatal, override: true}
          - {when: 'result.fields.pid', severity: info}
        fallback: raw
  text: {use: db}
```

A whole-event rule cannot also use `detail`. Without `infer`, the normal
Go crash, Python exception and field-based inference stays active. An
explicit list replaces it, including `infer: []` to disable inference.
Inference can scan `head`, `last` or `event` and test `result.message`,
`result.level` or `result.fields.KEY`. It fills unknown severity unless
`override: true` permits replacing an existing level. The first successful
assignment wins.

## Edit and verify the shipped formats

```sh
logagent --parser-presets > presets.yaml
logagent -t -c config.yaml
logagent --explain-parse -c config.yaml
logagent --trace-parse sample.log --trace-source /var/log/pods/demo_api_uid/istio-proxy/0.log -c config.yaml
```

The export uses editable `preset.*` names. Copy the definitions you need
and their dependencies under `parse.library`, then point the matching file
rule at the copied format. The original source is in
[formats.yaml](../src/presets/formats.yaml) and
[patterns.yaml](../src/presets/patterns.yaml). The explanation shows
expanded IDs, guards and step counts. Trace a sanitized CRI fixture, since
the trace shows events before redaction.

Selecting a legacy `mode` or `default` keeps the optimized native path.
With `use` or `include`, the compatibility
definitions combine editable rules with `parser: MODE` calls to that native
code. `probe: true` selects the detection form, which can accept fewer
inputs. For example, logfmt detection requires two complete pairs while
the explicit native logfmt parser also accepts a single pair in prose.

The following alternatives use scan operations and projections throughout.
They target common layouts and intentionally cover fewer variants. Check
unusual prefixes, color codes, malformed values, missing columns and
multiline input against real samples before switching modes.

| Editable program | Covered input |
|---|---|
| `builtin.istio_common` | HTTP logfmt with method, path and three-digit response code, tabbed diagnostics with optional scope and tags, and the Envoy layouts below |
| `builtin.envoy_common` | Bracketed RFC3339 access logs with a quoted three-part request, short and extended token tables, component diagnostics and bracketed levels |
| `builtin.logfmt_common`, `builtin.go_common` | Complete key/value lines or slash-dated Go console headers and two-pair logfmt |
| `builtin.spring_common` | RFC3339 Spring headers with a thread and optional application name |
| `builtin.nginx_common`, `builtin.zerolog_common` | Combined access logs, error context, Traefik router fields and colored RFC3339 zerolog consoles |
| `builtin.haproxy_common` | Worker diagnostics and HTTP access lines with five timers |
| `builtin.node_common`, `builtin.nextjs_common` | Pino pretty and Morgan HTTP lines, Next.js glyphs and error prefixes |
| `builtin.nats_common`, `builtin.redis_common`, `builtin.varnish_common` | NATS tags, Redis role and severity markers with two-digit dates, nested Varnish child levels |
| `builtin.klog_common` | File and line prefixes, quoted messages, quoted keys and complete tab-prefixed error blocks |
| `builtin.postgres_common` | UTC, RFC3339 and pgpool prefixes, duration fields and same-process details |
| `builtin.auto_common` | Ordered combination of these examples with a per-stream retry |
