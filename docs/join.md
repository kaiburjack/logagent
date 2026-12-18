# Multiline join programs

Use `parse.multiline` to decide which lines belong to a record before text parsing.
The default is `none`. For the available modes, timeouts and size limits see
[Multiline](config.md#multiline). Define custom programs in the agent's local configuration.

## Start with a glob

A service writes records beginning with `APP ` and occasional audit events. This
configuration keeps everything from one header up to the next together. Each
`AUDIT ` line closes the group and ships separately.

```yaml
parse:
  multiline:
    start: 'APP *'
    single: 'AUDIT *'
```

With no explicit mode, `start` or `continuation` selects `pattern`. If both are
present, `start` wins. A file rule setting either replaces both inherited globs.
`single` takes priority over all other boundaries, including a named program's
mode selection. It leaves remembered modes unchanged. It can also augment an
existing mode, for example `{ mode: java, single: 'AUDIT *' }` in a file rule.

## Group a report

The same service might print a report between markers. With a named program each
line can change the state of the group. This example includes JSON and empty
lines inside a report. A second opener starts a separate report.

```yaml
parse:
  library:
    version: 1
    patterns:
      begin: { scan: [{ literal: 'BEGIN REPORT' }] }
      finish: { scan: [{ literal: 'END REPORT' }] }
    joins:
      reports:
        rules:
          - { pattern: begin, action: start, next: report }
          - { pattern: finish, when: 'state = report', action: end }
          - { when: 'state = report', action: append }
        fallback: single
  multiline:
    rules:
      - { match: { container: reporter }, use: reports }
```

The tailer reassembles CRI fragments before it runs a program. It keeps at most
one group per file. A switch between stdout and stderr closes it. In `rules`,
the first matching rule wins. Every program has a `rules` list and a `fallback`
of `single` or `start`.

| Action | With an open group | Without a group |
|---|---|---|
| `single` | Flush the group, then emit the line immediately | Emit immediately |
| `start` | Flush the group, then open a new group | Open a group |
| `append` | Add a newline and the line | Open a group |
| `end` | Append the line and flush | Open a group |

A new group starts in `initial`. `next` on a `start` or `append` rule changes
the group state after that line is accepted. An append without `next` keeps
the current state. Closing a group clears the state. If appending a line would
exceed the byte limit, it opens a fresh group in `initial`. An orphan
`END REPORT` in the example therefore falls through to `single`.

## Compare a header capture

Suppose a database emits `[41] ERROR: failed` followed by `[41] DETAIL: bad key`.
This program appends only details from the same process.

```yaml
parse:
  library:
    version: 1
    patterns:
      db:
        scan:
          - literal: '['
          - unsigned: { as: pid }
          - literal: '] '
          - word: { as: tag }
          - literal: ': '
          - rest: { as: body }
    joins:
      database:
        rules:
          - pattern: db
            when: 'open && tag = DETAIL && same(pid, head.pid)'
            action: append
          - { pattern: db, action: start }
        fallback: single
  multiline: { use: database }
```

A rule may test a `pattern`, a `when` expression or both. Conditions see the
current pattern's captures, `raw`, `stream`, `malformed`, `indented`, `open`,
`head`, `previous`, `state` and `mode`. `head` and `previous` refer to the first
and last lines in the current group. The pattern that opened the group supplies
`head.pid`. Only referenced header slots are retained. The comparison uses the
exact captured bytes, so `41` differs from `041`. Missing values fail `same`.
The original CR bytes remain in delivered data.

## Remember a mode per stream

Use an ordered `select` list when a marker establishes how to treat subsequent
records. The first matching selector sets `mode` for the current line and later
lines on that stream. Here, indented details join only after `BEGIN VERBOSE`.

```yaml
parse:
  library:
    version: 1
    joins:
      verbose:
        select:
          - { when: 'raw = "BEGIN VERBOSE"', remember: verbose }
          - { when: 'raw = "END VERBOSE"', remember: quiet }
        rules:
          - { when: 'mode = verbose && indented', action: append }
          - { when: 'mode = verbose', action: start }
        fallback: single
  multiline: { use: verbose }
```

Selector targets declare mode names. Likewise `next` targets declare group
states. Names and rule IDs contain 1 to 64 ASCII letters, digits, dots, dashes
or underscores. A program may declare up to 64 modes and 64 states including
`initial`. The expanded program may use at most 4,096 steps.

## Extend a preset

`include` inserts another program's corresponding list at that point. The
surrounding program supplies the fallback. Use `except` to omit rules by ID.
A program that uses both selection and boundary rules, such as `builtin.auto`,
needs an include under each list to import both.

```yaml
parse:
  library:
    version: 1
    joins:
      application:
        rules:
          - { when: 'raw = "AUDIT *"', action: single }
          - { include: builtin.java, except: [suppressed] }
        fallback: start
  multiline: { use: application }
```

See the [editable presets](../src/presets/joins.yaml) for rule IDs. A `probe` is a
built-in test that can replace `pattern` in a rule. It has no captures. It can
be combined with `when`. The presets share their specialized detection code with
the native modes. Ordinary mode selection keeps the existing fast paths.

Two additional definitions expose finer control over trace and mixed-stream
boundaries. Select one with `parse.multiline.use`, or copy it under your own
name in `parse.library.joins`.

* `builtin.python-state` records the last traceback milestone as `trace`,
  `frame`, `exception` or `chain`. A four-space source line can contain a
  dictionary immediately after a file header. A chain marker permits a
  subsequent traceback to join even across blank lines.
* `builtin.auto-mixed` uses that state machine together with separate rules
  for klog blocks, proxy access records, database details, Node stacks and
  runtime dumps. These rules make independent policy choices. For example,
  a Go panic opens a dump even on a timestamped stream. The `pairs` rule uses
  `builtin.access` and requires an initial letter or underscore.

The following example adds an audit boundary to the mixed policy and removes
the rule for bracketed levels. It keeps both the selector order and the
other boundaries from the preset.

```yaml
parse:
  library:
    version: 1
    joins:
      mixed:
        select:
          - { include: builtin.auto-mixed }
        rules:
          - { when: 'raw = "AUDIT *"', action: single }
          - { include: builtin.auto-mixed, except: [bracket] }
        fallback: single
  multiline: { use: mixed }
```

| Probes | Meaning |
|---|---|
| `object`, `map` | Complete single-line object with a quoted first key or no keys, or a braced map with an unquoted first key |
| `timestamp`, `undated` | Current line leads with a recognized date or clock, or an undated line follows a dated head |
| `postgres`, `postgres-detail` | Database header or a compatible detail prefix |
| `node`, `v8-frame`, `error-head`, `pino-head` | Node evidence, V8 frame, Error-led group or pino clock-led group |
| `go`, `signal`, `go-dump`, `go-frame` | Go crash evidence, signal detail, dump continuation or function frame |
| `klog`, `python-continuation` | Kubernetes log header or a Python continuation in context |
| `blank`, `python-file`, `python-class` | Empty line or horizontal whitespace, a file header or a Python exception class |
| `python-context`, `failure` | The open group's dated header can introduce a Python trace, or the current line introduces a failure |
| `node-error`, `bracketed` | Error-led current line or bracketed log level |
| `go-registers` | Register values immediately after a Go signal header |
| `nginx-access`, `haproxy-access`, `envoy-access` | A standalone access record in the specified layout |
| `auto-single`, `auto-append`, `auto-end` | Boundary returned by the mixed-stream classifier using the selected mode |

## Reload and recovery

A boundary change closes the old group before the next line. Changing only
the timeout recalculates the deadline from the group's last activity. When a
sink refuses an event the tailer retries it, retaining the group state and the
earliest unacknowledged offset.

The built-in auto mode continues to use the checkpoint's `.voices` sidecar.
Custom selectors use a separate versioned `.joins` file. It records file identity,
position, a program fingerprint and per-stream mode hashes with evidence offsets.
It contains no captured text. Only acknowledged selections for the same file and
effective program can resume. Open groups are reconstructed by replay.

Use `logagent --parser-presets` to inspect definitions. Use
`--explain-parse` with the configuration to inspect compiled rules, or
`--trace-parse FILE` with a local CRI fixture to inspect event boundaries.
Trace output contains data before redaction. Use sanitized fixtures.
