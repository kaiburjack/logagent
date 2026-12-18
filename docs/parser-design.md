# Configurable log parsing and multiline joining

**Implementation status.** Version 1 is opt-in through the agent's local configuration.
All seven YAML examples below run in the event tests. See [configuration](config.md),
[scanners](scan.md), [formats](format.md) and [joins](join.md) for the operator reference.
The compiler strategy and acceptance tests below include remaining migration targets.

## Overview

Existing modes keep their native implementation and defaults. An operator can copy a
definition, change a field, add a boundary or replace the detection order. The compatibility
definitions still call native parsers and probes for some cases. The editable
`*_common` formats cover a narrower set of layouts using only scanner and projection
operations. Replacing the remaining native policies depends on parity and performance
measurements for each preset.

Use one library of **patterns** and two ordered programs. A **join** program decides which
application lines form an event. A **format** program emits the message, timestamp, severity
and fields. Both can ask the same pattern for captures. For example, recognizing an Istio
access log takes one scan of its key/value pairs. If that line ships immediately, its parser
can consume those same pairs.

The engine owns CRI framing, file order, stream isolation, memory limits, timeout handling,
backpressure, acknowledgements and checkpoints. Rules choose event boundaries within those
constraints. The compiler builds bounded instruction sequences in C with
specialized scanners. There is no runtime code generation.

## Start with one pattern

Most users should never have to declare a library. Keep `mode: istio` for a standard
Istio sidecar. For a service that writes `[WARN] upstream slow`, the configuration
for extracting a level and a message is one line under `parse`.

```yaml
parse:
  text: { format: '[{level}] {message}' }
```

For a custom header, put a placeholder wherever a field belongs. This example handles
`APP ERROR checkout | payment failed` followed by a stack trace. A line starting with
`APP ` opens the next event. A separate `AUDIT ` line ends a trace and ships immediately.

```yaml
parse:
  text:
    format: 'APP {level} {service} | {message}'
  multiline:
    start: 'APP *'
    single: 'AUDIT *'
```

The resulting message starts with `payment failed`, the severity is `ERROR` and the
field `service` is `checkout`. A trace keeps its original newlines. Remove `single` if
the application has no exceptions. For an existing Java format with just one new
boundary, the whole change can live on the file rule.

```yaml
parse:
  multiline:
    rules:
      - { match: { container: api }, mode: java, single: 'AUDIT *' }
```

### How the short form expands

- Accept `format` on `parse.text` or one text rule. Match the entire first line.
  Literal bytes match exactly. `{{` and `}}` stand for literal braces. A placeholder
  ends at the first occurrence of the next literal. A placeholder at the end takes
  the rest. Reject adjacent placeholders and repeated names. There is no backtracking.
- Reserve `{level}`, `{time}` and `{message}` for severity, RFC3339 time and the
  message. Other names become fields. Use `{_}` to skip a span, including more than
  once. Require nonempty captures except for the message. An invalid level or time
  declines the template. With no message placeholder, keep the full input. Apply
  JSON-first parsing, raw fallback and the usual detail handling.
- `start` and `continuation` keep their existing glob syntax. If either is supplied
  without an explicit mode, infer `pattern`. A `single` glob takes priority over
  both and over a named join program, before any mode selection. It leaves remembered
  state unchanged. A lone `single` augments the inherited policy.
- Lower the templates into literal, delimiter and remainder scans, conversion tests
  and projections. Identical templates and boundary globs share compiled plans.
  The [named Java example](#what-an-operator-can-change) illustrates how to express
  the same boundary using an ordered rule.

Use `--explain-parse` to inspect the compiled program and `--parser-presets` to get
editable YAML. Use `--trace-parse` on sanitized CRI fixtures to inspect boundaries and
events before redaction.

## Named programs

Each YAML block is an independent configuration. `parse.library` holds definitions.
A file rule selects a named program with `use` or a native mode with `mode`.
Use at most one of `mode`, `use` and
`format` in a file rule. At the top level, `default` takes the place of `mode`.

### Istio startup, access logs and stack traces

This example is a deliberately small policy for a proxy with timestamped diagnostics and
logfmt access lines. The access pattern requires a method, path and three-digit status. The
first matching join rule wins. A complete access line flushes the previous group, emits on
its own and leaves the stream ready for another diagnostic.

```yaml
parse:
  library:
    version: 1
    patterns:
      access:
        scan:
          - pairs: { syntax: logfmt, as: kv, min: 2, leading_space: false, complete: true }
        require: 'kv.method && kv.path && kv.response_code = "[0-9][0-9][0-9]"'
      diagnostic:
        scan:
          - timestamp: { layout: rfc3339, as: clock }
          - literal: "\t"
          - word: { as: level }
          - literal: "\t"
          - rest: { as: body }
    formats:
      proxy:
        rules:
          - pattern: access
            emit:
              message: raw
              time: { from: kv.start_time, layout: rfc3339 }
              severity:
                from: kv.response_code
                ranges: { "500..599": error, "400..499": warn }
                default: info
              fields: { from: kv }
          - pattern: diagnostic
            emit:
              message: body
              time: { from: clock }
              severity: { from: level }
              detail: append
        fallback: raw
    joins:
      proxy:
        rules:
          - { pattern: access, action: single }
          - { pattern: diagnostic, action: start }
          - { when: 'open && indented', action: append }
        fallback: single
  text:
    rules:
      - { match: { container: istio-proxy }, use: proxy }
  multiline:
    rules:
      - { match: { container: istio-proxy }, use: proxy }
```

Given these three lines, with literal tabs in the first two, the output has two events.

```text
2026-12-18T14:31:06Z	error	upstream reset
	at dial.go:27
start_time=2026-12-18T14:31:07Z method=GET path="/ready" response_code=503
```

The first event has severity `ERROR` and message `upstream reset\n\tat dial.go:27`.
The second keeps the raw access line, all four fields and severity `ERROR`. Changing 503 to
404 gives the second event severity `WARNING`. A malformed quoted value fails the strict
scan without publishing any fields. An indented line cannot match this access
pattern because the first pair must begin at byte zero.

### Join database details only for the same process

Here is a compact PostgreSQL example for a known prefix. It uses a typed
capture from the open group's header. A mismatched PID starts another event. The renderer
strips only the repeated prefix from matching details.

```yaml
parse:
  library:
    version: 1
    patterns:
      db:
        scan:
          - timestamp: { layout: rfc3339, as: clock }
          - literal: " ["
          - unsigned: { as: pid }
          - literal: "] "
          - word: { as: tag }
          - literal: ":  "
          - rest: { as: body }
    joins:
      db:
        rules:
          - pattern: db
            when: 'open && (tag = DETAIL || tag = HINT) && same(pid, head.pid)'
            action: append
          - { pattern: db, action: start }
          - { when: 'open && indented', action: append }
        fallback: single
    formats:
      db:
        rules:
          - pattern: db
            emit:
              message: body
              time: { from: clock }
              severity: { from: tag, map: { ERROR: error, FATAL: fatal, WARNING: warn } }
              fields: { pid: pid }
              detail:
                - { pattern: db, when: 'same(pid, head.pid)', message: body }
                - { message: raw }
        fallback: raw
  multiline:
    rules:
      - { match: { container: database }, use: db }
  text:
    rules:
      - { match: { container: database }, use: db }
```

```text
2026-12-18T14:31:06Z [41] ERROR:  insert failed
2026-12-18T14:31:06Z [41] DETAIL:  duplicate key
2026-12-18T14:31:07Z [42] DETAIL:  another session
```

The first message is `insert failed\nduplicate key` with `pid=41`. The next message is
`another session` with `pid=42`. The comparison is exact on the captured PID bytes.
If either capture is absent, `same` returns false. This example handles one prefix layout.
The full preset also needs alternatives for the other prefixes and pgpool.

## What an operator can change

A library has three namespaces, `patterns`, `joins` and `formats`. Version 1 reserves
`builtin.*` in each. The binary embeds the [preset YAML](../src/presets/formats.yaml)
at build time. References to presets use the same binder and compiler as local
definitions at configuration load. Unmodified configurations skip this work.

For a small change, include a shipped pattern by name or splice a program's ordered rules
with `include`. The latter expands at its position, without the included program's fallback.
Use stable rule IDs to exclude individual rules with `except`. For extensive changes copy
the expanded definition into a new name. Expansion is acyclic. A library version pins the
meanings of operations. Copy the expanded definition to pin the exact rule set across upgrades.

For example, to add an application boundary to Java joining, place one
rule before the shipped rules. The existing `start` and `continuation` globs remain the
shortest way to configure simple boundaries.

```yaml
parse:
  library:
    version: 1
    patterns:
      audit:
        scan:
          - literal: "AUDIT "
          - rest: {}
    joins:
      application:
        rules:
          - { pattern: audit, action: single }
          - { include: builtin.java }
        fallback: start
  multiline:
    rules:
      - { match: { container: api }, use: application }
```

### Scanning and conditions

A scan starts at byte zero, consumes the entire subject and exports named byte ranges with
optional decoded values. The default subject is the current application line with one
terminal CR ignored for matching. `view` can select original bytes, CR trimming and ANSI
removal. Preserve the original for raw delivery. Normalization is lazy and captures refer
to their declared view. Globs match the entire selected range.

| Operation | Contract |
|---|---|
| `literal`, `class`, `word`, `unsigned`, `space` | Exact bytes, a byte class with min/max length, ASCII letters, decimal digits, or horizontal whitespace. Greedy, no implicit separators. A number retains its spelling. |
| `take`, `until`, `quoted`, `rest` | Fixed width, first delimiter, delimited text with an explicit escape policy, or remainder. Specify whether to consume the delimiter. Support a bounded occurrence count to reject ambiguous delimiters. |
| `timestamp` | A checked layout such as RFC3339 or a sequence of date, fraction, clock, offset, named month and literal components. Separate recognizing a partial clock from assigning an instant. Require a valid date, known zone and representable range to override CRI time. |
| `pairs`, `json` | Named map captures. Configure key classes, separators, quoting, escaping, pair count, duplicate handling, suffix or whole-line consumption and malformed-input policy. JSON uses the existing decoder and supports key selection. |
| `ref`, `choice`, `optional`, `repeat` | Reuse a pattern over a span, try ordered alternatives, accept absence, or repeat an advancing item with a declared bound. A successful alternative commits. A later failure never backtracks into it. |
| `tokens`, `block` | Capture a bounded list of delimited spans with a count and indexed access, or a run of lines between explicit markers with a configurable line prefix. |

An `as` name binds a capture. A nested scan can operate on a captured span, for example
to split a quoted request into method, path and protocol. A failed scan or `require`
discards its captures. No partial result is visible to the next rule. A rule can omit
`pattern` and use just a condition.

Reuse the [expression syntax](config.md#expressions) for `require` and `when`. Resolve
names in a separate scope containing the current captures, map keys, `raw`, `stream`,
`malformed`, `indented`, `open`, `head`, `previous`, `state` and `mode`. Add byte equality
`same(a,b)`, byte length `len(a)` and `matches(pattern, span)`. An equality against a
literal uses the existing glob semantics. Bare boolean facts test truth. Bare captures and
map keys test presence. A missing map key fails a presence test.
Reject undeclared captures and references to fields that only exist after editing.

### Joining and state

The [tailer](../src/tailer.c) completes CRI partial writes before running the join program.
Evaluate rules in order against one logical application line. The first matching action wins.
Keep the current one open group per file. A stream switch flushes it before processing the
new stream. `open`, `head` and `previous` always refer to a group on the same stream.

| Action | Effect |
|---|---|
| `single` | Flush the old group, emit this line immediately. |
| `start` | Flush the old group, open a new group with this line. |
| `append` | Extend the group. With no group, start one. |
| `end` | Append and flush. With no group, start one as in the current tailer. |

Require an explicit `fallback` of `single` or `start`. A `next` transition selects a named
group state after the action. A fresh group starts in `initial`, an append keeps the
state by default and a flush clears it. Cache only the head captures a rule reads, the
previous line's span and the state ID. Longer history is represented by explicit states.

For a service that prints a report between two markers, this program appends every
line through the closing marker, including JSON. A fresh opener starts a separate
report even if the previous one never closed. An orphan closer ships on its own.

```yaml
parse:
  library:
    version: 1
    patterns:
      begin:
        scan:
          - literal: "BEGIN REPORT"
      finish:
        scan:
          - literal: "END REPORT"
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

The `next` targets declare the set of possible states along with `initial`. With
no group, `state` is absent. After a timeout or size cut, following lines are
independent until the next opener.

The same transitions can express a Python traceback. The table shows selected rows
in descending priority. An empty line preserves a
pending exception or chain marker, but breaks the adjacency needed for a source line.

| State | Pattern and guard | Action | Next |
|---|---|---|---|
| after_frame | four-space source directly after a file header, including a dictionary | append | trace |
| after_frame | empty line | append | trace |
| any | standalone object | single | reset |
| chain | traceback header | append | trace |
| any | traceback header | start | trace |
| trace or after_frame | file and line header | append | after_frame |
| trace or after_frame | exception class and optional message | append | exception |
| exception | either chain marker | append | chain |
| exception | unrelated message | start | initial |

A terminal exception remains buffered long enough to see a chain marker. An independent
traceback starts a second record. A trace that temporarily takes over a timestamped
stream can return to timestamp joining when the group ends.

`mode` is separate, remembered per stream. An optional ordered `select` list runs before
the join rules, with the same patterns and guards, and `remember` sets the mode for the
current and following lines. A matching group continuation can suppress selection by a
guard on the selector. For the shipped auto selector, only unclassified, eligible lines
can set the persistent mode. Try Node, PostgreSQL, timestamp, klog and Go evidence in
that order. Python and a nested Go dump use temporary group states. An independent
logfmt line leaves the remembered mode intact.

### Formatting and inference

Run the selected format program when an event is ready to emit. Default to the existing
whole-event JSON check first, controlled by `parse.json.enabled`. A new program can specify
`json: explicit` to place a JSON pattern anywhere in its rules when JSON parsing is
enabled. Rules scan the head by default, or the whole event with `subject: event`.
A map of captures is scoped to the matching rule. The first successful rule emits.
On `fallback: raw` the whole event stays intact.

- `message` selects raw bytes, a capture, or a bounded list of literals and captures to
  concatenate. `detail: append` is the default for a head match. It appends the remaining
  lines with their original separators. A detail list matches each continuation in order,
  with the first line's captures in `head`. An unmatched detail stays raw. A whole-event
  match cannot append the same details again.
- `time`, `severity` and `message` can select ranked keys from a map and specify consumption
  of role keys. Give literal mappings priority over disjoint numeric ranges. An absent
  value or failed optional conversion uses the declared default, otherwise CRI time,
  unknown severity or the raw message. Keep the existing timestamp plausibility window
  and field restoration in the pipeline.
- `fields` projects named captures or a map in input order. Reading a map key for another
  role leaves it in the map unless that role sets `consume: true`, as the shipped JSON
  and logfmt definitions do for configured role keys. Allow `first`, `last`, `keep`
  or `reject` for repeated keys. Explicit projections win collisions with map imports.
  Honor configured lift limits and the 128-field ceiling in [parse.h](../src/parse.h).
  A capped or incomplete lift must set `lift_incomplete` so sinks can preserve the body.
- Ordered `infer` rules can test the result, head, last line and event facts, and fill a
  missing level or explicitly override it. The shipped defaults cover Go crashes, a
  nested dump overriding a lower level, complete Python exceptions, named level fields
  and three-digit HTTP status. A custom program can replace that list, including with
  `[]`. Keep synthetic events separate and preserve the subsequent redaction, edits,
  routing and sink behavior.

An ordinary program always honors written priority. The shipped text `auto` program
explicitly selects `prefer: last_match`, which retries the remembered format on each
stream before ordered detection. Allow separate recognition guards for detection and
for a previously selected parser. A winning rule can `remember` a different format. For
example, bracketed Envoy access logs select the broader Istio parser for the next probe.
A miss restarts detection. Never infer this preference as a compiler optimization.

## Expressing today's special cases

The migration is complete when the behavior in [text.c](../src/text.c),
[multiline.c](../src/multiline.c), the tailer and the pipeline is visible in the
expanded presets. The following cases exercise the boundary between general scanning
operations implemented in C and rules an operator can change.

| Case | What belongs in the definition |
|---|---|
| Istio and Go | Ordered tabbed, slash-dated, bracketed and logfmt alternatives. Separate strict standalone evidence from permissive field lifting. The minimum pair count, key grammar, leading byte and quoted-value rules are data. |
| Envoy and HAProxy | A bounded token list with quoted and bracketed spans, indexed captures and count tests. Select the access layout from the head alone. Specify skipped dash values, timers, request parts and status mapping. |
| nginx and Traefik | Parse a quoted request and optional tail fields. A duplicate context delimiter cancels context extraction while preserving the original error text. A matched router field can set the format remembered for the next probe. |
| Spring, NATS, Redis, Varnish, Next.js, Node and zerolog | Ordered header alternatives, color handling, glyphs, position and level tables, nested child messages and local versus zoned clocks. Select continuation rules for frames, property blocks and closing braces. |
| klog | Validate the caller and date, support quoted keys, then use a delimited block capture with a per-line prefix to strip. A tabbed JSON value stays inside the block. Commit a field only on a complete block within the field limit. |
| PostgreSQL and pgpool | Named prefix alternatives, comparable PID spans, tag lists, unknown-value sentinels, duration extraction and a rule for each repeated detail prefix. |
| Python, Java, Go and mixed streams | Order the source-line and register exceptions before object and pair boundaries. A signal header permits register pairs directly below it. A bracketed level can start a fresh record. Track stack introductions, frames, causes and dump evidence with states. |
| Basic joining | Expand `none`, `indented`, `timestamp` and `pattern` into ordinary rules. Preserve start-glob priority and the explicit pattern mode's control over object boundaries. |

Require an expansion with no opaque parser callbacks for each preset before retiring its
C implementation. If a case cannot yet be expressed, add the missing reusable operation
and differential tests first.

## Compiler and runtime targets

1. **Bind at load or reload.** Extend [config.c](../src/config.c) to accept the library
   and program references. Resolve names by kind, expand includes, compile globs with
   `glob_plan_make` and retain YAML line numbers for diagnostics. Type check captures,
   state transitions, projections and guards. Reject duplicates, cycles, nullable repeat
   bodies, unbounded searches inside repeats and ambiguous output mappings. Enforce
   limits during expansion, before allocating the expanded graph.
2. **Select by file.** Keep [pipeline.c](../src/pipeline.c)'s precedence. An explicit
   LogConfig wins. Its `auto` can defer to a matching local rule. Preserve pending
   metadata semantics when an earlier match is undecided. Local multiline selectors
   remain path-only. Resolve text and join selectors independently. Cache the pair of
   plans by effective selection and generation. Recheck only dependencies that could
   change that choice. Unrelated pod updates should cause no recompilation.
3. **Compile conditions and actions separately.** Follow `edit_program` and
   `route_program` in [edit.c](../src/edit.c). Reuse [expr.c](../src/expr.c)'s
   precedence and [cond.c](../src/cond.c)'s constant folding and yes/no jumps. Add
   typed leaves for spans, captures and state. A scan writes tentative slots and a
   success bit. A failed branch restores the live slots. Only a winning action can
   change a group or publish fields.
4. **Reduce the work on each line.** Dispatch by stream, state, first byte, minimum
   length and shared literal prefixes. Keep candidate priority within each bucket.
   Share identical tests and scans by subject, view and options. Fold implications,
   assign capture slots by last use, precompute key tables and skip unused conversions.
   Fuse common sequences into direct scanner calls when semantics match. Keep a direct
   path for disabled parsing or joining. Share immutable plans across identical files.
5. **Execute with bounded storage.** Use forward jumps and bounded scanner loops.
   Restrict repeated bodies to linear consumption without re-reading overlapping
   suffixes. Charge nested scans and alternatives against a static worst-case work
   budget. Compute facts about the group incrementally. Never rescan an expanding
   group for each continuation. No YAML lookup, string-based dispatch or rule
   allocation occurs on the record path.

For the first example, the compiler can produce this decision sequence.

```text
unindented possible key   -> scan strict pairs once, index method/path/status/start_time
valid access              -> flush prior group, single, pass pair spans to the emitter
possible date             -> check timestamp and tabs, save head offsets, start
open and indented         -> append
otherwise                 -> single, raw unless a format matches
```

A leading digit can be both a key and a date. A failed pair probe still reaches the date
test. A cached scan cannot bypass an earlier format, including JSON. Generalize the existing
`entry.logfmt` handoff for synchronous emission. If a map exceeds the reusable token buffer,
rescan with the same semantics. Cache failure as well as success for the current subject.
Store only stable offsets into owned group bytes across calls. Recompute any decoded value
whose scratch storage has expired.

Limits include 4,096 steps per expanded program, 128 capture slots per pattern,
64 states, 16 nested references and 1 MiB of compiled parser tables per configuration.
The table budget excludes the YAML tree and per-record scratch space. Failed alternatives
release their temporary captures. A bad reload leaves the previous generation active.

### Reload, retries and recovery

Use a fingerprint of the expanded boundary rules, including referenced patterns and
normalization. A name or an address cannot establish equivalence. Compare canonical
content on a fingerprint hit at reload. A changed boundary closes the old group before
the next line. A timeout-only edit recalculates from last activity. Apply reduced caps
immediately. A line that would overflow a group opens the next group with fresh state,
even if it matched an ending rule. Keep the existing behavior for unread input,
rotation, late fragments and replacement containers.

Hold the old join plan while an old group needs it. Make format selection at emission
as today, invalidating captures whose pattern or input view changed. A blocked sink
must leave the pending entry retryable. Commit appended bytes, captures, state, offsets
and counters together, or roll them back together. If the preceding group has already
been accepted, retry only the new line. Never advance the checkpoint past the earliest
unacknowledged group or CRI fragment.

The five saved auto codes, their evidence offsets and the existing
[`.voices` reader](../src/checkpoint.c) remain in use. Custom remembered modes use
a separate, versioned `.joins` file keyed by file identity, stream, effective plan fingerprint
and evidence offset. Ignore stale or incompatible hints. Never persist pointers, compiled
instruction numbers or captured log text. Reconstruct open groups by replay as today.

Initially allow definitions in local configuration only. Add named references to
LogConfig after the control plane can validate availability and negotiate support with
agents. Keep existing modes working during rolling upgrades. Reject an unknown reference
before activation. Do not silently substitute `auto`.

## Performance targets and acceptance tests

Run [parser-cpu.py](../tools/perf/drills/parser-cpu.py) to compare a previous binary
with the current build using native modes, the custom Istio example above and 300
additional selectors. The following **historical native measurements** were taken on
Linux arm64 with the dev toolchain. Each cell below
is a median of 12 runs per binary, one file of 200,000 proxy lines per run, in six
A/B/B/A rounds using the `istio` and `logfmt` rows of
[loki-cpu.py](../tools/perf/drills/loki-cpu.py). CPU includes user and system time
for the agent. Peak RSS is the process high-water mark.

| Text mode with auto joining | CPU seconds at `d357127` | CPU seconds at `21c0eb4` | Peak KiB at `d357127` | Peak KiB at `21c0eb4` |
|---|---:|---:|---:|---:|
| Istio | 0.235637 | 0.228224 | 10,476 | 10,476 |
| logfmt | 0.228127 | 0.226964 | 10,476 | 10,560 |

In a separate 21-second dev sample of `21c0eb4`, six agents delivered about 90,350
records/s in total. The three busy agents each used 10.6–11.0 millicores and
4.34–4.58 MiB resident memory at roughly 30,100 records/s each. This short observation
sets the scale for a sustained test. It cannot establish a capacity limit.

### Proposed gates

- **Correctness first.** Require identical boundaries, messages, timestamps, severities,
  fields and order, truncation flags, redacted output, destinations and checkpoint
  progression on deterministic input. Compare a simple reference evaluator against
  compiled plans and the shipped definitions against the existing C implementation.
  Keep failing inputs as regression tests.
- **CPU.** Compare against a freshly built legacy binary on the same machine and toolchain.
  Allow at most 2% more median CPU per delivered record for each shipped preset and
  5% for an equivalent custom definition, including a file selected from 300 unrelated
  rules. Run the paired drill above on arm64 and amd64. Also cover JSON, plain text,
  bracketed Envoy, mixed startup and access logs, paced Spring, traces and malformed
  near-matches. Repeat noisy results and report the spread before deciding.
- **Memory.** No additional heap allocations per ordinary single-line event after warmup.
  Limit extra idle state to 64 bytes per file. Allocate active captures on demand and
  measure them with thousands of simultaneous groups. Limit additional median peak RSS
  to the larger of 128 KiB and 3% on each fixed workload. Check post-drain RSS and
  repeated reloads for retained generations.
- **Compilation and load.** Target under 50 ms for a 300-rule reload on the benchmark
  machine. Count plan builds and bytes, and verify that an unrelated pod update builds
  zero plans. Measure a 15-minute dev run at three times 30,000 records/s with no
  growing backlog, unexpected drops or additional retries. Keep metric labels bounded
  independently of user-defined names.

### Delivery sequence

1. Publish the preset source and a validation tool that can print expanded rules, retained
   captures, compiled branches, memory cost and a per-line decision trace on supplied
   fixtures. Keep trace output local and opt-in.
2. Build the reference evaluator and migrate one difficult pair first, Istio and mixed-stream
   auto joining. Compare both engines on the same recorded inputs without double delivery.
   Exercise CRLF, escaped values, false headers, oversized maps and a format change mid-file.
3. Add every other preset. Test adversarial lengths, invalid layouts and failed alternatives.
   Fuzz the binder and evaluator. Force sink stalls, reloads, rotation, restarts and crashes
   at every boundary with interleaved streams and CRI fragments. Verify old checkpoint
   recovery, rollback and the absence of partial field publication.
4. Enable custom programs behind explicit configuration. Switch unchanged configurations
   to generated presets only after the parity and performance gates pass. Keep the
   regression corpus when removing the superseded C policy.
