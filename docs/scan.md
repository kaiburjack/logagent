# Scanning application logs

Use a template to extract fields from a fixed header. Use a named pattern when several
[formats](format.md) need the same test, when a [join rule](join.md) needs captures,
or when delimiters can appear inside quoted values. The agent compiles patterns
while loading the [local parser library](config.md#local-parser-library).

## Templates

```yaml
parse:
  text:
    format: 'APP [{level}] {service} | {message}'
```

For `APP [WARN] orders | database slow` this extracts the severity `WARNING`, the field
`service=orders` and the message `database slow`. Use `{time}` for an RFC3339 timestamp
and `{_}` for a span to discard. An omitted `{message}` keeps the original message.
Every placeholder except `{message}` needs at least one byte. An unknown level or an
invalid timestamp makes the template decline the line.

A placeholder ends at the first occurrence of the next literal. A final placeholder
takes the remainder. Write `{{` and `}}` for literal braces. Adjacent placeholders and
repeated names are invalid. You may repeat `{_}`. Templates apply to the first line,
so joined details retain their original separators. Automatic JSON lifting still
gets the first attempt unless `parse.json.enabled` is false.

## Patterns

A pattern starts at the first byte and succeeds only when its scan consumes the
entire selected input and its optional `require` condition passes. Each step runs
where the preceding step stopped. There is no implicit whitespace.

```yaml
parse:
  library:
    version: 1
    patterns:
      access:
        scan:
          - tokens: {as: parts, min: 3, max: 16}
          - ref: {pattern: request, from: parts.1}
        require: 'parts.2 = "[0-9][0-9][0-9]"'
      request:
        scan:
          - word: {as: method}
          - space: {}
          - until: {delimiter: ' ', min: 1, as: path}
          - rest: {as: protocol, min: 1}
    formats:
      http:
        rules:
          - pattern: access
            emit:
              message: raw
              fields: {method: method, path: path, protocol: protocol, response_code: parts.2}
        fallback: raw
  text:
    rules:
      - {match: {container: proxy}, use: http}
```

For `[local time] "GET /ready HTTP/2" 204`, the three tokens are `local time`,
`GET /ready HTTP/2` and `204`. The reference runs a second scan on the middle token.
It exports `method`, `path` and `protocol` to the calling pattern. The formatter can
use them alongside `parts.2`.

### Input and captures

The default `view: trim_cr` ignores one terminal carriage return. `view: original`
or `view: raw` scans every byte. `view: ansi` also strips ANSI control sequences
starting with ESC and `[`. Use `view: {trim_cr: false, strip_ansi: true}` for color
removal alone. The raw message always comes from the original input.

An optional `as` binds a scalar or map. Capture names start with an ASCII letter or
underscore and may continue with letters, digits, underscores and hyphens. The
maximum length is 128 bytes. Omit `as` to consume input without exporting the result.
A capture from a failed alternative is absent. An empty successful scalar is present.
A number retains its original spelling, including leading zeroes.

Named patterns reserve `_` and the names of condition inputs. Choose another
capture name for `raw`, `head`, `previous`, `last`, `event`, `stream`, `open`,
`indented`, `malformed`, `state`, `mode`, `joined` and `result`. For example,
use `as: app_state` for the state printed by the application. You can still
emit it under `fields: {state: app_state}`. Inline templates have no conditions,
so they may capture a field such as `{state}` directly.
Names such as `level` and `message` are ordinary captures in
a named scan. The format decides how to project them.

### Conditions

The [parser function reference](parser-api.md) lists the available tests,
slice and count functions, including [log classifiers](parser-log.md).

A pattern's `require` checks the completed scan. A rule's `when` checks
whether to use it in that position. Both use the
[expression operators](config.md#expressions) with parser inputs in scope.
For example, the following condition accepts a three-digit response code
only if a method and a path are also present.

```yaml
require: 'kv.method && kv.path && kv.response_code = "[0-9][0-9][0-9]"'
```

| Input | Meaning |
|---|---|
| `raw`, `stream` | Original bytes of the current subject and the CRI stream (`stdout` or `stderr`) |
| `indented`, `malformed` | The subject begins with space or tab, or CRI parsing marked the input malformed, respectively |
| `head`, `previous`, `last` | First and previous line in a group. In a format, `last` refers to the last line of the event. In a detail rule, `previous` refers to the preceding line. |
| `event`, `joined` | The complete event during formatting and whether it spans more than one line |
| `open`, `state`, `mode` | Whether a group is open, its state and the stream's remembered mode. Only join programs have a state or mode. |
| `head.pid` | A capture from a possible group opener in a join guard or from the main format rule in a detail guard |
| `result.level`, `result.severity`, `result.message`, `result.fields.KEY` | The projected result, available only to inference and conditional `remember` rules |

Use `same(pid, head.pid)` for exact byte equality, `len(pid) > 0` for a byte
count and `matches(request, parts.1)` to test another pattern against a span
without importing its captures. Missing operands fail `same`. A bare capture
tests presence, so it can be true even for an empty value. A bare boolean
tests truth. Globs on line inputs ignore a final CR. Byte equality and
length still see that CR. Select `view: original` when a scan must see it too.

The compiler checks references in nested scans and `matches` against the
program using them. Exact state and mode names come from `next` and
`remember` targets, plus the initial group state `initial`. A pattern used
by both joining and formatting must work in both scopes. Place checks that
depend on the group in a join rule's `when` to keep the scan reusable.

### Scalar steps

Lengths count bytes. Runs are greedy up to `max`. The following table shows the
default behavior and the available options.

| Step | Behavior |
|---|---|
| `literal: 'app '` | Consume a nonempty string exactly. |
| `word: {as: name}` | ASCII letters. The default `min` is 1. |
| `unsigned: {min: 3, max: 3, as: code}` | Decimal digits. The default `min` is 1. |
| `space: {}` | One or more spaces or tabs. Use `min: 0` for optional whitespace. |
| `class: {chars: 'a-zA-Z0-9_-', as: id}` | One or more bytes from a set. Use `^` at the start to invert the set. A dash between two bytes includes the range. Put a literal dash last. |
| `take: {bytes: 4, as: prefix}` | Exactly the requested positive width. `take: 4` skips four bytes. |
| `until: {delimiter: ' | ', as: title}` | Take everything before the first delimiter. Consume the delimiter unless `consume: false`. Use `unique: true` to reject a second nonoverlapping delimiter anywhere in the remaining input. |
| `quoted: {as: value}` | Require two matching quotes and capture the decoded contents. |
| `rest: {as: message}` | Consume the remainder, including an empty span. |

`until`, `quoted` and `rest` accept `min` and `max` and default to a minimum of zero.
Quoted lengths apply after decoding. `until` and `rest` also accept `validate: level`
or `validate: time` for the same checks that templates use.

`quoted`, `pairs` and `tokens` use a double quote by default. Change it with the
one-byte `quote` option. An empty quote disables quoting in pairs and tokens.
The default `escape: backslash` decodes escaped quotes, backslashes, `\n`, `\r`
and `\t`. Other escapes keep the backslash. `escape: double` decodes two adjacent
quotes inside a quoted value as one quote. `escape: none` treats backslashes
literally. `escape: json` requires double quotes and uses the JSON decoder.

### Clocks

```yaml
- timestamp: {as: clock, layout: rfc3339}
- literal: " "
- timestamp: {as: local, layout: [date, {literal: ' '}, clock]}
```

`timestamp` defaults to `rfc3339`. The four integer layouts `unix`, `unix_ms`,
`unix_us` and `unix_ns` read nonnegative epoch values in seconds, milliseconds,
microseconds and nanoseconds. An overflow fails the scan.

A component list can combine `date` (`YYYY-MM-DD`), `clock` (`HH:MM:SS`), `year`,
`month`, `day`, `month_name` (three English letters), `fraction` (digits only),
`offset` (`Z`, `+0530`, `-03:30`), `utc` (`UTC` or `GMT`) and `{literal: '...'}`.
For example, the following layout accepts `29/Feb/2024:19:45:00 -0330`.

```yaml
- timestamp: {as: clock, layout: '%d/%b/%Y:%H:%M:%S %z'}
```

The supported directives are `%Y`, `%m`, `%d`, `%b`, `%H`, `%M`, `%S`, `%f`, `%z`,
`%Z` and `%%`. Each component appears at most once. A clock must include hours,
minutes and seconds together. Partial dates and local clocks are checked and
captured as text. Only a full calendar date, time and known zone supply an instant
for `time: {from: clock}`. The pipeline still checks its distance from CRI time.

### Map and token steps

```yaml
- pairs: {as: kv, syntax: logfmt, min: 2, complete: true, duplicates: reject}
```

`pairs` reads space-separated key/value pairs. The default `separator` is one space,
`assign` is `=`, and `key_chars` is `a-zA-Z0-9._:/-`. Set `alnum_key: true` to
require at least one ASCII letter or digit per key. Set `quoted_keys: true` to
accept quoted keys too. Both the separator and assignment are single bytes.
Repeated separators between entries are allowed. Use `leading_space: true` to
permit leading separators. The default minimum is one pair.

The default `complete: true` rejects malformed pairs. `complete: false` stops before
a malformed pair or after reaching `max`, leaving the suffix for another step.
`malformed: reject`, `stop` or `skip` explicitly chooses how to handle a bad pair.
Skipping keeps later pairs and marks the map incomplete. A pattern must still
consume any remaining suffix, for example with `rest: {as: suffix}`.

`json: {as: obj, keys: [msg, level]}` decodes a JSON object when JSON parsing is
enabled. To let a rule handle whole JSON events itself, put `json: explicit`
on its [format program](format.md#evaluation-order). Otherwise the automatic
whole-event JSON check runs before format rules. Setting
`parse.json.enabled: false` disables the scan too.

Omit `keys` to include all members. Strings are decoded, numbers keep
their original spelling, and arrays and objects keep their original JSON text.
Use `nulls: true` to retain nulls. The default minimum is zero members.

Both map operations accept `min`, `max` and `duplicates`. Counts apply to input
entries before key selection or deduplication. The default maximum is 128.
The default `duplicates: keep` preserves repeated keys in input order. A lookup
reads the first. `first` and `last` retain one value per key, keeping the key's
first position. `reject` declines the scan on a duplicate.

Maps are flat. In conditions and projections, `kv.trace.id` and
`kv["trace.id"]` both address the key `trace.id`. A subscript names one
key, so chained subscripts such as `kv["trace"]["id"]` are invalid.
To scan a nested object, pass a captured member to another pattern using
`ref: {pattern: nested, from: kv.trace}`.

`tokens: {as: t}` splits the remainder on spaces, respects quotes and treats
square brackets as a single span. `t.0` names the first token and `t.count` gives
the token count. Options include `separator`, `leading_space`, `quote`, `escape`,
`brackets: false`, `min` and `max`. The default range is 1 through 127.

### Nested and repeated scans

- `ref: name` scans the remaining input with another pattern.
  `ref: {pattern: name, from: request}` scans an existing capture or map key
  without moving the outer position. Both forms import the referenced captures.
- `choice: [[{literal: 'WARN'}], [{literal: 'ERROR'}]]` tries alternatives in order.
  Each arm is one step or a list of steps. A successful alternative commits
  immediately. A later failure never retries a different arm.
- `optional: [{literal: '#'}, {unsigned: {as: pid}}]` either matches completely
  or restores the previous position and captures.
- `repeat: {min: 1, max: 4, scan: [{word: {as: item}}, {literal: ','}]}` runs
  an advancing body up to its required maximum. The default minimum is zero.
  Each capture keeps its last successful binding. References, maps, token lists,
  blocks, quoted spans, timestamps and remainder scans are excluded from repeats.
  An `until` inside a repeat needs a `max` of at most 4,096 and cannot use `unique`.

For a multiline event with an opening marker, prefixed lines and a closing marker,
use a `block` step in a format rule with `subject: event`.

```yaml
- block: {start: '<', end: ' >', prefix: "\t", min: 1, max: 8, as: detail}
```

Both markers occupy their own lines. The capture excludes the markers, removes
one prefix from each line and keeps the original internal LF or CRLF separators.
A missing marker or required prefix fails the scan. The default range is zero
through 4,096 lines.

The compiler rejects repeated names along one path, incompatible scalar and map
bindings across alternatives, cyclic references, empty repeat bodies and scans
above 4,096 expanded steps. It allows up to 128 captures and 16 nested levels.
A failed pattern leaves no fields for the next rule.

Use [the offline parser commands](config.md#testing-a-parser-locally) to
inspect a compiled scan and check how it handles a sanitized CRI sample.
