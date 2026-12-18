# Which parsers can I configure?

Every existing text and multiline mode is selectable from the local configuration.
You can also build a program from the same C parsers and boundary tests the agent
uses. The configuration names built-in functions from a fixed list. It cannot
load an external library or call an arbitrary C symbol.

Use `default: MODE` at the top of `parse.text` or `parse.multiline`, or
`mode: MODE` in a file rule, to keep the native implementation. Use
`use: builtin.NAME` to select a shipped program. Joins and formats have
separate names, so you can change them independently.

| What you want | How to select it in a program | What stays in C |
|---|---|---|
| An existing text format | A rule with `parser: NAME` calls any of the 15 [concrete parsers](#using-a-parser-and-a-boundary-test). Add `probe: true` for the detection form. | The parser receives the whole event and supplies the message, fields, severity and time. A rule can guard that call with a pattern or condition. It cannot also specify `emit`. |
| Automatic text detection | `use: builtin.auto` selects ordered detection and a per-stream retry. `use: builtin.none` leaves unmatched text raw. | Each detector and its retry behavior. The order and which rule to remember are editable. Neither `auto` nor `none` is a concrete `parser`. |
| A custom text layout | Start with a template or one of the [`_common` formats](format.md#edit-and-verify-the-shipped-formats), including `builtin.auto_common`. | Scanner operations and conversions. These examples cover common layouts. For example, `builtin.klog_common` handles a complete `err=<` block. Use `parser: klog` for multiple blocks with different keys and extra fields on a closing line. |
| Fixed multiline behavior | `use: builtin.NAME` for `none`, `indented`, `java`, `timestamp`, `postgres`, `go`, `node` or `python`. For `pattern`, supply your own [boundary globs](join.md#start-with-a-glob). | Named [join probes](join.md#extend-a-preset) test a line or group. A probe returns a yes/no answer without captures. Choose a `pattern` instead when the rule needs captures. |
| Automatic multiline detection | `use: builtin.auto` combines a `select` list with `rules` using `auto-single`, `auto-end` and `auto-append`. | The mixed-stream classifier still resolves competing boundaries. `builtin.auto-mixed` and `builtin.python-state` expose more choices as rules and states. They implement alternative policies. |
| JSON and missing severity | Keep the defaults for automatic JSON lifting and severity inference. Use [`json: explicit` and `infer`](format.md#evaluation-order) to replace them in a format. | Default JSON lifting and inference run in the pipeline. An explicit JSON scan produces a map for your own projection. An `infer` list replaces the defaults, including Go and Python crash detection. |

## Using a parser and a boundary test

This example sends Envoy access lines as individual events, uses the usual
Java rules for other lines and tries the full Envoy parser before logfmt.

```yaml
parse:
  library:
    version: 1
    joins:
      service:
        rules:
          - {probe: envoy-access, action: single}
          - {include: builtin.java}
        fallback: start
    formats:
      service:
        rules:
          - {parser: envoy}
          - {parser: logfmt, probe: true}
        fallback: raw
  multiline: {use: service}
  text: {use: service}
```

The [text parser names](../src/text.c) are `envoy`, `go`, `haproxy`, `istio`,
`klog`, `logfmt`, `nats`, `nextjs`, `nginx`, `node`, `postgres`, `redis`,
`spring`, `varnish` and `zerolog`. In a format, `probe: true` can narrow
recognition. For example, logfmt detection requires two complete pairs.
In a join, `probe` takes the name of a [boundary test](../src/join.c).

## Checking compatibility

Export the [formats](../src/presets/formats.yaml), [joins](../src/presets/joins.yaml)
and [patterns](../src/presets/patterns.yaml) with `logagent --parser-presets`.
The export uses `preset.` names so you can edit the copies. An `include`
imports only the corresponding list. For automatic joining, include both
`select` and `rules`. For automatic formatting, retain `prefer: last_match`.

The [format tests](../tests/unit/test_format.c) and [join tests](../tests/unit/test_join.c)
compare the compatibility programs with native modes on representative inputs.
Before switching, [trace the same CRI sample](config.md#testing-a-parser-locally)
under both configurations. Use sanitized data because the trace precedes redaction.
Switching from native automatic joining to a named program changes the
[checkpoint format](join.md#reload-and-recovery) for remembered modes.
The new program learns its own selections instead of importing native `.voices`
entries.
