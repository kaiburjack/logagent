# Log classifiers in parser conditions

Use the predicates below in a [pattern condition](scan.md#conditions),
a [join rule](join.md) or a [format rule](format.md). The agent resolves
their names when it loads the local parser library. Each call inspects the
supplied bytes without changing the message or allocating fields. A missing
argument, such as `head` before a group opens, makes the test false. The
classifiers accept a terminal carriage return on CRLF input.

For example, PostgreSQL can print a timestamp and PID on each line of a
single error. This program groups matching details and leaves other
messages separate.

```yaml
parse:
  library:
    version: 1
    joins:
      database:
        rules:
          - {when: 'open && postgres_detail(head, raw)', action: append}
          - {when: 'postgres_primary(raw)', action: start}
        fallback: single
  multiline: {use: database}
```

A pattern can also check values it has just captured. This one accepts
`code=503 level=ERROR` and declines `code=200 level=INFO`.

```yaml
parse:
  library:
    version: 1
    patterns:
      proxy:
        scan: [{pairs: {as: kv}}]
        require: 'is_http_error(kv.code) && severity_at_least(kv.level, "warn")'
```

## Times and levels

| Call | When it succeeds |
|---|---|
| `leads_timestamp(raw)` | A date, clock or English month and day begins the line. An opening `[` or `<` is allowed. |
| `is_rfc3339(clock)` | The entire value parses as an RFC3339 instant within the agent's timestamp range. |
| `is_timestamp(clock)` | The value parses as RFC3339 or a positive integer epoch. The agent infers seconds, milliseconds, microseconds or nanoseconds from the magnitude. |
| `is_severity(level)` | The native severity parser recognizes the whole token, including aliases and supported numeric levels. |
| `severity_at_least(level, "warn")` | Both levels parse and the first ranks at least as high as the second. A second capture can supply the threshold. |
| `bracketed_level(raw)` | A level such as `[ERROR]` begins the line and is followed by a space or tab. |
| `error_header(head)` | A timestamped header has an error or fatal level, or ends with a colon. |
| `python_context(head)` | The header qualifies for `error_header` or is timestamped without a recognized level. |

The value function `syslog_severity(priority)` decodes the decimal digits
between the angle brackets of a syslog PRI header. Values must be 0–191
with no leading zeros. The low three bits select the agent's severity.
Use `severity: {call: syslog_severity, from: priority, required: true}`
to decline a format rule if the priority is invalid. The
[infrastructure example](runtime-infra.md) shows both syslog layouts.

## Structured lines and access logs

| Call | When it succeeds |
|---|---|
| `is_logfmt(raw)` | The line has at least two complete logfmt pairs. Leading spaces are allowed. |
| `logfmt_record(raw)` | The line passes `is_logfmt` and begins with an ASCII letter or underscore. This keeps indented context in its group. |
| `is_object(raw)` | The line has enclosing braces and either a quoted first key or an empty body. |
| `is_map(raw)` | The line has enclosing braces with other content, such as `{key: value}`. |
| `is_cri(raw)` | The supplied bytes contain a CRI timestamp, stream and valid tag. |
| `cri_partial(raw)` | The CRI tag marks a partial line. |
| `klog_header(raw)` | A Kubernetes klog prefix includes the level, date, time and caller. |
| `nginx_access(raw)` | The NGINX access probe recognizes the header through the status and byte count. |
| `haproxy_access(raw)` | The HAProxy HTTP or TCP traffic probe recognizes the entry through the byte count. |
| `envoy_access(raw)` | A bracketed RFC3339 timestamp precedes a quoted request and a numeric status token. The probe accepts zero, other digit counts, and quoted or bracketed numbers. The native parser infers HTTP severity only for three digits. |
| `is_http_status(code)` | Exactly three decimal digits in the range 100–599. |
| `is_http_error(code)` | An HTTP status in the range 400–599. |
| `is_http_server_error(code)` | An HTTP status in the range 500–599. |

The brace checks use the multiline boundary heuristic. Use the
[`json` scan step](scan.md#map-and-token-steps) for syntax validation.
The tailer normally removes the CRI envelope and reassembles fragments
before evaluating a join program. The CRI tests are useful for envelopes
embedded in the application payload.

## Database messages and stack traces

| Call | When it succeeds |
|---|---|
| `postgres_header(raw)` | A PostgreSQL header begins a primary message or a detail. |
| `postgres_primary(raw)` | The label is a primary severity such as `ERROR` or `LOG`. |
| `postgres_part(raw)` | The label indicates a detail such as `DETAIL`, `HINT` or `STATEMENT`. |
| `postgres_detail(head, raw)` | The second line is a PostgreSQL detail and the first has a PostgreSQL header. Comparable process IDs must agree. |
| `go_header(raw)` | A panic, fatal error, runtime or signal header begins the line. |
| `go_frame(raw)` | The line looks like a Go function call, such as `main.main()`. |
| `go_registers(previous, raw)` | A Go signal header precedes a register line containing the PC, thread and signal code. |
| `go_dump_within(event)` | A dump header after the first line has a later numbered goroutine. |
| `node_header(raw)` | The line looks like a Node error, V8 frame or Pino header. |
| `node_error(raw)` | An error class ends in `Error:` or carries a bracketed code such as `RangeError [ERR_BAD]:`. |
| `v8_frame(raw)` | An indented `at ` introduces a stack frame. |
| `pino_header(raw)` | A bracketed millisecond clock precedes an uppercase level initial. |
| `python_header(raw)` | The line is a traceback opener or a Python file frame with a line number. |
| `python_file(raw)` | A Python file frame names a file and a line number. |
| `python_class(raw)` | The line begins with an exception class, optionally qualified by its module. |
| `python_exception(event)` | A multiline traceback or file frame ends in an exception class, allowing trailing whitespace. |
| `python_continuation(head, raw)` | The native Python join rule would append the second line given the supplied first argument. |

During joining, `head` contains only the first line and `previous` contains
only the most recent line. For chained Python tracebacks, the
[`builtin.python-state` program](join.md) tracks transitions across
intermediate lines. In a format condition, `event` holds the entire
assembled message.
