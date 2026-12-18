# Choosing a log format

Identify the formatter and its output settings first. One Go process can
write a dated console line, JSON or key/value pairs. A Java process can
use a different layout for each appender. Start with one sanitized line
and a stack trace from the same container. Check where the following
independent record begins.

| Workload | Guide | Standalone local example |
|---|---|---|
| Java, Kotlin, Scala and .NET | [Spring Boot, Logback, Log4j, JUL, Microsoft console and Serilog](runtime-managed.md) | [runtime-managed.yaml](../examples/runtime-managed.yaml) |
| Python, JavaScript, Ruby and PHP | [logging, Loguru, structlog, Node, Pino, Winston, Rails, Ruby Logger, Monolog and Laravel](runtime-web.md) | [runtime-web.yaml](../examples/runtime-web.yaml) |
| Go, Rust, C++, Android, Erlang and Elixir | [Console, structured and panic layouts](#systems-and-runtime-logs) | [runtime-systems.yaml](../examples/runtime-systems.yaml) |
| Web servers, proxies, Kubernetes, syslog, databases | [Apache, nginx, HAProxy, Envoy, Istio, klog, Redis, PostgreSQL and syslog](runtime-infra.md) | [runtime-infra.yaml](../examples/runtime-infra.yaml) |

## Try a sample

The following example uses a synthetic Rust log line wrapped in the CRI
timestamp, stream and fragment flag. Run from the repository root with a
local binary. The trace shows input before redaction, so use sanitized data.

```sh
logagent -t -c examples/runtime-systems.yaml
printf '%s\n' '2026-12-18T14:31:06Z stdout F [2026-12-18T14:31:06Z WARN  db::pool] no slots' > /tmp/worker.cri
logagent -c examples/runtime-systems.yaml --trace-parse /tmp/worker.cri \
  --trace-source /var/log/pods/default_worker_uid/rust/0.log
```

Look for `level=WARNING`, `message="no slots"` and a `target` field of
`db::pool`. Change the container segment in the path to exercise another
selector. Copy the relevant definitions and selectors into a single
`parse` section in your own configuration. Replace the sample container
names under both `text.rules` and `multiline.rules`. Preserve the
destination and routing configuration of your deployment.

## Systems and runtime logs

The [systems example](../examples/runtime-systems.yaml) uses these names
as container selectors. Each row describes a specific layout and its limits.

| Container | Source and layout | How it is handled |
|---|---|---|
| `go` | The Go [standard logger](https://pkg.go.dev/log) starts with a slash-separated date and a clock by default. Flags can add a file and line. | Native Go mode handles console headers. Automatic joining can group a runtime panic and goroutine frames. A local clock alone does not determine the UTC instant. |
| `slog` | Go [slog](https://pkg.go.dev/log/slog) has text and JSON handlers. Text typically has `time`, `level` and `msg`. [Logrus](https://github.com/sirupsen/logrus) also emits logfmt-compatible text without a TTY. | JSON lifting runs first, followed by logfmt. Terminal coloring and custom handlers can change the layout. |
| `zerolog` | [zerolog](https://github.com/rs/zerolog) supports structured JSON and a console writer. [Zap production logging](https://github.com/uber-go/zap/blob/master/config.go) uses JSON with a numeric `ts` in seconds. | Use the zerolog mode for its console output. Generic JSON lifting reads structured output. For Zap check timestamp precision against the configured time parser. A fractional epoch is outside the integer epoch scanner. |
| `rust` | [env_logger](https://docs.rs/env_logger/latest/env_logger/) can print a bracketed timestamp, padded level and target. [tracing Full](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/fmt/format/struct.Full.html) prints time, level, optional span context, target and message. | Remove ANSI color for the scan. Use the first colon followed by space as the boundary after a tracing target or span. A module path can contain `::`. With span context, later targets and fields remain in the message. env_logger does not guarantee a stable text layout. |
| `rust` | [Rust panic output](https://doc.rust-lang.org/book/ch09-01-unrecoverable-errors-with-panic.html) includes a thread and source position, often followed by a reason and backtrace. | Start at a thread panic, keep one reason line and append trace details. A recognized log header, JSON object or complete logfmt line interrupts the group. A custom panic hook can require a different rule. |
| `cpp` | [spdlog](https://github.com/gabime/spdlog/wiki/Custom-formatting) prints bracketed local time, optional logger and level. [glog](https://github.com/google/glog/blob/master/src/glog/logging.h) uses an initial level letter, date and time, thread and source location. | Extract logger or source information. Keep a local or yearless time as a field. glog accepts either month and day or a full date here. The file capture expects no colon in the filename. |
| `android` | [logcat threadtime](https://developer.android.com/tools/logcat) shows month, day, time, PID, thread, priority, tag and message. | Match the plain threadtime layout when forwarded as application text. Strip padding from the tag. Extra UID or year columns require adjusting the pattern. |
| `beam` | [Elixir Logger](https://logger.hexdocs.pm/Logger.html) supports a clock, metadata and bracketed level. [Erlang logger_formatter](https://www.erlang.org/docs/26/man/logger_formatter.html) supports an RFC3339 timestamp followed by a level and colon. | The Elixir example keeps metadata as one field. The Erlang example reads the zoned timestamp. Indented continuations join their header. Legacy report headers need a separate rule. |

## Other transports and layouts

- [Docker json-file](https://docs.docker.com/engine/logging/drivers/json-file/)
  wraps a line with `stream` and `time`. [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl)
  can print text or JSON. If these envelopes are forwarded inside CRI, select
  their keys explicitly with a JSON scan. These examples consume pod logs,
  without opening Docker storage or the system journal.
- The [Dart logging package](https://pub.dev/packages/logging) delegates output
  to listeners. [Node console](https://nodejs.org/api/console.html) also
  permits completely unstructured messages. Keep raw fallback when there
  is no stable header. Use a [template](scan.md#templates) for a fixed prefix.
- For a different delimiter, quote style, timezone or multiline boundary,
  modify a copy of the pattern. See [parser functions](parser-api.md),
  [format selection](format.md) and [joining](join.md). The sample tests
  cover representative outputs. Applications can override these defaults,
  and some formats have no universal boundary between independent messages.
