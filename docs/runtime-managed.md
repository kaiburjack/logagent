# JVM and .NET logs

[runtime-managed.yaml](../examples/runtime-managed.yaml) is a standalone
configuration for four console layouts. Replace the sample container names
in **both** `parse.multiline.rules` and `parse.text.rules`. When merging with
an existing configuration, copy the corresponding patterns, joins and
formats into its `parse.library`. Put specific selectors before catch-all rules.

| Container | Expected console layout | Result |
|---|---|---|
| `jvm` | [Spring Boot](https://docs.spring.io/spring-boot/reference/features/logging.html) or a [Logback](https://logback.qos.ch/manual/configuration.html) or [Log4j 2](https://github.com/apache/logging-log4j2/blob/2.x/log4j-core/src/main/java/org/apache/logging/log4j/core/config/DefaultConfiguration.java) clock, thread, level and logger | The native Spring parser lifts PID, application when present, thread and logger. The alternate pattern lifts thread, logger and optional Logback context. Java joining preserves the exception, frames and causes. |
| `jul` | English two-line [java.util.logging SimpleFormatter](https://docs.oracle.com/en/java/javase/25/docs/api/java.logging/java/util/logging/SimpleFormatter.html) with a 12-hour clock | The dated line supplies `source`. The next line supplies severity and message. The stack stays with the message. |
| `dotnet` | [Microsoft.Extensions.Logging Simple or JSON console](https://learn.microsoft.com/en-us/dotnet/core/extensions/console-log-formatter) | Simple lifts `category` and `event_id` from the header and joins indented lines. JSON reads `Message`, `LogLevel` and an optional RFC3339 `Timestamp`. It keeps `EventId`, `Category`, `State` and other properties under their original names. |
| `serilog` | [Serilog console](https://github.com/serilog/serilog-sinks-console) or [compact JSON](https://github.com/serilog/serilog-formatting-compact) | Text uses the three-letter level and keeps the exception. JSON reads `@t`, `@l` and `@m`, defaults to info when the level is absent, and retains exception and custom properties. If only `@mt` is available the message is the literal template. |

[Kotlin Logging](https://github.com/oshai/kotlin-logging) on the JVM and
[Scala Logging](https://github.com/lightbend-labs/scala-logging) can both use
SLF4J. Choose the rule for the backend that actually writes the console line.
For example, a Kotlin service using Spring Boot and a Scala service using
Logback can both use `jvm`.

## Check a sample

The following CRI fixture should produce two events. The first is an error
with `category=Shop.Api`, `event_id=503` and the exception in its message.

```sh
logagent -t -c examples/runtime-managed.yaml
printf '%s\n' \
  '2026-12-18T14:31:06Z stdout F fail: Shop.Api[503]' \
  '2026-12-18T14:31:06Z stdout F       checkout failed' \
  '2026-12-18T14:31:06Z stdout F       System.TimeoutException: timeout' \
  '2026-12-18T14:31:07Z stdout F info: Shop.Api[1] ready' > managed.log
logagent -c examples/runtime-managed.yaml --trace-parse managed.log \
  --trace-source /var/log/pods/demo_shop_uid/dotnet/0.log
```

Use sanitized fixtures. [Trace output](config.md#testing-a-parser-locally)
precedes redaction. The [regression fixtures](../tests/unit/test_runtime_managed.c)
show each layout and the expected fields.

## Where to adjust the rules

* Clocks without a date and zone keep the CRI instant. For a different date
  layout or locale, change the [timestamp scan](scan.md#clocks) and check
  that the joiner recognizes the same record starts.
* The JVM, JUL and Serilog text rules expect a dated or clock-led header for
  each new event. Disable color codes before the clock, since the native
  joiners inspect the original header. Unrelated undated lines following
  a header may join that event. Use a
  [single-line override](join.md#start-with-a-glob) for known exceptions.
* The [Simple console rule](https://github.com/dotnet/runtime/blob/main/src/libraries/Microsoft.Extensions.Logging.Console/src/SimpleConsoleFormatter.cs)
  accepts an optional `HH:mm:ss` prefix, a numeric
  event ID and a same-line message or a message below the header. It removes
  the initial six-space padding. Scopes and subsequent indentation remain
  in the message. For JSON, keep one object per line.
