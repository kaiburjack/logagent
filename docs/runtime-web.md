# Matching web application logs

[Use the example configuration](../examples/runtime-web.yaml) with containers
named `python`, `node`, `ruby` or `php`. Change both the text and multiline
selectors to fit your pods. The example uses native Python traceback and Node
stack joining. Ruby and PHP lines stay separate.

Try a CRI record from the repository root.

```sh
printf '%s\n' '2026-01-01T00:00:01Z stdout F WARNING:orders.api:retry: 2' > /tmp/orders.cri
logagent -c examples/runtime-web.yaml --trace-parse /tmp/orders.cri \
  --trace-source /var/log/pods/demo_orders_uid/python/0.log
```

Look for `level=WARNING`, `message="retry: 2"` and `"logger"="orders.api"`.
To try another row, replace the text following `stdout F` and change the
container segment of the source path.

| Container | Example application text | What the rule extracts |
|---|---|---|
| `python` | `WARNING:orders.api:retry: 2` | [Python logging](https://docs.python.org/3/howto/logging.html) level and logger. Later colons stay in the message. |
| `python` | `2026-01-01 01:00:00.123 +01:00 \| SUCCESS  \| app:buy:42 - paid` | [Loguru](https://loguru.readthedocs.io/en/stable/api/logger.html) time, module, function and line. The example maps SUCCESS to info. |
| `python` | `{"event":"created","level":"info","order":73}` | [structlog JSONRenderer](https://www.structlog.org/en/stable/getting-started.html) message from `event` and field `order`. |
| `node` | `{"level":30,"time":1767225600123,"pid":15,"msg":"paid"}` | [Pino](https://github.com/pinojs/pino) numeric severity, epoch milliseconds, PID and message. |
| `node` | `{"level":"error","message":"declined"}` or `warn: cache miss` | [Winston JSON](https://github.com/winstonjs/winston) and [simple output](https://github.com/winstonjs/logform#simple) both provide level and message. Plain [console](https://nodejs.org/api/console.html) text such as `ready for requests` stays raw. |
| `ruby` | `I, [2026-01-01T00:00:00.123456 #31]  INFO -- Main: paid` | [Ruby Logger](https://ruby-doc.org/stdlib-3.1.0/libdoc/logger/rdoc/Logger.html) PID, program, level and local time. |
| `ruby` | `Started GET "/cart" for ::1 at 2026-01-01 01:00:00 +0100` | [Rails request start](https://github.com/rails/rails/blob/main/railties/lib/rails/rack/logger.rb) with an IPv4 or IPv6 client. The path and method become fields. |
| `php` | `[2026-01-01T01:00:00+01:00] shop.api.ERROR: declined [] []` | [Monolog LineFormatter](https://github.com/Seldaek/monolog/blob/main/src/Monolog/Formatter/LineFormatter.php) splits the level at the final dot. The channel is `shop.api`. Context and extra data remain in the message. |
| `php` | `[2026-01-01 00:00:00] production.WARNING: retry` | [Laravel's line formatter](https://github.com/laravel/framework/blob/12.x/src/Illuminate/Log/LogManager.php) uses the same channel rule with a local clock. |

JSON is processed before text rules. Adding `event` after `msg`, `message` and
`log` affects **every container**. Leave it out if other applications use
`event` for a different purpose. A timestamp with no zone stays in
`local_time` and the record keeps the CRI instant. Custom renderers, prefixes
and colors may need [different scans](scan.md).
