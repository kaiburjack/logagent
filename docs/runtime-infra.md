# Infrastructure and network logs

[Use the standalone YAML example](../examples/runtime-infra.yaml) to preview
events on stdout. Adjust the container names in both selector lists before
merging the `parse` section into a deployment. Other containers keep their
text as written. Kubernetes already uses [CRI framing for container
streams](https://kubernetes.io/docs/concepts/cluster-administration/logging/#how-nodes-handle-container-logs).
The agent reassembles those fragments before scanning the application text.

```sh
logagent -t -c examples/runtime-infra.yaml
printf '%s\n' '2026-12-18T07:40:11Z stdout F <165>1 - router agent 123 E42 - connected' > sample.log
logagent -c examples/runtime-infra.yaml --trace-parse sample.log \
  --trace-source /var/log/pods/demo_router_uid/syslog/0.log
```

The syslog example emits `connected` at notice level. Its timestamp comes
from CRI because the application supplied a dash.

## Editable formats

- **Apache** containers named `httpd` or `apache` accept
  [Common and Combined access logs](https://httpd.apache.org/docs/2.4/logs.html#combined).
  The scan checks the zoned clock and HTTP status, keeps the full message,
  and extracts the address, ident, user, request parts and bytes. Combined
  adds the referer and user agent. A dash omits unavailable fields.
- **Syslog** expects a line in the `syslog` container. For
  [RFC 5424 version 1](https://www.rfc-editor.org/rfc/rfc5424.html#section-6)
  this example handles a timestamp or dash, the four header identifiers,
  and a dash or one unescaped structured-data element. Multiple elements
  or escaped parameter values fall back to raw text. For the common
  [RFC 3164 layout](https://www.rfc-editor.org/rfc/rfc3164.html#section-4.1)
  it expects a month, day, local clock, host and `tag[pid]: message`.
  The PID and priority are optional to accommodate local log files.
  The original month, day and time remain fields because the year and
  zone are unknown. [`syslog_severity`](parser-log.md) converts a priority
  such as `165` to its level using the low three bits.

## Native modes

| Container | Expected input |
|---|---|
| `nginx` | [NGINX combined access logs](https://nginx.org/en/docs/http/ngx_http_log_module.html#log_format) and native error logs |
| `envoy` | [Default Envoy HTTP access format](https://www.envoyproxy.io/docs/envoy/latest/configuration/observability/access_log/usage#default-format) with a bracketed start time and a quoted request |
| `istio-proxy` | [Istio access logs](https://istio.io/latest/docs/tasks/observability/logs/access-log/#default-access-log-format) with additional response details and cluster fields, or explicitly configured logfmt output |
| `haproxy` | [HAProxy HTTP and TCP traffic logs](https://docs.haproxy.org/3.2/configuration.html#8.2.3) with five or three timing columns |
| `kube-apiserver` | [Kubernetes klog text](https://kubernetes.io/docs/concepts/cluster-administration/system-logs/#structured-logging) with automatic joining for multiline blocks |
| `redis` | [Redis console output](https://github.com/redis/redis/blob/7.2/src/server.c#L99-L133) with PID, role, clock and level marker |
| `postgres` | [PostgreSQL stderr logs](https://www.postgresql.org/docs/current/runtime-config-logging.html#GUC-LOG-LINE-PREFIX) with the standard timestamp and PID prefix. PostgreSQL joining keeps related detail lines with the diagnostic. |

The [regression tests](../tests/unit/test_runtime_infra.c) load this YAML
directly and exercise the selected parsers on representative lines.
