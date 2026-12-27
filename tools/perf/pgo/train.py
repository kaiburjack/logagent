#!/usr/bin/env python3
import argparse
import itertools
import json
import os
import random
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
STUB = REPO / "scripts/gcp-stub.py"
API_STUB = REPO / "tools/perf/replica/apistub.py"
GRPC_STUB = REPO / "tools/perf/pgo/grpc-stub.py"
STUB_PORT = 19741
API_PORT = 19743
GRPC_PORT = 19744
METRICS_PORT = 19745
LEVELS = ("INFO", "INFO", "INFO", "DEBUG", "INFO", "WARN", "INFO", "ERROR")
PATHS = ("/api/v1/items", "/api/v1/orders", "/healthz", "/checkout", "/static/app.js", "/login")
STATUS = (200, 200, 200, 204, 200, 404, 200, 503, 301)


def pick(options, n):
    return options[n * 7919 % len(options)]


def second(n):
    return f"{10 + n // 360000 % 12:02d}:{n // 6000 % 60:02d}:{n // 100 % 60:02d}"


def short_json(n):
    return ('{"level":"%s","msg":"line %d done","response_code":%d,"duration":%d}'
            % (pick(LEVELS, n).lower(), n, pick(STATUS, n), n % 977))


def access_json(n):
    path = pick(PATHS, n)
    return ('{"level":"info","ts":"2026-08-23T%s.%03dZ","msg":"GET %s/%d","container":%d,"seq":%d,'
            '"path":"%s","status":%d,"latency_ms":%d.%02d,"method":"GET","connection_id":"abc%d",'
            '"region":"eu","tls":true}'
            % (second(n), n % 1000, path, n, n % 7, n, path, pick(STATUS, n), n % 97, n % 100, n))


def spaced_json(n):
    return ('{"time": "2026-08-23T%s.%06dZ", "level": "%s", "logger": "app.worker", "message": '
            '"processed job %d", "taskName": null, "retries": %d, "queue": "default"}'
            % (second(n), n % 1000000, pick(LEVELS, n), n, n % 4))


def ecs_json(n):
    return ('{"@timestamp":"2026-08-23T%s.%03dZ","log.level": "%s","message":"[orders] shard [%d] '
            'flushed in %dms", "ecs.version": "1.2.0","service.name":"ES_ECS","event.dataset":'
            '"elasticsearch.server","process.thread.name":"main","log.logger":"org.example.Shard",'
            '"elasticsearch.node.name":"node-%d","elasticsearch.cluster.name":"dev"}'
            % (second(n), n % 1000, pick(LEVELS, n), n % 12, n % 300, n % 3))


def raw_json(n):
    return ('{"request_id":"%032x","method":"POST","path":"%s","status":%d,"bytes":%d,'
            '"duration_ms":%d,"remote":"10.244.%d.%d","user_agent":"curl/8.9.1","host":"shop.example"}'
            % (n * 0x9E3779B97F4A7C15 % (1 << 128), pick(PATHS, n), pick(STATUS, n), n % 65536,
               n % 811, n % 200, n % 250))


def escaped_json(n):
    frames = "".join(f"\n\tat org.example.Job{n % 5}.run(Job.java:{k})" for k in range(8 + n % 5))
    return json.dumps({"level": "error", "msg": f"IllegalStateException: job {n}{frames}",
                       "thread": f"worker-{n % 8}"}, separators=(",", ":"))


def request_json(n):
    line = {"level": 30, "time": 1787479200000 + n, "pid": 1, "hostname": "web-1"}
    if n % 13 == 0:
        text = "Cannot read properties of undefined (reading 'id')"
        stack = "".join(f"\n    at {name} (/app/src/{name}.js:{40 + n % 5}:17)"
                        for name in ("place", "submit", "handle", "next"))
        line |= {"level": 50, "err": {"type": "TypeError", "message": text,
                                      "stack": f"TypeError: {text}{stack}"},
                 "msg": f"order {n} failed"}
    else:
        etag = f'W/"{n % 4096:x}-{n * 7919 % 65536:04x}"'
        line |= {"req": {"id": n, "method": "GET", "url": f"{pick(PATHS, n)}/{n % 1000}",
                         "headers": {"host": "shop.example", "accept": "application/json",
                                     "user-agent": "Mozilla/5.0 (X11; Linux x86_64)",
                                     "sec-ch-ua": '"Chromium";v="130", "Not?A_Brand";v="99"',
                                     "if-none-match": etag},
                         "remoteAddress": f"10.244.0.{n % 250}", "remotePort": 10000 + n % 50000},
                 "res": {"statusCode": pick(STATUS, n), "headers": {"etag": etag}},
                 "responseTime": n % 97, "msg": "request completed"}
    return json.dumps(line, separators=(",", ":"))


def secret_json(n):
    if n % 3:
        return '{"level":"info","msg":"rotating key %d","region":"eu-1"}' % n
    return '{"level":"info","msg":"rotating","api_key":"S3CR3T-sk-%d","attempt":%d}' % (n, n % 5)


def spring(n):
    head = (f"2026-08-23T{second(n)}.{n % 1000:03d}+02:00 {pick(LEVELS, n):>5} 1 --- [gateway] "
            f"[{'nio-8080-exec-' + str(n % 10):>15}] ")
    if n % 67 == 0:
        return (head + "o.a.c.c.C.[Tomcat].[localhost].[/]      : Servlet.service() threw\n"
                "java.lang.IllegalStateException: order rejected\n"
                "\tat dev.example.OrderService.place(OrderService.java:88)\n"
                "\tat dev.example.OrderController.post(OrderController.java:41)\n"
                "\tat java.base/java.lang.Thread.run(Thread.java:1583)\n"
                "Caused by: java.net.ConnectException: Connection refused\n\t... 24 more")
    if n % 2:
        return head + (f"dev.example.logdemo.LogNoise            : order {n} accepted for "
                       f"customer cust-{n % 5}")
    return head + (f"dev.example.gateway.AccessLog           : GET {pick(PATHS, n)}/{n} status="
                   f"{pick(STATUS, n)} took {n % 97} ms seq={n}")


def spring_plain(n):
    return (f"2026-08-23 {second(n)}.{n % 1000:03d}  {pick(LEVELS, n):<5} 1 --- "
            f"[http-nio-8080-exec-{n % 9}] c.e.demo.OrderController                : "
            f"Completed order {n} for customer {n % 31} in {n % 97}ms")


def logfmt(n):
    return (f"level={pick(LEVELS, n).lower()} ts=2026-08-23T{second(n)}.{n % 1000000000:09d}Z "
            f"caller=flush.go:{200 + n % 40} msg=\"completed chunk {n}\" tenant={n % 11} shards=12 "
            f"duration={n % 311}.{n % 10}ms success=true")


def proxy_logfmt(n, message=""):
    status = pick(STATUS, n)
    agent = r'client \"probe\"' if n % 101 == 0 else "demo client/1.0"
    return (f"{message}start_time=2026-08-23T{second(n)}.{n % 1000:03d}Z method=GET "
            f'path="{pick(PATHS, n)}/{n % 1000}?page={n % 10}" protocol=HTTP/1.1 '
            f"response_code={status} response_flags=- response_code_details=via_upstream "
            "connection_termination_details=- upstream_transport_failure_reason=- bytes_received=0 "
            f"bytes_sent={n % 8192} duration={n % 97} upstream_service_time={n % 97} "
            f'x_forwarded_for=- user_agent="{agent}" '
            f"request_id=d87db252-b7ca-442c-9044-{n:012x} authority=logdemo:8080 "
            "upstream_host=10.244.0.26:8080 upstream_cluster=inbound|8080|| "
            "upstream_local_address=127.0.0.6:42005 downstream_local_address=10.244.0.26:8080 "
            f"downstream_remote_address=10.244.0.27:{10000 + n % 50000} "
            "requested_server_name=outbound_.8080_._.logdemo.demo.svc.cluster.local "
            "route_name=default")


def proxy_message(n):
    return proxy_logfmt(n, f'msg="GET {pick(PATHS, n)}/{n % 1000} HTTP/1.1" ')


def envoy(n):
    return (f'[2026-08-23T{second(n)}.{n % 1000:03d}Z] "GET {pick(PATHS, n)}/{n} HTTP/1.1" '
            f'{pick(STATUS, n)} - via_upstream - "-" 0 {n % 8192} {n % 97} {n % 97} "-" '
            f'"demo client/1.0" "d87db252-b7ca-442c-9044-{n:012x}" "logdemo:8080" '
            f'"10.244.0.26:8080" inbound|8080|| 127.0.0.6:42005 10.244.0.26:8080 '
            f"10.244.0.27:{10000 + n % 50000} - default")


def nginx(n):
    return (f"10.244.{n % 200}.{n % 250} - - [23/Aug/2026:{second(n)} +0200] "
            f'"GET {pick(PATHS, n)}?q={n} HTTP/1.1" {pick(STATUS, n)} {n % 20000} "-" '
            f'"Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/{100 + n % 40}.0" "-"')


def haproxy(n):
    return (f"127.0.0.1:{20000 + n % 40000} [23/Aug/2026:{second(n)}.{n % 1000:03d}] fe be/nginx "
            f"0/0/0/{n % 50}/{n % 50} {pick(STATUS, n)} {n % 9000} - - ---- 1/1/0/0/0 0/0 "
            f'"GET {pick(PATHS, n)} HTTP/1.1"')


def klog(n):
    return (f"I0823 {second(n)}.{n % 1000000:06d}       1 main.go:{300 + n % 60}] "
            f"Handling node with IPs: map[10.89.0.{n % 250}:{{}}]")


def klog_pairs(n):
    return (f"I0823 {second(n)}.{n % 1000000:06d}       1 controller.go:{100 + n % 80}] "
            f'"Reconciling" controller="orders" object="ns{n % 5}/order-{n}" attempt={n % 4}')


def google_json(n):
    return json.dumps({
        "severity": pick(LEVELS, n), "time": f"2026-08-23T{second(n)}.{n % 1000:03d}Z",
        "message": f"order {n} accepted",
        "logging.googleapis.com/trace": f"projects/shop/traces/{n:032x}",
        "logging.googleapis.com/spanId": f"{n:016x}",
        "logging.googleapis.com/trace_sampled": n % 2 == 0,
        "logging.googleapis.com/labels": {"tenant": f"t{n % 9}"},
        "logging.googleapis.com/sourceLocation": {"file": "main.go", "line": str(n % 400),
                                                  "function": "main.handle"},
        "httpRequest": {"requestMethod": "GET", "requestUrl": f"/api/v1/orders/{n}",
                        "status": pick(STATUS, n), "latency": f"0.{n % 900:03d}s"},
    }, separators=(",", ":"))


def go_panic(n):
    if n % 13:
        return f"2026/08/23 {second(n)} main.go:{n % 200}: handled order {n}"
    return (f"panic: runtime error: index out of range [{n % 9}] with length 3\n\n"
            "goroutine 1 [running]:\nmain.handle(0x1)\n\t/app/main.go:12 +0x1d\n"
            "main.main()\n\t/app/main.go:7 +0x20\nexit status 2")


def bearer(n):
    if n % 5:
        return f"calling upstream orders attempt {n % 4} for request {n}"
    return f"calling upstream orders with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.{n:040x}.c2ln"


def plain(n):
    return f"Completed request {n} with status {pick(STATUS, n)} in {n % 131} ms"


def dated_plain(n):
    if n % 29 == 0:
        return f"2026-08-23 {second(n)} login ok user=bob password=S3CR3T-hunter-{n}"
    return f"2026-08-23 {second(n)} worker {n % 8} picked up task {n}"


def python_trace(n):
    if n % 11:
        return f"INFO:app.worker:task {n} finished in {n % 60}.{n % 100:02d}s"
    return ('Traceback (most recent call last):\n  File "/app/worker.py", line 42, in run\n'
            '    self.handle(job)\n  File "/app/worker.py", line 77, in handle\n'
            f'    raise ValueError("bad job {n}")\nValueError: bad job {n}')


def nats(n):
    return f"[7] 2026/08/23 {second(n)}.{n % 1000000:06d} [INF] client {n} connected to stream orders"


def redis(n):
    return f"1:M 23 Aug 2026 {second(n)}.{n % 1000:03d} * Background saving started by pid {n % 9000}"


def postgres(n):
    if n % 9 == 0:
        return (f'2026-08-23 {second(n)}.{n % 1000:03d} UTC [81] app@orders ERROR:  duplicate key '
                f'value violates unique constraint "orders_{n % 7}_pkey"')
    return (f"2026-08-23 {second(n)}.{n % 1000:03d} UTC [81] app@orders LOG:  duration: "
            f"{n % 400}.{n % 1000:03d} ms  statement: select * from orders where id = {n}")


def zerolog(n):
    return (f"2026-08-23T{second(n)}Z {('INF', 'INF', 'DBG', 'WRN')[n % 4]} job finished "
            f"job={n} queue=default took={n % 97}ms")


def node_console(n):
    return f"[{second(n)}.{n % 1000:03d}] INFO (1): order {n} accepted"


def go_std(n):
    return f"2026/08/23 {second(n)} INFO request served path={pick(PATHS, n)} status={pick(STATUS, n)}"


def nginx_error(n):
    return (f'2026/08/23 {second(n)} [error] 44#44: *{n} open() "/usr/share/nginx/html/{n}" failed '
            f"(2: No such file or directory), client: 10.0.0.{n % 250}, server: localhost, "
            f'request: "GET /{n} HTTP/1.1", host: "shop.example"')


def istio_console(n):
    return f"2026-08-23T{second(n)}.{n % 1000000:06d}Z\tinfo\tads\tPush {n} for node:gateway-{n % 9}"


def jvm_console(n):
    return (f"{second(n)}.{n % 1000:03d} [worker-{n % 8}] {pick(LEVELS, n):<5} "
            f"com.example.orders.Service - processed order {n} in {n % 97} ms")


def jul(n):
    return (f"Aug 23, 2026 {second(n)} AM com.example.orders.Service process\n"
            f"{('INFO', 'INFO', 'WARNING', 'FINE')[n % 4]}: processed order {n}")


def dotnet(n):
    if n % 3 == 0:
        return ('{"Timestamp":"2026-08-23T%s.%03dZ","EventId":14,"LogLevel":"Information",'
                '"Category":"Shop.Orders","Message":"order %d accepted","State":{"Id":%d}}'
                % (second(n), n % 1000, n, n))
    return (f"{('info', 'info', 'warn', 'fail')[n % 4]}: Shop.Orders.Handler[{n % 40}]\n"
            f"      order {n} accepted")


def serilog(n):
    if n % 3 == 0:
        return ('{"@t":"2026-08-23T%s.%03dZ","@mt":"order {Id} accepted","@l":"Warning","Id":%d}'
                % (second(n), n % 1000, n))
    return f"[{second(n)} {('INF', 'INF', 'WRN', 'ERR')[n % 4]}] order {n} accepted in {n % 97} ms"


def android(n):
    return (f"08-23 {second(n)}.{n % 1000:03d}  1234  {1000 + n % 90} {'IIDWE'[n % 5]} "
            f"ActivityManager: Start proc {n} for service")


def rust(n):
    if n % 53 == 0:
        return (f"thread 'worker' panicked at src/worker.rs:{n % 300}:9:\n"
                f"job {n} has no owner\nstack backtrace:\n   0: rust_begin_unwind\n"
                "   1: app::worker::run\nnote: run with `RUST_BACKTRACE=full`")
    if n % 2:
        return f"[2026-08-23T{second(n)}Z INFO  app::worker] processed job {n}"
    return f"2026-08-23T{second(n)}.{n % 1000000:06d}Z  INFO app::worker: processed job {n}"


def cpp(n):
    if n % 2:
        return f"[2026-08-23 {second(n)}.{n % 1000:03d}] [worker] [info] processed job {n}"
    return f"I20260823 {second(n)}.{n % 1000000:06d} 1234 server.cc:{n % 400}] processed job {n}"


def beam(n):
    if n % 2:
        return f"{second(n)}.{n % 1000:03d} request_id=F{n:08x} [info] GET {pick(PATHS, n)}"
    return f"2026-08-23T{second(n)}.{n % 1000000:06d}+00:00 info: supervisor started child {n}"


def long_line(n):
    return f"dump {n} " + "state=ready queue=default worker=7 " * (60 + n % 400)


WORDS = ("accepted", "cache", "refreshed", "request", "handled", "worker", "started", "message",
         "published", "retry", "scheduled", "connection", "closed", "order", "stored", "session")
EXTRA = {
    "user_id": lambda r: r.randrange(10**6),
    "order_id": lambda r: f"ord-{r.randrange(10**8):08d}",
    "duration_ms": lambda r: round(r.random() * 900, 3),
    "status": lambda r: r.choice((200, 201, 204, 304, 404)),
    "path": lambda r: f"/api/v1/items/{r.randrange(9999)}",
    "method": lambda r: r.choice(("GET", "POST", "PUT")),
    "attempt": lambda r: r.randrange(1, 5),
    "queue": lambda r: r.choice(("mail", "billing", "export")),
    "topic": lambda r: r.choice(("orders", "users")),
    "partition": lambda r: r.randrange(32),
    "offset": lambda r: r.randrange(10**9),
    "size": lambda r: r.randrange(1, 65536),
    "trace_id": lambda r: f"{r.getrandbits(128):032x}",
    "request_id": lambda r: f"{r.getrandbits(64):016x}",
    "tenant": lambda r: f"t{r.randrange(200)}",
    "cached": lambda r: r.random() < 0.5,
    "bytes_in": lambda r: r.randrange(10**5),
    "bytes_out": lambda r: r.randrange(10**6),
    "remote": lambda r: f"10.0.{r.randrange(256)}.{r.randrange(256)}:{r.randrange(1024, 65536)}",
    "table": lambda r: r.choice(("orders", "users", "items")),
    "rows": lambda r: r.randrange(500),
    "job": lambda r: r.choice(("cleanup", "digest", "sync")),
    "shard": lambda r: r.randrange(64),
    "error": lambda r: r.choice((None, None, "timeout")),
    "labels": lambda r: {"zone": r.choice(("eu-1", "eu-2")), "weight": r.randrange(9)},
}


def stamp(n):
    return f"2026-08-23T{second(n)}.{n % 1000:03d}Z"


STYLES = {
    "zap": lambda name, n, text, extra: {
        "level": "info", "ts": 1787479200 + n / 1000, "caller": f"{name}/main.go:{40 + len(extra)}",
        "msg": text, **extra},
    "zerolog": lambda name, n, text, extra: {
        "level": "info", "service": name, **extra, "time": stamp(n), "message": text},
    "pino": lambda name, n, text, extra: {
        "level": 30, "time": 1787479200000 + n, "pid": 1, "hostname": name, **extra, "msg": text},
    "logrus": lambda name, n, text, extra: dict(sorted({
        "component": name, "level": "info", "msg": text, "time": stamp(n), **extra}.items())),
    "logstash": lambda name, n, text, extra: {
        "@timestamp": stamp(n), "@version": "1", "message": text, "logger_name": f"com.example.{name}",
        "thread_name": f"worker-{n % 8}", "level": "INFO", "level_value": 20000, **extra},
    "serilog": lambda name, n, text, extra: {
        "@t": stamp(n), "@mt": text, "SourceContext": name, **extra},
    "python": lambda name, n, text, extra: {
        "timestamp": stamp(n), "level": "INFO", "name": name, "message": text, **extra},
}


class Service:
    def __init__(self, index, statements, skew, rng):
        self.style = list(STYLES)[index % len(STYLES)]
        self.name = f"svc{index}"
        self.statements = [rng.sample(sorted(EXTRA), rng.choice((0, 1, 2, 2, 3, 4, 5)))
                           for _ in range(statements)]
        self.weights = list(itertools.accumulate(1 / (n + 1) ** skew for n in range(statements)))

    def line(self, n, rng):
        extra = {name: EXTRA[name](rng)
                 for name in rng.choices(self.statements, cum_weights=self.weights)[0]}
        value = STYLES[self.style](self.name, n, " ".join(rng.choices(WORDS, k=6)), extra)
        return json.dumps(value, separators=None if self.style == "python" else (",", ":"))


def statements(index):
    service = Service(index, 8, 1.2, random.Random(index))

    def make(n):
        return service.line(n, random.Random(n))

    make.__name__ = f"{service.style}_statements"
    return make


SHAPES = {
    "app": [(short_json, 4), (access_json, 6), (spaced_json, 3), (ecs_json, 3), (raw_json, 3),
            (escaped_json, 1), (request_json, 2), (secret_json, 1), (spring, 8), (spring_plain, 3),
            (logfmt, 6), (nginx, 3), (haproxy, 1), (klog, 2), (plain, 3), (dated_plain, 1),
            (python_trace, 1), (nats, 1), (redis, 1), (postgres, 1), (zerolog, 1), (node_console, 1),
            (go_std, 1), (nginx_error, 1), (istio_console, 1), (klog_pairs, 2), (google_json, 2),
            (go_panic, 1), (bearer, 1), (statements(0), 3), (statements(2), 2), (statements(4), 2),
            (statements(6), 1)],
    "istio-proxy": [(proxy_logfmt, 3), (proxy_message, 1), (envoy, 2)],
}
MANAGED = {
    "jvm": [(jvm_console, 3), (spring, 2)],
    "jul": [(jul, 2)],
    "dotnet": [(dotnet, 3)],
    "serilog": [(serilog, 3)],
    "app": [(access_json, 4), (short_json, 2), (logfmt, 2)],
    "istio-proxy": [(proxy_logfmt, 2)],
}
SYSTEMS = {
    "android": [(android, 3)],
    "rust": [(rust, 3)],
    "cpp": [(cpp, 3)],
    "beam": [(beam, 2)],
    "go": [(go_std, 2)],
    "zerolog": [(zerolog, 2)],
    "app": [(access_json, 4), (raw_json, 2), (spring, 2)],
    "istio-proxy": [(proxy_logfmt, 2)],
}
PARSE = """parse:
  json: { enabled: true, max_fields: 120 }
  text:
    default: auto
    rules: [{ match: { container: istio-proxy }, mode: istio }]
  multiline: { default: auto, flush_timeout: 1s }
"""
RULES = """edit:
  - remove: [%(removed)s]
  - match: { namespace: ns1 }
    remove: [taskName, remote]
    rename: { latency_ms: latency, duration_ms: took }
    set: { team: payments }
  - match: { label: "tier=edge", field: "path=/api/*" }
    set: { api: "1" }
  - match: { where: "status >= 500 || response_code >= 500" }
    set: { failed: "1" }
    severity: warn
  - match: { stream: stdout }
    default_severity: info
"""
ROUTES = """routes:
  - { match: { message: "*healthz*", field: "status=2*" }, action: drop }
  - { match: { container: istio-proxy, field: "response_code!=2*" }, sinks: [%(all)s] }
  - { match: { container: istio-proxy }, sinks: [%(first)s] }
  - { match: { label: "tier=edge", where: "severity >= info && severity <= warn || status = 5*" }, sinks: [%(all)s] }
  - { match: { owner: "Deployment/*", min_severity: debug }, sinks: [%(all)s] }
  - { match: {}, sinks: [%(all)s] }
"""


def example(name):
    return (REPO / "examples" / name).read_text()


def cri(n, body, stream):
    out = []
    stamp = f"2026-08-23T{second(n)}.{n * 7919 % 1000000000:09d}Z {stream}"
    for line in body.split("\n"):
        while len(line) > 16384:
            out.append(f"{stamp} P {line[:16384]}\n")
            line = line[16384:]
        out.append(f"{stamp} F {line}\n")
    return "".join(out)


def containers(shapes_of):
    i = 0
    for container, shapes in shapes_of.items():
        for make, weight in shapes:
            i += 1
            uid = f"{i:08d}-0000-0000-0000-000000000000"
            pod = f"ns{i % 5}_{make.__name__.replace('_', '-')}-{i:05d}_{uid}"
            yield f"{pod}/{container}", make, weight, "stderr" if make in (klog, klog_pairs) else "stdout"
    yield "ns0_dump-1_99999999-0000-0000-0000-000000000000/app", long_line, 0, "stdout"


def pod_list(files):
    items = []
    for path, *_ in files:
        pod, container = path.split("/")
        namespace, name, uid = pod.split("_")
        app = name.rsplit("-", 1)[0]
        items.append({
            "metadata": {
                "namespace": namespace, "name": name, "uid": uid, "resourceVersion": "900",
                "labels": {"app": app, "pod-template-hash": "659784b49b",
                           "app.kubernetes.io/version": "1.4.2",
                           "tier": "edge" if len(items) % 3 == 0 else "backend"},
                "annotations": {"prometheus.io/scrape": "true", "example.com/team": "orders"},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet",
                                     "name": f"{app}-659784b49b", "uid": uid, "controller": True}],
            },
            "spec": {"nodeName": "node-1", "containers": [{"name": container, "image": f"{app}:1"}]},
            "status": {"phase": "Running", "podIP": f"10.244.0.{len(items) + 2}",
                       "containerStatuses": [{"name": container, "ready": True, "restartCount": 0,
                                              "state": {"running": {
                                                  "startedAt": "2026-08-23T09:00:00Z"}}}]},
        })
    return {"apiVersion": "v1", "kind": "PodList", "items": items}


def sinks(names, tls):
    base = f"http://127.0.0.1:{STUB_PORT}"
    batch = "batch_entries: 1000, batch_bytes: 4MB, batch_timeout: 500ms"
    text = {
        "loki": f"""
  - {{ name: loki, type: loki, url: "{base}/loki/api/v1/push", labels: [app, container], label_fields: [response_code], batch_entries: 10000, batch_bytes: 8MB, batch_timeout: 500ms }}""",
        "es": f"""
  - {{ name: es, type: elasticsearch, url: "{base}", compression: gzip, index: "logs-k8s-%{{namespace}}", label_fields: [response_code], {batch} }}""",
        "otlp": f"""
  - {{ name: otlp, type: otlp, url: "{base}", compression: lz4, {batch} }}""",
        "otlpgz": f"""
  - {{ name: otlpgz, type: otlp, url: "{base}", compression: gzip, {batch} }}""",
        "otlpgrpc": f"""
  - {{ name: otlpgrpc, type: otlp, transport: grpc, url: "http://127.0.0.1:{GRPC_PORT}", {batch} }}""",
        "gcpgrpc": f"""
  - {{ name: gcpgrpc, type: cloud_logging, transport: grpc, url: "http://127.0.0.1:{GRPC_PORT}", metadata_endpoint: "127.0.0.1:{STUB_PORT}" }}""",
        "gcp": f"""
  - {{ name: gcp, type: cloud_logging, url: "https://127.0.0.1:{STUB_PORT + 1}/v2/entries:write", ca_file: "{tls}/cert.pem", metadata_endpoint: "127.0.0.1:{STUB_PORT}", batches_in_flight: 4 }}""",
    }
    return "".join(text[n] for n in names)


def config(root, names, tls, parse, removed):
    every = {"all": ", ".join(names), "first": names[0]}
    route = ROUTES % every if removed else f"routes:\n  - {{ match: {{}}, sinks: [{every['all']}] }}\n"
    return f"""
input: {{ pods_dir: {root}/pods, start_position: beginning }}
checkpoint: {{ path: {root}/state/positions, interval: 1s }}
enrich:
  workload_metrics: true
  fields: {{ version: [app.kubernetes.io/version, version], team: {{ annotations: [example.com/team] }} }}
  kubernetes: {{ enabled: true, endpoint: "127.0.0.1:{API_PORT}", plaintext: true, token_file: {root}/token }}
security: {{ landlock: false, seccomp: false }}
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks:{sinks(names, tls)}
telemetry: {{ listen: "127.0.0.1:{METRICS_PORT}", log_level: warn }}
{parse}
{RULES % {"removed": removed} if removed else ""}{route}"""


def metrics():
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{METRICS_PORT}/metrics", timeout=5) as r:
            return r.read().decode().splitlines()
    except OSError:
        return []


def total(lines, name):
    return sum(int(float(s.rsplit(" ", 1)[1])) for s in lines if s.startswith(name + "{"))


def drained(running, want, deadline):
    while time.monotonic() < deadline:
        for name, process in running.items():
            if process.poll() is not None:
                raise RuntimeError(f"the {name} exited with status {process.returncode}")
        m = metrics()
        if (total(m, "logagent_lines_read_total") >= want and
                total(m, "logagent_sink_submitted_total") <= total(m, "logagent_sink_sent_total")):
            return
        time.sleep(0.2)
    raise TimeoutError("the agent did not deliver everything in time")


def feed(root, files, first, count, step, pause):
    lines = 0
    handles = [(open(root / "pods" / p / "0.log", "a"), make, weight, stream)
               for p, make, weight, stream in files]
    try:
        for at in range(first, first + count, step):
            for out, make, weight, stream in handles:
                n = max(1, step * weight) if weight else (at // step) % 40 == 0
                text = "".join(cri(k, make(k), stream) for k in range(at * 8, at * 8 + n))
                lines += text.count("\n")
                out.write(text)
                out.flush()
            if pause:
                time.sleep(pause)
    finally:
        for out, *_ in handles:
            out.close()
    return lines


def run(binary, names, tls, profiles, backlog, live, shapes=SHAPES, parse=PARSE, removed=None):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        files = list(containers(shapes))
        for path, *_ in files:
            (root / "pods" / path).mkdir(parents=True)
        (root / "state").mkdir()
        (root / "token").write_text("training")
        (root / "pods.json").write_text(json.dumps(pod_list(files)))
        (root / "config.yaml").write_text(config(root, names, tls, parse, removed))
        lines = feed(root, files, 0, backlog, 250, 0)
        env = dict(os.environ, NODE_NAME="node-1",
                   LLVM_PROFILE_FILE=str(profiles / f"{'-'.join(names)}-%p.profraw"))
        running = {}
        try:
            running["API stub"] = subprocess.Popen([sys.executable, API_STUB, str(API_PORT),
                                                    root / "pods.json"])
            time.sleep(0.5)
            running["agent"] = subprocess.Popen([binary, "-c", root / "config.yaml"], env=env)
            drained(running, lines, time.monotonic() + 600)
            lines += feed(root, files, backlog, live, 1, 0.05)
            drained(running, lines, time.monotonic() + 600)
        finally:
            for process in reversed(running.values()):
                process.terminate()
                process.wait(timeout=120)
        if running["agent"].returncode:
            raise RuntimeError(f"the agent exited with status {running['agent'].returncode}")
        print(f"{' + '.join(names)}: {lines} lines", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("profiles", type=Path)
    parser.add_argument("--backlog", type=int, default=4000)
    parser.add_argument("--live", type=int, default=150)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    args.profiles.mkdir(parents=True, exist_ok=True)
    profiles = args.profiles.resolve()
    with tempfile.TemporaryDirectory() as tls:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{tls}/key.pem",
                        "-out", f"{tls}/cert.pem", "-days", "2", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, stderr=subprocess.DEVNULL)
        stubs = []
        try:
            stubs.append(subprocess.Popen([sys.executable, STUB, str(STUB_PORT), f"{tls}/cert.pem",
                                           f"{tls}/key.pem"]))
            stubs.append(subprocess.Popen([sys.executable, GRPC_STUB, str(GRPC_PORT)]))
            time.sleep(1)
            for names in (["loki", "es", "otlp"], ["gcp"], ["loki"], ["otlpgz"]):
                run(args.binary, names, tls, profiles, args.backlog, args.live)
            run(args.binary, ["loki", "gcpgrpc"], tls, profiles, args.backlog, args.live,
                MANAGED, example("runtime-managed.yaml"), 'trace_flags, "debug_*", connection_id')
            run(args.binary, ["es", "otlpgrpc"], tls, profiles, args.backlog, args.live,
                SYSTEMS, example("runtime-systems.yaml"), "trace_flags, connection_id")
        finally:
            for stub in stubs:
                stub.terminate()
                stub.wait()


if __name__ == "__main__":
    main()
