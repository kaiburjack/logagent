#!/usr/bin/env python3
import argparse
import random
import runpy
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

FILES = 16
LINES = 4096
JSON_WARMUP = 3  # Learn the layout, then hold verified rows in the queue.
SHAPES = {
    "plain": "request completed",
    "5fields": '{"level":"info","msg":"request served","container":2,"seq":1782,'
               '"path":"/api/v1/items","status":200,"latency_ms":34}',
    "12fields": '{"msg":"access","method":"POST","path":"/orders","protocol":"HTTP/1.1",'
                '"status":201,"bytes":432,"host":"api.example.org","latency":18,"region":"eu",'
                '"tls":true,"request_id":"0123456789abcdef","retry":0,"user_agent":"curl"}',
    "raw-json": '{"method":"POST","path":"/api/v1/orders/12345","protocol":"HTTP/1.1",'
                '"status":201,"bytes":432,"host":"api.example.org","latency":18,"region":"eu",'
                '"request_id":"0123456789abcdef","upstream":"orders.default.svc.cluster.local",'
                '"remote_addr":"192.0.2.1","user_agent":"curl"}',
}
STRUCTURED = {
    "google-json": '{"severity":"INFO","time":"2026-08-23T10:00:00.007Z","message":"order accepted",'
                   '"logging.googleapis.com/trace":"projects/shop/traces/%032x",'
                   '"logging.googleapis.com/spanId":"%016x","logging.googleapis.com/trace_sampled":false,'
                   '"logging.googleapis.com/labels":{"tenant":"t7"},"logging.googleapis.com/sourceLocation":'
                   '{"file":"main.go","line":"7","function":"main.handle"},"httpRequest":{"requestMethod":'
                   '"GET","requestUrl":"/api/v1/orders/%d","status":200,"latency":"0.007s"}}',
    "ecs-json": '{"@timestamp":"2026-08-23T10:00:00.007Z","log.level":"INFO","message":"shard flushed",'
                '"ecs.version":"1.2.0","service.name":"ES_ECS","event.dataset":"elasticsearch.server",'
                '"process.thread.name":"worker-%d","log.logger":"org.example.Shard","trace.id":"%032x",'
                '"elasticsearch.node.name":"node-1","elasticsearch.cluster.name":"dev","took":%d}',
    "camel-json": '{"level":30,"time":1787479200007,"msg":"request completed","hostName":"api",'
                  '"requestId":"%016x","statusCode":200,"responseTime":%d,"userId":%d,'
                  '"traceId":"0af7651916cd43dd"}',
}
FIELDS = {"plain": 0, "5fields": 5, "12fields": 12, "raw-json": 12,
          "google-json": 6, "ecs-json": 10, "camel-json": 6, "vary-raw-json": 12,
          "spring": 4, "mixed-spring": 4, "counter": 0, "long-counter": 0}


def service_files(files, lines, layouts):
    train = runpy.run_path(str(Path(__file__).parents[1] / "pgo/train.py"))
    rng = random.Random(1)
    for i in range(files):
        service = train["Service"](i, layouts, 1.2, rng)
        yield "".join(train["cri"](n, service.line(n, rng), "stdout")
                      for n in range(i * lines, (i + 1) * lines)).encode()


def short_logfmt(n):
    return " ".join(f"field_{k}={n + k:06d}" for k in range(24))


def wait_for_backlog(agent, address, expected, expected_fields=None):
    deadline = time.monotonic() + 15
    live = 0
    while time.monotonic() < deadline:
        time.sleep(0.05)
        if agent.poll() is not None:
            raise RuntimeError(f"agent exited with status {agent.returncode}")
        try:
            with urllib.request.urlopen(f"http://{address}/metrics", timeout=1) as response:
                metrics = response.read().decode().splitlines()
        except OSError:
            continue
        counts = {line.split()[0].split("{")[0]: int(line.split()[-1])
                  for line in metrics if line.startswith("logagent_records_live")}
        live = counts.get("logagent_records_live", 0)
        if live == expected:
            if expected_fields is not None:
                lifted = sum(int(s.split()[-1]) for s in metrics
                             if s.startswith("logagent_fields_lifted_total"))
                if lifted != expected_fields:
                    raise RuntimeError(f"expected {expected_fields} lifted fields, got {lifted}")
            return counts["logagent_records_live_bytes"]
    raise TimeoutError(f"held {live} of {expected} records")


def measure(binary, shape, files, lines, loggen=None, layouts=0):
    with tempfile.TemporaryDirectory() as work, socket.socket() as stalled:
        stalled.bind(("127.0.0.1", 0))
        stalled.listen()
        root = Path(work)
        workload = shape.removesuffix("-fanout")
        fanout = workload != shape
        proxy = workload in ("istio", "dev")
        services = service_files(files, lines, layouts) if workload == "services" else None
        logfmt = proxy or workload == "short-logfmt"
        container = "istio-proxy" if proxy else "app"
        warmup = JSON_WARMUP if workload == "mixed-spring" else 0
        if workload in ("spring", "mixed-spring"):
            spring = runpy.run_path(str(Path(__file__).with_name("loki-cpu.py")))["spring_log"]
            spring(loggen, root / "spring.log", lines)
            data = (root / "spring.log").read_bytes()
        elif workload in ("counter", "long-counter"):
            template = "Completed request %d with status 200"
            if workload == "long-counter":
                template += (" for GET /api/v1/items from the orders service"
                             " with no retries and no outstanding database transactions")
        elif workload in STRUCTURED:
            template = STRUCTURED[workload]
        elif services:
            data = b""
        elif workload == "vary-raw-json":
            template = SHAPES["raw-json"].replace("0123456789abcdef", "%016x")
        elif workload == "short-logfmt":
            data = "".join(f"2026-08-23T10:00:00.{n:09d}Z stdout F {short_logfmt(n)}\n"
                           for n in range(lines)).encode()
        elif proxy:
            message = runpy.run_path(str(Path(__file__).with_name("loki-cpu.py")))["proxy_message"]
            data = "".join(f"2026-08-23T10:00:00.{n:09d}Z stdout F {message('istio', n)}\n"
                           for n in range(lines)).encode()
        else:
            data = f"2026-08-23T10:00:00.000000000Z stdout F {SHAPES[workload]}\n".encode() * lines
        if warmup:
            folder = root / "pods/ns_json_10000000-0000-0000-0000-000000000000/app"
            folder.mkdir(parents=True)
            row = f"2026-08-23T10:00:00.000000000Z stdout F {SHAPES['5fields']}\n"
            (folder / "0.log").write_text(row * warmup)
        paths = []
        for i in range(files):
            folder = root / f"pods/ns{i}_pod{i}_{i:08d}-0000-0000-0000-000000000000/{container}"
            folder.mkdir(parents=True)
            paths.append(folder / "0.log")
            if workload in ("vary-raw-json", "counter", "long-counter", *STRUCTURED):
                unique = template.count("%")
                data = "".join(f"2026-08-23T10:00:00.{n:09d}Z stdout F {template % ((n,) * unique)}\n"
                               for n in range(i * lines, (i + 1) * lines)).encode()
            elif services:
                data = next(services)
            paths[-1].write_bytes(b"" if warmup else data)
        config = root / "config.yaml"
        limit = "128MB" if logfmt else "64MB"
        inflight = 16384 if fanout else 8192
        mode = "istio" if workload == "istio" else "logfmt"
        parse = f"parse: {{ text: {{ default: {mode} }} }}\n" if logfmt else ""
        if workload == "dev" or fanout:
            dev = runpy.run_path(str(Path(__file__).with_name("parser-cpu.py")))
        if workload == "dev":
            parse = dev["dev_parse"]()
        elif workload in ("spring", "mixed-spring"):
            parse = "parse: { text: { default: auto }, multiline: { default: auto, flush_timeout: 50ms } }\n"
        config.write_text(f"""
input: {{ pods_dir: {root}/pods, start_position: beginning, inflight_per_file: {inflight} }}
buffer: {{ max_bytes: {limit}, max_records: 100000 }}
{parse}sinks:
  - name: loki
    type: loki
    url: "http://127.0.0.1:{stalled.getsockname()[1]}/loki/api/v1/push"
    queue_records: 100000
    queue_bytes: {limit}
    batch_entries: 1000
routes:
  - {{ match: {{}}, sinks: [loki] }}
""")
        if fanout:
            # Keep all destinations stalled and give each queue room to
            # reach the requested backlog before measuring live records.
            routed = dev["dev_fanout"](config.read_text())
            routed = routed.replace("127.0.0.1:19701", f"127.0.0.1:{stalled.getsockname()[1]}")
            queues = f"    queue_records: 100000\n    queue_bytes: {limit}\n"
            config.write_text(routed.replace("    type: ", queues + "    type: "))
        with socket.socket() as port:
            port.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{port.getsockname()[1]}"
        command = [binary, "-c", config, "-p", root / "positions", "-a", address, "-l", "warn"]
        with subprocess.Popen(command) as agent:
            try:
                if warmup:
                    # Keep another file's keys alive for the entire Spring burst.
                    wait_for_backlog(agent, address, warmup, FIELDS["5fields"] * warmup)
                    for path in paths:
                        path.write_bytes(data)
                records = files * lines + warmup
                fields = 24 if logfmt else FIELDS.get(workload)
                expected = None if fields is None else fields * files * lines + FIELDS["5fields"] * warmup
                held = wait_for_backlog(agent, address, records, expected)
                smaps = Path(f"/proc/{agent.pid}/smaps_rollup").read_text().splitlines()
                rss = next(row.split()[1] for row in smaps if row.startswith("Rss:"))
                print(binary, shape, records, held, rss, flush=True)
            finally:
                agent.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Measure memory with a stalled Loki sink")
    parser.add_argument("binaries", nargs="+")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--files", type=int, default=FILES)
    parser.add_argument("--lines", type=int, default=LINES)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--proxy", action="store_true", help="hold 24-field Istio logfmt records")
    group.add_argument("--vary-raw-json", action="store_true",
                       help="hold raw JSON with a unique request ID on each line")
    group.add_argument("--structured", action="store_true",
                       help="hold Google, ECS and camel-case JSON with unique IDs")
    group.add_argument("--services", type=int, metavar="LAYOUTS",
                       help="hold JSON from a different service in every file, each with this many key lists")
    group.add_argument("--plain", action="store_true",
                       help="hold identical plain lines and short or long lines with changing counters")
    group.add_argument("--dev", action="store_true", help="hold the same records with dev ConfigMap rules")
    group.add_argument("--dev-fanout", action="store_true",
                       help="hold dev proxy records with Loki, Elasticsearch and OTLP stalled")
    group.add_argument("--short-logfmt", action="store_true", help="hold 24 six-digit logfmt values per record")
    group.add_argument("--loggen", help="hold Spring messages generated by this loggen binary")
    group.add_argument("--spring-fanout", metavar="LOGGEN",
                       help="hold Spring records with Loki, Elasticsearch and OTLP stalled")
    group.add_argument("--mixed-spring", metavar="LOGGEN",
                       help="queue JSON records before a Spring burst from other files")
    args = parser.parse_args()
    if args.rounds < 1 or not 1 <= args.files <= 512 or not 1 <= args.lines <= 8192:
        parser.error("use positive rounds, 1 to 512 files and 1 to 8192 lines per file")
    if args.files * args.lines + (JSON_WARMUP if args.mixed_spring else 0) > 100000:
        parser.error("the stalled sink can hold up to 100000 records in this drill")
    print("binary shape records record_bytes rss_KiB")
    shapes = ("istio",) if args.proxy else ("short-logfmt",) if args.short_logfmt else SHAPES
    if args.plain:
        shapes = ("plain", "counter", "long-counter")
    elif args.vary_raw_json:
        shapes = ("vary-raw-json",)
    elif args.structured:
        shapes = tuple(STRUCTURED)
    elif args.services:
        shapes = ("services",)
    elif args.dev or args.dev_fanout:
        shapes = ("dev-fanout" if args.dev_fanout else "dev",)
    elif args.spring_fanout:
        shapes = ("spring-fanout",)
    elif args.loggen or args.mixed_spring:
        shapes = ("mixed-spring" if args.mixed_spring else "spring",)
    loggen = args.loggen or args.mixed_spring or args.spring_fanout
    for name in shapes:
        for _ in range(args.rounds):
            for path in args.binaries:
                measure(path, name, args.files, args.lines, loggen, args.services)
