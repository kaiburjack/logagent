#!/usr/bin/env python3
import argparse
import itertools
import json
import os
import re
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import median

FILES = 16
SHAPES = ("json", "access", "rotate", "plain")
FIELD_ROWS = ("5fields", "vary5", "12fields", "raw-json")
PROXY_ROWS = ("istio", "logfmt", "istio-msg", "default")
ESCAPED_ROWS = ("stack", "late", "unicode", "tiny", "dense")
BURST_LINE = b"2026-08-23T10:00:00.000000000Z stdout F request completed\n"


def escaped_message(shape, n):
    if shape == "stack":
        frames = "".join(f"\tat org.example.runner.Connection.reset(User.java:{k})\n"
                         for k in range(10, 27))
        value = f"IllegalArgumentException: bad request {n}\n{frames}"
    elif shape == "late":
        value = "x" * (500 + n % 71) + '\n"oops"'
    elif shape == "unicode":
        value = f"\u00e9\U0001f638\u03b1\u03b2\u3053\u3093\u306b\u3061\u306f{n}"
    elif shape == "tiny":
        value = "a\nb"
    else:
        value = "\n\t\r" * (5 + n % 80)
    return json.dumps({"level": "warn", "msg": value, "status": 400}, separators=(",", ":"))


def proxy_message(shape, n):
    status = 503 if n % 97 == 0 else 200
    flags = "UH" if status == 503 else "-"
    details = "no_healthy_upstream" if status == 503 else "via_upstream"
    stamp = f"2026-08-23T10:00:00.{n:09d}Z"
    path = f"/api/v1/items/{n % 1000}?page={n % 10}"
    request_id = f"d87db252-b7ca-442c-9044-{n:012x}"
    remote = f"10.244.0.27:{10000 + n % 50000}"
    server = "outbound_.8080_._.logdemo.demo.svc.cluster.local"
    if shape == "default":
        return (f'[{stamp}] "GET {path} HTTP/1.1" {status} {flags} {details} - "-" '
                f'0 {n % 8192} {n % 97} {n % 97} "-" "demo client/1.0" "{request_id}" '
                '"logdemo:8080" "10.244.0.26:8080" inbound|8080|| 127.0.0.6:42005 '
                f'10.244.0.26:8080 {remote} {server} default')
    agent = r'client \"test\"' if n % 101 == 0 else "demo client/1.0"
    prefix = f'msg="GET {path} HTTP/1.1" ' if shape == "istio-msg" else ""
    return (f'{prefix}start_time={stamp} method=GET path="{path}" '
            f'protocol=HTTP/1.1 response_code={status} response_flags={flags} '
            f'response_code_details={details} connection_termination_details=- '
            'upstream_transport_failure_reason=- bytes_received=0 '
            f'bytes_sent={n % 8192} duration={n % 97} upstream_service_time={n % 97} '
            f'x_forwarded_for=- user_agent="{agent}" request_id={request_id} '
            'authority=logdemo:8080 upstream_host=10.244.0.26:8080 upstream_cluster=inbound|8080|| '
            'upstream_local_address=127.0.0.6:42005 downstream_local_address=10.244.0.26:8080 '
            f'downstream_remote_address={remote} requested_server_name={server} route_name=default')


def message(shape, line, container):
    if shape == "plain":
        return f"Completed request {line} with status 200"
    if shape == "spaced":
        return ('{"level": "info", "message": "GET /api/v1/items/%d", "taskName": null, '
                '"container": %d, "seq": %d, "status": 200, "duration": %d, "tls": true}'
                % (line, container, line, line % 97))
    if shape == "access":
        return ('{"level":"info","msg":"GET /api/v1/items/%d","container":%d,"seq":%d,'
                '"path":"/api/v1/items","status":200,"latency_ms":%d,"method":"GET",'
                '"connection_id":"abc%d","region":"eu","tls":true}'
                % (line, container, line, line % 97, line))
    suffix = f"{line % 37:02d}" if shape == "rotate" else ""
    return ('{"level":"info","msg":"line %d container %d","response_code":200,"duration%s":12}'
            % (line, container, suffix))


def spring_log(loggen, path, lines):
    env = dict(os.environ, FORMAT="spring", RATE="300000", TICK_MS="10", LINE_BYTES="0",
               STATS_SECS="0", SECS="0", TZ="Europe/Berlin")
    with path.open("wb") as out, subprocess.Popen([loggen], env=env, stdout=subprocess.PIPE,
                                                 stderr=subprocess.DEVNULL) as proc:
        try:
            if b"loggen:" not in proc.stdout.readline():
                raise RuntimeError("missing loggen startup line")
            for i in range(lines):
                line = proc.stdout.readline()
                if not line.startswith(b"20") or b" seq=" not in line:
                    raise RuntimeError(f"unexpected loggen output at line {i + 1}")
                if i % 300 == 0:
                    second = i // 30000
                    when = (second // 3600, second // 60 % 60, second % 60)
                    cri = b"2026-12-18T%02d:%02d:%02d." % when
                    stamp = b"2026-12-18T%02d:%02d:%02d.%03d+01:00" % (
                        when[0] + 1, when[1], when[2], i // 30 % 1000)
                body = line[29:line.rindex(b"=") + 1]
                out.write(cri + b"%09dZ stdout F " % (i % 30000 * 33333) +
                          stamp + body + str(10000000 + i).encode() + b"\n")
        finally:
            proc.stdout.close()
            proc.terminate()


def generate(root, shape, lines, files=FILES, loggen=None, parsing=None):
    inflight = 8192
    enrich = ""
    batching = "batch_entries: 1000\n    batch_timeout: 100ms"
    mode = "auto"
    if shape in PROXY_ROWS and parsing != "auto":
        mode = "logfmt" if shape == "logfmt" else "istio"
    if shape == "spring" or shape in PROXY_ROWS:
        inflight = 16384
        enrich = "enrich: { workload_metrics: true }\n"
        batching = """batch_entries: 10000
    batch_bytes: 8MB
    max_push_bytes: 16MB
    batch_timeout: 500ms
    labels: [app, container]
    label_fields: [response_code]"""
    if shape == "bursts":
        batching = "queue_records: 262144\n    batch_entries: 1024\n    batch_timeout: 10ms"
        lines = 0
    parse = "" if parsing == "omit" else f"""parse:
  text: {{ default: {mode} }}
  json: {{ enabled: true, max_fields: 128 }}
  multiline: {{ default: auto, flush_timeout: 1s }}
"""
    (root / "config.yaml").write_text(f"""
input: {{ pods_dir: {root}/pods, start_position: beginning, inflight_per_file: {inflight} }}
{enrich}{parse}redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks:
  - name: loki
    type: loki
    url: "http://127.0.0.1:19701/loki/api/v1/push"
    {batching}
routes:
  - {{ match: {{}}, sinks: [loki] }}
""")
    if shape == "spring":
        folder = root / "pods/demo_loggen-7d97db4bd6-nqchv_12345678-0000-0000-0000-000000000000/loggen"
        folder.mkdir(parents=True)
        spring_log(loggen, folder / "0.log", lines)
        return
    fixed = None
    if shape in FIELD_ROWS:
        from queued import SHAPES as queued_shapes
        fixed = queued_shapes["5fields" if shape == "vary5" else shape]
        if shape == "vary5" and '"seq":1782' not in fixed:
            raise RuntimeError("expected the sequence field in the five-field input")
    if shape in ESCAPED_ROWS:
        escaped = [escaped_message(shape, i) for i in range(1024)]
    container = "istio-proxy" if shape in PROXY_ROWS else "app"
    for i in range(files):
        folder = root / f"pods/ns{i}_pod{i}_{i:08d}-0000-0000-0000-000000000000/{container}"
        folder.mkdir(parents=True)
        with (folder / "0.log").open("w") as log:
            for n in range(lines):
                if shape in ESCAPED_ROWS:
                    body = escaped[n % len(escaped)]
                elif shape in PROXY_ROWS:
                    body = proxy_message(shape, n)
                else:
                    body = fixed or message(shape, n, i)
                if shape == "vary5":
                    body = body.replace('"seq":1782', f'"seq":{n + 1000}')
                elif shape == "raw-json":
                    body = body.replace("0123456789abcdef", f"{n:016x}")
                log.write(f"2026-08-23T10:00:00.{n:09d}Z stdout F {body}\n")


def expected_parser(shape, parsing):
    if shape in ESCAPED_ROWS or shape == "spaced":
        return "json"
    if not parsing or shape == "bursts":
        return None
    if shape in FIELD_ROWS or shape in ("json", "access", "rotate"):
        return "json"
    return "raw" if parsing == "omit" or shape == "plain" else "text"


def wait_for_delivery(agent, expected, proxy=None, destinations=(), verify=None):
    deadline = time.monotonic() + 30
    total = expected * max(1, len(destinations))
    sent = 0
    while time.monotonic() < deadline:
        time.sleep(0.025)
        if agent.poll() is not None:
            raise RuntimeError(f"agent exited with status {agent.returncode}")
        try:
            with urllib.request.urlopen("http://127.0.0.1:19864/metrics", timeout=1) as stream:
                metrics = stream.read().decode().splitlines()
        except OSError:
            continue
        counts = [s for s in metrics if s.startswith("logagent_sink_sent_total{")]
        sent = sum(int(s.split()[-1]) for s in counts)
        if sent > total:
            raise RuntimeError(f"sent {sent} records, expected only {total}")
        failures = ("logagent_records_dropped_total{", "logagent_sink_dropped_total{",
                    "logagent_sink_errors_total{", "logagent_sink_sent_unverified_total{")
        for line in metrics:
            if line.startswith(failures) and int(line.split()[-1]):
                raise RuntimeError(f"delivery failed during measurement: {line}")
        if sent == total:
            for name in destinations:
                delivered = sum(int(s.split()[-1]) for s in counts if f'sink="{name}"' in s)
                if delivered != expected:
                    raise RuntimeError(f"{name} sent {delivered} of {expected} records")
            if proxy or verify:
                for kind in ("text", "json"):
                    parsed = sum(int(s.split()[-1]) for s in metrics
                                 if s.startswith(f"logagent_{kind}_parsed_total"))
                    want = expected if (verify or "text") == kind else 0
                    if parsed != want:
                        raise RuntimeError(f"{kind} parsed {parsed} lines, expected {want}")
            if proxy and proxy != "default":
                lifted = sum(int(s.split()[-1]) for s in metrics
                             if s.startswith("logagent_fields_lifted_total"))
                if lifted != 24 * expected:
                    raise RuntimeError(f"{proxy} lifted {lifted} fields, expected {24 * expected}")
            wire = sum(int(s.split()[-1]) for s in metrics
                       if s.startswith("logagent_loki_sent_bytes_total"))
            if not wire:
                raise RuntimeError("no compressed Loki bytes reported")
            return wire
    raise TimeoutError(f"sent {sent} of {total} records")


def wait_for_receiver(stub):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if stub.poll() is not None:
            raise RuntimeError("local receiver exited")
        try:
            with socket.create_connection(("127.0.0.1", 19701), timeout=1):
                return
        except ConnectionRefusedError:
            time.sleep(0.025)
    raise TimeoutError("local receiver did not start")


def deliver_bursts(agent, path):
    block = BURST_LINE * 8192
    with path.open("ab") as log:
        for i in range(32):
            log.write(block)
            log.flush()
            wire = wait_for_delivery(agent, (i + 1) * 8192)
    return wire


def feed_spring(path, source, lines):
    with source.open("rb") as src, path.open("ab") as out:
        start = time.monotonic()
        for i in range(0, lines, 300):
            batch = b"".join(src.readline() for _ in range(min(300, lines - i)))
            time.sleep(max(0, start + i / 30000 - time.monotonic()))
            out.write(batch)
            out.flush()


def measure(binary, root, expected, bursts=False, paced=False, proxy=None, destinations=(),
            verify=None):
    positions = root / "positions"
    if bursts or paced:
        path = next(root.glob("pods/*/*/0.log"))
        path.write_bytes(b"")
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    agent = subprocess.Popen([binary, "-c", root / "config.yaml", "-p", positions,
                              "-a", "127.0.0.1:19864", "-l", "warn"])
    try:
        if paced:
            feed_spring(path, root / "spring.log", expected)
        wire = (deliver_bursts(agent, path) if bursts
                else wait_for_delivery(agent, expected, proxy, destinations, verify))
        filename, key = ("smaps_rollup", "Rss:") if bursts else ("status", "VmHWM:")
        status = Path(f"/proc/{agent.pid}/{filename}").read_text().splitlines()
        rss = int(next(s.split()[1] for s in status if s.startswith(key)))
    finally:
        agent.terminate()
        try:
            agent.wait(timeout=15)
        except subprocess.TimeoutExpired:
            agent.kill()
            agent.wait()
            raise
    if agent.returncode:
        raise RuntimeError(f"agent exited with status {agent.returncode}")
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    positions.unlink(missing_ok=True)
    cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    return cpu, rss, wire


class Capture(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.pushes.append((self.path, self.headers.get("X-Scope-OrgID"),
                                   self.headers.get("Content-Encoding"), body))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def verify_output(before, after, root, proxy, verify, bursts):
    # One file and one full batch remove scheduling differences. Leave the
    # original workload and the timed receiver untouched.
    path = next(root.glob("pods/*/*/0.log"))
    if bursts:
        rows = [BURST_LINE] * 257
    else:
        with path.open("rb") as source:
            rows = list(itertools.islice(source, 257))
    with tempfile.TemporaryDirectory() as work, ThreadingHTTPServer(("127.0.0.1", 0), Capture) as srv:
        sample = Path(work)
        log = sample / path.relative_to(root)
        log.parent.mkdir(parents=True)
        log.write_bytes(b"".join(rows))
        cfg = (root / "config.yaml").read_text().replace(str(root / "pods"), str(sample / "pods"))
        cfg = cfg.replace("127.0.0.1:19701", f"127.0.0.1:{srv.server_port}")
        cfg = re.sub(r"batch_entries: \d+", f"batch_entries: {len(rows)}", cfg)
        cfg = re.sub(r"batch_timeout: \w+", "batch_timeout: 30s", cfg)
        (sample / "config.yaml").write_text(cfg)
        thread = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            pushes = []
            for binary in (before, after):
                srv.pushes = []
                _, _, wire = measure(binary, sample, len(rows), proxy=proxy, verify=verify)
                if len(srv.pushes) != 1 or not wire or len(srv.pushes[0][-1]) != wire:
                    raise RuntimeError(f"{binary} expected one {wire}-byte Loki push")
                if srv.pushes[0][0] != "/loki/api/v1/push" or srv.pushes[0][2] != "snappy":
                    raise RuntimeError(f"{binary} sent a request with an unexpected path or encoding")
                pushes.append(srv.pushes[0])
            if pushes[0] != pushes[1]:
                raise RuntimeError(f"Loki request changed on the first {len(rows)} records")
        finally:
            srv.shutdown()
            thread.join()
    return len(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--files", type=int)
    parser.add_argument("--lines", type=int, default=80000)
    parser.add_argument("--rounds", type=int, default=5)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bursts", action="store_true",
                      help="drain a 262144-slot queue after each of 32 bursts of 8192 lines")
    mode.add_argument("--loggen", help="use this loggen binary for the dev Spring workload")
    mode.add_argument("--field-rows", action="store_true",
                      help="replay queued.py JSON records with fixed or changing field values")
    mode.add_argument("--spaced-json", action="store_true",
                      help="JSON with whitespace, a skipped null, and variable-width numbers")
    mode.add_argument("--proxy", action="store_true",
                      help="replay Envoy logfmt access logs through istio and logfmt modes")
    mode.add_argument("--escaped-json", action="store_true",
                      help="replay JSON stacks, late escapes, Unicode, short and dense escapes")
    parser.add_argument("--parsing", choices=("auto", "omit"),
                        help="force built-in text and multiline auto or omit the parse section")
    parser.add_argument("--paced", action="store_true", help="feed loggen lines at 30000/s")
    parser.add_argument("--verify-output", action="store_true",
                        help="compare one exact Loki request per shape before timed runs")
    args = parser.parse_args()
    if args.files is None:
        args.files = 1 if args.loggen or args.proxy or args.escaped_json else FILES
    if args.loggen and args.files != 1:
        parser.error("the loggen drill models one busy pod per agent")
    if args.paced and not args.loggen:
        parser.error("--paced requires --loggen")
    if args.rounds < 1 or not 1 <= args.files <= 512 or not 1 <= args.lines <= 1000000000:
        parser.error("use positive rounds, 1 to 512 files and 1 to 1000000000 lines per file")
    stub = subprocess.Popen([sys.executable, "scripts/gcp-stub.py", "19701"])
    try:
        wait_for_receiver(stub)
        shapes = ("spring",) if args.loggen else ("bursts",) if args.bursts else SHAPES
        if args.field_rows:
            shapes = FIELD_ROWS
        if args.spaced_json:
            shapes = ("spaced",)
        if args.proxy:
            # The logfmt and istio inputs are identical with a mode override.
            shapes = tuple(s for s in PROXY_ROWS if not args.parsing or s != "logfmt")
        if args.escaped_json:
            shapes = ESCAPED_ROWS
        when = "after delivery" if args.bursts else "peak"
        for shape in shapes:
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                generate(root, shape, args.lines, args.files, args.loggen, args.parsing)
                proxy = shape if args.proxy and args.parsing != "omit" else None
                verify = expected_parser(shape, args.parsing)
                if args.verify_output:
                    n = verify_output(args.before, args.after, root, proxy, verify, args.bursts)
                    print(f"{shape:7} verified {n} records in a byte-identical push", flush=True)
                if args.paced:
                    path = next(root.glob("pods/*/*/0.log"))
                    path.rename(root / "spring.log")
                    path.touch()
                runs = [[], []]
                for _ in range(args.rounds):
                    for i in (0, 1, 1, 0):
                        if stub.poll() is not None:
                            raise RuntimeError("local receiver exited")
                        binary = (args.before, args.after)[i]
                        runs[i].append(measure(binary, root, args.files * args.lines,
                                               args.bursts, args.paced, proxy, verify=verify))
                for label, samples in zip(("before", "after"), runs):
                    cpu, rss, wire = map(median, zip(*samples))
                    print(f"{shape:7} {label:6} {cpu:.6f} CPU s  {rss:g} KiB {when}  "
                          f"{wire:.0f} compressed bytes", flush=True)
    finally:
        stub.terminate()
        stub.wait()


if __name__ == "__main__":
    main()
