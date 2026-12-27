#!/usr/bin/env python3
import argparse
import collections
import gzip
import json
import os
import random
import re
import runpy
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TRAIN = runpy.run_path(str(REPO / "tools/perf/pgo/train.py"))
FACTS = runpy.run_path(str(REPO / "scripts/gcp-stub.py"))
CORPORA = ("json", "parse", "pipeline", "tailer", "redact", "cri", "text")
MIXED = ("google_json", "ecs_json", "access_json", "raw_json", "logfmt", "spring")
SCOPE_VERSION = 2
OBSERVED_TIME = 11
SETUPS = {
    "all": (("loki", "es", "otlp", "gcp", "stdout"), TRAIN["PARSE"], None),
    "loki": (("loki",), TRAIN["PARSE"], None),
    "rules": (("loki", "es", "otlp", "gcp"), TRAIN["PARSE"], 'trace_flags, "debug_*", connection_id'),
    "nulls": (("loki", "es", "otlp", "stdout"),
              TRAIN["PARSE"].replace("max_fields: 120", "max_fields: 120, lift_nulls: true"), None),
}
CONFIG = """
input: {{ pods_dir: {root}/pods, start_position: beginning, inflight_per_file: 4096 }}
buffer: {{ max_bytes: 256MB, max_records: 200000 }}
security: {{ landlock: false, seccomp: false }}
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
telemetry: {{ listen: "127.0.0.1:{metrics}", log_level: error }}
{parse}
sinks:
{sinks}
{rules}{routes}"""
SINKS = {
    "loki": '- {{ name: loki, type: loki, url: "{http}/loki/api/v1/push", '
            'labels: [namespace, pod, container], label_fields: [response_code, tenant], '
            'batch_entries: 3000, batch_bytes: 4MB, batch_timeout: 300ms }}',
    "es": '- {{ name: es, type: elasticsearch, url: "{http}", compression: none, '
          'index: "logs-%{{namespace}}", label_fields: [response_code], '
          'batch_entries: 1000, batch_bytes: 4MB, batch_timeout: 300ms }}',
    "otlp": '- {{ name: otlp, type: otlp, url: "{http}", compression: none, '
            'batch_entries: 1000, batch_bytes: 4MB, batch_timeout: 300ms }}',
    "gcp": '- {{ name: gcp, type: cloud_logging, url: "{https}/v2/entries:write", '
           'ca_file: "{root}/cert.pem", metadata_endpoint: "{metadata}" }}',
    "stdout": '- {{ name: stdout, type: stdout, path: "{root}/stdout" }}',
}


def varint(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def protobuf(data):
    at = 0
    while at < len(data):
        tag, at = varint(data, at)
        if tag & 7 == 0:
            value, at = varint(data, at)
        else:
            size = {1: 8, 5: 4}.get(tag & 7)
            if size is None:
                if tag & 7 != 2:
                    raise ValueError(f"wire type {tag & 7}")
                size, at = varint(data, at)
            value = data[at:at + size]
            if len(value) != size:
                raise ValueError("a field runs past the end")
            at += size
        yield tag >> 3, value


def unsnappy(data):
    size, at = varint(data, 0)
    out = bytearray()
    while at < len(data):
        tag = data[at]
        at += 1
        if tag & 3 == 0:
            length = tag >> 2
            if length >= 60:
                extra = length - 59
                length = int.from_bytes(data[at:at + extra], "little")
                at += extra
            out += data[at:at + length + 1]
            at += length + 1
            continue
        if tag & 3 == 1:
            length, offset = (tag >> 2 & 7) + 4, (tag >> 5) << 8 | data[at]
            at += 1
        else:
            extra = 2 if tag & 3 == 2 else 4
            length, offset = (tag >> 2) + 1, int.from_bytes(data[at:at + extra], "little")
            at += extra
        if not 0 < offset <= len(out):
            raise ValueError("a copy starts before the output")
        for _ in range(length):
            out.append(out[-offset])
    if len(out) != size:
        raise ValueError("the block has the wrong length")
    return bytes(out)


def split(data, number):
    fields = list(protobuf(data))
    return repr([f for f in fields if f[0] != number]).encode(), [v for n, v in fields if n == number]


def add_loki(records, body):
    request, streams = split(unsnappy(body), 1)
    if request != b"[]":
        raise ValueError("the push request holds more than streams")
    for stream in streams:
        labels, entries = split(stream, 2)
        records["loki", labels] += entries


def add_es(records, body):
    lines = body.split(b"\n")
    if lines.pop() or len(lines) % 2:
        raise ValueError("the bulk request is incomplete")
    for action, document in zip(lines[::2], lines[1::2]):
        json.loads(document)
        records["es", action].append(document)


def add_otlp(records, body):
    request, groups = split(body, 1)
    if request != b"[]":
        raise ValueError("the export request holds more than resource logs")
    for group in groups:
        resource, scopes = split(group, 2)
        for scope in scopes:
            fields = list(protobuf(scope))
            writer = repr([(n, [f for f in protobuf(v) if f[0] != SCOPE_VERSION] if n == 1 else v)
                           for n, v in fields if n != 2]).encode()
            for record in (v for n, v in fields if n == 2):
                kept = [f for f in protobuf(record) if f[0] != OBSERVED_TIME]
                records["otlp", resource + writer].append(repr(kept).encode())


def add_gcp(records, body):
    request = dict(json.loads(body, object_pairs_hook=tuple))
    if request.keys() - {"entries", "partialSuccess", "logName", "resource", "labels"}:
        raise ValueError(f"the write request holds {', '.join(request)}")
    for entry in request["entries"]:
        own = dict(entry)
        if len(own) != len(entry):
            raise ValueError("an entry repeats a field")
        source = repr([own.get(name, request.get(name)) for name in ("logName", "resource")])
        labels = own.get("labels", ())
        labels += tuple(f for f in request.get("labels", ()) if f[0] not in dict(labels))
        rest = [f for f in entry if f[0] not in ("logName", "resource", "labels")]
        records["gcp", source.encode()].append(repr([rest, labels]).encode())


def decode(kept):
    records = collections.defaultdict(list)
    for path, body in kept:
        if path.startswith("/loki/"):
            add_loki(records, body)
        elif "/_bulk" in path:
            add_es(records, body)
        elif path.startswith("/v1/logs"):
            add_otlp(records, body)
        else:
            add_gcp(records, body)
    return records


class Receiver(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def answer(self, code, body=b"", kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == FACTS["TOKEN_PATH"]:
            self.answer(200, FACTS["TOKEN"])
        else:
            self.answer(200 if self.path in FACTS["FACTS"] else 404,
                        FACTS["FACTS"].get(self.path, b"no"), "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        self.server.kept.append((self.path, body))
        time.sleep(self.server.delay)
        if self.path.startswith("/loki/"):
            self.answer(204)
        elif "/_bulk" in self.path:
            self.answer(200, b'{"took":1,"errors":false}')
        elif self.path.startswith("/v1/logs"):
            self.answer(200, b"", "application/x-protobuf")
        else:
            self.answer(200, b"{}")

    def log_message(self, *_):
        pass


def receive(delay, cert=None, key=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    server.kept, server.delay, server.daemon_threads = [], delay, True
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def fuzz_lines(corpora, count):
    lines = []
    for corpus in CORPORA:
        for folder in (corpora, REPO / "tests/fuzz/regressions"):
            for path in sorted((folder / corpus).glob("*")):
                lines += [s for s in path.read_bytes().split(b"\n")[:4]
                          if 2 < len(s) < 4000 and b"\r" not in s]
    lines = lines[::max(1, len(lines) // count)][:count] if count else []
    if len(lines) < count / 2:
        raise SystemExit(f"{len(lines)} lines in {corpora} instead of {count}: run `make fuzz` first, "
                         "name another folder with --corpora or pass --fuzz-lines 0")
    return lines


def write_logs(root, lines, texts):
    total = files = 0

    def write(name, container, data):
        nonlocal total, files
        folder = root / "pods" / f"ns{files % 5}_{name}-{files:05d}_{files:08d}-0000-0000-0000-000000000000"
        folder /= container
        folder.mkdir(parents=True)
        (folder / "0.log").write_bytes(data)
        total += data.count(b"\n")
        files += 1

    makers = {}
    for group in ("SHAPES", "MANAGED", "SYSTEMS"):
        for shapes in TRAIN[group].values():
            makers.update((make.__name__, make) for make, _ in shapes)
    cri = TRAIN["cri"]
    for name, make in makers.items():
        write(name.replace("_", "-"), "istio-proxy" if name.startswith(("proxy_", "envoy")) else "app",
              "".join(cri(n, make(n), "stdout") for n in range(lines)).encode())
    mixed = [makers[name] for name in MIXED]
    write("bursts", "app",
          "".join(cri(n, mixed[n // 37 % len(mixed)](n), "stdout") for n in range(lines)).encode())
    write("shuffled", "app",
          "".join(cri(n, mixed[n * 7919 % len(mixed)](n), "stdout") for n in range(lines)).encode())
    rng = random.Random(1)
    for i in range(2 * len(TRAIN["STYLES"])):
        service = TRAIN["Service"](i, 12, 1.0, rng)
        write(service.name, "app", "".join(cri(n, service.line(n, rng), "stdout" if n % 5 else "stderr")
                                           for n in range(lines)).encode())
    for part in range(4 if texts else 0):
        write(f"fuzz{part}", "app", b"".join(
            b"2026-08-23T10:%02d:%02d.%09dZ stdout F %s\n" % (n // 60000 % 60, n // 1000 % 60, n, s)
            for n, s in enumerate(texts[part::4])))
    return total


def total_of(rows, name):
    return sum(int(float(s.rsplit(" ", 1)[1])) for s in rows if s.startswith((name + "{", name + " ")))


def fates(rows):
    found = collections.Counter(read=total_of(rows, "logagent_lines_read_total"),
                                emitted=total_of(rows, "logagent_records_emitted_total"))
    for row in rows:
        m = re.match(r'logagent_(records|sink)_dropped_total\{.*\breason="([^"]*)".* (\d+)$', row)
        if m:
            found[f"dropped {m[1]} {m[2]}"] += int(m[3])
    return dict(+found)


def wait_until_sent(agent, port, lines):
    most, before, pause = 0, None, 0.25
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        time.sleep(pause)
        if agent.poll() is not None:
            raise SystemExit(f"{agent.args[0]} exited with status {agent.returncode}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                rows = r.read().decode().splitlines()
        except OSError:
            continue
        waiting = total_of(rows, "logagent_records_live")
        most = max(most, waiting)
        done = total_of(rows, "logagent_lines_read_total") >= lines and not waiting
        now, pause = (fates(rows), 1.5) if done else (None, 0.25)
        if done and now == before:
            return most, now
        before = now
    raise SystemExit(f"{agent.args[0]} did not deliver everything in time")


def deliver(binary, root, setup, lines, plain, tls):
    names, parse, removed = SETUPS[setup]
    with socket.create_server(("127.0.0.1", 0)) as port:
        metrics = port.getsockname()[1]
    every = {"all": ", ".join(names), "first": names[0]}
    metadata = f"127.0.0.1:{plain.server_address[1]}"
    where = {"http": f"http://{metadata}", "https": f"https://127.0.0.1:{tls.server_address[1]}",
             "metadata": metadata, "root": root}
    (root / "config.yaml").write_text(CONFIG.format(
        root=root, metrics=metrics, parse=parse,
        sinks="\n".join("  " + SINKS[name].format(**where) for name in names),
        rules=TRAIN["RULES"] % {"removed": removed} if removed else "",
        routes=TRAIN["ROUTES"] % every if removed
        else f"routes:\n  - {{ match: {{}}, sinks: [{every['all']}] }}\n"))
    for name in ("positions", "stdout"):
        (root / name).unlink(missing_ok=True)
    plain.kept, tls.kept = [], []
    agent = subprocess.Popen([binary, "-c", root / "config.yaml", "-p", root / "positions"],
                             env=dict(os.environ, NODE_NAME="node-1"))
    try:
        most, fate = wait_until_sent(agent, metrics, lines)
    finally:
        agent.terminate()
        agent.wait()
    records = decode(plain.kept + tls.kept)
    if "stdout" in names:
        for row in (root / "stdout").read_bytes().splitlines():
            records["stdout", str(json.loads(row).get("pod")).encode()].append(row)
    return records, most, fate


def compare(setup, sink, old, new):
    left = {group: rows for (kind, group), rows in old.items() if kind == sink}
    right = {group: rows for (kind, group), rows in new.items() if kind == sink}
    count = sum(map(len, left.values()))
    if not count:
        print(f"{setup} {sink}: no records", flush=True)
        return False
    if left == right:
        print(f"{setup} {sink}: {count} records, the same", flush=True)
        return True
    differ = [g for g in sorted(left.keys() | right.keys()) if left.get(g) != right.get(g)]
    print(f"{setup} {sink}: {count} records, {len(differ)} groups differ", flush=True)
    for group in differ[:3]:
        a, b = (collections.Counter(side.get(group, [])) for side in (left, right))
        print(f"  {group[:160]!r}")
        if a == b:
            print("    the same records in another order")
        for label, rows in (("old", a - b), ("new", b - a)):
            for row in list(rows.elements())[:2]:
                print(f"    {label} {row[:500]!r}")
    return False


def main():
    parser = argparse.ArgumentParser(description="Compare what two agents send for the same files")
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("setup", nargs="*", help=", ".join(SETUPS))
    parser.add_argument("--lines", type=int, default=1500, help="lines of every log format")
    parser.add_argument("--fuzz-lines", type=int, default=40000, help="lines from the fuzz corpora")
    parser.add_argument("--corpora", type=Path, default=REPO / "tests/fuzz/corpus")
    parser.add_argument("--delay", type=float, default=0.06, help="seconds before each answer")
    args = parser.parse_args()
    unknown = [s for s in args.setup if s not in SETUPS]
    if unknown:
        parser.error(f"unknown setup {unknown[0]}")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", root / "key.pem",
                        "-out", root / "cert.pem", "-days", "2", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, stderr=subprocess.DEVNULL)
        texts = fuzz_lines(args.corpora, args.fuzz_lines)
        lines = write_logs(root, args.lines, texts)
        print(f"{lines} lines, {len(texts)} of them from the fuzz corpora")
        plain, tls = receive(args.delay), receive(args.delay, root / "cert.pem", root / "key.pem")
        same = True
        for setup in args.setup or SETUPS:
            (old, held_old, was), (new, held_new, now) = (
                deliver(binary, root, setup, lines, plain, tls) for binary in (args.old, args.new))
            print(f"{setup}: {now}, at most {held_old} and {held_new} records waiting")
            ruled = {"dropped records routing_rule"} if SETUPS[setup][2] else set()
            if was != now or {name for name in now if name.startswith("dropped")} - ruled:
                print(f"{setup}: the old binary {was}")
                same = False
            for sink in SETUPS[setup][0]:
                same &= compare(setup, sink, old, new)
    raise SystemExit(0 if same else 1)


if __name__ == "__main__":
    main()
