#!/usr/bin/env python3
import argparse
import collections
import contextlib
import re
import runpy
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TRAIN = runpy.run_path(str(REPO / "tools/perf/pgo/train.py"))
FILES = 4
CALLGRIND = ["valgrind", "--tool=callgrind", "--toggle-collect=metrics_render", "--collect-atstart=yes"]
READ = "logagent_lines_read_total"
QUEUED = "logagent_sink_submitted_total"
SENT = "logagent_sink_sent_total"
Run = collections.namedtuple("Run", "lines bytes sent cost")
STOPPED = threading.Event()
CONFIG = """
input: {{ pods_dir: {root}/pods, start_position: beginning }}
{parse}
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks: [{{ name: loki, type: loki, url: "http://127.0.0.1:{stub}/loki/api/v1/push", batch_timeout: 500ms }}]
routes: [{{ match: {{}}, sinks: [loki] }}]
telemetry: {{ listen: "127.0.0.1:{metrics}", log_level: error }}
"""


def formats():
    found = {}
    for group in ("SHAPES", "MANAGED", "SYSTEMS"):
        for shapes in TRAIN[group].values():
            for make, _ in shapes:
                found[make.__name__] = make
    return found


def write_logs(root, make, lines):
    container = "istio-proxy" if make.__name__.startswith(("proxy_", "envoy")) else "app"
    total = size = 0
    for i in range(FILES):
        folder = root / f"pods/ns{i}_pod{i}_{i:08d}-0000-0000-0000-000000000000" / container
        folder.mkdir(parents=True)
        text = "".join(TRAIN["cri"](k, make(k), "stdout") for k in range(i * lines, (i + 1) * lines))
        (folder / "0.log").write_text(text)
        total += text.count("\n")
        size += len(text)
    return total, size


@contextlib.contextmanager
def workers(jobs):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    pool = ThreadPoolExecutor(jobs)
    try:
        yield pool
    except BaseException:
        STOPPED.set()
        raise
    finally:
        pool.shutdown(cancel_futures=True)


@contextlib.contextmanager
def running(*command):
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield process
    finally:
        process.terminate()
        process.wait()


def end_if_stopped():
    if STOPPED.is_set():
        raise RuntimeError("stopped")


def counters(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=20) as r:
            rows = r.read().decode().splitlines()
    except OSError:
        return None
    found = collections.Counter()
    for row in rows:
        series, _, value = row.rpartition(" ")
        name = series.partition("{")[0]
        if name in (READ, QUEUED, SENT):
            found[name] += int(value)
    return found


def wait_until_sent(agent, port, lines, what):
    deadline = time.monotonic() + 600
    before = None
    while True:
        end_if_stopped()
        now = counters(port)
        if now and now == before and now[READ] >= lines and now[SENT] >= now[QUEUED]:
            return now[SENT]
        if agent.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError(f"{what}: the agent did not deliver every line")
        before = now
        time.sleep(2)


def cost_by_function(out):
    listing = subprocess.run(["callgrind_annotate", "--threshold=100", "--show-percs=no", out],
                             capture_output=True, text=True, check=True).stdout
    cost = collections.Counter()
    for row in listing.splitlines():
        m = re.match(r"\s*([\d,]+)\s+\S+?:(\S+)", row)
        if m:
            cost[re.sub(r"\.llvm\.\d+|'\d+$", "", m[2])] += int(m[1].replace(",", ""))
    return cost


def free_ports(n):
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(n)]
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


def measure(binary, make, lines, stub_port, metrics_port):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        total, size = write_logs(root, make, lines)
        (root / "config.yaml").write_text(CONFIG.format(
            root=root, parse=TRAIN["PARSE"], stub=stub_port, metrics=metrics_port))
        out = root / "callgrind.out"
        with running(sys.executable, REPO / "scripts/gcp-stub.py", str(stub_port)):
            time.sleep(1)
            with running(*CALLGRIND, f"--callgrind-out-file={out}", binary,
                         "-c", root / "config.yaml", "-p", root / "positions") as agent:
                sent = wait_until_sent(agent, metrics_port, total, make.__name__)
        return Run(total, size, sent, cost_by_function(out))


def startup(binary, stub_port, metrics_port):
    symbols = subprocess.run(["nm", binary], capture_output=True, text=True).stdout
    if " metrics_render\n" not in symbols:
        raise SystemExit(f"{binary}: no symbol metrics_render, so its metrics pages would be counted")
    return measure(binary, formats()["plain"], 1, stub_port, metrics_port).cost


def less(cost, known):
    return collections.Counter({name: n - known[name] for name, n in cost.items()})


def main():
    known = formats()
    parser = argparse.ArgumentParser(description="Instructions a line for every log format")
    parser.add_argument("binary")
    parser.add_argument("format", nargs="*", help=", ".join(sorted(known)))
    parser.add_argument("--lines", type=int, default=3000, help="lines in each of the four files")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    unknown = [n for n in args.format if n not in known]
    if unknown:
        parser.error(f"unknown format {unknown[0]}")
    chosen = args.format or list(known)
    ports = free_ports(2 * len(chosen) + 2)
    with workers(args.jobs) as pool:
        idle = startup(args.binary, *ports[:2])
        runs = {name: pool.submit(measure, args.binary, known[name], args.lines,
                                  *ports[2 * i + 2:2 * i + 4]) for i, name in enumerate(chosen)}
        rows = []
        for name, run in runs.items():
            total, size, sent, cost = run.result()
            cost = less(cost, idle)
            rows.append((sum(cost.values()) / total, size / total, name, total, sent, cost))
    for each, width, name, total, sent, cost in sorted(rows, key=lambda r: -r[0]):
        top = "  ".join(f"{k} {n / total:.0f}" for k, n in cost.most_common(8))
        print(f"{name:14s} {each:7.0f} a line, {width:4.0f} bytes, {each / width:5.1f} a byte, "
              f"{sent} records of {total} lines | {top}")


if __name__ == "__main__":
    main()
