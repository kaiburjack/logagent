#!/usr/bin/env python3
import argparse
import resource
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from statistics import median

FILES = 16
SHAPES = ("json", "access", "rotate", "plain")


def message(shape, line, container):
    if shape == "plain":
        return f"Completed request {line} with status 200"
    if shape == "access":
        return ('{"level":"info","msg":"GET /api/v1/items/%d","container":%d,"seq":%d,'
                '"path":"/api/v1/items","status":200,"latency_ms":%d,"method":"GET",'
                '"connection_id":"abc%d","region":"eu","tls":true}'
                % (line, container, line, line % 97, line))
    suffix = f"{line % 37:02d}" if shape == "rotate" else ""
    return ('{"level":"info","msg":"line %d container %d","response_code":200,"duration%s":12}'
            % (line, container, suffix))


def generate(root, shape, lines, files=FILES):
    batching = "batch_entries: 1000\n    batch_timeout: 100ms"
    if shape == "bursts":
        batching = "queue_records: 262144\n    batch_entries: 1024\n    batch_timeout: 10ms"
        lines = 0
    (root / "config.yaml").write_text(f"""
input: {{ pods_dir: {root}/pods, start_position: beginning, inflight_per_file: 8192 }}
parse:
  text: {{ default: auto }}
  json: {{ enabled: true, max_fields: 128 }}
  multiline: {{ default: auto, flush_timeout: 1s }}
redact:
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
    for i in range(files):
        folder = root / f"pods/ns{i}_pod{i}_{i:08d}-0000-0000-0000-000000000000/app"
        folder.mkdir(parents=True)
        with (folder / "0.log").open("w") as log:
            for n in range(lines):
                log.write(f"2026-08-23T10:00:00.{n:09d}Z stdout F {message(shape, n, i)}\n")


def wait_for_delivery(agent, expected):
    deadline = time.monotonic() + 30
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
        sent = sum(int(s.split()[-1]) for s in metrics if s.startswith("logagent_sink_sent_total"))
        if sent == expected:
            return sum(int(s.split()[-1]) for s in metrics
                       if s.startswith("logagent_loki_sent_bytes_total"))
    raise TimeoutError(f"sent {sent} of {expected} records")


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
    block = b"2026-08-23T10:00:00.000000000Z stdout F request completed\n" * 8192
    with path.open("ab") as log:
        for i in range(32):
            log.write(block)
            log.flush()
            wire = wait_for_delivery(agent, (i + 1) * 8192)
    return wire


def measure(binary, root, expected, bursts=False):
    positions = root / "positions"
    if bursts:
        path = next(root.glob("pods/*/app/0.log"))
        path.write_bytes(b"")
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    agent = subprocess.Popen([binary, "-c", root / "config.yaml", "-p", positions,
                              "-a", "127.0.0.1:19864", "-l", "warn"])
    try:
        wire = deliver_bursts(agent, path) if bursts else wait_for_delivery(agent, expected)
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--files", type=int, default=FILES)
    parser.add_argument("--lines", type=int, default=80000)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--bursts", action="store_true",
                        help="drain a 262144-slot queue after each of 32 bursts of 8192 lines")
    args = parser.parse_args()
    if args.rounds < 1 or not 1 <= args.files <= 512 or not 1 <= args.lines <= 1000000000:
        parser.error("use positive rounds, 1 to 512 files and 1 to 1000000000 lines per file")
    stub = subprocess.Popen([sys.executable, "scripts/gcp-stub.py", "19701"])
    try:
        wait_for_receiver(stub)
        shapes = ("bursts",) if args.bursts else SHAPES
        when = "after delivery" if args.bursts else "peak"
        for shape in shapes:
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                generate(root, shape, args.lines, args.files)
                runs = [[], []]
                for _ in range(args.rounds):
                    for i in (0, 1, 1, 0):
                        if stub.poll() is not None:
                            raise RuntimeError("local receiver exited")
                        binary = (args.before, args.after)[i]
                        runs[i].append(measure(binary, root, args.files * args.lines, args.bursts))
                for label, samples in zip(("before", "after"), runs):
                    cpu, rss, wire = map(median, zip(*samples))
                    print(f"{shape:7} {label:6} {cpu:.6f} CPU s  {rss:g} KiB {when}  "
                          f"{wire:.0f} compressed bytes", flush=True)
    finally:
        stub.terminate()
        stub.wait()


if __name__ == "__main__":
    main()
