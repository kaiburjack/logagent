#!/usr/bin/env python3
import argparse
import resource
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


def generate(root, shape, lines):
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
    batch_entries: 1000
    batch_timeout: 100ms
routes:
  - {{ match: {{}}, sinks: [loki] }}
""")
    for i in range(FILES):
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


def measure(binary, root, expected):
    positions = root / "positions"
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    agent = subprocess.Popen([binary, "-c", root / "config.yaml", "-p", positions,
                              "-a", "127.0.0.1:19864", "-l", "warn"])
    try:
        wire = wait_for_delivery(agent, expected)
        status = Path(f"/proc/{agent.pid}/status").read_text().splitlines()
        peak = int(next(s.split()[1] for s in status if s.startswith("VmHWM:")))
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
    return cpu, peak, wire


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--lines", type=int, default=80000)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.rounds < 1 or not 1 <= args.lines <= 1000000000:
        parser.error("use positive rounds and 1 to 1000000000 lines per file")
    stub = subprocess.Popen([sys.executable, "scripts/gcp-stub.py", "19701"])
    try:
        for shape in SHAPES:
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                generate(root, shape, args.lines)
                runs = [[], []]
                for _ in range(args.rounds):
                    for i in (0, 1, 1, 0):
                        if stub.poll() is not None:
                            raise RuntimeError("local receiver exited")
                        binary = (args.before, args.after)[i]
                        runs[i].append(measure(binary, root, FILES * args.lines))
                for label, samples in zip(("before", "after"), runs):
                    cpu, peak, wire = map(median, zip(*samples))
                    print(f"{shape:7} {label:6} {cpu:.6f} CPU s  {peak:g} KiB peak  "
                          f"{wire:.0f} compressed bytes", flush=True)
    finally:
        stub.terminate()
        stub.wait()


if __name__ == "__main__":
    main()
