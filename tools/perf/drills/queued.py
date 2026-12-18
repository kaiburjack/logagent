#!/usr/bin/env python3
import argparse
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

FILES = 16
LINES = 4096
SHAPES = {
    "plain": "request completed",
    "5fields": '{"level":"info","msg":"request served","container":2,"seq":1782,'
               '"path":"/api/v1/items","status":200,"latency_ms":34}',
    "12fields": '{"msg":"access","method":"POST","path":"/orders","protocol":"HTTP/1.1",'
                '"status":201,"bytes":432,"host":"api.example.org","latency":18,"region":"eu",'
                '"tls":true,"request_id":"0123456789abcdef","retry":0,"user_agent":"curl"}',
}


def wait_for_backlog(agent, address, expected):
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
            return counts["logagent_records_live_bytes"]
    raise TimeoutError(f"held {live} of {expected} records")


def measure(binary, shape, files, lines):
    with tempfile.TemporaryDirectory() as work, socket.socket() as stalled:
        stalled.bind(("127.0.0.1", 0))
        stalled.listen()
        root = Path(work)
        line = f"2026-08-23T10:00:00.000000000Z stdout F {SHAPES[shape]}\n".encode()
        for i in range(files):
            folder = root / f"pods/ns{i}_pod{i}_{i:08d}-0000-0000-0000-000000000000/app"
            folder.mkdir(parents=True)
            (folder / "0.log").write_bytes(line * lines)
        config = root / "config.yaml"
        config.write_text(f"""
input: {{ pods_dir: {root}/pods, start_position: beginning, inflight_per_file: 8192 }}
buffer: {{ max_bytes: 64MB, max_records: 100000 }}
sinks:
  - name: loki
    type: loki
    url: "http://127.0.0.1:{stalled.getsockname()[1]}/loki/api/v1/push"
    queue_records: 100000
    queue_bytes: 64MB
    batch_entries: 1000
routes:
  - {{ match: {{}}, sinks: [loki] }}
""")
        with socket.socket() as port:
            port.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{port.getsockname()[1]}"
        command = [binary, "-c", config, "-p", root / "positions", "-a", address, "-l", "warn"]
        with subprocess.Popen(command) as agent:
            try:
                held = wait_for_backlog(agent, address, files * lines)
                smaps = Path(f"/proc/{agent.pid}/smaps_rollup").read_text().splitlines()
                rss = next(row.split()[1] for row in smaps if row.startswith("Rss:"))
                print(binary, shape, files * lines, held, rss, flush=True)
            finally:
                agent.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Measure memory with a stalled Loki sink")
    parser.add_argument("binaries", nargs="+")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--files", type=int, default=FILES)
    parser.add_argument("--lines", type=int, default=LINES)
    args = parser.parse_args()
    if args.rounds < 1 or not 1 <= args.files <= 512 or not 1 <= args.lines <= 8192:
        parser.error("use positive rounds, 1 to 512 files and 1 to 8192 lines per file")
    if args.files * args.lines > 100000:
        parser.error("the stalled sink can hold up to 100000 records in this drill")
    print("binary shape records record_bytes rss_KiB")
    for name in SHAPES:
        for _ in range(args.rounds):
            for path in args.binaries:
                measure(path, name, args.files, args.lines)
