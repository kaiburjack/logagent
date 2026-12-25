#!/usr/bin/env python3
"""Compare retained RSS after CRI fragments and CPU with one active log file."""

import argparse
import importlib.util
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from statistics import median

spec = importlib.util.spec_from_file_location("loki", Path(__file__).with_name("loki-cpu.py"))
loki = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loki)


def generate(root, files, fragment_kib):
    loki.generate(root, "plain", 0, files, parsing="omit")
    config = root / "config.yaml"
    base = config.read_text()
    # Let each inotify wakeup trigger a read, without a coalescing timer.
    key = "start_position: beginning"
    if base.count(key) != 1:
        raise ValueError("unexpected Loki input configuration")
    config.write_text(base.replace(key, key + ", read_interval: 0ms"))
    paths = sorted(root.glob("pods/*/*/0.log"))
    # One partial line, its final fragment and one ordinary record.
    initial = (b"2026-08-23T10:00:00.000000000Z stdout P " + b"x" * (fragment_kib * 1024) +
               b"\n2026-08-23T10:00:00.000000001Z stdout F tail\n" + loki.BURST_LINE)
    for path in paths:
        path.write_bytes(initial)
    return paths[0]


def counter(path, key):
    return int(next(row.split()[1] for row in path.read_text().splitlines() if row.startswith(key)))


def sample(proc):
    # Measure agent thread runtime in ns and use voluntary switches as a
    # wakeup estimate. Back-to-back writes can share one wakeup.
    cpu = int((proc / "schedstat").read_text().split()[0])
    return cpu, counter(proc / "status", "voluntary_ctxt_switches:")


def measure(binary, files, lines, fragment_kib):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        path = generate(root, files, fragment_kib)
        cmd = [binary, "-c", root / "config.yaml", "-p", root / "positions",
               "-a", "127.0.0.1:19864", "-l", "warn"]
        with subprocess.Popen(cmd) as agent:
            try:
                loki.wait_for_delivery(agent, files * 2, verify="raw")
                proc = Path(f"/proc/{agent.pid}")
                rss = counter(proc / "smaps_rollup", "Rss:")
                cpu0, wake0 = sample(proc)
                with path.open("ab", buffering=0) as log:
                    for _ in range(lines):
                        log.write(loki.BURST_LINE)
                        time.sleep(0.00015)
                loki.wait_for_delivery(agent, files * 2 + lines, verify="raw")
                cpu1, wake1 = sample(proc)
            finally:
                agent.terminate()
                try:
                    agent.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    agent.kill()
                    raise
        if agent.returncode:
            raise RuntimeError(f"agent exited with status {agent.returncode}")
        return rss, (cpu1 - cpu0) / 1e6, wake1 - wake0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--files", type=int, default=512)
    parser.add_argument("--lines", type=int, default=6000)
    parser.add_argument("--fragment-kib", type=int, choices=(1, 16), default=16,
                        help="size of the initial partial line in each file")
    parser.add_argument("--rounds", type=int, default=1, help="forward and reverse pairs")
    args = parser.parse_args()
    if not 1 <= args.files <= 512 or args.lines < 1 or args.rounds < 1:
        parser.error("use 1 to 512 files and positive lines and rounds")

    stub = subprocess.Popen([sys.executable, "scripts/gcp-stub.py", "19701"])
    try:
        loki.wait_for_receiver(stub)
        samples = [[], []]
        for _ in range(args.rounds):
            for i in (0, 1, 1, 0):
                if stub.poll() is not None:
                    raise RuntimeError("local receiver exited")
                binary = (args.before, args.after)[i]
                samples[i].append(measure(binary, args.files, args.lines, args.fragment_kib))
        print(f"{args.files} files, {args.fragment_kib} KiB fragments, {args.lines} writes to one file, "
              f"{args.files * 2 + args.lines} records delivered per run")
        for label, runs in zip(("before", "after"), samples):
            rss, cpu, wakeups = map(median, zip(*runs))
            print(f"{label:6} median of {len(runs)} runs  {rss:g} KiB after fragments  "
                  f"{cpu:.3f} CPU ms  {wakeups:g} wakeups")
    finally:
        stub.terminate()
        stub.wait()


if __name__ == "__main__":
    main()
