#!/usr/bin/env python3
import argparse
import collections
import contextlib
import os
import random
import runpy
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SHAPES = runpy.run_path(str(REPO / "tools/perf/callgrind/shapes.py"))
TRAIN = SHAPES["TRAIN"]
EVENTS = ["cycles:u", "instructions:u", "branch-misses:u", "cycles:k"]
WAKEUPS = "voluntary_ctxt_switches:"
TIME = "nanoseconds"
SINKS = {
    "loki": 'type: loki, url: "http://127.0.0.1:{stub}/loki/api/v1/push", batch_timeout: 500ms',
    "elasticsearch": 'type: elasticsearch, url: "http://127.0.0.1:{stub}", index: logs-k8s',
    "otlp": 'type: otlp, url: "http://127.0.0.1:{stub}/v1/logs"',
}
CONFIG = """
input: {{ pods_dir: {root}/pods, start_position: beginning }}
{parse}
redact:
  keys: [password, passwd, secret, token, api_key, apikey, access_key, secret_key, private_key, authorization, credential, cookie, session]
  shapes: [bearer, jwt, aws_key, gcp_key, pem]
sinks: [{{ name: out, {sink} }}]
routes: [{{ match: {{}}, sinks: [out] }}]
telemetry: {{ listen: "127.0.0.1:{metrics}", log_level: error }}
"""


def wait_for(condition, what, seconds=300):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise SystemExit(f"{what}: not within {seconds} s")
        time.sleep(0.02)


def answers(port):
    with contextlib.suppress(OSError), urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5):
        return True
    return False


def wait_until_delivered(metrics, lines):
    def delivered():
        now = SHAPES["counters"](metrics)
        return now and now[SHAPES["READ"]] >= lines and now[SHAPES["SENT"]] >= now[SHAPES["QUEUED"]]
    wait_for(delivered, "delivery")


@contextlib.contextmanager
def running_agent(binary, cores, root, sink):
    stub, metrics = SHAPES["free_ports"](2)
    config, positions = root / "config.yaml", root / "positions"
    config.write_text(CONFIG.format(root=root, parse=TRAIN["PARSE"], metrics=metrics,
                                    sink=SINKS[sink].format(stub=stub)))
    positions.unlink(missing_ok=True)
    (root / "pods").mkdir(exist_ok=True)
    receiver = ["taskset", "-c", ",".join(cores[1:]), sys.executable, REPO / "scripts/gcp-stub.py", str(stub)]
    with SHAPES["running"](*receiver):
        agent = subprocess.Popen(["taskset", "-c", cores[0], binary, "-c", config, "-p", positions],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_for(lambda: agent.poll() is not None or answers(metrics), "start")
            if agent.poll() is not None:
                raise SystemExit(f"{binary}: {agent.stderr.read().decode()[-500:]}")
            time.sleep(0.3)
            yield agent.pid, metrics
        finally:
            agent.terminate()
            agent.wait()


def has_counters():
    if not shutil.which("perf"):
        return False
    done = subprocess.run(["perf", "stat", "-x", ",", "-e", ",".join(EVENTS), "true"], capture_output=True, text=True)
    return done.returncode == 0 and "<not" not in done.stderr


def scheduled(pid):
    rows = Path(f"/proc/{pid}/status").read_text().splitlines()
    return {WAKEUPS: int(next(r.split()[1] for r in rows if r.startswith(WAKEUPS))),
            TIME: int(Path(f"/proc/{pid}/schedstat").read_text().split()[0])}


@contextlib.contextmanager
def counting(pid, root, found):
    out = root / "counts"
    if COUNTERS:
        perf = subprocess.Popen(["perf", "stat", "-x", ",", "-o", out, "-e", ",".join(EVENTS), "-p", str(pid)],
                                stderr=subprocess.PIPE)
        time.sleep(0.3)
    before = scheduled(pid)
    yield
    found.update({k: n - before[k] for k, n in scheduled(pid).items()})
    if not COUNTERS:
        return
    perf.send_signal(signal.SIGINT)
    perf.wait()
    for row in out.read_text().splitlines():
        part = row.split(",")
        if len(part) > 4 and part[2] in EVENTS:
            if float(part[4]) < 99:
                raise SystemExit(f"{part[2]} was counted {part[4]}% of the time; fewer events fit")
            found[part[2]] = int(part[0])


def catch_up(binary, cores, root, sink, lines):
    found = {}
    held = root / "held"
    with running_agent(binary, cores, root, sink) as (pid, metrics):
        with counting(pid, root, found):
            for folder in held.iterdir():
                folder.rename(root / "pods" / folder.name)
            wait_until_delivered(metrics, lines)
    for folder in list((root / "pods").iterdir()):
        folder.rename(held / folder.name)
    return {event: n / lines for event, n in found.items()}


def write_node(root, makes, containers, lines):
    logs = []
    for i in range(containers):
        make = makes[i % len(makes)]
        container = "istio-proxy" if make.__name__.startswith(("proxy_", "envoy")) else "app"
        folder = root / f"pods/ns{i}_pod{i}_{i:08d}-0000-0000-0000-000000000000" / container
        folder.mkdir(parents=True)
        log = (folder / "0.log").open("w")
        log.write("".join(TRAIN["cri"](k, make(k), "stdout") for k in range(lines)))
        log.flush()
        logs.append((log, make))
    return logs


def write_live(logs, rate, seconds):
    chance = random.Random(1)
    start, n, written = time.monotonic(), 0, 0
    while (now := time.monotonic() - start) < seconds:
        while n < now * rate:
            log, make = logs[min(int(chance.expovariate(4 / len(logs))), len(logs) - 1)]
            text = TRAIN["cri"](1000 + n, make(1000 + n), "stdout")
            log.write(text)
            log.flush()
            written += text.count("\n")
            n += 1
        time.sleep(0.0005)
    return written


def live(binary, cores, sink, makes, containers, rate, seconds):
    found = {}
    first = 200
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        logs = write_node(root, makes, containers, first)
        known = sum(p.read_text().count("\n") for p in root.glob("pods/*/*/0.log"))
        with running_agent(binary, cores, root, sink) as (pid, metrics):
            wait_until_delivered(metrics, known)
            time.sleep(1)
            with counting(pid, root, found):
                lines = write_live(logs, rate, seconds)
                time.sleep(1)
            wait_until_delivered(metrics, known + lines)
        for log, _ in logs:
            log.close()
    return {event: n / lines for event, n in found.items()}


def compare(label, binaries, rounds, measure, totals):
    runs = collections.defaultdict(list)
    for r in range(rounds):
        for binary in binaries if r % 2 == 0 else binaries[::-1]:
            runs[binary].append(measure(binary))
    row, first = f"{label:19s}", None
    for binary in binaries:
        if not COUNTERS:
            spent, woken = (statistics.median(x[e] for x in runs[binary]) for e in (TIME, WAKEUPS))
            first = first or (spent, spent)
            totals[binary].append((spent / first[0], spent / first[0]))
            change = "" if binary == binaries[0] else f"({(spent / first[0] - 1) * 100:+.1f}%)"
            row += f" | {spent:6.0f} {change:9s}{woken:6.3f}"
            continue
        user, instructions, missed, kernel, woken = (
            statistics.median(x[e] for x in runs[binary]) for e in (*EVENTS, WAKEUPS))
        first = first or (user, user + kernel)
        totals[binary].append((user / first[0], (user + kernel) / first[1]))
        change = "" if binary == binaries[0] else f"({(user / first[0] - 1) * 100:+.1f}%)"
        row += f" | {user:6.0f} {change:9s}{instructions:6.0f} {instructions / user:4.2f} {missed:6.2f} {kernel:6.0f} {woken:6.3f}"
    print(row, flush=True)


def main():
    known = SHAPES["formats"]()
    parser = argparse.ArgumentParser(description="Processor cycles a line from the hardware counters of this machine, "
                                                 "or processor time a line where it has none")
    parser.add_argument("binary", nargs="+", help="release binaries; the first is the reference")
    parser.add_argument("--formats", default="", help="comma-separated: " + ", ".join(sorted(known)))
    parser.add_argument("--sink", choices=SINKS, default="loki")
    parser.add_argument("--lines", type=int, default=50000, help="lines in each of the four files")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--cores", default="2,3,4,5", help="the agent's, then the receiver's")
    parser.add_argument("--rates", default="", help="comma-separated: write that many lines a second live instead, "
                                                    "every container in one of the formats")
    parser.add_argument("--containers", type=int, default=30, help="with --rates")
    parser.add_argument("--seconds", type=int, default=10, help="with --rates")
    args = parser.parse_args()
    chosen = [n for n in args.formats.split(",") if n] or list(known)
    unknown = [n for n in chosen if n not in known]
    if unknown:
        parser.error(f"unknown format {unknown[0]}")
    cores = args.cores.split(",")
    width, head = (47, "  user cycles   instr  IPC missed kernel  woken") if COUNTERS else (22, "nanoseconds      woken")
    print(f"{'':19s}" + "".join(f" | {os.path.basename(b)[:width]:{width}s}" for b in args.binary))
    print(f"{'a line':19s}" + f" | {head:{width}s}" * len(args.binary))
    totals = collections.defaultdict(list)
    if args.rates:
        os.sched_setaffinity(0, {int(cores[-1])})
        makes = [known[n] for n in chosen]
        for rate in args.rates.split(","):
            compare(f"{rate} lines/s", args.binary, args.rounds,
                    lambda b, rate=int(rate): live(b, cores, args.sink, makes, args.containers, rate, args.seconds),
                    totals)
    else:
        for name in chosen:
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                lines, _ = SHAPES["write_logs"](root, known[name], args.lines)
                (root / "pods").rename(root / "held")
                compare(name, args.binary, args.rounds,
                        lambda b, root=root, lines=lines: catch_up(b, cores, root, args.sink, lines), totals)
    for binary in args.binary[1:]:
        user, both = (statistics.geometric_mean(t[i] for t in totals[binary]) for i in (0, 1))
        what = f"user cycles {(user - 1) * 100:+.1f}%, with the kernel's" if COUNTERS else "processor time"
        print(f"{os.path.basename(binary)}: {what} {(both - 1) * 100:+.1f}% "
              f"(geometric mean of {len(totals[binary])} rows)")


COUNTERS = has_counters()

if __name__ == "__main__":
    main()
