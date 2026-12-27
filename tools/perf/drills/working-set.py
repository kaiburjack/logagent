#!/usr/bin/env python3
import argparse
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
NAME = "logagent-working-set"
METRICS = "http://127.0.0.1:19761/metrics"
FORGET = """
import os
for root, _, files in os.walk("/tmp"):
    for name in files:
        with open(os.path.join(root, name), "rb") as f:
            os.fsync(f.fileno())
            os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
"""
WRITE = """
import glob, itertools, sys, time
rate, until = int(sys.argv[1]), time.monotonic() + int(sys.argv[2])
logs = itertools.cycle([open(p, "a") for p in sorted(glob.glob("/tmp/gkemem/pods/*/app/0.log"))])
for n in itertools.count():
    log = next(logs)
    log.write('2026-08-23T10:00:01.000000000Z stdout F {"level":"info","msg":"live line %d",'
              '"response_code":200,"duration":12}\\n' % n)
    log.flush()
    time.sleep(1 / rate)
    if time.monotonic() > until:
        break
"""
READ = """
import sys, time
pid, seconds, step = map(int, sys.argv[1:])
group = "/sys/fs/cgroup" + open(f"/proc/{pid}/cgroup").read().strip().split("::")[1]
def table(path):
    rows = (s.split() for s in open(path))
    return {r[0].rstrip(":"): int(r[1]) for r in rows if len(r) > 1 and r[1].isdigit()}
start = time.monotonic()
for at in range(0, seconds + 1, step):
    time.sleep(max(0, start + at - time.monotonic()))
    stat, status = table(group + "/memory.stat"), table(f"/proc/{pid}/status")
    used = int(open(group + "/memory.current").read()) - stat["inactive_file"]
    print(f"{at:5d} s  working set {used // 1024:5d} KiB  anonymous {stat['anon'] // 1024:5d}  "
          f"active file {stat['active_file'] // 1024:5d}  kernel {stat['kernel'] // 1024:5d}  "
          f"resident {status['VmRSS']:5d}  peak resident {status['VmHWM']:5d}", flush=True)
"""


def podman(*args):
    run = subprocess.run(["podman", *map(str, args)], text=True, capture_output=True)
    if run.returncode:
        sys.exit(f"podman {args[0]}: {run.stderr.strip()}")
    return run.stdout.strip()


def clean():
    for args in (("rm", "-f", f"{NAME}-agent", f"{NAME}-stub"), ("volume", "rm", "-f", NAME)):
        subprocess.run(["podman", *args], capture_output=True)


def wait_for(what, ready, seconds=120):
    deadline = time.monotonic() + seconds
    while not ready():
        if time.monotonic() > deadline:
            sys.exit(f"timed out waiting for {what}")
        time.sleep(0.5)


def in_stub(*args):
    return subprocess.run(["podman", "exec", f"{NAME}-stub", *args], text=True, capture_output=True)


def sent():
    return sum(int(s.rsplit(" ", 1)[1]) for s in in_stub("wget", "-qO-", METRICS).stdout.splitlines()
               if s.startswith("logagent_sink_sent_total"))


def measure(args, binary):
    podman("volume", "create", NAME)
    podman("run", "-d", "--init", "--name", f"{NAME}-stub", "-v", f"{NAME}:/tmp",
           "-v", f"{REPO}:/src:ro", "-w", "/src", "-v", f"{Path(binary).resolve()}:/agent:ro",
           "--ulimit", "nofile=65536:65536",
           "-e", f"N={args.containers}", "-e", f"LINES={args.lines}", "-e", "SERVE=1", args.image,
           "sh", "-c", "cp /agent /tmp/logagent && exec sh tools/perf/drills/gkemem.sh")
    wait_for("the logs", lambda: in_stub("test", "-f", "/tmp/gkemem/ready").returncode == 0)
    in_stub("python3", "-c", FORGET)
    podman("run", "-d", "--name", f"{NAME}-agent", "--network", f"container:{NAME}-stub",
           "-v", f"{NAME}:/tmp", "--ulimit", "nofile=65536:65536", "--entrypoint", "/tmp/logagent",
           args.image, "-c", "/tmp/gkemem/config.yaml", "-p", "/tmp/gkemem/positions")
    wait_for("the backlog", lambda: sent() >= args.containers * args.lines)
    if args.rate:
        podman("exec", "-d", f"{NAME}-stub", "python3", "-c", WRITE, args.rate, args.seconds)
    pid = podman("inspect", "-f", "{{.State.Pid}}", f"{NAME}-agent")
    active = []
    with subprocess.Popen(["podman", "run", "--rm", "--pid", "host", "--cgroupns", "host",
                           "-v", "/sys/fs/cgroup:/sys/fs/cgroup:ro", args.image,
                           "python3", "-c", READ, pid, str(args.seconds), str(args.step)],
                          text=True, stdout=subprocess.PIPE) as reader:
        for row in reader.stdout:
            print(row, end="", flush=True)
            active.append(int(row.split("active file")[1].split()[0]))
    if reader.returncode:
        sys.exit("reading the agent's memory failed")
    if args.must_fall and active[-1] > max(active) * 3 // 4:
        sys.exit(f"{binary}: the active file pages did not fall by a quarter")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image", help="a toolchain image of this machine's architecture")
    parser.add_argument("binary", nargs="+", help="static agent")
    parser.add_argument("--containers", type=int, default=110)
    parser.add_argument("--lines", type=int, default=500, help="backlog of each container")
    parser.add_argument("--rate", type=int, default=0, help="lines a second after the backlog")
    parser.add_argument("--seconds", type=int, default=90)
    parser.add_argument("--step", type=int, default=30)
    parser.add_argument("--must-fall", action="store_true",
                        help="fail when an agent keeps more than three quarters of its active file pages")
    args = parser.parse_args()
    if args.must_fall and args.seconds // args.step * args.step < 60:
        parser.error("--must-fall needs a look 60 seconds or more after the first")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    for binary in args.binary:
        clean()
        try:
            print(binary, flush=True)
            measure(args, binary)
        finally:
            clean()


if __name__ == "__main__":
    main()
