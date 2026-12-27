#!/usr/bin/env python3
import argparse
import collections
import random
import runpy
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHAPES = runpy.run_path(str(HERE / "shapes.py"), run_name="shapes")
TRAIN = SHAPES["TRAIN"]


def measure(binary, args, seed, stub_port, metrics_port):
    rng = random.Random(seed)
    services = [TRAIN["Service"](i, args.layouts, args.skew, rng) for i in range(args.services)]
    rates = [rng.lognormvariate(0, 1) for _ in services]
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        files = []
        for i, service in enumerate(services):
            folder = root / f"pods/default_{service.name}_{i:08d}-0000-0000-0000-000000000000/app"
            folder.mkdir(parents=True)
            files.append(open(folder / "0.log", "a", buffering=1 << 20))
        (root / "config.yaml").write_text(SHAPES["CONFIG"].format(
            root=root, parse=TRAIN["PARSE"], stub=stub_port, metrics=metrics_port))
        out = root / "callgrind"
        running = SHAPES["running"]
        with running(sys.executable, SHAPES["REPO"] / "scripts/gcp-stub.py", str(stub_port)):
            time.sleep(1)
            with running(*SHAPES["CALLGRIND"], f"--callgrind-out-file={out}", binary,
                         "-c", root / "config.yaml", "-p", root / "positions") as agent:
                for _ in range(240):
                    SHAPES["end_if_stopped"]()
                    try:
                        urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/healthz", timeout=5).read()
                        break
                    except OSError:
                        time.sleep(0.5)
                total = 0
                while total < args.lines:
                    SHAPES["end_if_stopped"]()
                    for _ in range(args.batch):
                        i = rng.choices(range(len(services)), rates)[0]
                        for _ in range(args.burst):
                            files[i].write(TRAIN["cri"](total, services[i].line(total, rng), "stdout"))
                            total += 1
                    for f in files:
                        f.flush()
                    time.sleep(args.pause)
                sent = SHAPES["wait_until_sent"](agent, metrics_port, total, Path(binary).name)
        return SHAPES["Run"](total, 0, sent, SHAPES["cost_by_function"](out))


def main():
    p = argparse.ArgumentParser(description="Instructions a line on a node with many JSON services, each with several key layouts.")
    p.add_argument("binary", nargs="+", help="agent binaries with symbols; the first is the reference")
    p.add_argument("--services", type=int, default=20)
    p.add_argument("--layouts", type=int, default=10, help="log statements with their own fields in each service")
    p.add_argument("--skew", type=float, default=1.2, help="how much more often the first statements are used")
    p.add_argument("--lines", type=int, default=12000)
    p.add_argument("--burst", type=int, default=1, help="lines a container writes in a row")
    p.add_argument("--batch", type=int, default=20, help="bursts between two pauses")
    p.add_argument("--pause", type=float, default=0.03)
    p.add_argument("--seeds", type=int, default=1)
    p.add_argument("--jobs", type=int, default=6)
    p.add_argument("--top", type=int, default=8)
    args = p.parse_args()
    ports = iter(SHAPES["free_ports"](2 * len(args.binary) * (args.seeds + 1)))
    with SHAPES["workers"](args.jobs) as pool:
        idle = [pool.submit(SHAPES["startup"], b, next(ports), next(ports)) for b in args.binary]
        runs = [[pool.submit(measure, b, args, s, next(ports), next(ports)) for s in range(args.seeds)]
                for b in args.binary]
        first = None
        for side, binary in enumerate(args.binary):
            cost = collections.Counter()
            for run, reference in zip(runs[side], runs[0]):
                lines, _, sent, spent = run.result()
                if sent != reference.result().sent:
                    raise SystemExit(f"{reference.result().sent} records against {sent}")
                spent = SHAPES["less"](spent, idle[side].result())
                cost.update({name: value / lines / args.seeds for name, value in spent.items()})
            total = sum(cost.values())
            first = first or cost
            base = sum(first.values())
            moved = sorted(((cost[n] - first[n], n) for n in set(cost) | set(first)), key=lambda x: -abs(x[0]))
            detail = moved if cost is not first else [(v, n) for n, v in cost.most_common()]
            form = ".0f" if cost is first else "+.0f"
            print(f"{Path(binary).name:16s} {total:7.0f} ({100 * (total / base - 1):+.1f}%)  "
                  + "  ".join(f"{name} {value:{form}}" for value, name in detail[:args.top]), flush=True)


if __name__ == "__main__":
    main()
