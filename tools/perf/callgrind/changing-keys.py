#!/usr/bin/env python3
import argparse
import json
import random
import runpy
from pathlib import Path

SHAPES = runpy.run_path(str(Path(__file__).resolve().parent / "shapes.py"), run_name="shapes")


def base(n):
    return {
        "level": "info",
        "msg": f"request {n} served",
        "path": f"/api/{n % 97}",
        "status": 200,
        "took": n % 1000,
    }


def text(fields):
    return json.dumps(dict(fields), separators=(",", ":"))


def same(n):
    return text(base(n))


def unique_last(n):
    return text({**base(n), f"key_{n:06d}": n})


def unique_middle(n):
    fields = list(base(n).items())
    fields.insert(3, (f"key_{n:06d}", n))
    return text(fields)


def unique_first(n):
    return text({f"key_{n:06d}": n, **base(n)})


def shuffled(n):
    fields = list({**base(n), "a": 1, "b": 2, "c": 3}.items())
    random.Random(n).shuffle(fields)
    return text(fields)


def subsets(n):
    rng = random.Random(n)
    fields = {**base(n), **{f"f{i}": i for i in range(10)}}
    return text({k: v for k, v in fields.items() if rng.random() < 0.5 or k == "msg"})


def wide(n):
    return text({**base(n), **{f"field_{i}": i * n for i in range(40)}})


def nested_map(n):
    return text({**base(n), "counts": {f"id{n * 31 % 1009}": n}})


MAKERS = [same, unique_last, unique_middle, unique_first, shuffled, subsets, wide, nested_map]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", nargs="+")
    parser.add_argument("--only", default="")
    parser.add_argument("--lines", type=int, default=3000)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    only = [name for name in args.only.split(",") if name]
    makers = [m for m in MAKERS if not only or m.__name__ in only]
    jobs = [(side, make) for make in makers for side in range(len(args.binaries))]
    ports = SHAPES["free_ports"](2 * (len(jobs) + len(args.binaries)))
    pairs = [ports[i : i + 2] for i in range(0, len(ports), 2)]
    costs, sent = {}, {}
    with SHAPES["workers"](args.jobs) as pool:
        idle = [
            pool.submit(SHAPES["startup"], binary, *pair)
            for binary, pair in zip(args.binaries, pairs[len(jobs) :])
        ]
        runs = [
            pool.submit(SHAPES["measure"], args.binaries[side], make, args.lines, *pair)
            for (side, make), pair in zip(jobs, pairs)
        ]
        for (side, make), run in zip(jobs, runs):
            lines, _, sent[side, make], cost = run.result()
            cost = SHAPES["less"](cost, idle[side].result())
            costs[side, make] = {name: value / lines for name, value in cost.items()}
    for make in makers:
        reference = costs[0, make]
        first = sum(reference.values())
        for side, binary in enumerate(args.binaries):
            if sent[side, make] != sent[0, make]:
                raise SystemExit(f"{make.__name__}: {sent[0, make]} records against {sent[side, make]}")
            cost = costs[side, make]
            total = sum(cost.values())
            change = 100 * (total / first - 1)
            name = Path(binary).name
            print(f"{make.__name__:14s} {name:20s} {total:7.0f} ({change:+.1f}%)", end="")
            if cost is not reference:
                moved = {k: cost.get(k, 0) - reference.get(k, 0) for k in {*cost, *reference}}
                largest = sorted(moved.items(), key=lambda item: -abs(item[1]))[:8]
                print("  " + "  ".join(f"{k} {v:+.0f}" for k, v in largest), end="")
            print(flush=True)


if __name__ == "__main__":
    main()
