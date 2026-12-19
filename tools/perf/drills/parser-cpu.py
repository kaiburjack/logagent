#!/usr/bin/env python3
"""Compare native and configurable Istio parsing on the loki-cpu.py workload."""

import argparse
import importlib.util
import os
import select
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.request
from pathlib import Path
from statistics import median

spec = importlib.util.spec_from_file_location("loki_cpu", Path(__file__).with_name("loki-cpu.py"))
loki = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loki)


def custom_config(base, selectors):
    # Keep the example under test identical to the one operators can copy.
    doc = Path("docs/parser-design.md").read_text()
    blocks = [block.partition("\n```")[0] for block in doc.split("```yaml\n")[1:]]
    examples = [block for block in blocks if "pattern: access" in block]
    rule = "      - { match: { container: istio-proxy }, use: proxy }"
    if len(examples) != 1 or examples[0].count(rule) != 2:
        raise ValueError("expected the Istio example with both proxy selectors in parser-design.md")
    unrelated = "".join(rule.replace("istio-proxy", f"other-{i}") + "\n" for i in range(selectors))
    example = examples[0].replace(rule, unrelated + rule)
    before, parse = base.split("parse:\n")
    native, after = parse.split("redact:\n")
    json = next(line for line in native.splitlines() if line.startswith("  json:"))
    return before + example.replace("parse:\n", f"parse:\n{json}\n") + "\nredact:\n" + after


def dev_config():
    manifest = Path("deploy/dev/agent.yaml").read_text()
    return textwrap.dedent(manifest.split("  config.yaml: |\n", 1)[1].split("\n---", 1)[0])


def dev_parse():
    # Keep the drill's local input, redaction and sink. Exercise the same
    # format and multiline selectors as the running sidecar.
    config = dev_config()
    return config[config.index("\nparse:\n") + 1:config.index("\nredact:\n") + 1]


def dev_fanout(base):
    # Use the dev settings for ordinary pods. All three endpoints must
    # point at the local drill receiver, including after manifest changes.
    config = dev_config()
    sinks = config[config.index("\nsinks:\n") + 1:config.index("\nroutes:\n") + 1]
    sinks = sinks[:sinks.index("  - name: gcp\n")] + sinks[sinks.index("  - name: otlp\n"):]
    urls = {
        "http://loki.loki-dev:3100/loki/api/v1/push": "/loki/api/v1/push",
        "http://elasticsearch.es-dev:9200": "",
        "http://otelcol.otel-dev:4318": "",
    }
    if {s.strip() for s in sinks.splitlines() if "url:" in s} != {f"url: {u}" for u in urls}:
        raise ValueError("unexpected dev sink URLs")
    for url, path in urls.items():
        sinks = sinks.replace(url, f"http://127.0.0.1:19701{path}")
    return (base[:base.index("sinks:\n")] + sinks +
            "routes:\n  - { match: {}, sinks: [loki, es, otlp] }\n")


def reloads(binary, root):
    positions = root / "positions"
    cmd = [binary, "-c", root / "config.yaml", "-p", positions, "-a", "127.0.0.1:19864", "-l", "info"]
    with subprocess.Popen(cmd, stderr=subprocess.PIPE, bufsize=0) as agent:
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if agent.poll() is not None:
                    raise RuntimeError(agent.stderr.read())
                try:
                    with urllib.request.urlopen("http://127.0.0.1:19864/metrics", timeout=1) as stream:
                        stream.read()
                    break
                except OSError:
                    time.sleep(0.01)
            else:
                raise TimeoutError("agent metrics unavailable")

            elapsed = []
            for _ in range(21):
                start = time.perf_counter_ns()
                agent.send_signal(signal.SIGHUP)
                log = b""
                deadline = time.monotonic() + 5
                while b"configuration reloaded from" not in log:
                    timeout = max(0, deadline - time.monotonic())
                    if not timeout or not select.select([agent.stderr], [], [], timeout)[0]:
                        raise TimeoutError(log[-1500:])
                    chunk = agent.stderr.read(4096)
                    if not chunk:
                        raise RuntimeError(log[-1500:])
                    log = (log + chunk)[-8192:]
                elapsed.append((time.perf_counter_ns() - start) / 1e6)
            return median(elapsed[1:]), max(elapsed[1:])
        finally:
            agent.terminate()
            try:
                agent.wait(timeout=15)
            except subprocess.TimeoutExpired:
                agent.kill()
                raise
            positions.unlink(missing_ok=True)


def native_config(base, selectors):
    # Use the same rule counts and file order when measuring the cost of
    # selection and the memory retained by each version of the loader.
    before, parse = base.split("parse:\n")
    native, after = parse.split("redact:\n")
    json = next(line for line in native.splitlines() if line.startswith("  json:"))
    lines = ["parse:", json]
    containers = [f"other-{i}" for i in range(selectors)] + ["istio-proxy"]
    for section, mode in (("text", "istio"), ("multiline", "auto")):
        lines.extend([f"  {section}:", "    rules:"])
        lines.extend(f"      - {{match: {{container: {c}}}, mode: {mode}}}" for c in containers)
    return before + "\n".join(lines) + "\nredact:\n" + after


def compare(root, args, stub):
    loki.generate(root, "istio", args.lines, files=1)
    config = root / "config.yaml"
    base = config.read_text()
    cases = {
        "old-native": (args.before, base),
        "new-native": (args.after, base),
    }
    destinations = ()
    if args.dev or args.dev_fanout:
        dev = base[:base.index("parse:\n")] + dev_parse() + base[base.index("redact:\n"):]
        if args.dev_fanout:
            cases.clear()
            destinations = ("loki", "es", "otlp")
            dev = dev_fanout(dev)
        cases.update({"old-dev": (args.before, dev), "new-dev": (args.after, dev)})
    else:
        selected = native_config(base, args.selectors)
        cases.update({
            "proxy": (args.after, custom_config(base, 0)),
            f"old-native+{args.selectors}": (args.before, selected),
            f"new-native+{args.selectors}": (args.after, selected),
            f"proxy+{args.selectors}": (args.after, custom_config(base, args.selectors)),
        })
    results = {name: [] for name in cases}
    for binary, text in cases.values():
        config.write_text(text)
        subprocess.run([binary, "-t", "-c", config], check=True, stdout=subprocess.DEVNULL)
    for _ in range(args.rounds):
        for name in [*cases, *reversed(cases)]:
            if stub.poll() is not None:
                raise RuntimeError("local receiver exited")
            binary, text = cases[name]
            config.write_text(text)
            results[name].append(loki.measure(binary, root, args.lines, proxy="istio",
                                              destinations=destinations))

    next(root.glob("pods/*/*/0.log")).write_bytes(b"")
    print("case runs lines cpu_s cpu_min_s cpu_max_s peak_KiB wire_bytes reload_ms reload_max_ms")
    for name, (binary, text) in cases.items():
        config.write_text(text)
        times, rss, wire = zip(*results[name])
        typical, worst = reloads(binary, root)
        print(name, len(times), args.lines, f"{median(times):.6f}", f"{min(times):.6f}",
              f"{max(times):.6f}", median(rss), median(wire), f"{typical:.3f}", f"{worst:.3f}",
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--lines", type=int, default=200000)
    parser.add_argument("--rounds", type=int, default=5)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--selectors", type=int, default=300)
    group.add_argument("--dev", action="store_true",
                       help="compare both binaries with native parsing and the dev ConfigMap rules")
    group.add_argument("--dev-fanout", action="store_true",
                       help="compare dev rules with local Loki, Elasticsearch and OTLP receivers")
    args = parser.parse_args()
    if min(args.lines, args.rounds, args.selectors) < 1:
        parser.error("lines, rounds and selectors must be positive")
    with subprocess.Popen([sys.executable, "scripts/gcp-stub.py", "19701"]) as stub:
        try:
            loki.wait_for_receiver(stub)
            with tempfile.TemporaryDirectory() as work:
                compare(Path(work), args, stub)
        finally:
            stub.terminate()


if __name__ == "__main__":
    main()
