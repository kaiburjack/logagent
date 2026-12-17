import json
import subprocess
import sys
import tempfile
from pathlib import Path


def self_profile():
    raw = subprocess.check_output(
        ["podman", "machine", "ssh", "cat", "/usr/share/containers/seccomp.json"]
    )
    profile = json.loads(raw)
    if profile["defaultAction"] != "SCMP_ACT_ERRNO":
        raise SystemExit("Expected Podman's default deny profile")
    rules = profile["syscalls"]
    for rule in rules:
        rule["names"] = [name for name in rule["names"] if name != "perf_event_open"]
    profile["syscalls"] = [rule for rule in rules if rule["names"]]
    profile["syscalls"].append({
        "names": ["perf_event_open"],
        "action": "SCMP_ACT_ALLOW",
        "args": [{"index": 1, "value": 0, "op": "SCMP_CMP_EQ"}],
    })
    return profile


if len(sys.argv) < 3 or sys.argv[1].startswith("-"):
    raise SystemExit("usage: python3 tools/perf/podman-profile.py IMAGE COMMAND [ARG ...]")

root = Path(__file__).resolve().parents[2]
work = root / "tools/perf/data/work"
work.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(dir=work) as directory:
    policy = Path(directory) / "seccomp.json"
    policy.write_text(json.dumps(self_profile()))
    result = subprocess.run([
        "podman", "run", "--rm", "--pull=never", "--network=none", "--cap-drop=ALL",
        "--security-opt=label=disable", f"--security-opt=seccomp={policy}",
        "--volume", f"{root}:/work:ro", "--workdir", "/work", *sys.argv[1:],
    ])
    sys.exit(result.returncode)
