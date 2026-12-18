#!/usr/bin/env python3
"""Exercise the demo Istio access log and check logagent's fields in Loki."""

import http.client
import json
import time
import urllib.parse
import uuid

LOKI = "loki.loki-dev:3100"
TARGET = "logdemo.demo:8080"
AGENT = r'istio-check "demo client" \ test'
CASES = {"/ok": (200, "INFO"), "/missing": (404, "WARNING"), "/boom": (500, "ERROR")}


def send_requests(suffix):
    # Keep these adjacent so an erroneous multiline join is visible.
    conn = http.client.HTTPConnection(TARGET, timeout=3)
    try:
        for path, (code, _) in CASES.items():
            conn.request("GET", path + suffix, headers={"User-Agent": AGENT})
            with conn.getresponse() as response:
                response.read()
                if response.status != code:
                    raise SystemExit(f"{path} returned {response.status}, expected {code}")
    finally:
        conn.close()


def query_loki(params):
    conn = http.client.HTTPConnection(LOKI, timeout=3)
    try:
        conn.request("GET", "/loki/api/v1/query_range?" + params)
        with conn.getresponse() as response:
            if response.status != 200:
                raise SystemExit(f"Loki query returned HTTP {response.status} {response.reason}")
            return json.load(response)["data"]["result"]
    finally:
        conn.close()


def read_entries(suffix, start):
    query = '{app="logdemo",container="istio-proxy"} |= "' + suffix + '"'
    params = urllib.parse.urlencode({"query": query, "start": start, "limit": 4})
    deadline = time.monotonic() + 15
    while True:
        rows = []
        for stream in query_loki(params):
            for entry in stream["values"]:
                fields = dict(stream["stream"])
                if len(entry) > 2:
                    fields.update(entry[2])
                line = entry[1]
                if "\n" in line or "\r" in line or "joined_lines" in fields:
                    raise SystemExit(f"joined access log for {suffix}: {line[:240]!r}")
                rows.append((line, fields))
        if len(rows) == len(CASES):
            return rows
        if len(rows) > len(CASES) or time.monotonic() >= deadline:
            raise SystemExit(f"Loki returned {len(rows)} entries for {suffix}, expected {len(CASES)}")
        time.sleep(0.5)


def main():
    suffix = "?check=" + uuid.uuid4().hex
    start = time.time_ns() - 5_000_000_000
    send_requests(suffix)
    rows = read_entries(suffix, start)
    ids = set()
    for path, (code, severity) in CASES.items():
        target = path + suffix
        matches = [fields for line, fields in rows if f'path="{target}"' in line]
        if len(matches) != 1:
            raise SystemExit(f"expected one logfmt line for {target}, got {len(matches)}")
        fields = matches[0]
        expected = {
            "namespace": "demo", "method": "GET", "path": target, "protocol": "HTTP/1.1",
            "response_code": str(code), "severity": severity, "user_agent": AGENT,
        }
        for name, value in expected.items():
            if fields.get(name) != value:
                raise SystemExit(f"{path} {name} was {fields.get(name)!r}, expected {value!r}")
        request_id = fields.get("request_id")
        if not request_id or request_id == "-" or request_id in ids:
            raise SystemExit(f"{path} missing or repeated request_id {request_id!r}")
        ids.add(request_id)
        print(f"  ok   GET {path} {code} {severity} request_id={request_id}")


if __name__ == "__main__":
    main()
