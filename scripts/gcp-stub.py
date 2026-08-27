#!/usr/bin/env python3
"""A local stand-in for the two Google endpoints the Cloud Logging sink talks to.

Serves the GCE metadata facts and a token on the same port as an
entries:write that always accepts, so a drill can push the sink as hard as it
likes without touching a billed API. It answers, counts and discards: the
point is to measure what the agent spends encoding, not what Google does with
the result.

    python3 scripts/gcp-stub.py 19701 &

The token is a fake string. Nothing here validates anything, because nothing
here is a security boundary -- it listens on loopback and exists for the
length of a benchmark.
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FACTS = {
    "/computeMetadata/v1/project/project-id": b"drill-project",
    "/computeMetadata/v1/instance/name": b"drill-node",
    "/computeMetadata/v1/instance/zone": b"projects/0/zones/europe-west3-a",
    "/computeMetadata/v1/instance/attributes/cluster-name": b"drill-cluster",
    "/computeMetadata/v1/instance/attributes/cluster-location": b"europe-west3",
}
TOKEN_PATH = "/computeMetadata/v1/instance/service-accounts/default/token"
TOKEN = b'{"access_token":"drill-token","expires_in":3600,"token_type":"Bearer"}'


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive, like the real endpoints

    def _send(self, code, body, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == TOKEN_PATH:
            self._send(200, TOKEN, "application/json")
        elif self.path in FACTS:
            self._send(200, FACTS[self.path])
        else:
            self._send(404, b"no")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        while n > 0:  # read and drop
            n -= len(self.rfile.read(min(n, 65536)))
        self.server.entries += 1
        self._send(200, b"{}", "application/json")

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19701
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.entries = 0
    srv.serve_forever()
