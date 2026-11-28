#!/usr/bin/env python3
"""A local stand-in for what the agent's sinks talk to.

Serves the GCE metadata facts and a token on the same port as an
entries:write that always accepts, so a drill can push the Cloud Logging sink
as hard as it likes without touching a billed API. It answers, counts and
discards: the point is to measure what the agent spends encoding, not what
Google does with the result.

The same for the other three: a Loki push is answered 204, an Elasticsearch
_bulk with "errors": false, an OTLP export with an empty 200 -- each what its
sink takes for "all of it arrived".

    python3 scripts/gcp-stub.py 19701 &
    python3 scripts/gcp-stub.py 19701 cert.pem key.pem &
    DELAY_MS=50 python3 scripts/gcp-stub.py 19701 &

DELAY_MS is how long entries:write takes to answer, which is what decides how
fast a sink with one request in flight can go: the real endpoint is a network
and a service away, and this one is neither.

    OUTAGE=5:20 python3 scripts/gcp-stub.py 19701 &

OUTAGE is an outage: from five seconds after the first write, and for twenty,
every write is answered 503. The requests are served on threads, so a sink
that keeps several in flight has them answered side by side.

With a certificate and its key, entries:write is also served over TLS on the
port above -- 19702 here -- which is how the sink reaches the real one: the
metadata server stays in the clear, as it is on a node.

    KEEP=/tmp/bodies python3 scripts/gcp-stub.py 19701 &

KEEP is a directory the first eight request bodies are written to, as they
arrived, for looking at what a sink sends -- or for measuring something on
exactly that. KEEP_FROM=N keeps the eight from the Nth on instead, which are
the batches of a sink that has settled into its stride rather than the first
few of a start.

The token is a fake string. Nothing here validates anything, because nothing
here is a security boundary -- it listens on loopback and exists for the
length of a benchmark.
"""
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DELAY = float(os.environ.get("DELAY_MS", "0")) / 1000.0
KEEP = os.environ.get("KEEP")
KEEP_FROM = int(os.environ.get("KEEP_FROM", "0"))
OUTAGE_FROM, OUTAGE_FOR = (float(x) for x in os.environ.get("OUTAGE", "0:0").split(":"))
FIRST_WRITE = []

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
    # A response here is two writes, the headers and then the body. Left to
    # Nagle the second waits for the first to be acknowledged, and the agent,
    # with nothing to send, acknowledges after forty milliseconds: every
    # request would take that long, and a drill would be timing this stub.
    disable_nagle_algorithm = True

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
        keep = KEEP and KEEP_FROM <= self.server.entries < KEEP_FROM + 8
        body = []
        while n > 0:  # read, and drop unless it is one to keep
            chunk = self.rfile.read(min(n, 65536))
            n -= len(chunk)
            if keep:
                body.append(chunk)
        if keep:
            name = "%03d-%s" % (self.server.entries, self.path.strip("/").replace("/", "_")[:40])
            with open(os.path.join(KEEP, name), "wb") as f:
                f.write(b"".join(body))
        self.server.entries += 1
        if DELAY:
            time.sleep(DELAY)
        if not FIRST_WRITE:
            FIRST_WRITE.append(time.monotonic())
        since = time.monotonic() - FIRST_WRITE[0]
        if OUTAGE_FOR and OUTAGE_FROM <= since < OUTAGE_FROM + OUTAGE_FOR:
            self._send(503, b"the drill says no")
            return
        if self.path.startswith("/loki/"):
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif "/_bulk" in self.path:
            self._send(200, b'{"took":1,"errors":false}', "application/json")
        elif self.path.startswith("/v1/logs"):
            self._send(200, b"", "application/x-protobuf")
        else:
            self._send(200, b"{}", "application/json")

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19701
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.entries = 0
    if len(sys.argv) > 3:
        import ssl
        import threading

        tls = ThreadingHTTPServer(("127.0.0.1", port + 1), Handler)
        tls.entries = 0
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(sys.argv[2], sys.argv[3])
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        threading.Thread(target=tls.serve_forever, daemon=True).start()
    srv.serve_forever()
