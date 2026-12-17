#!/usr/bin/env python3
"""A local stub for the endpoints the agent's sinks send to.

Serves the GCE metadata values and a token on the same port as an
entries:write that always accepts. So a drill can load the Cloud Logging sink
as much as it wants without calling a billed API. The stub responds, counts
and discards the request, because the drill measures the agent's encoding
cost, not what Google does with the data.

The stub also serves the other three sinks. A Loki push gets 204, an
Elasticsearch _bulk gets "errors": false, and an OTLP export gets an empty
200. For each sink, that response means every record was accepted.

    python3 scripts/gcp-stub.py 19701 &
    python3 scripts/gcp-stub.py 19701 cert.pem key.pem &
    DELAY_MS=50 python3 scripts/gcp-stub.py 19701 &

DELAY_MS delays the response to every write. The delay limits how fast a sink
with one request in flight can send. The real endpoint is across a network
and behind a service, but this stub is local and responds at once.

    OUTAGE=5:20 python3 scripts/gcp-stub.py 19701 &

OUTAGE simulates an outage. In this example, every write gets 503, starting
five seconds after the first write and lasting twenty seconds. Each request
runs on its own thread, so a sink with several requests in flight gets
responses in parallel.

With a certificate and its key, the stub also serves over TLS on the next
port (19702 here). The sink sends entries:write there, over TLS as in
production. The metadata server stays on plain HTTP, as it is on a node.

    KEEP=/tmp/bodies python3 scripts/gcp-stub.py 19701 &

KEEP is a directory. The stub writes the first eight request bodies there,
unchanged, so that you can inspect what a sink sends or run measurements on
exactly those bodies. KEEP_FROM=N keeps the eight bodies starting at the Nth
instead. Those are batches from a sink in steady state, not the first
batches after startup.

The token is a fake string. The stub validates nothing, because it is not a
security boundary. It listens on loopback and runs only for one benchmark.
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
    # A response is two writes, the headers and then the body. With Nagle's
    # algorithm, the second write waits until the first is acknowledged. The
    # agent has nothing to send back, so it acknowledges only after forty
    # milliseconds. Every request would then take that long, and the drill
    # would measure this stub instead of the agent.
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
        while n > 0:  # read the body, and discard it unless KEEP wants it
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
