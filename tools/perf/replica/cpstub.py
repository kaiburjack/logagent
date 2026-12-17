#!/usr/bin/env python3
# A stand-in control plane for the drill. It serves one subscription stream
# that sends the override document (empty), the LogConfig document, the node's
# pods and SYNCED, and then a KEEPALIVE every 20 s.
# usage: cpstub.py <port> <pods.json> <logconfig>
import json, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, pods, lc = int(sys.argv[1]), json.load(open(sys.argv[2])), open(sys.argv[3]).read()
def frames():
    yield {'type': 'ADDED', 'kind': 'Override', 'resourceVersion': '1', 'object': {'text': ''}}
    yield {'type': 'ADDED', 'kind': 'LogConfig', 'resourceVersion': '1', 'object': {'text': lc}}
    for p in pods['items']:
        yield {'type': 'ADDED', 'kind': 'Pod', 'object': p}
    yield {'type': 'SYNCED', 'kind': 'Pod', 'resourceVersion': '1000'}
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    disable_nagle_algorithm = True
    def log_message(self, *a): pass
    def chunk(self, b):
        self.wfile.write(b'%x\r\n%s\r\n' % (len(b), b)); self.wfile.flush()
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ndjson')
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()
        try:
            for f in frames():
                self.chunk(json.dumps(f).encode() + b'\n')
            while True:
                time.sleep(20)
                self.chunk(b'{"type":"KEEPALIVE"}\n')
        except Exception:
            return
ThreadingHTTPServer.daemon_threads = True
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
