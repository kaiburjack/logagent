#!/usr/bin/env python3
# HTTPS stub for one TLS version and cipher suite. It responds to an
# Elasticsearch _bulk request and counts the documents.
# usage: stub.py port cert key version(1.2|1.3) suite countfile
import os, ssl, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, cert, key, ver, suite, countfile = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
docs = [0]; seen = []
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"; disable_nagle_algorithm = True
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); body = self.rfile.read(n)
        docs[0] += body.count(b'"create"')
        if not seen: seen.append(self.connection.cipher()[0])
        open(countfile, "w").write("%d %s\n" % (docs[0], seen[0]))
        b = b'{"took":1,"errors":false}'
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        b = b'{"version":{"number":"8.15.0"}}'
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
if ver == "1.2":
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2; ctx.set_ciphers(suite)
else:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
srv = ThreadingHTTPServer(("127.0.0.1", port), H); srv.socket = ctx.wrap_socket(srv.socket, server_side=True); srv.serve_forever()
