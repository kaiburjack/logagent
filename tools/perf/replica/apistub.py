#!/usr/bin/env python3
# A stand-in apiserver for the drill. It serves the pod list of one node, and
# a watch that stays open and sends no events.
# usage: apistub.py <port> <pods.json>
import json, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, pods = int(sys.argv[1]), json.load(open(sys.argv[2]))
pods['metadata'] = {'resourceVersion': '1000'}
LIST = json.dumps(pods).encode()
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    disable_nagle_algorithm = True
    def log_message(self, *a): pass
    def do_GET(self):
        if 'watch=1' in self.path or 'watch=true' in self.path:
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            self.wfile.flush()
            try:
                while True:
                    time.sleep(3600)
            except Exception:
                return
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(LIST)))
        self.end_headers()
        self.wfile.write(LIST)
ThreadingHTTPServer.daemon_threads = True
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
