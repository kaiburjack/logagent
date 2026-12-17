#!/usr/bin/env python3
"""Kills and restarts the control-plane replicas and the agent while the
override and LogConfig documents change and pods are created and deleted.
Checks that every written line arrives, that no line arrives that was not
written, and that a line read under rules the agent had received arrives at
the sink those rules name.

  scripts/devpod.sh run "python3 tools/perf/drills/cpdrill.py"
  scripts/devpod.sh run "SECS=300 SEED=7 python3 tools/perf/drills/cpdrill.py"

The test cluster has these parts:

- A stand-in apiserver that holds pods, the override ConfigMap and the
  LogConfig resources. One revision counter stamps every change, as in etcd.
  It serves lists, watches, ConfigMap reads and status patches. Watches send
  bookmarks every few seconds and are closed after a while, as the real
  apiserver does. Each status patch creates a MODIFIED event, as on a real
  apiserver. It is served on two ports: one current, and one LAG seconds
  behind, so that the two control-plane replicas see different points in its
  history.
- Two control-plane replicas (`--control-plane`), each reading one of the two
  views. They are killed (SIGKILL or SIGTERM) and restarted at random, and
  sometimes both are down.
- A TCP proxy in place of the Service. It sends each new connection to a
  random live replica and closes the connection when that replica dies.
- The agent, subscribed through the proxy, killed and restarted as in
  killdrill.py. It ships to three Elasticsearch sinks (a, b, c). One bulk
  stub serves all three and tells them apart by index.

The rules: the agent's own routes send namespace `web` to a and nothing
else, so only LogConfigs route namespace `prod`. `lc-app` sends pods
labelled app=checkout to c. The namespace default `lc-ns` sends the rest of
prod to a or b, and switches between the two from time to time. With
DELETE=1, lc-ns is also deleted and created again from time to time. The
override document sometimes sends pod web-1 to b. Pods are replaced (deleted,
and created again with a new UID). Containers rotate and restart as in
killdrill.py.

Checks:

- lost: a line written and never received. Some lines of prod's unlabelled
  pods are not counted, because the rules allow the agent to drop them. These
  are lines written from READ_LAG seconds before a deletion of lc-ns until
  shortly after the agent received the re-created lc-ns.
- garbled: a line received that was never written.
- misrouted: a line that first arrives at a sink other than the one the
  rules name. A line only counts as misrouted if its rules did not change
  between its write and its arrival, and the agent had received them before
  the write.
  The agent has received a change once a subscription through the proxy, to
  a replica that had read the change, has lasted HOLD seconds. A replica
  reads a change its view's lag plus HEAR seconds after it was made. For a
  labelled pod, the pod's creation is such a change too. Also, the agent run
  that delivered the line must have received its pods from the control
  plane. A run that reaches no control plane reads files without labels once
  its startup grace is over, so a label route then matches none of its lines
  (enrichment never blocks).

Each run writes report.txt in its directory. It lists the timeline of rule
changes and when the agent received each change, the subscriptions, the
missing lines, the misroutes by container instance, and every event in drill
time.

Settings (environment variables, defaults in parentheses): BIN
(build/logagent), SECS (120), RATE (lines per second per pod, 100), ROTATE
(1500), RESTART (3), LAG (4, seconds the second view is behind),
DOC_MIN/DOC_MAX (seconds between document changes, 6/16), DELETE (1),
CHURN_MIN/CHURN_MAX (seconds between pod replacements, 10/30),
KILL_MIN_MS/KILL_MAX_MS/DOWN_MAX_MS/TERM_PCT (for the agent, as in
killdrill.py: 500/6000/1500/20), CP_UP_MIN/CP_UP_MAX/CP_DOWN_MAX (for a
replica, in seconds: 3/25/8), HEAR (3), HOLD (2), READ_LAG (20), DRAIN (120),
SEED (current time), BASE (first of ten ports, 19990), DIR (a temporary
directory under tools/perf/data/work).
"""
import gzip
import http.server
import json
import os
import random
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


def env(name, default):
    v = os.environ.get(name)
    return type(default)(v) if v not in (None, '') else default


BIN = env('BIN', 'build/logagent')
SECS = env('SECS', 120)
RATE = env('RATE', 100)
ROTATE = env('ROTATE', 1500)
RESTART = env('RESTART', 3)
LAG = env('LAG', 4.0)
DOC_MIN = env('DOC_MIN', 6.0)
DOC_MAX = env('DOC_MAX', 16.0)
DELETE = env('DELETE', 1)
CHURN_MIN = env('CHURN_MIN', 10.0)
CHURN_MAX = env('CHURN_MAX', 30.0)
KILL_MIN_MS = env('KILL_MIN_MS', 500)
KILL_MAX_MS = env('KILL_MAX_MS', 6000)
DOWN_MAX_MS = env('DOWN_MAX_MS', 1500)
TERM_PCT = env('TERM_PCT', 20)
CP_UP_MIN = env('CP_UP_MIN', 3.0)
CP_UP_MAX = env('CP_UP_MAX', 25.0)
CP_DOWN_MAX = env('CP_DOWN_MAX', 8.0)
HEAR = env('HEAR', 3.0)
HOLD = env('HOLD', 2.0)
READ_LAG = env('READ_LAG', 20.0)
DRAIN = env('DRAIN', 120)
SEED = env('SEED', int(time.time()))
BASE = env('BASE', 19990)

ES_PORT = BASE
AGENT_TEL = BASE + 1
SVC_PORT = BASE + 2
VIEW_PORTS = (BASE + 3, BASE + 4)
FAN_PORTS = (BASE + 5, BASE + 6)
CP_TEL = (BASE + 7, BASE + 8)
LAGS = (0.0, LAG)
NODE = 'drill-node'
CP_NS = 'logagent-ns'

rng = random.Random(SEED)
net_rng = random.Random(SEED + 1)  # used by the threads that serve connections
T0 = time.time()


def now():
    return time.time() - T0


EVENTS = []  # (seconds since the start, event text), for the report
AGENT_STARTS = []  # start time of each agent run
EVENTS_LOCK = threading.Lock()


def event(what):
    with EVENTS_LOCK:
        EVENTS.append((now(), what))


# ------------------------------------------------------------ apiserver --

class Cluster:
    """The apiserver's objects, stored as a history. Each change is kept with
    its time and revision, so that a view can be served as of any time."""

    def __init__(self):
        self.lock = threading.Lock()
        self.rv = 100
        self.events = {'pods': [], 'lcs': []}  # (t, rv, type, object)
        self.cm = []  # (t, rv, text)
        self.status = {}  # (ns, name) -> status, for the MODIFIED event of a patch
        self.objects = {'pods': {}, 'lcs': {}}  # key -> current object

    def _next(self):
        self.rv += 1
        return self.rv

    def put(self, kind, key, obj, deleted=False):
        with self.lock:
            rv = self._next()
            obj = json.loads(json.dumps(obj))
            obj['metadata']['resourceVersion'] = str(rv)
            have = key in self.objects[kind]
            if deleted:
                if not have:
                    return
                obj = self.objects[kind].pop(key)
                obj = json.loads(json.dumps(obj))
                obj['metadata']['resourceVersion'] = str(rv)
                typ = 'DELETED'
            else:
                typ = 'MODIFIED' if have else 'ADDED'
                self.objects[kind][key] = obj
            self.events[kind].append((now(), rv, typ, obj))

    def set_cm(self, text):
        with self.lock:
            rv = self._next()
            self.cm.append((now(), rv, text))

    def patch_status(self, ns, name, status):
        with self.lock:
            obj = self.objects['lcs'].get((ns, name))
            if obj is None or obj.get('status') == status:
                return obj is not None
            obj = json.loads(json.dumps(obj))
            obj['status'] = status
            rv = self._next()
            obj['metadata']['resourceVersion'] = str(rv)
            self.objects['lcs'][(ns, name)] = obj
            self.events['lcs'].append((now(), rv, 'MODIFIED', obj))
            return True

    # -- state at a given time --
    def visible(self, kind, at):
        with self.lock:
            return [e for e in self.events[kind] if e[0] <= at]

    def revision(self, at):
        with self.lock:
            rv = 100
            for kind in self.events:
                for e in self.events[kind]:
                    if e[0] <= at and e[1] > rv:
                        rv = e[1]
            for t, r, _ in self.cm:
                if t <= at and r > rv:
                    rv = r
            return rv

    def listing(self, kind, at):
        items = {}
        for _, _, typ, obj in self.visible(kind, at):
            key = (obj['metadata'].get('namespace'), obj['metadata']['name'],
                   obj['metadata'].get('uid'))
            if typ == 'DELETED':
                items.pop(key, None)
            else:
                items[key] = obj
        return list(items.values()), self.revision(at)

    def configmap(self, at):
        with self.lock:
            seen = [c for c in self.cm if c[0] <= at]
        return seen[-1] if seen else None


CLUSTER = Cluster()


def view_handler(lag):
    class View(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def reply(self, status, body):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def at(self):
            return now() - lag

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(url.query)
            if url.path.startswith('/api/v1/namespaces/') and '/configmaps/' in url.path:
                cm = CLUSTER.configmap(self.at())
                if cm is None:
                    self.reply(404, '{"kind":"Status","code":404}')
                    return
                self.reply(200, json.dumps({
                    'apiVersion': 'v1', 'kind': 'ConfigMap',
                    'metadata': {'name': 'logagent-overrides', 'namespace': CP_NS,
                                 'resourceVersion': str(cm[1])},
                    'data': {'overrides.yaml': cm[2]}}))
                return
            if url.path == '/api/v1/pods':
                kind, list_kind = 'pods', 'PodList'
            elif url.path == '/apis/logagent.dev/v1alpha1/logconfigs':
                kind, list_kind = 'lcs', 'LogConfigList'
            else:
                self.reply(404, '{"kind":"Status","code":404}')
                return
            if q.get('watch', [''])[0] in ('1', 'true'):
                self.watch(kind, int(q.get('resourceVersion', ['0'])[0] or 0))
                return
            items, rv = CLUSTER.listing(kind, self.at())
            self.reply(200, json.dumps({'kind': list_kind,
                                        'metadata': {'resourceVersion': str(rv)},
                                        'items': items}))

        def watch(self, kind, since):
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.close_connection = True
            ends = time.time() + net_rng.uniform(10, 40)
            bookmark = time.time() + 3
            try:
                while time.time() < ends:
                    out = []
                    for _, rv, typ, obj in CLUSTER.visible(kind, self.at()):
                        if rv > since:
                            out.append(json.dumps({'type': typ, 'object': obj}) + '\n')
                            since = rv
                    if time.time() >= bookmark:
                        bookmark = time.time() + 3
                        rv = max(since, CLUSTER.revision(self.at()))
                        out.append(json.dumps({
                            'type': 'BOOKMARK',
                            'object': {'kind': 'Pod' if kind == 'pods' else 'LogConfig',
                                       'metadata': {'resourceVersion': str(rv)}}}) + '\n')
                        since = rv
                    if out:
                        self.wfile.write(''.join(out).encode())
                        self.wfile.flush()
                    time.sleep(0.1)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_PATCH(self):
            n = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(n)
            parts = urllib.parse.urlparse(self.path).path.split('/')
            # /apis/logagent.dev/v1alpha1/namespaces/<ns>/logconfigs/<name>/status
            if len(parts) == 9 and parts[4] == 'namespaces' and parts[8] == 'status':
                try:
                    status = json.loads(body).get('status')
                except ValueError:
                    self.reply(400, '{"kind":"Status","code":400}')
                    return
                if CLUSTER.patch_status(parts[5], parts[7], status):
                    self.reply(200, '{}')
                    return
            self.reply(404, '{"kind":"Status","code":404}')

        do_PUT = do_PATCH

    return View


# ------------------------------------------------------------- es stub --

class Es:
    def __init__(self):
        self.lock = threading.Lock()
        self.received = []  # (message, index, seconds since the start)


ES = Es()


class EsHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def reply(self, status, body):
        data = body.encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200, '{"version":{"number":"8.15.0"}}')

    def do_POST(self):
        n = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(n)
        if self.headers.get('Content-Encoding') == 'gzip':
            body = gzip.decompress(body)
        lines = body.split(b'\n')
        got = []
        t = now()
        for i in range(0, len(lines) - 1, 2):
            if not lines[i]:
                continue
            action = json.loads(lines[i])
            index = next(iter(action.values())).get('_index')
            doc = json.loads(lines[i + 1])
            got.append((doc.get('message'), index, t))
        with ES.lock:
            ES.received.extend(got)
        self.reply(200, '{"took":1,"errors":false}')


def serve(port, handler):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---------------------------------------------------------------- proxy --

class Proxy:
    """Stands in for the Service. Sends each connection to a random live
    replica."""

    def __init__(self, replicas):
        self.replicas = replicas
        self.lock = threading.Lock()
        self.conns = []  # [start, end or None, replica]
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', SVC_PORT))
        self.sock.listen(64)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            client, _ = self.sock.accept()
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client):
        live = [r for r in self.replicas if r.alive()]
        if not live:
            client.close()
            return
        r = net_rng.choice(live)
        up = socket.socket()
        try:
            up.connect(('127.0.0.1', FAN_PORTS[r.i]))
        except OSError:
            client.close()
            up.close()
            return
        rec = [now(), None, r.i]
        with self.lock:
            self.conns.append(rec)
        r.track(up)
        try:
            pair = {client: up, up: client}
            while True:
                ready, _, _ = select.select(list(pair), [], [], 1.0)
                done = False
                for s in ready:
                    try:
                        data = s.recv(65536)
                    except OSError:
                        data = b''
                    if not data:
                        done = True
                        break
                    pair[s].sendall(data)
                if done:
                    break
        except OSError:
            pass
        finally:
            rec[1] = now()
            r.untrack(up)
            for s in (client, up):
                try:
                    s.close()
                except OSError:
                    pass

    def listed_in_run(self, arrival):
        """Returns whether the agent run that delivered a line arriving at
        `arrival` had received its pods by then. That is true if a
        subscription made by that run had lasted HOLD seconds before
        `arrival`. Until then the run does not know pod labels, because it
        does not trust remembered labels before a list. Once
        enrich.kubernetes.startup_grace is over, a record then skips a label
        route and goes to the rules after it, because enrichment never
        blocks."""
        began = max([s for s in AGENT_STARTS if s <= arrival], default=0.0)
        with self.lock:
            conns = list(self.conns)
        for start, end, _ in conns:
            if start >= began and start + HOLD <= arrival and (end is None or end - start >= HOLD):
                return True
        return False

    def heard(self, change):
        """Returns when the agent received a change made at time `change`, or
        None if it never did. That is the first moment at which a
        subscription to a replica that had read the change has lasted HOLD
        seconds."""
        best = None
        with self.lock:
            conns = list(self.conns)
        for start, end, i in conns:
            ready = max(start, change + LAGS[i] + HEAR)
            if end is None:
                end = float('inf')
            if ready + HOLD <= end:
                h = ready + HOLD
                if best is None or h < best:
                    best = h
        return best


# ------------------------------------------------------------- processes --

class Replica:
    def __init__(self, root, i):
        self.i = i
        self.cfg = os.path.join(root, 'cp%d.yaml' % i)
        with open(self.cfg, 'w') as f:
            f.write('''enrich:
  kubernetes:
    enabled: true
    plaintext: true
    endpoint: "127.0.0.1:%d"
    token_file: "%s/token"
    resync: 5s
control_plane:
  listen: "127.0.0.1:%d"
  keepalive: 1s
  overrides:
    configmap: logagent-overrides
    key: overrides.yaml
    poll: 1s
  logconfigs:
    resync: 5s
sinks:
  - { name: out, type: stdout, path: "%s/cp%d-out.ndjson" }
routes:
  - { match: {}, sinks: [out] }
shutdown: { drain_timeout: 200ms }
''' % (VIEW_PORTS[i], root, FAN_PORTS[i], root, i))
        self.log = open(os.path.join(root, 'cp%d.log' % i), 'ab')
        self.proc = None
        self.starts = 0
        self.kills = 0
        self.terms = 0
        self.died = []
        self.socks = set()
        self.lock = threading.Lock()

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def track(self, s):
        with self.lock:
            self.socks.add(s)

    def untrack(self, s):
        with self.lock:
            self.socks.discard(s)

    def start(self):
        e = dict(os.environ, POD_NAMESPACE=CP_NS)
        self.proc = subprocess.Popen([BIN, '--control-plane', '-c', self.cfg, '-a',
                                      '127.0.0.1:%d' % CP_TEL[self.i], '-l', 'warn'],
                                     stdout=self.log, stderr=self.log, env=e)
        self.starts += 1
        event('replica %d start' % self.i)

    def check_alive(self):
        if self.proc and self.proc.poll() is not None:
            self.died.append(self.proc.returncode)
            self.proc = None

    def stop(self, term):
        self.check_alive()
        if not self.proc:
            return
        event('replica %d %s' % (self.i, 'stop' if term else 'kill'))
        if term:
            self.terms += 1
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=15)
                if self.proc.returncode != 0:
                    self.died.append(self.proc.returncode)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                self.died.append('SIGTERM ignored for 15 s')
        else:
            self.kills += 1
            self.proc.kill()
            self.proc.wait()
        self.proc = None
        # Close the dead replica's connections. Otherwise the proxy's side of
        # them stays open until the agent's idle deadline.
        with self.lock:
            socks = list(self.socks)
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Agent:
    def __init__(self, root):
        self.cfg = os.path.join(root, 'agent.yaml')
        with open(self.cfg, 'w') as f:
            sinks = ''.join('''  - name: %s
    type: elasticsearch
    url: "http://127.0.0.1:%d"
    index: %s
    batch_timeout: 100ms
''' % (s, ES_PORT, s) for s in 'abc')
            f.write('''input:
  pods_dir: "%s/pods"
  start_position: beginning
checkpoint:
  path: "%s/positions"
  interval: 200ms
telemetry:
  listen: "127.0.0.1:%d"
enrich:
  kubernetes:
    enabled: true
    source: control_plane
    startup_grace: 1s
    control_plane:
      endpoint: "127.0.0.1:%d"
      reconnect_min: 100ms
      reconnect_max: 1s
  sink_annotation: ""
sinks:
%sroutes:
  - { match: {namespace: web}, sinks: [a] }
''' % (root, root, AGENT_TEL, SVC_PORT, sinks))
        self.log = open(os.path.join(root, 'agent.log'), 'ab')
        self.proc = None
        self.starts = 0
        self.kills = 0
        self.terms = 0
        self.died = []

    def start(self):
        e = dict(os.environ, NODE_NAME=NODE)
        self.proc = subprocess.Popen([BIN, '-c', self.cfg, '-l', 'warn'], stdout=self.log,
                                     stderr=self.log, env=e)
        self.starts += 1
        AGENT_STARTS.append(now())
        event('agent start')

    def check_alive(self):
        if self.proc and self.proc.poll() is not None:
            self.died.append(self.proc.returncode)
            self.proc = None

    def stop(self, term):
        self.check_alive()
        if not self.proc:
            return
        event('agent %s' % ('stop' if term else 'kill'))
        if term:
            self.terms += 1
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=15)
                if self.proc.returncode != 0:
                    self.died.append(self.proc.returncode)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                self.died.append('SIGTERM ignored for 15 s')
        else:
            self.kills += 1
            self.proc.kill()
            self.proc.wait()
        self.proc = None


# ----------------------------------------------------------------- pods --

def stamp():
    t = time.time()
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + '.%09dZ' % int((t % 1) * 1e9)


class Pod:
    serial = 0

    def __init__(self, root, ns, name, labels):
        Pod.serial += 1
        self.ns, self.name, self.labels = ns, name, labels
        self.uid = '%08x-1111-2222-3333-%012d' % (rng.getrandbits(32), Pod.serial)
        self.root = root
        self.created = now()
        self.obj = {'metadata': {'uid': self.uid, 'namespace': ns, 'name': name,
                                 'labels': labels},
                    'spec': {'nodeName': NODE, 'containers': [{'name': 'app'}]},
                    'status': {'phase': 'Running', 'podIP': '10.0.0.%d' % (Pod.serial % 250)}}
        CLUSTER.put('pods', (ns, name, self.uid), self.obj)
        event('pod %s:%s made' % (name, self.uid[:8]))
        self.dir = os.path.join(root, 'pods', '%s_%s_%s' % (ns, name, self.uid), 'app')
        os.makedirs(self.dir)
        self.inst = 0
        self.seq = 0
        self.since_rotation = 0
        self.rotations = 0
        self.rot_serial = 0
        self.fd = self.open()
        self.lag_fd = None
        self.lag_left = 0

    def delete(self):
        CLUSTER.put('pods', (self.ns, self.name, self.uid), self.obj, deleted=True)
        event('pod %s:%s deleted' % (self.name, self.uid[:8]))
        self.close()

    def path(self):
        return os.path.join(self.dir, '%d.log' % self.inst)

    def open(self):
        return os.open(self.path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)

    def message(self):
        self.seq += 1
        return '%s:%s:%d:%d:%s' % (self.name, self.uid[:8], self.inst, self.seq,
                                   'x' * rng.randint(8, 120))

    def write_line(self, expected):
        fd = self.fd
        if self.lag_fd is not None:
            fd = self.lag_fd
            self.lag_left -= 1
        msg = self.message()
        expected[msg] = (self, now())
        if rng.random() < 0.05:
            cuts = sorted(rng.sample(range(1, len(msg)), 2))
            parts = [msg[a:b] for a, b in zip([0] + cuts, cuts + [len(msg)])]
            for p in parts[:-1]:
                os.write(fd, ('%s stdout P %s\n' % (stamp(), p)).encode())
            os.write(fd, ('%s stdout F %s\n' % (stamp(), parts[-1])).encode())
        else:
            os.write(fd, ('%s stdout F %s\n' % (stamp(), msg)).encode())
        if self.lag_fd is not None and self.lag_left <= 0:
            os.close(self.lag_fd)
            self.lag_fd = None
        self.since_rotation += 1
        if self.since_rotation >= ROTATE:
            self.rotate(expected)

    def rotate(self, expected):
        self.since_rotation = 0
        self.rotations += 1
        if self.rotations % RESTART == 0:
            if self.lag_fd is not None:
                os.close(self.lag_fd)
                self.lag_fd = None
            if rng.random() < 0.5:
                frag = self.message()
                expected[frag] = (self, now())
                os.write(self.fd, ('%s stdout P %s\n' % (stamp(), frag)).encode())
            os.close(self.fd)
            self.inst += 1
            self.fd = self.open()
            return
        self.rot_serial += 1
        aside = '%s.%s-%04d' % (self.path(), time.strftime('%Y%m%d-%H%M%S'), self.rot_serial)
        os.rename(self.path(), aside)
        if self.lag_fd is not None:
            os.close(self.lag_fd)
        self.lag_fd = self.fd
        self.lag_left = rng.randint(0, 5)
        if self.lag_left == 0:
            os.close(self.lag_fd)
            self.lag_fd = None
        self.fd = self.open()

    def close(self):
        if self.lag_fd is not None:
            os.close(self.lag_fd)
            self.lag_fd = None
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def let_go(self, timeline, t):
        """Returns whether the rules allowed a line written at t to be
        dropped. This is true for prod's unlabelled pods while lc-ns was
        deleted (see Timeline.let_go). In the same window it is also true for
        a labelled pod that the agent had not yet received, because the label
        then matches nothing and routing does not wait."""
        if self.ns != 'prod' or not timeline.let_go(t):
            return False
        if self.labels.get('app') != 'checkout':
            return True
        h = PROXY.heard(self.created)
        return h is None or h > t

    def expect(self, timeline, t, arrival):
        """Returns the sink for a line of this pod written at t that first
        arrived at `arrival`. Returns None if the rules do not decide the
        sink."""
        if self.ns == 'web':
            if self.name != 'web-1':
                return 'a'
            return timeline.stable('ovr', t, arrival, lambda on: 'b' if on else 'a')
        if self.labels.get('app') == 'checkout':
            h = PROXY.heard(self.created)
            if h is None or h > t or not PROXY.listed_in_run(arrival):
                return None
            return 'c'
        return timeline.stable('lcns', t, arrival, lambda sink: sink)


SPECS = [('web', 'web-0', {'app': 'web'}), ('web', 'web-1', {'app': 'web'}),
         ('prod', 'checkout-0', {'app': 'checkout'}), ('prod', 'checkout-1', {'app': 'checkout'}),
         ('prod', 'api-0', {'app': 'api'}), ('prod', 'api-1', {'app': 'api'})]


class Writer:
    def __init__(self, root):
        self.root = root
        self.pods = [Pod(root, *s) for s in SPECS]
        self.all = list(self.pods)
        self.expected = {}
        self.stop = threading.Event()
        self.lines = 0
        self.replaced = 0
        self.next_churn = now() + rng.uniform(CHURN_MIN, CHURN_MAX)

    def run(self):
        tick = 0.01
        owed = 0.0
        while not self.stop.is_set():
            started = time.time()
            owed += RATE * tick
            n = int(owed)
            owed -= n
            for _ in range(n):
                for p in self.pods:
                    p.write_line(self.expected)
                    self.lines += 1
            if now() >= self.next_churn:
                self.next_churn = now() + rng.uniform(CHURN_MIN, CHURN_MAX)
                k = rng.randrange(len(self.pods))
                old = self.pods[k]
                old.delete()
                self.pods[k] = Pod(self.root, old.ns, old.name, old.labels)
                self.all.append(self.pods[k])
                self.replaced += 1
            spent = time.time() - started
            if spent < tick:
                time.sleep(tick - spent)
        for p in self.pods:
            p.close()


# ------------------------------------------------------------ documents --

def lc_object(name, uid, selector, sink, generation):
    spec = {'routes': [{'sinks': [sink]}]}
    if selector:
        spec['selector'] = {'matchLabels': selector}
    return {'apiVersion': 'logagent.dev/v1alpha1', 'kind': 'LogConfig',
            'metadata': {'uid': uid, 'namespace': 'prod', 'name': name,
                         'generation': generation},
            'spec': spec}


class Timeline:
    """Stores each rule's value over time as a list of (since, value)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.values = {}

    def set(self, key, value):
        with self.lock:
            self.values.setdefault(key, []).append((now(), value))
        event('%s=%s' % (key, value))

    def changes(self, key):
        with self.lock:
            return list(self.values.get(key, []))

    def stable(self, key, t, arrival, sink_of):
        ch = self.changes(key)
        since, value, nxt = None, None, None
        for i, (c, v) in enumerate(ch):
            if c <= t:
                since, value = c, v
                nxt = ch[i + 1][0] if i + 1 < len(ch) else None
        if since is None or (nxt is not None and nxt <= arrival):
            return None
        h = PROXY.heard(since)
        if h is None or h > t:
            return None
        return sink_of(value) if value is not None else None

    def let_go(self, t):
        """Returns whether a line of prod's unlabelled pods written at t may
        have been dropped. That is true if lc-ns was deleted at t, was deleted
        up to READ_LAG seconds after t, or had been created again but the
        agent had not yet received it."""
        ch = self.changes('lcns')
        for i, (c, v) in enumerate(ch):
            if v is not None:
                continue
            back = ch[i + 1][0] if i + 1 < len(ch) else float('inf')
            heard = PROXY.heard(back) if back != float('inf') else None
            until = (heard if heard is not None else float('inf')) + 1.0
            if c - READ_LAG <= t <= until:
                return True
        return False


class Documents:
    def __init__(self, timeline):
        self.tl = timeline
        self.gen = 1
        self.sink = 'a'
        self.present = True
        self.override = False
        self.changes = 0
        self.made = 1  # lc-ns gets a new uid each time it is created
        CLUSTER.put('lcs', ('prod', 'lc-app'),
                    lc_object('lc-app', 'lc-app-1', {'app': 'checkout'}, 'c', 1))
        CLUSTER.put('lcs', ('prod', 'lc-ns'), lc_object('lc-ns', 'lc-ns-1', None, 'a', 1))
        CLUSTER.set_cm('')
        self.tl.set('lcns', 'a')
        self.tl.set('ovr', False)

    def change(self):
        self.changes += 1
        r = rng.random()
        if r < 0.5 or (not DELETE and r < 0.8):
            if not self.present:
                return self.change_presence()
            self.sink = 'b' if self.sink == 'a' else 'a'
            self.gen += 1
            CLUSTER.put('lcs', ('prod', 'lc-ns'),
                        lc_object('lc-ns', 'lc-ns-%d' % self.made, None, self.sink, self.gen))
            self.tl.set('lcns', self.sink)
        elif r < 0.8:
            self.override = not self.override
            text = ('overrides:\n  - match: {namespace: web, pod: web-1}\n    sinks: [b]\n'
                    if self.override else '')
            CLUSTER.set_cm(text)
            self.tl.set('ovr', self.override)
        else:
            self.change_presence()

    def change_presence(self):
        if self.present:
            CLUSTER.put('lcs', ('prod', 'lc-ns'), {'metadata': {'name': 'lc-ns'}}, deleted=True)
            self.present = False
            self.tl.set('lcns', None)
        else:
            self.made += 1
            self.gen = 1
            CLUSTER.put('lcs', ('prod', 'lc-ns'),
                        lc_object('lc-ns', 'lc-ns-%d' % self.made, None, self.sink, self.gen))
            self.present = True
            self.tl.set('lcns', self.sink)


# ---------------------------------------------------------------- drill --

PROXY = None


def main():
    global PROXY
    base = os.path.join('tools', 'perf', 'data', 'work')
    os.makedirs(base, exist_ok=True)
    root = os.environ.get('DIR') or tempfile.mkdtemp(prefix='cpdrill-', dir=base)
    root = os.path.abspath(root)
    print('cpdrill: started at %s (drill time 0)' % time.strftime('%Y-%m-%dT%H:%M:%S',
                                                               time.gmtime(T0)))
    print('cpdrill: seed %d, %d s, %d pods at %d lines/s, lag %.1f s, documents every %.0f-%.0f s, '
          'delete %s, in %s' % (SEED, SECS, len(SPECS), RATE, LAG, DOC_MIN, DOC_MAX,
                                'on' if DELETE else 'off', root), flush=True)
    with open(os.path.join(root, 'token'), 'w') as f:
        f.write('drill-token\n')

    timeline = Timeline()
    docs = Documents(timeline)
    # The agent's own pod. The control plane finds a subscriber's node by its
    # address, and every connection through the proxy comes from 127.0.0.1.
    CLUSTER.put('pods', (CP_NS, 'logagent-drill', 'agent'), {
        'metadata': {'uid': 'a9e17000-1111-2222-3333-000000000000', 'namespace': CP_NS,
                     'name': 'logagent-drill', 'labels': {'app': 'logagent'}},
        'spec': {'nodeName': NODE, 'containers': [{'name': 'agent'}]},
        'status': {'phase': 'Running', 'podIP': '127.0.0.1'}})
    for i, port in enumerate(VIEW_PORTS):
        serve(port, view_handler(LAGS[i]))
    serve(ES_PORT, EsHandler)
    replicas = [Replica(root, i) for i in range(2)]
    PROXY = Proxy(replicas)
    writer = Writer(root)
    for r in replicas:
        r.start()
    time.sleep(1.5)
    agent = Agent(root)
    agent.start()
    wt = threading.Thread(target=writer.run, daemon=True)
    wt.start()

    end = time.time() + SECS
    next_doc = time.time() + rng.uniform(DOC_MIN, DOC_MAX)
    next_agent = time.time() + rng.uniform(KILL_MIN_MS, KILL_MAX_MS) / 1000
    agent_back = None
    cp_next = [time.time() + rng.uniform(CP_UP_MIN, CP_UP_MAX) for _ in replicas]
    both_down = 0.0
    while time.time() < end:
        t = time.time()
        if t >= next_doc:
            docs.change()
            next_doc = t + rng.uniform(DOC_MIN, DOC_MAX)
        agent.check_alive()
        if agent_back is None and t >= next_agent:
            agent.stop(rng.randrange(100) < TERM_PCT)
            agent_back = t + rng.uniform(0, DOWN_MAX_MS) / 1000
        if agent_back is not None and t >= agent_back:
            agent.start()
            agent_back = None
            next_agent = t + rng.uniform(KILL_MIN_MS, KILL_MAX_MS) / 1000
        for i, r in enumerate(replicas):
            r.check_alive()
            if t < cp_next[i]:
                continue
            if r.proc:
                r.stop(rng.random() < 0.5)
                cp_next[i] = t + rng.uniform(0.3, CP_DOWN_MAX)
            else:
                r.start()
                cp_next[i] = t + rng.uniform(CP_UP_MIN, CP_UP_MAX)
        if not any(r.proc for r in replicas):
            both_down += 0.05
        time.sleep(0.05)

    writer.stop.set()
    wt.join()
    print('cpdrill: writing stopped after %d lines; %d pods replaced, %d document changes; '
          'draining' % (writer.lines, writer.replaced, docs.changes), flush=True)
    for r in replicas:
        r.check_alive()
        if not r.proc:
            r.start()
    agent.check_alive()
    if not agent.proc:
        agent.start()

    def owed():
        with ES.lock:
            got = {m for m, _, _ in ES.received}
        return [m for m, (p, t) in writer.expected.items()
                if m not in got and not p.let_go(timeline, t)]

    deadline = time.time() + DRAIN
    missing = owed()
    while missing and time.time() < deadline:
        time.sleep(1)
        missing = owed()
    agent.stop(True)
    for r in replicas:
        r.stop(True)

    with ES.lock:
        received = list(ES.received)
    first = {}
    for m, index, t in received:
        if m not in first:
            first[m] = (index, t)
    garbled = [m for m in first if m not in writer.expected]
    misrouted = []
    checked = 0
    by_kind = {}
    for m, (index, t_arr) in first.items():
        if m not in writer.expected:
            continue
        p, t = writer.expected[m]
        want = p.expect(timeline, t, t_arr)
        if want is None:
            continue
        checked += 1
        kind = p.name if p.name == 'web-1' else p.labels.get('app')
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if index != want:
            misrouted.append((m, t, t_arr, index, want))
    let_go = sum(1 for m, (p, t) in writer.expected.items()
                 if m not in first and p.let_go(timeline, t))
    replays = len(received) - len(first)

    report = os.path.join(root, 'report.txt')
    with open(report, 'w') as f:
        f.write('timeline:\n')
        for key in ('lcns', 'ovr'):
            for c, v in timeline.changes(key):
                f.write('  %8.2f %s=%s heard %s\n' % (c, key, v, PROXY.heard(c)))
        f.write('connections:\n')
        for s, e, i in PROXY.conns:
            f.write('  %8.2f-%s replica %d\n' % (s, '%.2f' % e if e is not None else 'open', i))
        f.write('missing (%d):\n' % len(missing))
        for m in sorted(missing, key=lambda m: writer.expected[m][1])[:200]:
            f.write('  %8.2f %s\n' % (writer.expected[m][1], m[:60]))
        f.write('misrouted (%d), by container instance:\n' % len(misrouted))
        groups = {}
        for m, t, a, got, want in misrouted:
            k = (':'.join(m.split(':')[:3]), got, want)
            g = groups.setdefault(k, [t, t, a, a, 0])
            g[0], g[1] = min(g[0], t), max(g[1], t)
            g[2], g[3] = min(g[2], a), max(g[3], a)
            g[4] += 1
        for (inst, got, want), (t0, t1, a0, a1, n) in sorted(groups.items(),
                                                             key=lambda kv: kv[1][0]):
            f.write('  %s: %d at %s, belong in %s; written %.2f-%.2f, arrived %.2f-%.2f\n'
                    % (inst, n, got, want, t0, t1, a0, a1))
        f.write('events:\n')
        with EVENTS_LOCK:
            for t, what in EVENTS:
                f.write('  %8.2f %s\n' % (t, what))
        f.write('garbled (%d):\n' % len(garbled))
        for m in garbled[:50]:
            f.write('  %r\n' % (m[:120] if m else m))

    print('cpdrill: agent %d starts, %d kills, %d stops; replicas %s; both down %.1f s'
          % (agent.starts, agent.kills, agent.terms,
             ', '.join('%d starts/%d kills/%d stops' % (r.starts, r.kills, r.terms)
                       for r in replicas), both_down))
    print('cpdrill: %d messages written, %d received (%d replays), %d let go by the rules, '
          'missing %d, garbled %d, %d routes checked (%s), misrouted %d'
          % (len(writer.expected), len(received), replays, let_go, len(missing), len(garbled),
             checked, ', '.join('%s %d' % kv for kv in sorted(by_kind.items())),
             len(misrouted)))
    died = agent.died + [d for r in replicas for d in r.died]
    if died:
        print('cpdrill: exits nobody asked for: %s' % died)
    print('cpdrill: report in %s' % report)
    ok = not missing and not garbled and not misrouted and not died
    print('cpdrill: %s' % ('PASS' if ok else 'FAIL'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
