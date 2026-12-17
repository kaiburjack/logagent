#!/usr/bin/env python3
"""Kills the agent at random while containers write, rotate and restart.
Checks that every written line arrived at least once, and that no line arrived
that was not written.

  scripts/devpod.sh run "python3 tools/perf/drills/killdrill.py"
  scripts/devpod.sh run "SECS=300 PODS=8 RATE=400 OUTAGE=1 python3 tools/perf/drills/killdrill.py"

The containers write their logs the way the runtime and the kubelet do:
- Lines are in CRI format. Some are split into partial (P) fragments that end
  with a full (F) fragment. Some are written in two write() calls with a
  pause between them.
- A rotation renames N.log, and the writer keeps writing to the old inode for
  a moment before it opens the new N.log.
- A container restart starts (N+1).log. Sometimes the old instance's last
  line is left as a P fragment that no F fragment ever ends, as when a
  container dies in the middle of a line.
Rotated files are kept. No agent can read a file that the kubelet deletes
while the agent is down, so the drill only checks that no readable line is
lost.

The agent ships everything to an Elasticsearch bulk stub. The drill kills it
with SIGKILL at random intervals (and sometimes stops it with SIGTERM), keeps
it down for a random time, and starts it again. With OUTAGE=1 the stub also
rejects every request (503) for random periods. At the end the writing stops,
and the agent runs until everything has arrived or DRAIN seconds pass. Then
the drill reports the missing lines (lost), the lines that arrived but were
never written (garbled), and how many lines arrived more than once (replays,
which at-least-once delivery allows).

With MULTILINE=1 a container also writes stack traces: a head line and up to
five frames that start with a tab, in one write, joined by `multiline:
indented`. Each trace must arrive as one whole record. A head without its
frames, or a frame on its own, counts as garbled. With OVERLAP (a percentage
of the stops), the next agent starts as soon as the old one receives SIGTERM,
as a pod that replaces a terminating pod does. The new agent waits for the
old agent's lock on the saved positions, and the two together must neither lose
nor garble a line.

Settings (environment variables, defaults in parentheses): BIN
(build/logagent), SECS (120), PODS (4), RATE (lines per second per container,
200), ROTATE (lines between rotations, 1500), RESTART (rotations between
container restarts, 3), KILL_MIN_MS (300), KILL_MAX_MS (4000), DOWN_MAX_MS
(1500), TERM_PCT (15), OUTAGE (0), MULTILINE (0), OVERLAP (0, the percentage
of stops that overlap), DRAIN (120), SEED (current time), PORT (19996),
TELEMETRY (127.0.0.1:19995), DIR (a temporary directory under
tools/perf/data/work).
"""
import gzip
import http.server
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time


def env(name, default):
    v = os.environ.get(name)
    return type(default)(v) if v not in (None, '') else default


BIN = env('BIN', 'build/logagent')
SECS = env('SECS', 120)
PODS = env('PODS', 4)
RATE = env('RATE', 200)
ROTATE = env('ROTATE', 1500)
RESTART = env('RESTART', 3)
KILL_MIN_MS = env('KILL_MIN_MS', 300)
KILL_MAX_MS = env('KILL_MAX_MS', 4000)
DOWN_MAX_MS = env('DOWN_MAX_MS', 1500)
TERM_PCT = env('TERM_PCT', 15)
OUTAGE = env('OUTAGE', 0)
MULTILINE = env('MULTILINE', 0)
OVERLAP = env('OVERLAP', 0)
DRAIN = env('DRAIN', 120)
SEED = env('SEED', int(time.time()))
PORT = env('PORT', 19996)
TELEMETRY = env('TELEMETRY', '127.0.0.1:19995')

rng = random.Random(SEED)


# ------------------------------------------------------------------ stub --

class Stub:
    def __init__(self):
        self.lock = threading.Lock()
        self.received = []  # every message, in arrival order
        self.down = False
        self.requests = 0
        self.refused = 0


STUB = Stub()


class Handler(http.server.BaseHTTPRequestHandler):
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
        with STUB.lock:
            STUB.requests += 1
            if STUB.down:
                STUB.refused += 1
                down = True
            else:
                down = False
        if down:
            self.reply(503, '{"error":"drill outage"}')
            return
        messages = []
        lines = body.split(b'\n')
        for i in range(1, len(lines), 2):  # action line, then the document
            if not lines[i]:
                continue
            doc = json.loads(lines[i])
            messages.append(doc.get('message'))
        with STUB.lock:
            STUB.received.extend(messages)
        self.reply(200, '{"took":1,"errors":false}')


def serve():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --------------------------------------------------------------- writers --

def ts():
    t = time.time()
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + '.%09dZ' % int((t % 1) * 1e9)


class Container:
    def __init__(self, root, i):
        uid = '0000%04d-1111-2222-3333-444455556666' % i
        self.name = 'pod%d' % i
        self.dir = os.path.join(root, 'pods', 'drill_%s_%s' % (self.name, uid), 'app')
        os.makedirs(self.dir)
        self.inst = 0
        self.seq = 0
        self.since_rotation = 0
        self.rotations = 0
        self.rot_serial = 0
        self.fd = self.open()
        self.lag_fd = None  # the old inode, still written for a moment after a rotation
        self.lag_left = 0

    def path(self):
        return os.path.join(self.dir, '%d.log' % self.inst)

    def open(self):
        return os.open(self.path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)

    def message(self):
        self.seq += 1
        fill = 'x' * rng.randint(8, 180)
        return '%s:%d:%d:%s' % (self.name, self.inst, self.seq, fill)

    def write_line(self, expected):
        fd = self.fd
        if self.lag_fd is not None:
            fd = self.lag_fd
            self.lag_left -= 1
        msg = self.message()
        if MULTILINE and rng.random() < 0.2:
            # A stack trace: head and frames in one write, one record.
            lines = [msg] + ['\tat frame%d(%s)' % (j, msg[:24])
                             for j in range(rng.randint(1, 5))]
            expected.add('\n'.join(lines))
            os.write(fd, ''.join('%s stdout F %s\n' % (ts(), l) for l in lines).encode())
            self.wrote(expected)
            return
        expected.add(msg)
        if rng.random() < 0.05:
            # Split into P fragments ended by an F.
            cuts = sorted(rng.sample(range(1, len(msg)), min(2, len(msg) - 1)))
            parts = [msg[a:b] for a, b in zip([0] + cuts, cuts + [len(msg)])]
            for p in parts[:-1]:
                os.write(fd, ('%s stdout P %s\n' % (ts(), p)).encode())
            os.write(fd, ('%s stdout F %s\n' % (ts(), parts[-1])).encode())
        elif rng.random() < 0.02:
            # Torn line: written in two parts with a pause between them.
            line = ('%s stdout F %s\n' % (ts(), msg)).encode()
            k = rng.randint(1, len(line) - 1)
            os.write(fd, line[:k])
            time.sleep(0.003)
            os.write(fd, line[k:])
        else:
            os.write(fd, ('%s stdout F %s\n' % (ts(), msg)).encode())
        self.wrote(expected)

    def wrote(self, expected):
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
            self.restart(expected)
            return
        self.rot_serial += 1
        aside = '%s.%s-%04d' % (self.path(), time.strftime('%Y%m%d-%H%M%S'), self.rot_serial)
        os.rename(self.path(), aside)
        if self.lag_fd is not None:
            os.close(self.lag_fd)
        # The runtime keeps writing to the renamed file for a moment.
        self.lag_fd = self.fd
        self.lag_left = rng.randint(0, 5)
        if self.lag_left == 0:
            os.close(self.lag_fd)
            self.lag_fd = None
        self.fd = self.open()

    def restart(self, expected):
        if self.lag_fd is not None:
            os.close(self.lag_fd)
            self.lag_fd = None
        if rng.random() < 0.5:
            # Died in the middle of a line: a P fragment that no F fragment ends.
            frag = self.message()
            expected.add(frag)
            os.write(self.fd, ('%s stdout P %s\n' % (ts(), frag)).encode())
        os.close(self.fd)
        self.inst += 1
        self.fd = self.open()

    def close(self):
        if self.lag_fd is not None:
            os.close(self.lag_fd)
        os.close(self.fd)


class Writer:
    def __init__(self, root):
        self.containers = [Container(root, i) for i in range(PODS)]
        self.expected = set()
        self.stop = threading.Event()
        self.lines = 0

    def run(self):
        tick = 0.01
        per_tick = RATE * tick
        owed = 0.0
        while not self.stop.is_set():
            started = time.time()
            owed += per_tick
            n = int(owed)
            owed -= n
            for _ in range(n):
                for c in self.containers:
                    c.write_line(self.expected)
                    self.lines += 1
            spent = time.time() - started
            if spent < tick:
                time.sleep(tick - spent)
        for c in self.containers:
            c.close()


# ----------------------------------------------------------------- agent --

def config(root):
    path = os.path.join(root, 'config.yaml')
    with open(path, 'w') as f:
        f.write('''input:
  pods_dir: "%s/pods"
  start_position: beginning
%s
checkpoint:
  path: "%s/positions"
  interval: 200ms
telemetry:
  listen: "%s"
sinks:
  - name: es
    type: elasticsearch
    url: "http://127.0.0.1:%d"
    index: logs-drill
    batch_timeout: 100ms
routes:
  - { match: {}, sinks: [es] }
''' % (root, 'parse:\n  multiline:\n    default: indented' if MULTILINE else '', root, TELEMETRY,
         PORT))
    return path


class Agent:
    def __init__(self, root, cfg):
        self.cfg = cfg
        self.log = open(os.path.join(root, 'agent.log'), 'ab')
        self.proc = None
        self.starts = 0
        self.kills = 0
        self.terms = 0
        self.overlaps = 0
        self.died = []  # unexpected exits and failed stops

    def start(self):
        self.proc = subprocess.Popen([BIN, '-c', self.cfg, '-l', 'warn'], stdout=self.log,
                                     stderr=self.log)
        self.starts += 1

    def check_alive(self):
        if self.proc and self.proc.poll() is not None:
            self.died.append(self.proc.returncode)
            self.proc = None

    def overlap(self):
        """Sends SIGTERM to the agent and starts the next one at once."""
        self.check_alive()
        if not self.proc:
            self.start()
            return
        old = self.proc
        self.terms += 1
        self.overlaps += 1
        old.send_signal(signal.SIGTERM)
        self.start()
        try:
            old.wait(timeout=15)
            if old.returncode != 0:
                self.died.append(old.returncode)
        except subprocess.TimeoutExpired:
            old.kill()
            old.wait()
            self.died.append('SIGTERM ignored for 15 s')

    def kill(self, term):
        self.check_alive()
        if not self.proc:
            return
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


# ----------------------------------------------------------------- drill --

def outages(stop):
    while not stop.is_set():
        stop.wait(rng.uniform(1, 8))
        with STUB.lock:
            STUB.down = True
        stop.wait(rng.uniform(0.5, 6))
        with STUB.lock:
            STUB.down = False


def main():
    base = os.path.join('tools', 'perf', 'data', 'work')
    os.makedirs(base, exist_ok=True)
    root = os.environ.get('DIR') or tempfile.mkdtemp(prefix='killdrill-', dir=base)
    root = os.path.abspath(root)
    print('killdrill: seed %d, %d s, %d pods at %d lines/s, rotate every %d, restart every %d '
          'rotations, outage %s, multiline %s, overlap %d%%, in %s'
          % (SEED, SECS, PODS, RATE, ROTATE, RESTART, 'on' if OUTAGE else 'off',
             'on' if MULTILINE else 'off', OVERLAP, root), flush=True)
    serve()
    writer = Writer(root)
    cfg = config(root)
    agent = Agent(root, cfg)

    wt = threading.Thread(target=writer.run)
    wt.start()
    stop_outages = threading.Event()
    if OUTAGE:
        threading.Thread(target=outages, args=(stop_outages,), daemon=True).start()

    deadline = time.time() + SECS
    agent.start()
    while time.time() < deadline:
        time.sleep(rng.uniform(KILL_MIN_MS, KILL_MAX_MS) / 1000)
        term = rng.randrange(100) < TERM_PCT
        if term and rng.randrange(100) < OVERLAP:
            agent.overlap()
            continue
        agent.kill(term=term)
        time.sleep(rng.uniform(0, DOWN_MAX_MS) / 1000)
        agent.start()

    writer.stop.set()
    wt.join()
    stop_outages.set()
    with STUB.lock:
        STUB.down = False
    expected = writer.expected
    print('killdrill: writing stopped after %d lines (%d messages); %d starts, %d kills, %d '
          'stops (%d overlapped); draining' % (writer.lines, len(expected), agent.starts,
                                               agent.kills, agent.terms, agent.overlaps),
          flush=True)

    drained = time.time() + DRAIN
    while time.time() < drained:
        with STUB.lock:
            have = set(STUB.received)
        if expected <= have:
            break
        agent.check_alive()
        if not agent.proc:
            agent.start()
        time.sleep(1)
    time.sleep(2)  # let requests still in flight arrive
    agent.kill(term=True)

    with STUB.lock:
        received = list(STUB.received)
        requests, refused = STUB.requests, STUB.refused
    have = set(received)
    missing = sorted(expected - have)
    garbled = sorted(m for m in have - expected)
    dups = len(received) - len(have)
    print('killdrill: %d received (%d distinct, %d replayed), %d requests (%d refused)'
          % (len(received), len(have), dups, requests, refused))
    print('killdrill: missing %d, garbled %d, unexpected exits %s'
          % (len(missing), len(garbled), agent.died or 'none'))
    for m in missing[:20]:
        print('  missing: %s' % m[:100])
    for m in garbled[:20]:
        print('  garbled: %r' % (m[:100] if isinstance(m, str) else m))
    with open(os.path.join(root, 'missing.txt'), 'w') as f:
        f.write('\n'.join(missing))
    with open(os.path.join(root, 'garbled.txt'), 'w') as f:
        f.write('\n'.join(repr(m) for m in garbled))
    ok = not missing and not garbled and not agent.died
    print('killdrill: %s' % ('PASS' if ok else 'FAIL'))
    if ok and not os.environ.get('KEEP'):
        shutil.rmtree(root)
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
