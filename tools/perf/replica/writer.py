#!/usr/bin/env python3
# Writes lines from a corpus to the busy container's log at RATE lines/s (one
# write per line, as containerd does). Writes one line to each quiet
# container's log every QUIET seconds.
# usage: writer.py corpus busy.log rate secs quiet_secs quiet.log...
import os, sys, time
corpus, busy, rate, secs, quiet = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
quiet_logs = sys.argv[6:]
lines = [l + b'\n' for l in open(corpus, 'rb').read().split(b'\n') if l]
fd = os.open(busy, os.O_WRONLY | os.O_APPEND)
qfds = [os.open(q, os.O_WRONLY | os.O_APPEND) for q in quiet_logs]
start, n, qn = time.monotonic(), 0, 0
def stamp():
    t = time.time(); return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + '.%09dZ' % int((t % 1) * 1e9)
while True:
    now = time.monotonic() - start
    if now >= secs:
        break
    while n < int(now * rate):
        os.write(fd, lines[n % len(lines)])
        n += 1
    if quiet > 0 and qfds:
        while qn < int(now * len(qfds) / quiet):
            q = qfds[qn % len(qfds)]
            os.write(q, ('%s stderr F I1128 16:48:02.602903       1 controller.go:42] "quiet line" n=%d\n' % (stamp(), qn)).encode())
            qn += 1
    time.sleep(0.0005)
