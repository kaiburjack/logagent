import bisect
import collections
import ctypes
import fcntl
import mmap
import os
import signal
import socket
import struct
import subprocess
import sys
from pathlib import Path


def send_event():
    libc = ctypes.CDLL(None, use_errno=True)
    number = {"aarch64": 241, "x86_64": 298}[os.uname().machine]
    disabled_user_only = 1 | (1 << 5) | (1 << 6)
    attr = struct.pack("IIQQQQQ", 1, 64, 1, 100000, 1, 0, disabled_user_only) + bytes(16)
    word = ctypes.c_long
    fd = libc.syscall(number, attr, word(0), word(-1), word(-1), word(8))
    if fd < 0:
        os.write(2, f"perf_event_open: {os.strerror(ctypes.get_errno())}\n".encode())
        os._exit(1)
    socket.send_fds(sender, [b"x"], [fd])
    sender.close()


def report(ring, base, binary, output):
    symbols = {}
    for line in subprocess.check_output(["nm", "-nS", binary], text=True).splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[2] in ("t", "T", "W", "w"):
            symbols[int(fields[0], 16)] = (int(fields[1], 16), fields[3])
    if not symbols:
        raise SystemExit("Use an unstripped static PIE")
    starts = sorted(symbols)
    counts = collections.Counter()
    head, tail, offset, size = struct.unpack_from("QQQQ", ring, 1024)
    if head >= size:
        raise SystemExit("Sample buffer full, reduce LINES")
    while tail < head:
        kind, _, length = struct.unpack_from("IHH", ring, offset + tail)
        if kind == 9:
            pc = struct.unpack_from("Q", ring, offset + tail + 8)[0] - base
            start = starts[bisect.bisect_right(starts, pc) - 1]
            width, name = symbols[start]
            counts[name if 0 <= pc - start < width else "other"] += 1
        tail += length
    if not counts:
        raise SystemExit("No user-space samples")
    total = counts.total()
    with open(output, "w") as f:
        print(total, "user-space task-clock samples", file=f)
        for name, count in counts.most_common():
            print(f"{100 * count / total:5.1f}% {count:7d} {name}", file=f)


if len(sys.argv) < 3:
    raise SystemExit("usage: task-clock.py OUTPUT STATIC-PIE [ARG ...]")

output, binary = sys.argv[1:3]
receiver, sender = socket.socketpair()
with receiver, sender:
    child = subprocess.Popen(sys.argv[2:], pass_fds=(sender.fileno(),), preexec_fn=send_event)
    sender.close()
    signal.signal(signal.SIGTERM, lambda sig, frame: child.terminate())
    try:
        fds = socket.recv_fds(receiver, 1, 1)[1]
        if not fds:
            raise SystemExit("Failed to open task-clock event")
        fd = fds[0]
        with mmap.mmap(fd, 1025 * mmap.PAGESIZE) as ring:
            maps = Path(f"/proc/{child.pid}/maps").read_text().splitlines()
            base = next(int(line.split("-")[0], 16) for line in maps
                        if line.split()[-1] == os.path.realpath(binary))
            fcntl.ioctl(fd, 0x2400, 0)
            os.close(fd)
            code = child.wait()
            report(ring, base, binary, output)
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait()
sys.exit(code)
