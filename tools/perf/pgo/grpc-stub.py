#!/usr/bin/env python3
import socketserver
import struct
import sys

DATA, HEADERS, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 4, 6, 7, 8
END_STREAM, ACK, END_HEADERS = 1, 1, 4
PREFACE = 24


def literal(name, value):
    return bytes([0, len(name)]) + name + bytes([len(value)]) + value


RESPONSE = b"\x88" + literal(b"content-type", b"application/grpc")
TRAILERS = literal(b"grpc-status", b"0")
EMPTY_MESSAGE = bytes(5)


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + struct.pack(">BBI", kind, flags, stream) + payload


class Connection(socketserver.StreamRequestHandler):
    disable_nagle_algorithm = True

    def handle(self):
        if len(self.rfile.read(PREFACE)) < PREFACE:
            return
        self.wfile.write(frame(SETTINGS, 0, 0))
        while head := self.rfile.read(9):
            size = int.from_bytes(head[:3])
            kind, flags, stream = struct.unpack(">BBI", head[3:])
            payload = self.rfile.read(size)
            if kind == SETTINGS and not flags & ACK:
                self.wfile.write(frame(SETTINGS, ACK, 0))
            elif kind == PING and not flags & ACK:
                self.wfile.write(frame(PING, ACK, 0, payload))
            elif kind == GOAWAY:
                return
            elif kind == DATA and size:
                grant = struct.pack(">I", size)
                self.wfile.write(frame(WINDOW_UPDATE, 0, 0, grant) +
                                 frame(WINDOW_UPDATE, 0, stream, grant))
            if kind in (DATA, HEADERS) and flags & END_STREAM:
                self.wfile.write(frame(HEADERS, END_HEADERS, stream, RESPONSE) +
                                 frame(DATA, 0, stream, EMPTY_MESSAGE) +
                                 frame(HEADERS, END_HEADERS | END_STREAM, stream, TRAILERS))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("127.0.0.1", int(sys.argv[1])), Connection).serve_forever()
