#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Test clients for haTls on Python's ssl module (OpenSSL).

    clients.py echo PORT CA          echo 1 byte .. 8 MB, then close_notify both ways
    clients.py concurrent PORT CA    640 HTTP requests from 32 threads
    clients.py garbage PORT          plain HTTP to the TLS port gets an alert
    clients.py api                   setsockopt errors, IPv6, unaccepted children
"""
import errno
import os
import socket
import ssl
import struct
import sys
import threading

SOL_HATLS = 0x4854
HATLS_CONFIG = 1
TCP_ULP = 31


def context(ca):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def connect(port, ca):
    raw = socket.create_connection(("127.0.0.1", port), timeout=20)
    return context(ca).wrap_socket(raw, server_hostname="localhost")


def echo(port, ca):
    chunk = 1 << 16
    for size in (1, 100, 16383, 16384, 16385, 100000, 1 << 20, 8 << 20):
        s = connect(port, ca)
        if s.version() != "TLSv1.3" or s.cipher()[0] != "TLS_AES_128_GCM_SHA256":
            sys.exit(f"python: negotiated {s.version()} {s.cipher()}")
        data = os.urandom(size)
        got = bytearray()
        for off in range(0, size, chunk):
            part = data[off:off + chunk]
            s.sendall(part)
            while len(got) < off + len(part):
                d = s.recv(chunk)
                if not d:
                    sys.exit(f"python: EOF after {len(got)} of {size} bytes")
                got += d
        if got != data:
            sys.exit(f"python: echo of {size} bytes differs")
        s.unwrap()  # sends close_notify, waits for the server's
        s.close()
    print("python: echo 1 B .. 8 MB ok, close_notify both ways")


def http_get(port, ca, path="/"):
    s = connect(port, ca)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    buf = bytearray()
    while True:
        d = s.recv(1 << 16)
        if not d:
            break
        buf += d
    s.close()
    head, _, body = bytes(buf).partition(b"\r\n\r\n")
    return head, body


def concurrent(port, ca):
    threads, per = 32, 20
    errors = []

    def worker():
        for _ in range(per):
            try:
                head, body = http_get(port, ca)
                if not head.startswith(b"HTTP/1.1 200") or body != b"hello from haTls\n":
                    errors.append(f"bad answer {head!r} {body!r}")
            except Exception as e:  # noqa: BLE001 - report every failure
                errors.append(repr(e))

    ts = [threading.Thread(target=worker) for _ in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    if errors:
        sys.exit(f"python: {len(errors)} of {threads * per} failed, first: {errors[0]}")
    print(f"python: {threads * per} handshakes from {threads} threads ok")


def garbage(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    reply = b""
    while True:
        try:
            d = s.recv(100)
        except ConnectionResetError:
            # The server closes with our request unread, so TCP resets
            # the connection after the alert.
            break
        if not d:
            break
        reply += d
    s.close()
    # A fatal alert record: type 21, version 3.3, length 2, level 2.
    if reply[:6] != b"\x15\x03\x03\x00\x02\x02":
        sys.exit(f"python: plain HTTP got {reply!r}, wanted an alert")
    print(f"python: plain HTTP to the TLS port got alert {reply[6]}")


def expect_errno(want, fn, what):
    try:
        fn()
    except OSError as e:
        if e.errno != want:
            sys.exit(f"python: {what}: errno {e.errno}, wanted {want}")
        return
    sys.exit(f"python: {what} succeeded, wanted errno {want}")


def api():
    dev = os.open("/dev/hatls", os.O_RDWR)

    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    expect_errno(errno.EAFNOSUPPORT,
                 lambda: s6.setsockopt(socket.IPPROTO_TCP, TCP_ULP, b"hatls"),
                 "IPv6 socket")
    s6.close()

    s = socket.socket()
    s.setsockopt(socket.IPPROTO_TCP, TCP_ULP, b"hatls")
    expect_errno(errno.EBADF,
                 lambda: s.setsockopt(SOL_HATLS, HATLS_CONFIG, struct.pack("i", 9999)),
                 "HATLS_CONFIG with a closed fd")
    expect_errno(errno.EINVAL,
                 lambda: s.setsockopt(SOL_HATLS, HATLS_CONFIG, struct.pack("i", 1)),
                 "HATLS_CONFIG with a non-hatls fd")
    s.setsockopt(SOL_HATLS, HATLS_CONFIG, struct.pack("i", dev))
    expect_errno(errno.EBUSY,
                 lambda: s.setsockopt(SOL_HATLS, HATLS_CONFIG, struct.pack("i", dev)),
                 "HATLS_CONFIG twice")
    expect_errno(errno.ENOPROTOOPT,
                 lambda: s.setsockopt(SOL_HATLS, 99, struct.pack("i", 0)),
                 "unknown SOL_HATLS option")
    # Plain TCP options still reach TCP.
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if not s.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY):
        sys.exit("python: TCP_NODELAY did not stick")

    # Children that are never accepted die with the listener.
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    port = s.getsockname()[1]
    clients = [socket.create_connection(("127.0.0.1", port)) for _ in range(8)]
    for c in clients[:4]:
        c.sendall(b"\x16\x03\x01\x00\x05hello")  # half a ClientHello
    s.close()
    for c in clients:
        c.close()
    os.close(dev)
    print("python: socket options, IPv6 refusal, unaccepted children ok")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "echo":
        echo(int(sys.argv[2]), sys.argv[3])
    elif cmd == "concurrent":
        concurrent(int(sys.argv[2]), sys.argv[3])
    elif cmd == "garbage":
        garbage(int(sys.argv[2]))
    elif cmd == "api":
        api()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
