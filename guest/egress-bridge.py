#!/usr/bin/env python3
"""Runs INSIDE the guest. Listens on 127.0.0.1:3128 as the browser's HTTP proxy
and carries each connection over a free virtio-serial port to proxy.py on the
host. Framing: [u32 big-endian length][payload]; length 0 ends the connection.
The guest has no network card, so this is the only way anything leaves the VM.
"""
import glob
import os
import queue
import socket
import struct
import threading
import time

EOF = b"\0\0\0\0"
free = queue.Queue()


def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def read_exact(fd, n):
    buf = b""
    while len(buf) < n:
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            raise OSError("host side of port closed")
        buf += chunk
    return buf


def serve(client):
    fd = free.get()
    clean = False

    def upload():
        try:
            while True:
                data = client.recv(32768)
                if not data:
                    break
                write_all(fd, struct.pack(">I", len(data)) + data)
        except OSError:
            pass
        write_all(fd, EOF)

    up = threading.Thread(target=upload, daemon=True)
    up.start()
    try:
        while True:
            (n,) = struct.unpack(">I", read_exact(fd, 4))
            if n == 0:
                break
            data = read_exact(fd, n)
            try:
                client.sendall(data)
            except OSError:
                pass                      # browser went away; keep draining to host EOF
        clean = True
    finally:
        try:
            client.shutdown(socket.SHUT_RDWR)   # unblocks upload(), which sends our EOF
        except OSError:
            pass
        up.join()
        client.close()
        if clean:
            free.put(fd)


def main():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 3128))
    srv.listen(128)
    ports = []
    for _ in range(100):
        ports = sorted(glob.glob("/dev/virtio-ports/websandbox.egress.*"))
        if ports:
            break
        time.sleep(0.1)
    for p in ports:
        free.put(os.open(p, os.O_RDWR))
    while True:
        client, _ = srv.accept()
        threading.Thread(target=serve, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
