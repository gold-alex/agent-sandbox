#!/usr/bin/env python3
"""Egress gate for the websandbox VM (runs on the Mac, under a seatbelt).

The VM has no network card. Its only way out is a fixed pool of virtio-serial
ports; QEMU connects each one to this process's unix socket. A small bridge in
the guest carries one HTTP-proxy connection at a time over each port, framed as

    [u32 big-endian length][payload]      length 0 = "I am done with this connection"

Each side sends exactly one zero-length frame per connection; the port is free
again once both have. Everything the guest sends is hostile input: frames are
size-capped, buffered with backpressure, and the only thing ever done with them
is "open a TCP connection to a PUBLIC IPv4 address on a web port and relay".
Loopback, this Mac's own addresses, the LAN, Tailscale/CGNAT, link-local and
all of IPv6 are refused, by resolved IP, so DNS tricks do not help.
"""
import asyncio
import ipaddress
import socket
import struct
import sys
from urllib.parse import urlsplit

ALLOWED_PORTS = {80, 443, 8080, 8443}
CONNECT_TIMEOUT = 20
HEADER_LIMIT = 64 * 1024
MAX_FRAME = 64 * 1024
QUEUE_FRAMES = 16          # per-connection buffer before the guest is made to wait
EOF = b"\0\0\0\0"


LOG_LINES = 2000           # the guest chooses what gets refused; do not let it fill the disk
_logged = 0


def log(msg):
    global _logged
    _logged += 1
    if _logged <= LOG_LINES:
        print(msg[:200], file=sys.stderr, flush=True)
    elif _logged == LOG_LINES + 1:
        print("(further log lines suppressed)", file=sys.stderr, flush=True)


def is_local_address(ip):
    """True if ip is assigned to an interface on this Mac."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def allowed(ip_str):
    ip = ipaddress.ip_address(ip_str)
    if ip.version != 4:
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or not ip.is_global):
        return False
    return not is_local_address(ip_str)


class Denied(Exception):
    pass


async def dial(host, port):
    if port not in ALLOWED_PORTS:
        raise Denied("port not allowed")
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, family=socket.AF_INET,
                                       type=socket.SOCK_STREAM)
    except OSError:
        raise OSError("dns failure")
    ips = sorted({i[4][0] for i in infos})
    # Every address the name resolves to must be public, and we connect to the
    # checked literal IP, so DNS rebinding cannot swap in a private address.
    if not ips or not all(allowed(ip) for ip in ips):
        raise Denied("non-public destination")
    return await asyncio.wait_for(asyncio.open_connection(ips[0], port),
                                  CONNECT_TIMEOUT)


class Session:
    """One proxied connection, carried in frames over a virtio-serial port."""

    def __init__(self, port_writer):
        self.w = port_writer
        self.q = asyncio.Queue(QUEUE_FRAMES)
        self.buf = b""
        self.eof_in = False
        self.done = False

    async def _next(self):
        if self.eof_in:
            return b""
        data = await self.q.get()
        if not data:
            self.eof_in = True
        return data

    async def read_head(self):
        while b"\r\n\r\n" not in self.buf:
            if len(self.buf) > HEADER_LIMIT:
                raise ValueError("header too large")
            data = await self._next()
            if not data:
                raise ValueError("eof in header")
            self.buf += data
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        return head

    async def read(self):
        if self.buf:
            data, self.buf = self.buf, b""
            return data
        return await self._next()

    async def write(self, data):
        if self.done:
            return
        for i in range(0, len(data), 32768):
            chunk = data[i:i + 32768]
            self.w.write(struct.pack(">I", len(chunk)) + chunk)
        await self.w.drain()

    async def reply(self, code, text):
        body = (text + "\n").encode()
        await self.write(b"HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n"
                         b"Content-Length: %d\r\nConnection: close\r\n\r\n%s"
                         % (code, text.encode(), len(body), body))

    def finish(self):
        """Send our end-of-connection frame (once) and unblock the port reader."""
        if self.done:
            return
        self.done = True
        try:
            self.w.write(EOF)
        except Exception:
            pass
        while not self.q.empty():
            self.q.get_nowait()


async def handle(sess):
    up_writer = None
    tasks = []
    try:
        try:
            head = await asyncio.wait_for(sess.read_head(), 30)
        except Exception:
            return
        lines = head.split(b"\r\n")
        parts = lines[0].split()
        if len(parts) != 3:
            await sess.reply(400, "Bad Request")
            return
        method, target, _ = parts
        try:
            if method == b"CONNECT":
                host, _, port = target.decode("ascii").rpartition(":")
                host = host.strip("[]")
                first = b""
            else:
                url = urlsplit(target.decode("ascii"))
                if url.scheme != "http" or not url.hostname:
                    await sess.reply(400, "Bad Request")
                    return
                host, port = url.hostname, url.port or 80
                path = (url.path or "/") + ("?" + url.query if url.query else "")
                keep = [l for l in lines[1:] if not l.lower().startswith(
                    (b"proxy-connection:", b"connection:", b"proxy-authorization:"))]
                first = b"\r\n".join([method + b" " + path.encode() + b" HTTP/1.1"]
                                     + keep + [b"Connection: close", b"", b""])
            port = int(port)
        except (ValueError, UnicodeError):
            await sess.reply(400, "Bad Request")
            return
        try:
            up_reader, up_writer = await dial(host, port)
        except Denied as e:
            log("DENY %s:%s (%s)" % (ascii(host)[:120], port, e))
            await sess.reply(403, "Forbidden by websandbox")
            return
        except Exception:
            await sess.reply(502, "Bad Gateway")
            return
        if method == b"CONNECT":
            await sess.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            up_writer.write(first)

        async def guest_to_upstream():
            while True:
                data = await sess.read()
                if not data:
                    return
                up_writer.write(data)
                await up_writer.drain()

        async def upstream_to_guest():
            while True:
                data = await up_reader.read(32768)
                if not data:
                    return
                await sess.write(data)

        # Either side finishing ends the connection (browsers never half-close).
        tasks = [asyncio.ensure_future(guest_to_upstream()),
                 asyncio.ensure_future(upstream_to_guest())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except Exception:
        pass
    finally:
        for t in tasks:
            t.cancel()
        if up_writer is not None:
            try:
                up_writer.close()
            except Exception:
                pass
        sess.finish()


async def serve_port(reader, writer):
    """One virtio-serial port: a sequence of framed connections, one at a time."""
    sess = task = None
    try:
        while True:
            (n,) = struct.unpack(">I", await reader.readexactly(4))
            if n > MAX_FRAME:
                log("DROP port (oversized frame)")
                return
            if n == 0:                       # guest is done with this connection
                if sess is not None:
                    if not sess.done:
                        await sess.q.put(b"")
                    try:
                        await asyncio.wait_for(task, 10)
                    except Exception:
                        pass
                    sess.finish()
                    sess = task = None
                else:                        # closed without sending anything: still acknowledge
                    writer.write(EOF)
                continue
            data = await reader.readexactly(n)
            if sess is None:
                sess = Session(writer)
                task = asyncio.ensure_future(handle(sess))
            if not sess.done:                # after we finish, discard until guest's EOF
                await sess.q.put(data)
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        pass
    finally:
        if task is not None:
            task.cancel()
        try:
            writer.close()
        except Exception:
            pass


async def main(path):
    server = await asyncio.start_unix_server(serve_port, path=path)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
