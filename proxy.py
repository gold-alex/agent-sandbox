#!/usr/bin/env python3
"""Egress gate for the websandbox VM (runs on the Mac, in a jail with NO network access).

The VM has no network card. Its only way out is a fixed pool of virtio-serial
ports; QEMU connects each one to this process's unix socket. A small bridge in
the guest carries one HTTP-proxy connection at a time over each port, framed as

    [u32 big-endian length][payload]      length 0 = "I am done with this connection"

Each side sends exactly one zero-length frame per connection; the port is free
again once both have. Everything the guest sends is hostile input: frames are
size-capped, buffered with backpressure, and the only thing ever done with them
is "relay to a web server".

This process cannot open that connection itself. The macOS sandbox refuses it
every network connection, so that taking it over gains an attacker nothing on
the network. It asks dialer.py (a separate process that never sees guest data)
for a connection to host:port; the dialer applies the destination policy —
public IPv4 on a web port only — and passes back an already-connected socket.
"""
import array
import asyncio
import concurrent.futures
import socket
import struct
import sys
from urllib.parse import urlsplit

HEADER_LIMIT = 64 * 1024
MAX_FRAME = 64 * 1024
QUEUE_FRAMES = 16          # per-connection buffer before the guest is made to wait
MAX_PIPES = 64             # QEMU opens 32; anything far beyond that is not the launcher's QEMU
DIAL_TIMEOUT = 90          # the dialer's own limits are shorter; this only bounds a stuck request
EOF = b"\0\0\0\0"
DIALER = None              # path of the dialer's unix socket (argv[2])
POOL = concurrent.futures.ThreadPoolExecutor(MAX_PIPES)

LOG_LINES = 2000           # the guest chooses what gets logged; do not let it fill the disk
_logged = 0


def log(msg):
    global _logged
    _logged += 1
    if _logged <= LOG_LINES:
        print(msg[:200], file=sys.stderr, flush=True)
    elif _logged == LOG_LINES + 1:
        print("(further log lines suppressed)", file=sys.stderr, flush=True)


class Denied(Exception):
    pass


def ask_dialer(host, port):
    """Blocking (runs in a worker thread): -> a connected TCP socket, or raises Denied / OSError."""
    if not (0 < len(host) <= 255 and all(0x21 <= ord(c) <= 0x7e for c in host)) or not 0 <= port <= 99999:
        raise Denied()                           # could not even be written as a request line
    fds = array.array("i")
    c = socket.socket(socket.AF_UNIX)
    try:
        c.settimeout(DIAL_TIMEOUT)
        c.connect(DIALER)
        c.sendall(("%s %d\n" % (host, port)).encode("ascii"))
        answer, ancillary, _, _ = c.recvmsg(1, socket.CMSG_SPACE(4 * fds.itemsize))
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
    finally:
        c.close()
    if answer == b"K" and len(fds) == 1:
        s = socket.socket(fileno=fds[0])
        if s.type == socket.SOCK_STREAM:
            return s
        s.close()
    else:
        for fd in fds:
            socket.socket(fileno=fd).close()
    if answer == b"D":
        raise Denied()
    raise OSError("unreachable")


def _discard(future):
    try:
        future.result().close()
    except Exception:
        pass


async def dial(host, port):
    future = asyncio.get_running_loop().run_in_executor(POOL, ask_dialer, host, port)
    try:
        sock = await asyncio.shield(future)
    except asyncio.CancelledError:
        future.add_done_callback(_discard)       # nobody is waiting any more: do not leak the socket
        raise
    return await asyncio.open_connection(sock=sock)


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
        except Denied:
            # Refused by the dialer's policy, or the name does not exist: one answer for both,
            # because "does this name exist on the Mac's network?" is not the guest's to ask.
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
        for t in tasks:                  # collect results so nothing is reported (or logged) later
            try:
                await t
            except BaseException:
                pass
        if up_writer is not None:
            try:
                up_writer.transport.abort()      # drop now; do not linger on unsent data
            except Exception:
                pass
        sess.finish()


async def serve_port(reader, writer):
    """One virtio-serial port: a sequence of framed connections, one at a time."""
    global _pipes
    sess = task = None
    if _pipes >= MAX_PIPES:
        writer.close()
        return
    _pipes += 1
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
        _pipes -= 1
        if task is not None:
            task.cancel()
        try:
            writer.close()
        except Exception:
            pass


_pipes = 0


async def main(path):
    # Whatever goes wrong inside a relay is the guest's doing: it must not be able to make
    # this process write an unbounded log. Only log() (capped) ever writes.
    asyncio.get_running_loop().set_exception_handler(lambda loop, context: None)
    server = await asyncio.start_unix_server(serve_port, path=path)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    DIALER = sys.argv[2]
    asyncio.run(main(sys.argv[1]))
