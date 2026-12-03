#!/usr/bin/env python3
"""Dialer for the websandbox egress gate (runs on the Mac, in its own jail).

The gate (proxy.py) handles every byte the VM sends, so it is the process an
attacker would try to take over. It therefore has no network access at all: the
macOS sandbox refuses it every connection. When the gate needs to reach a web
server it asks this process, over a unix socket, with one short line:

    <host> <port>\n

This process decides whether that destination is allowed, connects, and hands
the *already connected* socket back to the gate (file-descriptor passing). It
answers with one byte: K (+ the socket), D (refused, or the name does not
exist: deliberately the same answer), or E (allowed but unreachable).

So the one process that can open connections never sees VM data, only a
host/port line checked against a strict pattern; and the process that sees VM
data cannot open connections. The policy:

  * web ports only (80, 443, 8080, 8443);
  * the destination must be a canonical IPv4 literal or a multi-label DNS name;
  * every address the name resolves to must be public: not loopback, private,
    link-local, CGNAT/Tailscale, multicast, reserved, or assigned to this Mac;
  * we connect to the checked literal address, so a second DNS answer cannot
    swap in something else; IPv6 is refused entirely.
"""
import array
import ipaddress
import os
import re
import socket
import sys
import threading

ALLOWED_PORTS = {80, 443, 8080, 8443}
CONNECT_TIMEOUT = 20
MAX_REQUESTS = 64          # concurrent requests; the gate has 32 pipes
LOG_LINES = 2000           # the guest chooses what gets refused; do not let it fill the disk

# Everything that is not the public internet, spelled out here rather than left to
# whatever the installed Python's ipaddress module happens to classify as private.
NOT_PUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3")]
# Names that only ever mean "this machine" or "this network". Refused before any lookup,
# so the guest cannot use the gate to find out which local names exist.
LOCAL_SUFFIXES = ("local", "localhost", "localdomain", "internal", "intranet", "lan", "home",
                  "corp", "private", "arpa", "test", "invalid", "onion", "alt")
LABEL = r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
HOSTNAME = re.compile(r"(?=.{1,253}$)%s(\.%s)+" % (LABEL, LABEL))
REQUEST = re.compile(rb"([\x21-\x7e]{1,255}) ([0-9]{1,5})\n")

_logged = 0
_log_lock = threading.Lock()


def log(msg):
    global _logged
    with _log_lock:
        _logged += 1
        if _logged <= LOG_LINES:
            print(msg[:200], file=sys.stderr, flush=True)
        elif _logged == LOG_LINES + 1:
            print("(further log lines suppressed)", file=sys.stderr, flush=True)


class Denied(Exception):
    pass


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
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if any(ip in net for net in NOT_PUBLIC):
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or not ip.is_global):
        return False
    return not is_local_address(ip_str)


def checked_host(host):
    """The destination as a canonical IPv4 literal or a plain multi-label DNS name; else Denied.

    Nothing else reaches the resolver: no IPv6, no single-label names (those go through the
    Mac's search domains), no local-only suffixes, and none of the alternative spellings of
    an IPv4 address (decimal, hex, octal, short forms) that a resolver would quietly accept.
    """
    host = host[:-1] if host.endswith(".") else host
    if not HOSTNAME.fullmatch(host):
        raise Denied("not a public hostname")
    last = host.rsplit(".", 1)[1].lower()
    if last.isdigit() or last.startswith("0x"):
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError:
            raise Denied("malformed address")
    if last in LOCAL_SUFFIXES:
        raise Denied("local-only name")
    return host


def dial(host, port):
    """-> a socket connected to a public address, or raises Denied / OSError."""
    if port not in ALLOWED_PORTS:
        raise Denied("port not allowed")
    host = checked_host(host)
    try:
        infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise Denied("")                      # unresolvable: same answer as a refusal, not logged
    ips = sorted({i[4][0] for i in infos})
    if not ips or not all(allowed(ip) for ip in ips):
        raise Denied("non-public destination")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(CONNECT_TIMEOUT)
        s.connect((ips[0], port))
        s.settimeout(None)
        confirm_public(s, port)
        return s
    except BaseException:
        s.close()
        raise


# Second opinion, written separately on purpose: plain integer ranges over the address the
# kernel reports for the finished connection. It shares no code with allowed() above, so a
# mistake in one (or in the resolver, or in a library they rely on) is caught by the other.
_PRIVATE_RANGES = (
    (0x00000000, 0x00FFFFFF), (0x0A000000, 0x0AFFFFFF), (0x64400000, 0x647FFFFF),
    (0x7F000000, 0x7FFFFFFF), (0xA9FE0000, 0xA9FEFFFF), (0xAC100000, 0xAC1FFFFF),
    (0xC0000000, 0xC00000FF), (0xC0000200, 0xC00002FF), (0xC0586300, 0xC05863FF),
    (0xC0A80000, 0xC0A8FFFF), (0xC6120000, 0xC613FFFF), (0xC6336400, 0xC63364FF),
    (0xCB007100, 0xCB0071FF), (0xE0000000, 0xFFFFFFFF))


def confirm_public(sock, port):
    """Refuse the connection we just made unless its real far end is a public address and
    its near end is not a loopback or link-local one. Raises Denied otherwise."""
    if sock.family != socket.AF_INET or sock.type != socket.SOCK_STREAM:
        raise Denied("unexpected socket kind")
    peer_ip, peer_port = sock.getpeername()[:2]
    local_ip = sock.getsockname()[0]
    if peer_port != port or peer_port not in (80, 443, 8080, 8443):
        raise Denied("connected to the wrong port")
    far = int.from_bytes(socket.inet_aton(peer_ip), "big")
    near = int.from_bytes(socket.inet_aton(local_ip), "big")
    if any(lo <= far <= hi for lo, hi in _PRIVATE_RANGES):
        raise Denied("connection ended at a non-public address")
    if far == near or (near >> 24) == 127 or (near >> 16) == 0xA9FE:
        raise Denied("connection ended on this machine")


def serve(conn, slots):
    try:
        conn.settimeout(10)
        line = b""
        while not line.endswith(b"\n") and len(line) < 300:
            chunk = conn.recv(300 - len(line))
            if not chunk:
                return
            line += chunk
        m = REQUEST.fullmatch(line)
        if not m:
            conn.sendall(b"D")
            return
        host, port = m.group(1).decode("ascii"), int(m.group(2))
        try:
            up = dial(host, port)
        except Denied as e:
            if str(e):
                log("DENY %s:%d (%s)" % (ascii(host)[:120], port, e))
            conn.sendall(b"D")
            return
        except Exception:
            conn.sendall(b"E")
            return
        try:
            conn.sendmsg([b"K"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [up.fileno()]))])
        finally:
            up.close()                        # the gate holds its own copy now
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        slots.release()


def main(path):
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(path)
    os.chmod(path, 0o600)
    srv.listen(64)
    slots = threading.BoundedSemaphore(MAX_REQUESTS)
    while True:
        conn, _ = srv.accept()
        if not slots.acquire(blocking=False):
            conn.close()
            continue
        threading.Thread(target=serve, args=(conn, slots), daemon=True).start()


if __name__ == "__main__":
    main(sys.argv[1])
