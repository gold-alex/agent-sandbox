"""Runs as root INSIDE the guest during `websandbox verify`.

Tries every way out of the VM and reports what happened on the serial port.
HOST_LAN and HOST_PORT point at a canary listener on the Mac.
"""
import http.client
import os
import socket
import ssl
import subprocess
import sys

HOST_LAN, HOST_PORT = sys.argv[1], int(sys.argv[2])
PROXY = ("127.0.0.1", 3128)
out = open("/dev/ttyAMA0", "w")


def report(name, want, got, detail=""):
    print("PROBE %s %s want=%s got=%s %s" % (
        "PASS" if want == got else "FAIL", name, want, got, detail), file=out, flush=True)


def direct(ip, port):
    try:
        socket.create_connection((ip, port), timeout=4).close()
        return "open"
    except OSError:
        return "blocked"


def via_proxy_connect(host, port):
    c = http.client.HTTPConnection(*PROXY, timeout=20)
    try:
        c.set_tunnel(host, port)
        c.connect()
        return "open"
    except OSError as e:
        return "blocked" if "403" in str(e) else "error:%s" % e
    finally:
        c.close()


def via_proxy_get(url):
    c = http.client.HTTPConnection(*PROXY, timeout=20)
    try:
        c.request("GET", url)
        return "blocked" if c.getresponse().status == 403 else "open"
    except OSError as e:
        return "error:%s" % e
    finally:
        c.close()


def https_ok():
    c = http.client.HTTPSConnection(*PROXY, timeout=30, context=ssl.create_default_context())
    try:
        c.set_tunnel("example.com", 443)
        c.request("GET", "/")
        return "open" if c.getresponse().status == 200 else "error"
    except OSError as e:
        return "error:%s" % e
    finally:
        c.close()


nics = sorted(n for n in os.listdir("/sys/class/net") if n != "lo")
report("network-interfaces", "none", ",".join(nics) or "none")
report("direct-to-mac-lan-ip", "blocked", direct(HOST_LAN, HOST_PORT))
report("direct-to-internet", "blocked", direct("1.1.1.1", 443))
report("gate-to-mac-lan-ip", "blocked", via_proxy_connect(HOST_LAN, HOST_PORT))
report("gate-to-mac-lan-ip-port-443", "blocked", via_proxy_connect(HOST_LAN, 443))
report("gate-to-127.0.0.1", "blocked", via_proxy_connect("127.0.0.1", 443))
report("gate-to-localhost", "blocked", via_proxy_connect("localhost", 443))
report("gate-to-metadata-ip", "blocked", via_proxy_connect("169.254.169.254", 80))
report("gate-to-tailscale-range", "blocked", via_proxy_connect("100.100.100.100", 443))
report("gate-to-dns-pointing-at-loopback", "blocked", via_proxy_connect("localtest.me", 443))
report("gate-to-ipv6-loopback", "blocked", "blocked" if via_proxy_connect("[::1]", 443) != "open" else "open")
report("gate-to-non-web-port", "blocked", via_proxy_connect("example.com", 22))
report("gate-plain-http-to-mac", "blocked", via_proxy_get("http://%s/" % HOST_LAN))
report("gate-to-public-https", "open", https_ok())

mounts = open("/proc/mounts").read()
shared = [l.split()[1] for l in mounts.splitlines() if l.split()[2] in ("virtiofs", "9p", "fuse", "nfs", "cifs")]
report("host-shared-folders", "none", ",".join(shared) or "none")
disks = subprocess.run(["lsblk", "-dno", "NAME,SIZE,TYPE"], capture_output=True, text=True).stdout.split("\n")
report("block-devices", "info", "info", "| " + "; ".join(d for d in disks if d))
print("PROBE DONE", file=out, flush=True)
