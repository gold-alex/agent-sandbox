#!/usr/bin/env python3
"""Runs INSIDE the guest, only in --steer sessions. Takes one-line JSON commands
from the host over the virtio-serial port "websandbox.ctl", drives the local
Chromium through its DevTools port (bound to guest loopback), and answers with
one line of JSON. The host treats every byte this sends as untrusted.
"""
import json
import os
import signal
import subprocess
import tempfile
import time
import urllib.request

import websocket

PORT = "/dev/virtio-ports/websandbox.ctl"
CDP = "http://127.0.0.1:9222"
MAX_TEXT = 200000
MAX_OUT = 200000
PROXY = "http://127.0.0.1:3128"
ENV = dict(os.environ, HOME="/home/agent", USER="agent", LOGNAME="agent", TERM="dumb",
           http_proxy=PROXY, https_proxy=PROXY, HTTP_PROXY=PROXY, HTTPS_PROXY=PROXY,
           no_proxy="localhost,127.0.0.1", NO_PROXY="localhost,127.0.0.1",
           DEBIAN_FRONTEND="noninteractive")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def tabs():
    with opener.open(CDP + "/json/list", timeout=5) as r:
        return [t for t in json.load(r) if t.get("type") == "page"]


def cdp(method, params=None):
    ws = websocket.create_connection(tabs()[0]["webSocketDebuggerUrl"],
                                     timeout=20, suppress_origin=True)
    try:
        ws.send(json.dumps({"id": 1, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == 1:
                if "error" in msg:
                    raise RuntimeError(msg["error"].get("message", "cdp error"))
                return msg.get("result", {})
    finally:
        ws.close()


def run_exec(req):
    """Run a shell command as the guest user `agent` (who has sudo inside the VM)."""
    timeout = min(max(float(req.get("timeout", 120)), 1), 3600)
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.Popen(["/bin/bash", "-lc", req["command"]], stdin=subprocess.DEVNULL,
                             stdout=out, stderr=err, cwd="/home/agent", env=ENV,
                             start_new_session=True)
        timed_out = False
        try:
            code = p.wait(timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(p.pid, signal.SIGKILL)
            code = p.wait()

        def grab(f):
            f.seek(0)
            data = f.read(MAX_OUT + 1)
            return data[:MAX_OUT].decode("utf-8", "replace"), len(data) > MAX_OUT

        (so, so_cut), (se, se_cut) = grab(out), grab(err)
    return {"code": code, "timed_out": timed_out, "stdout": so, "stderr": se,
            "truncated": so_cut or se_cut}


def run(req):
    cmd = req.get("cmd")
    if cmd == "exec":
        return run_exec(req)
    if cmd == "ping":
        try:
            return {"browser": bool(tabs())}
        except Exception:
            return {"browser": False}
    if cmd == "goto":
        cdp("Page.navigate", {"url": req["url"]})
        return {}
    if cmd == "insert":
        cdp("Input.insertText", {"text": req["text"]})
        return {}
    if cmd == "info":
        return {"tabs": [{"url": t.get("url", "")[:2000], "title": t.get("title", "")[:500]}
                         for t in tabs()[:50]]}
    if cmd == "text":
        t = tabs()[0]
        r = cdp("Runtime.evaluate", {"returnByValue": True, "expression":
                "document.body ? document.body.innerText.slice(0, %d) : ''" % MAX_TEXT})
        return {"url": t.get("url", "")[:2000], "title": t.get("title", "")[:500],
                "text": str(r.get("result", {}).get("value", ""))}
    raise ValueError("unknown command")


def main():
    fd = os.open(PORT, os.O_RDWR)
    buf = b""
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:                 # host not connected
            time.sleep(0.1)
            continue
        buf += chunk
        while b"\n" in buf:
            line, _, buf = buf.partition(b"\n")
            rid = None
            try:
                req = json.loads(line)
                rid = req.get("id")
                out = {"id": rid, "ok": True}
                out.update(run(req))
            except Exception as e:
                out = {"id": rid, "ok": False, "error": str(e)[:300]}
            data = json.dumps(out).encode() + b"\n"
            while data:
                data = data[os.write(fd, data):]


if __name__ == "__main__":
    main()
