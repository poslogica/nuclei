#!/usr/bin/env python3
"""Authenticated host-side updater for the local Nuclei templates.

The nuclei-mcp container has no Docker socket. This service is the only
privileged component: it runs scripts/update-templates.sh, which syncs
poslogica/nuclei-templates, builds nuclei-templates:basewarden and recreates
the one-shot volume loader. It never accepts a command from the caller.
"""
import hmac
import ipaddress
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV_FILE = os.path.join(ROOT, ".env")
SCRIPT = os.path.join(ROOT, "scripts", "update-templates.sh")
PORT = int(os.environ.get("NUCLEI_UPDATER_PORT", "9011"))
LOCK = threading.Lock()
ALLOWED = [ipaddress.ip_network(n) for n in
           ("127.0.0.0/8", "192.168.65.0/24", "172.31.250.0/24")]


def token() -> str:
    try:
        for line in open(ENV_FILE):
            line = line.strip()
            if line.startswith("NUCLEI_UPDATER_TOKEN="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return os.environ.get("NUCLEI_UPDATER_TOKEN", "")


def allowed_source(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in net for net in ALLOWED)


class Handler(BaseHTTPRequestHandler):
    server_version = "nuclei-updater/1"

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)

    def send(self, code, body, ctype="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            self.send(200, "ok\n")
            return
        self.send(404, "not found\n")

    def do_POST(self):
        if self.path != "/update":
            self.send(404, "not found\n")
            return
        if not allowed_source(self.client_address[0]):
            self.send(403, "source not allowed\n")
            return
        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + token()
        if not token() or not hmac.compare_digest(supplied, expected):
            self.send(401, "unauthorized\n")
            return
        if not LOCK.acquire(blocking=False):
            self.send(409, "an update is already running\n")
            return
        try:
            p = subprocess.run([SCRIPT], cwd=ROOT, capture_output=True, text=True, timeout=900)
            out = (p.stdout + p.stderr).strip()
            if p.returncode != 0:
                self.send(500, out[-12000:] or "update failed\n")
            else:
                self.send(200, out[-12000:] or "templates refreshed\n")
        except subprocess.TimeoutExpired:
            self.send(504, "template update timed out after 900s\n")
        finally:
            LOCK.release()


if __name__ == "__main__":
    print(f"nuclei-updater listening on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
