#!/usr/bin/env python3
"""Stateful synthetic upstream backend for the MCPGW-GP-01 proof (v0.3).

Holds real mutable state so the proof can demonstrate an actual unauthorized
modification (not just reachability of a write route). Gates /admin* on the
operator X-API-Key — the same header the real vend decrypts — and returns 403
without it. Normalizes the request path itself (percent-decode once, then
dot-segment resolution), matching common framework/backend behavior.

Usage: backend_app.py <port> [--tls cert.pem key.pem] [--workdir DIR]
Workdir defaults to $PROOF_WORKDIR, then the current directory.
"""
import json
import os
import posixpath
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

OPERATOR_KEY = "OPERATOR-API-KEY-7f3d-synthetic"
READONLY_KEY = "READONLY-API-KEY-7f3d-synthetic"
STATE = {"items": [{"id": "USR-0001", "role": "admin"},
                   {"id": "USR-0002", "role": "admin"}]}
LOCK = threading.Lock()
LOG = None


def log_line(line):
    if LOG:
        LOG.write(line + "\n")
        LOG.flush()


def normalize(path):
    """Decode once and resolve dot segments, like typical HTTP frameworks."""
    decoded = unquote(path)
    normalized = posixpath.normpath("/" + decoded.lstrip("/"))
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        parts = urlsplit(self.path)
        raw_path = parts.path
        path = normalize(raw_path)
        method = self.command
        api_key = self.headers.get("X-API-Key", "-")
        log_line(f'{method} uri={path} raw={self.path} xapikey="{api_key}"')

        if path.startswith("/admin"):
            if api_key == READONLY_KEY:
                if method not in ("GET", "HEAD"):
                    return self._send(403, "ADMIN_FORBIDDEN read-only credential\n",
                                      "text/plain")
            elif api_key != OPERATOR_KEY:
                return self._send(403, "ADMIN_FORBIDDEN missing operator credential\n",
                                  "text/plain")
            with LOCK:
                if path == "/admin" and method == "GET":
                    return self._send(200, json.dumps({
                        "synthetic_admin_records": STATE["items"],
                        "uri": path}) + "\n")
                if path == "/admin/items" and method == "GET":
                    return self._send(200, json.dumps({
                        "items": STATE["items"], "uri": path}) + "\n")
                if path == "/admin/items" and method == "POST":
                    length = int(self.headers.get("Content-Length") or 0)
                    try:
                        payload = json.loads(self.rfile.read(length) or b"{}")
                    except Exception:
                        payload = {}
                    item = {"id": payload.get("id", f"ITEM-{len(STATE['items']) + 1}"),
                            "role": payload.get("role", "user"),
                            "note": "SYNTHETIC-STATE-ENTRY"}
                    STATE["items"].append(item)
                    return self._send(200, json.dumps({
                        "synthetic_admin_write": "state_changed",
                        "method": method, "uri": path,
                        "item": item}) + "\n")
                if path.startswith("/admin/items/") and method == "DELETE":
                    item_id = path.rsplit("/", 1)[-1]
                    before = len(STATE["items"])
                    STATE["items"] = [i for i in STATE["items"]
                                      if i.get("id") != item_id]
                    return self._send(200, json.dumps({
                        "synthetic_admin_write": "state_changed" if len(STATE["items"]) < before else "no_such_item",
                        "method": method, "uri": path, "id": item_id}) + "\n")
                return self._send(404, json.dumps({"error": "no such admin route",
                                                   "uri": path}) + "\n")

        if path.startswith("/v1"):
            return self._send(200, f"V1_REACHED uri={path} raw={self.path} "
                                   f"method={method}\n", "text/plain")
        return self._send(200, f"OTHER_REACHED uri={path} raw={self.path}\n",
                          "text/plain")

    do_GET = _route
    do_POST = _route
    do_DELETE = _route
    do_PUT = _route
    do_PATCH = _route
    do_HEAD = _route
    do_OPTIONS = _route


def main():
    global LOG
    port = int(sys.argv[1])
    rest = sys.argv[2:]
    workdir = os.environ.get("PROOF_WORKDIR") or os.getcwd()
    cert = key = None
    i = 0
    while i < len(rest):
        if rest[i] == "--tls" and i + 2 < len(rest):
            cert, key = rest[i + 1], rest[i + 2]
            i += 3
        elif rest[i] == "--workdir" and i + 1 < len(rest):
            workdir = rest[i + 1]
            i += 2
        else:
            i += 1
    LOG = open(os.path.join(workdir, "backend-app.log"), "a")
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    log_line(f"backend_app listening on 127.0.0.1:{port} tls={bool(cert)}")
    server.serve_forever()


if __name__ == "__main__":
    main()
