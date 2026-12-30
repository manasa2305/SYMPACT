# SYMPACT - HTTP server for the dashboard
#
# Any local program, and any web page open in a browser, can send requests to
# a port on this computer. So:
#   - it listens on 127.0.0.1 only, and there is no option to change that
#   - every data request needs a random key that is new on each start. The key
#     is in the part of the address after #, which browsers do not send, and
#     goes in a header, which another site cannot add. It is not a cookie:
#     those are shared between all ports of one computer.
#   - Host and Origin must be this server, against DNS rebinding
#   - with the service it is view only. Only the demo accepts POST.

import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATIC = Path(__file__).with_name("static")
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
HEADERS = {
    "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src data:; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
MAX_BODY = 16 * 1024


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this option would let another program take over the port.
    allow_reuse_address = os.name == "posix"

    def __init__(self, source, port=0):
        super().__init__(("127.0.0.1", port), Handler)
        self.source = source
        self.key = secrets.token_urlsafe(32)
        port = self.server_address[1]
        self.hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.url = f"http://127.0.0.1:{port}/#key={self.key}"


class Handler(BaseHTTPRequestHandler):
    timeout = 10
    server_version, sys_version = "SYMPACT", ""

    def log_message(self, *args):
        pass

    def _send(self, status, body, content_type="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode("utf-8")
        self.send_response(status)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _from_here(self):
        host, origin = self.headers.get("Host"), self.headers.get("Origin")
        return host in self.server.hosts and \
            (origin is None or origin == f"http://{host}")

    def _has_key(self):
        given = self.headers.get("Authorization") or ""
        return secrets.compare_digest(
            given.encode("utf-8", "replace"),
            f"Bearer {self.server.key}".encode())

    def _allowed(self):
        if not self._from_here():
            self._send(403, {"error": "wrong host or origin"})
        elif not self._has_key():
            self._send(401, {"error": "missing or old access key"})
        else:
            return True
        return False

    def do_GET(self):
        if self.path in FILES:
            if not self._from_here():
                return self._send(403, {"error": "wrong host or origin"})
            name, content_type = FILES[self.path]
            return self._send(200, (STATIC / name).read_bytes(), content_type)
        if not self._allowed():
            return None
        if self.path == "/api/state":
            return self._send(200, self.server.source.state())
        if self.path == "/api/audit":
            return self._send(200, self.server.source.audit())
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        self.close_connection = True  # the body may be left unread
        if not self._allowed():
            return None
        if self.path != "/api/demo" or self.server.source.demo is None:
            return self._send(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= MAX_BODY:
                raise ValueError("bad length")
            self.server.source.demo(json.loads(self.rfile.read(length)))
        except (ValueError, TypeError, KeyError, RecursionError):
            return self._send(400, {"error": "bad request"})
        return self._send(200, self.server.source.state())
