"""The local owner page and its five JSON calls, translated to the broker's typed owner route.

Trusted startup hands over a bound loopback listener and the owner socket path. The bridge holds
no credential: the browser keeps its session token in memory and sends it as a bearer on each call.
No cookies, no CORS, no logs; every refusal is a fixed JSON result."""
import json
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from woltspace import dummy_broker

PAGE = Path(__file__).with_name("owner_page")
ASSETS = {"/": ("index.html", "text/html"), "/sharing.css": ("sharing.css", "text/css"),
          "/sharing.js": ("sharing.js", "text/javascript")}
GRANT = ("wolt", "path", "to")
ROUTES = {"/pair": ("pair-redeem", ("code",)), "/folder-status": ("folder-status", ("wolt",)),
          "/share": ("share", GRANT), "/unshare": ("unshare", GRANT), "/pair-end": ("pair-end", ())}
RESULTS = {"unknown-wolt": 404, "not-provisioned": 409, "missing": 404, "invalid": 400, "full": 409}
BEARER = re.compile(r"Bearer ([0-9a-f]{64})")
MAX_BODY, CONNECTIONS = 1024, 8
HEADERS = {"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self';"
                                      " base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'",
           "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
           "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin"}


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version, timeout = "woltspace-owner", "", "HTTP/1.1", 5

    def log_message(self, *args):  # nothing about owners or requests is written anywhere
        pass

    def send_error(self, code, message=None, explain=None):  # malformed requests get the fixed shape too
        self.request_version = "HTTP/1.1"  # an unparsed line would otherwise get a bare HTTP/0.9 body
        self.reply(code if code in (400, 404, 405, 408, 413, 414, 431) else 400, {"result": "invalid"})

    def reply(self, status, body, kind="application/json", data=None):
        data = data if data is not None else json.dumps(body).encode()
        self.send_response(status)
        for name, value in {**HEADERS, "Content-Type": kind, "Content-Length": str(len(data))}.items():
            self.send_header(name, value)
        if status >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(data)

    def local(self):  # the exact listener authority, never a name another process could resolve
        return self.headers.get("Host") == self.server.authority

    def do_GET(self):
        if not self.local():
            return self.reply(403, {"result": "denied"})
        if self.path not in ASSETS:
            return self.reply(404, {"result": "invalid"})
        name, kind = ASSETS[self.path]
        self.reply(200, None, kind + "; charset=utf-8", (PAGE / name).read_bytes())

    def do_POST(self):
        if not self.local() or self.headers.get("Origin") != "http://" + self.server.authority \
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
            return self.reply(403, {"result": "denied"})
        if self.path not in ROUTES:
            return self.reply(404, {"result": "invalid"})
        op, fields = ROUTES[self.path]
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > MAX_BODY:
            return self.reply(413, {"result": "invalid"})
        try:
            body = json.loads(self.rfile.read(int(length)))
        except ValueError:
            body = None
        if self.headers.get("Content-Type") != "application/json" or not isinstance(body, dict) \
                or body.keys() != set(fields) or not all(isinstance(body[f], str) for f in fields):
            return self.reply(400, {"result": "invalid"})
        request = {"op": op, **body}
        if op != "pair-redeem":
            bearer = BEARER.fullmatch(self.headers.get("Authorization", ""))
            if not bearer:
                return self.reply(401, {"result": "denied"})
            request["token"] = bearer.group(1)
        self.forward(op, request)

    def forward(self, op, request):
        reply = dummy_broker.call(request, self.server.owner_socket)
        result = reply.get("result")
        if result == "denied":
            return self.reply(403, {"result": "denied"})
        if result in RESULTS:
            return self.reply(RESULTS[result], {"result": result})
        shape = {"pair-redeem": {"result", "token"}, "folder-status": {"result", "provisioned", "grants"}}
        if result != "ok" or not shape.get(op, {"result"}) <= reply.keys():
            return self.reply(503, {"result": "busy" if result == "suppressed" else "unavailable"})
        self.reply(200, {key: reply[key] for key in shape.get(op, {"result"})})  # e.g. no stable ids

    def do_PUT(self):
        self.reply(405, {"result": "invalid"})

    do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_PUT


class Bridge(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, listener: socket.socket, owner_socket: Path):
        host, port = listener.getsockname()[:2]
        if host != "127.0.0.1":
            raise ValueError("the owner bridge listens on loopback only")
        super().__init__(("127.0.0.1", port), Handler, bind_and_activate=False)
        self.socket.close()
        self.socket, self.authority, self.owner_socket = listener, f"127.0.0.1:{port}", owner_socket
        self.slots = threading.BoundedSemaphore(CONNECTIONS)

    def handle_error(self, request, client_address):  # a dropped connection writes no traceback anywhere
        pass

    def process_request(self, request, client_address):  # bounded: a full bridge closes new connections
        if not self.slots.acquire(blocking=False):
            return self.shutdown_request(request)
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def serve(listener: socket.socket, owner_socket: Path) -> None:
    """Run until shut down, on a listener bound and listening before this is called."""
    with Bridge(listener, owner_socket) as bridge:
        bridge.serve_forever()
