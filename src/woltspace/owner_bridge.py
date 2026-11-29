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
from typing import cast

from woltspace import dummy_broker

PAGE = Path(__file__).with_name("owner_page")
ASSETS = {"/": ("index.html", "text/html"), "/sharing.css": ("sharing.css", "text/css"),
          "/sharing.js": ("sharing.js", "text/javascript")}
GRANT = ("wolt", "path", "to")
ROUTES = {"/pair": ("pair-redeem", ("code",)), "/folder-status": ("folder-status", ("wolt",)),
          "/share": ("share", GRANT), "/unshare": ("unshare", GRANT), "/pair-end": ("pair-end", ())}
RESULTS = {"unknown-wolt": 404, "not-provisioned": 409, "missing": 404, "invalid": 400, "full": 409}
BEARER, TOKEN, LENGTH = re.compile(r"Bearer ([0-9a-f]{64})"), re.compile(r"[0-9a-f]{64}"), re.compile(r"[0-9]{1,4}")
SINGLE = ("Host", "Origin", "Authorization", "Content-Length", "Content-Type", "Sec-Fetch-Site")
MAX_BODY, CONNECTIONS, DEADLINE = 1024, 8, 10  # DEADLINE: seconds a connection may live, whatever it does
HEADERS = {"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self';"
                                      " base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'",
           "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
           "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin"}


def project(op, reply):
    """A fresh, typed copy of exactly what the page needs, or None: no stable id or other field passes."""
    if op == "pair-redeem":
        token = reply.get("token")
        return {"result": "ok", "token": token} if isinstance(token, str) and TOKEN.fullmatch(token) else None
    if op != "folder-status":
        return {"result": "ok"}
    grants, provisioned = reply.get("grants"), reply.get("provisioned")
    if (type(provisioned) is not bool or not isinstance(grants, list) or len(grants) > dummy_broker.OUTGOING
            or not all(isinstance(g, dict) and g.keys() == {"path", "to"} and dummy_broker.valid_path(g["path"])
                       and isinstance(g["to"], str) and dummy_broker.NAME.fullmatch(g["to"]) for g in grants)):
        return None
    return {"result": "ok", "provisioned": provisioned, "grants": [{"path": g["path"], "to": g["to"]} for g in grants]}


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version, timeout = "woltspace-owner", "", "HTTP/1.1", 5

    def log_message(self, *args, **kwargs):  # nothing about owners or requests is written anywhere
        pass

    @property
    def bridge(self) -> "Bridge":
        return cast("Bridge", self.server)

    def send_error(self, code, message=None, explain=None):  # malformed requests get the fixed shape too
        self.request_version = "HTTP/1.1"  # an unparsed line would otherwise get a bare HTTP/0.9 body
        self.reply(code if code in (400, 404, 405, 408, 413, 414, 431) else 400, {"result": "invalid"})

    def reply(self, status, body, kind="application/json", data=None):
        data = data if data is not None else json.dumps(body).encode()
        self.send_response(status)
        for name, value in {**HEADERS, "Content-Type": kind, "Content-Length": str(len(data))}.items():
            self.send_header(name, value)
        self.send_header("Connection", "close")  # one request per connection: finite work for every slot
        self.close_connection = True
        self.end_headers()
        self.wfile.write(data)

    def local(self):  # one exact listener authority; no repeated authority, framing or bearer header at all
        return (all(len(self.headers.get_all(name, [])) <= 1 for name in SINGLE)
                and self.headers.get("Host") == self.bridge.authority)

    def do_GET(self):
        if not self.local():
            return self.reply(403, {"result": "denied"})
        if self.path not in ASSETS:
            return self.reply(404, {"result": "invalid"})
        name, kind = ASSETS[self.path]
        self.reply(200, None, kind + "; charset=utf-8", (PAGE / name).read_bytes())

    def do_POST(self):
        if not self.local() or self.headers.get("Origin") != "http://" + self.bridge.authority \
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
            return self.reply(403, {"result": "denied"})
        if self.path not in ROUTES:
            return self.reply(404, {"result": "invalid"})
        op, fields = ROUTES[self.path]
        length = self.headers.get("Content-Length", "")
        if "Transfer-Encoding" in self.headers or not LENGTH.fullmatch(length) or int(length) > MAX_BODY:
            return self.reply(413, {"result": "invalid"})  # one bounded ASCII length, never chunked
        data = self.rfile.read(int(length))
        try:  # exactly the announced bytes; nesting deep enough to exhaust the parser is malformed too
            body = json.loads(data) if len(data) == int(length) else None
        except (ValueError, RecursionError):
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
        reply = dummy_broker.call(request, self.bridge.owner_socket)
        result = reply.get("result")
        if result == "denied":
            return self.reply(403, {"result": "denied"})
        if isinstance(result, str) and result in RESULTS:
            return self.reply(RESULTS[result], {"result": result})
        body = project(op, reply) if result == "ok" else None
        if body is None:
            return self.reply(503, {"result": "busy" if result == "suppressed" else "unavailable"})
        self.reply(200, body)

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
        timer = threading.Timer(DEADLINE, _cut, (request,))  # absolute: slow bytes cannot extend it
        timer.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self.slots.release()


def _cut(connection):
    try:
        connection.shutdown(socket.SHUT_RDWR)  # the handler's next read or write ends, and its slot frees
    except OSError:
        pass


def serve(listener: socket.socket, owner_socket: Path) -> None:
    """Run until shut down, on a listener bound and listening before this is called."""
    with Bridge(listener, owner_socket) as bridge:
        bridge.serve_forever()


def main(argv: list[str]) -> int:
    """FD OWNER_SOCKET: serve on a loopback listener the root supervisor bound and handed over."""
    try:
        if len(argv) != 2 or not argv[0].isascii() or not argv[0].isdigit() or not Path(argv[1]).is_absolute():
            raise ValueError("usage")
        listener = socket.socket(fileno=int(argv[0]))
        if ((listener.family, listener.type) != (socket.AF_INET, socket.SOCK_STREAM)
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise ValueError("not an inherited listener")
        bridge = Bridge(listener, Path(argv[1]))
    except (OSError, ValueError):
        return 1
    print("accepted", flush=True)  # the supervisor's readiness line
    with bridge:
        bridge.serve_forever()
    return 0
