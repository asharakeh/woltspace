"""Disposable Box-only test of the pinned Claude with synthetic OAuth and opaque TLS."""
import ctypes
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
import array
import errno
import json
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

from woltspace import native_workspace, protected_claude as claude, protected_claude_policy as policy
from woltspace import protected_stock, native_accounts

BINARY = Path("/opt/claude/claude")
SCRATCH_PARENT = Path("/var/lib")  # the managed cover must be outside protected runtime trees
HOST = "api.anthropic.com"
TOKEN = "synthetic-offline-access"
ANSWER = "Guarded OAuth fixture complete."
PRINCIPAL = "p-" + "f" * 32
THREAD = "11223344-5566-7788-99aa-bbccddeeff00"
PHASE = "setup"


def refused(action, errors=(errno.EACCES, errno.EPERM, errno.EROFS)):
    try:
        action()
    except OSError as error:
        if error.errno in errors:
            return
        raise
    raise ValueError("expected kernel refusal")


def connect_header(client):
    """Read exactly the bounded CONNECT header. TLS bytes stay in the socket."""
    data = bytearray()
    while len(data) < 8192 and not data.endswith(b"\r\n\r\n"):
        byte = client.recv(1)
        if not byte:
            raise ValueError("incomplete tunnel request")
        data.extend(byte)
    if not data.endswith(b"\r\n\r\n"):
        raise ValueError("oversized tunnel request")
    lines = data[:-4].split(b"\r\n")
    return lines[0] in (
        f"CONNECT {HOST}:443 HTTP/1.1".encode(),
        f"CONNECT {HOST}:443 HTTP/1.0".encode(),
    )


def tunnel(client, upstream):
    """The only upstream is the fake TLS address. No DNS resolution is possible."""
    with client:
        client.settimeout(5)
        if not connect_header(client):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        with socket.create_connection(upstream, timeout=5) as peer:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            while True:
                ready, _, _ = select.select((client, peer), (), (), 30)
                if not ready:
                    raise TimeoutError
                for source in ready:
                    payload = source.recv(65536)
                    if not payload:
                        return
                    (peer if source is client else client).sendall(payload)


def relay(listener, address, stopped):
    listener.settimeout(.2)
    while not stopped.is_set():
        try:
            client, _ = listener.accept()
        except TimeoutError:
            continue
        except OSError:
            return
        # The fixture sends one turn. Each connection is bounded by the
        # relay timeout and the enclosing disposable process lifetime.
        threading.Thread(target=relay_connection, args=(client, address), daemon=True).start()


def relay_connection(client, address):
    try:
        tunnel(client, address)
    except (OSError, ValueError):
        return


class Messages(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            size = int(self.headers["Content-Length"])
            if (self.path.partition("?")[0] != "/v1/messages" or not 0 < size <= 1 << 20
                    or self.headers.get("Authorization") != f"Bearer {TOKEN}"):
                raise ValueError
            request = json.loads(self.rfile.read(size))
            if (request.get("stream") is not True
                    or {tool["name"] for tool in request["tools"]} != {"Read", "Edit"}
                    or "shadow-canary" in json.dumps(request)):
                raise ValueError
            events = self.server.turn(request)
        except (KeyError, TypeError, ValueError):
            self.send_error(400)
            return
        response = b"".join(
            f"event: {kind}\ndata: {json.dumps({'type': kind, **event})}\n\n".encode()
            for kind, event in events
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(response)


class Upstream(HTTPServer):
    completed = False

    def __init__(self, tls, calls):
        super().__init__(("127.0.0.1", 0), Messages)
        self.tls = tls
        self.calls = iter(calls)
        self.previous = None
        self.sequence = 0

    def get_request(self):
        peer, address = super().get_request()
        try:
            peer.settimeout(5)
            return self.tls.wrap_socket(peer, server_side=True), address
        except OSError:
            peer.close()
            raise

    def handle_error(self, _request, _client):
        print("::error::claude-oauth-probe phase=upstream", flush=True)

    def turn(self, request):
        if self.previous:
            identity, denied = self.previous
            results = [block for message in request["messages"] if isinstance(message.get("content"), list)
                       for block in message["content"] if block.get("type") == "tool_result"
                       and block.get("tool_use_id") == identity]
            if len(results) != 1 or bool(results[0].get("is_error")) != denied:
                raise ValueError
        action = next(self.calls, None)
        self.sequence += 1
        message = {
            "id": f"msg_fixture_{self.sequence}", "type": "message", "role": "assistant",
            "model": request["model"], "content": [], "stop_reason": None, "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 0},
        }
        if action is None:
            block = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": ANSWER}
            reason = "end_turn"
            self.completed = True
        else:
            name, path, denied = action
            identity = f"toolu_fixture_{self.sequence}"
            arguments = {"file_path": str(path)}
            if name == "Edit":
                arguments.update(old_string="before", new_string="after")
            block = {"type": "tool_use", "id": identity, "name": name, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(arguments)}
            reason = "tool_use"
            self.previous = identity, denied
        return (
            ("message_start", {"message": message}),
            ("content_block_start", {"index": 0, "content_block": block}),
            ("content_block_delta", {"index": 0, "delta": delta}),
            ("content_block_stop", {"index": 0}),
            ("message_delta", {"delta": {"stop_reason": reason, "stop_sequence": None},
                               "usage": {"output_tokens": 5}}),
            ("message_stop", {}),
        )


def receive_listener(channel):
    integers = array.array("i")
    data, ancillary, flags, _ = channel.recvmsg(8, socket.CMSG_SPACE(integers.itemsize), socket.MSG_CMSG_CLOEXEC)
    for level, kind, raw in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            integers.frombytes(raw)
    if data != b"listen" or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(integers) != 1:
        for fd in integers:
            os.close(fd)
        raise ValueError("listener handshake refused")
    return socket.socket(fileno=integers[0])


def namespace_inode(kind):
    return os.stat(f"/proc/self/ns/{kind}").st_ino


def require_inner_namespace(kind, outer_inode):
    if namespace_inode(kind) == outer_inode:
        raise ValueError("private namespace was not established")


def version_exec(binary, environment):
    fd = os.open("/dev/null", os.O_WRONLY)
    try:
        os.dup2(fd, 1)
        os.dup2(fd, 2)
    finally:
        os.close(fd)
    os.execve(str(binary), [str(binary), "--version"], environment)


@contextmanager
def exec_witness(guard, binary, environment):
    """A sibling of the engine bootstrap inherits its exact seccomp filter."""
    release_read, release_write = os.pipe2(os.O_CLOEXEC)
    result_read, result_write = os.pipe2(os.O_CLOEXEC)
    descriptors = {release_read, release_write, result_read, result_write}

    def prepare():
        if guard is not None:
            guard.prepare()
        if os.fork():
            return
        try:
            # Drop the terminal's pre-exec status writer, or this probe would
            # prevent the supervisor from observing the bootstrap's exec.
            start = 3
            for keep in sorted((release_read, result_write)):
                os.closerange(start, keep)
                start = keep + 1
            os.closerange(start, os.sysconf("SC_OPEN_MAX"))
            if os.read(release_read, 1) == b"g":
                try:
                    version_exec(binary, environment)
                except PermissionError as error:
                    if error.errno == errno.EPERM:
                        os.write(result_write, b"d")
        finally:
            os._exit(0)

    def check():
        os.close(result_write)
        descriptors.remove(result_write)
        previous = guard.refused if guard is not None else 0
        os.write(release_write, b"g")
        if (not select.select((result_read,), (), (), 5)[0]
                or os.read(result_read, 1) != b"d" or guard is None or guard.refused <= previous):
            raise ValueError("post-bootstrap exec notification missing")

    try:
        supervise = guard.supervise if guard is not None else lambda *_: nullcontext()
        yield SimpleNamespace(prepare=prepare, supervise=supervise), check
    finally:
        for fd in descriptors:
            os.close(fd)


def run_worker(channel, root, layout, config, cert, fence, home, history, closed):
    global PHASE
    PHASE = "netns"
    outer_net = namespace_inode("net")
    outer_mount = namespace_inode("mnt")
    if not protected_stock._isolated_network() or ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
        raise ValueError
    require_inner_namespace("net", outer_net)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        port = listener.getsockname()[1]
        channel.sendmsg([b"listen"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [listener.fileno()]))])
    channel.close()
    store, cover, wolt, project = layout
    roles = {"service_uid": config.service.uid, "service_gid": config.service.gid,
             "worker_uid": config.worker.uid, "worker_gid": config.worker.gid}
    environment = policy.launch_environment(home, port)
    environment.pop("ANTHROPIC_API_KEY")
    environment.update(ANTHROPIC_BASE_URL=f"https://{HOST}", HTTPS_PROXY=f"http://127.0.0.1:{port}",
                       NODE_EXTRA_CA_CERTS=str(cert), SSL_CERT_FILE=str(cert))
    flags = policy.launch_flags(THREAD, resume=False)
    flags[flags.index("--bare")] = "--safe-mode"
    command = [str(BINARY), *flags, "--print", "Perform the synthetic file checks."]
    with claude._file_controls(root) as (view, guard):
        def prepare():
            native_workspace.enter_managed(store, PRINCIPAL, cover, wolt.name, wolt, cover=cover, **roles)
            require_inner_namespace("mnt", outer_mount)
            policy.mount_controls(native_workspace.LinuxMount(), view, wolt, project,
                                  worker=(config.worker.uid, config.worker.gid))
            os.setgroups([])
            os.setgid(config.worker.gid)
            os.setuid(config.worker.uid)
            os.chdir(project)
            policy.apply_workspace_fence(fence, port, BINARY, claude.MANAGED_SETTINGS,
                                         wolt, project, home, history)
            refused(closed.read_bytes)
            refused(lambda: closed.write_text("before"))
            refused(lambda: (project / "escape").read_bytes())
            refused(lambda: (wolt / "other-history").read_bytes())
            refused(lambda: (wolt / "other-history").write_text("before"))
            refused(lambda: (project / ".mcp.json").write_text("before"))
            assert (project / "AGENTS.md").read_bytes() == b""
            # The same executable must pass Landlock before notification is
            # installed, so it cannot explain the later EPERM.
            allowed = os.fork()
            if allowed == 0:
                try:
                    version_exec(BINARY, environment)
                finally:
                    os._exit(1)
            if os.waitpid(allowed, 0)[1] != 0:
                raise ValueError("exec positive control failed")
            refused(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            with socket.socket() as direct:
                refused(lambda: direct.connect(("127.0.0.1", 1 if port != 1 else 2)))
            with socket.create_connection(("127.0.0.1", port), timeout=5) as proxy:
                proxy.sendall(b"CONNECT denied.invalid:443 HTTP/1.1\r\n\r\n")
                with proxy.makefile("rb") as reply:
                    assert reply.readline(128).startswith(b"HTTP/1.1 403 ")

        PHASE = "guarded-turn"
        with (exec_witness(guard, BINARY, environment) as (witness, check_exec),
              claude.terminal(command, environment, prepare, timeout=15, exec_guard=witness,
                              reap_descendants=lambda: protected_stock.reap(protected_stock.load_stock("lane"))) as master):
            check_exec()
            claude.observe(master, ANSWER.encode(), 60, threading.Event())


def credentials(home, cert, worker, project):
    directory = home / ".claude"
    directory.mkdir(mode=0o700)
    cache = directory / ".credentials.json"
    cache.write_text(json.dumps({"claudeAiOauth": {
        "accessToken": TOKEN, "refreshToken": "synthetic-offline-refresh",
        "expiresAt": int((time.time() + 3600) * 1000),
        "scopes": ["user:inference", "user:profile"], "subscriptionType": "pro",
    }}))
    cache.chmod(0o600)
    settings = home / ".claude.json"
    settings.write_text(json.dumps({
        "hasCompletedOnboarding": True,
        "projects": {str(project): {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True}},
    }))
    settings.chmod(0o600)
    for path in (home, directory, cache, cert, settings):
        os.chown(path, worker.uid, worker.gid)


def probe(root):
    global PHASE
    config = SimpleNamespace(**native_accounts.load())
    fence = protected_stock.load_stock("fence").fence
    store, cover, home = (root / name for name in ("store", "view", "home"))
    for path, mode in ((store, 0o700), (cover, 0o755), (home, 0o700)):
        path.mkdir(mode)
    os.chown(store, config.service.uid, config.service.gid)
    native_workspace.provision(store, PRINCIPAL, service_uid=config.service.uid, service_gid=config.service.gid,
                               worker_uid=config.worker.uid, worker_gid=config.worker.gid)
    wolt = cover / "fixture"
    workspace = store / PRINCIPAL / "w"
    project = workspace / "project"
    project.mkdir()
    closed = root / "closed"
    for path, text in (
        (closed, "closed"), (project / "allowed.txt", "before"),
        (project / "AGENTS.md", "shadow-canary"), (project / ".mcp.json", "shadow-canary"),
        (workspace / "history", ""), (workspace / "other-history", "closed"),
    ):
        path.write_text(text)
    (project / "escape").symlink_to(closed)
    for path in (project, *project.iterdir(), workspace / "history", workspace / "other-history"):
        os.chown(path, config.worker.uid, config.worker.gid, follow_symlinks=False)
    cert, key = home / "fixture.pem", root / "fixture.key"
    subprocess.run(
        ["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}", "-keyout", key, "-out", cert],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15,
    )
    scoped = wolt / "project"
    credentials(home, cert, config.worker, scoped)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    calls = (
        ("Read", scoped / "allowed.txt", False), ("Edit", scoped / "allowed.txt", False),
        ("Read", closed, True), ("Edit", closed, True), ("Read", scoped / "escape", True),
        ("Read", wolt / "other-history", True), ("Edit", scoped / ".mcp.json", True),
    )
    stopped = threading.Event()
    with Upstream(tls, calls) as upstream:
        parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with parent, child:
            pid = os.fork()
            if pid == 0:
                try:
                    parent.close()
                    upstream.server_close()
                    run_worker(child, root, (store, cover, wolt, scoped), config, cert, fence,
                               home, wolt / "history", closed)
                except BaseException:
                    print(f"::error::claude-oauth-probe phase={PHASE}", flush=True)
                    os._exit(1)
                os._exit(0)
            child.close()
            parent.settimeout(10)
            try:
                PHASE = "proxy"
                with receive_listener(parent) as listener:
                    serving = threading.Thread(target=upstream.serve_forever, daemon=True)
                    forwarding = threading.Thread(target=relay, args=(listener, upstream.server_address, stopped), daemon=True)
                    serving.start()
                    forwarding.start()
                    try:
                        deadline = time.monotonic() + 85
                        while time.monotonic() < deadline:
                            exited, status = os.waitpid(pid, os.WNOHANG)
                            if exited:
                                pid = None
                                if status or not upstream.completed:
                                    raise ValueError
                                break
                            time.sleep(.05)
                        else:
                            raise TimeoutError
                    finally:
                        stopped.set()
                        upstream.shutdown()
                        serving.join(timeout=2)
                        forwarding.join(timeout=2)
            finally:
                if pid is not None:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
    assert not os.listdir(cover)  # the private workspace bind never entered the outer mount namespace
    assert (project / "allowed.txt").read_text() == "after"
    assert closed.read_text() == (workspace / "other-history").read_text() == "closed"
    assert (project / ".mcp.json").read_text() == "shadow-canary"


if __name__ == "__main__":
    import tempfile

    try:
        assert os.geteuid() == 0 and protected_stock._interfaces() == ["lo"]
        with tempfile.TemporaryDirectory(prefix="claude-oauth-", dir=SCRATCH_PARENT) as temp:
            root = Path(temp)
            root.chmod(0o755)
            probe(root)
    except (OSError, ValueError, AssertionError, subprocess.SubprocessError):
        raise SystemExit(f"::error::claude-oauth-probe phase={PHASE}") from None
    print("PASS guarded synthetic Claude OAuth and file boundaries")
