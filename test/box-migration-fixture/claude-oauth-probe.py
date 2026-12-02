"""Disposable Box-only test of the pinned Claude with synthetic OAuth and opaque TLS."""
import ctypes
from contextlib import ExitStack, contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
import errno
import json
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

from woltspace import claude_exec_guard, native_workspace, protected_claude as claude, protected_claude_policy as policy
from woltspace import protected_stock, native_accounts, protected_fence, protected_network, protected_pid_namespace, protected_project_roots as projects

BINARY = Path("/opt/claude/claude")
SCRATCH_PARENT = Path("/var/lib")  # the managed cover must be outside protected runtime trees
HOST = "api.anthropic.com"
TOKEN = "synthetic-offline-access"
ANSWER = "Guarded OAuth fixture complete."
PRINCIPAL = "p-" + "f" * 32
THREAD = "11223344-5566-7788-99aa-bbccddeeff00"
PHASE = "setup"
FAILURE_PHASES = frozenset({
    "setup", "ns-check", "fuse-open", "fuse-mount", "control-mount",
    "vfy-dev", "vfy-noent", "vfy-fstype", "vfy-source", "vfy-root", "vfy-devid", "vfy-canary",
    "seccomp", "file-controls", "claude-start", "claude-edit", "proxy", "teardown",
    "backing-readback", "pid-init", "pid-reap", "pid-exec-guard",
    "mnt-root", "mnt-alias", "mnt-foreign", "mnt-caps", "pid-crossuid",
})
FAILURE_ERRNOS = {
    code: errno.errorcode[code] for code in (
        errno.EACCES, errno.EBUSY, errno.EINVAL, errno.EIO, errno.ENOENT, errno.ENODEV,
        errno.ENOSPC, errno.ENOSYS, errno.ENOTCONN, errno.ENOTDIR, errno.EOPNOTSUPP,
        errno.EPERM, errno.EROFS, errno.ETIMEDOUT,
    )
}


def failure_annotation(phase, error):
    phase = phase if phase in FAILURE_PHASES else "setup"
    code = getattr(error, "errno", None)
    name = FAILURE_ERRNOS.get(code, "NONE") if type(code) is int else "NONE"
    return f"::error::broker-smoke phase=bco-{phase}-{name.lower()} line=1"


def refused(action, errors=(errno.EACCES, errno.EPERM, errno.EROFS)):
    try:
        action()
    except OSError as error:
        if error.errno in errors:
            return
        raise
    raise ValueError("expected kernel refusal")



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


MOUNTINFO_ESCAPES = str.maketrans({" ": r"\040", "\t": r"\011", "\n": r"\012", "\\": r"\134"})


def bindfs_mount_failure(mountinfo, view, device, backing):
    device_field = f"{os.major(device)}:{os.minor(device)}"
    view_field = str(view).translate(MOUNTINFO_ESCAPES)
    backing_field = str(backing).translate(MOUNTINFO_ESCAPES)
    # The original backing bind and its FUSE overlay can share a mountpoint.
    # Report the most specific mismatch if no row satisfies all checks.
    failures = ("vfy-noent", "vfy-fstype", "vfy-source", "vfy-root", "vfy-devid")
    deepest = 0
    for line in mountinfo.splitlines():
        mount, separator, filesystem = line.partition(" - ")
        if not separator:
            continue
        fields, fs_fields = mount.split(), filesystem.split()
        if len(fields) < 6 or len(fs_fields) < 3 or fields[4] != view_field:
            continue
        for index, matches in enumerate((
            fs_fields[0] in {"fuse.bindfs", "fuse"},
            fs_fields[1] == backing_field,
            fields[3] == "/",
            fields[2] == device_field,
        ), start=1):
            if not matches:
                deepest = max(deepest, index)
                break
        else:
            return None
    return failures[deepest]


def verify_bindfs_mount(backing, view):
    global PHASE
    PHASE = "vfy-dev"
    view = view.resolve(strict=True)
    device = view.stat().st_dev
    if device == backing.stat().st_dev:
        raise ValueError("expected a distinct bindfs device")
    PHASE = "vfy-noent"
    failure = bindfs_mount_failure(Path("/proc/self/mountinfo").read_text(), view, device, backing)
    if failure is not None:
        PHASE = failure
        raise ValueError("bindfs mount identity mismatch")
    PHASE = "vfy-canary"
    marker = os.urandom(32)
    with tempfile.NamedTemporaryFile(dir=backing) as canary:
        canary.write(marker)
        canary.flush()
        if (view / Path(canary.name).name).read_bytes() != marker:
            raise ValueError("unexpected bindfs backing directory")


def mount_fuse_probe(backing, view):
    global PHASE
    PHASE = "fuse-open"
    os.close(os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC))
    PHASE = "fuse-mount"
    backing = backing.resolve(strict=True)
    # The disposable target is the populated project, covered inside this namespace.
    subprocess.run(
        ["/usr/bin/bindfs", "-o",
         "nonempty,allow_other,default_permissions,nosuid,nodev,noexec,subtype=bindfs,"
         f"attr_timeout=0,entry_timeout=0,fsname={backing}",
         str(backing), str(view)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        check=True, timeout=10,
    )
    verify_bindfs_mount(backing, view)


def run_worker(channel, root, layout, config, cert, fence, home, history, closed, backing):
    global PHASE
    PHASE = "ns-check"
    outer_net = namespace_inode("net")
    outer_mount = namespace_inode("mnt")
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
        raise ValueError
    port = protected_network.offer_listener(channel)
    require_inner_namespace("net", outer_net)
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
        def prepare_worker():
            global PHASE
            PHASE = "ns-check"
            native_workspace.enter_managed(store, PRINCIPAL, cover, wolt.name, wolt, cover=cover, **roles)
            require_inner_namespace("mnt", outer_mount)
            mount_fuse_probe(backing, project)
            PHASE = "control-mount"
            policy.mount_controls(native_workspace.LinuxMount(), view, wolt, project,
                                  worker=(config.worker.uid, config.worker.gid))
            os.setgroups([])
            os.setgid(config.worker.gid)
            os.setuid(config.worker.uid)
            os.chdir(project)
            PHASE = "seccomp"
            policy.apply_workspace_fence(fence, port, BINARY, claude.MANAGED_SETTINGS,
                                         wolt, project, home, history)
            PHASE = "file-controls"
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
                proxy.sendall(b"CONNECT denied.invalid:443 HTTP/1.1\r\nHost: denied.invalid:443\r\n\r\n")
                with proxy.makefile("rb") as reply:
                    assert reply.readline(128).startswith(b"HTTP/1.1 403 ")

        # pty.fork replaces standard error. Keep a separate route for fixed annotations.
        with os.fdopen(os.dup(2), "wb", buffering=0) as diagnostics:
            def prepare():
                try:
                    prepare_worker()
                except Exception as error:
                    diagnostics.write((failure_annotation(PHASE, error) + "\n").encode("ascii"))
                    raise

            PHASE = "claude-start"
            with (exec_witness(guard, BINARY, environment) as (witness, check_exec),
                  claude.terminal(command, environment, prepare, timeout=15, exec_guard=witness,
                                  reap_descendants=lambda: protected_stock.reap(protected_stock.load_stock("lane"))) as master):
                check_exec()
                PHASE = "claude-edit"
                claude.observe(master, ANSWER.encode(), 60, threading.Event())
                PHASE = "teardown"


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
    fence = protected_fence.fence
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
    with Upstream(tls, calls) as upstream:
        parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with parent, child:
            pid = os.fork()
            if pid == 0:
                try:
                    parent.close()
                    upstream.server_close()
                    run_worker(child, root, (store, cover, wolt, scoped), config, cert, fence,
                               home, wolt / "history", closed, project)
                except BaseException as error:
                    print(failure_annotation(PHASE, error), flush=True)
                    os._exit(1)
                os._exit(0)
            child.close()
            parent.settimeout(10)
            try:
                PHASE = "proxy"
                def fake_upstream(host):
                    if host != HOST:
                        raise ValueError("unexpected fixture provider")
                    return socket.create_connection(upstream.server_address, timeout=5)

                with protected_network.launch_proxy(parent, "claude", dial=fake_upstream):
                    serving = threading.Thread(target=upstream.serve_forever, daemon=True)
                    serving.start()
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
                        upstream.shutdown()
                        serving.join(timeout=2)
            finally:
                if pid is not None:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
    PHASE = "backing-readback"
    assert not os.listdir(cover)  # the private workspace bind never entered the outer mount namespace
    assert (project / "allowed.txt").read_text() == "after"
    assert closed.read_text() == (workspace / "other-history").read_text() == "closed"
    assert (project / ".mcp.json").read_text() == "shadow-canary"


MOUNT_PROOF_PHASES = {
    b"T": "mnt-root", b"A": "mnt-alias", b"F": "mnt-foreign", b"C": "mnt-caps",
}


def mount_model_proof():
    code = b"T"
    try:
        kernel = native_workspace.LinuxMount()

        def unmount(path):
            if kernel.libc.umount2(os.fsencode(path), 0):
                raise ValueError("fixture mount teardown failed")

        with tempfile.TemporaryDirectory(dir=SCRATCH_PARENT) as scratch, ExitStack() as cleanup:
            workspace, alias = (Path(scratch) / name for name in ("workspace", "alias"))
            workspace.mkdir()
            alias.mkdir()
            kernel.mount(b"tmpfs", os.fsencode(workspace), 0, b"tmpfs", b"size=1m")
            cleanup.callback(unmount, workspace)
            project, foreign = (workspace / name for name in ("project", "foreign"))
            project.mkdir()
            foreign.mkdir()
            with ExitStack() as pins:
                mount, root, _ = projects._mount_anchor(workspace, pins)
                anchor = projects._open_project(project, pins)
                if projects._live_ancestry(anchor, mount, root) != {root, projects._identity(anchor)}:
                    raise ValueError("workspace mount root not reached")

            roots = projects.ProjectRoots(workspace)
            code = b"A"
            kernel.mount(os.fsencode(project), os.fsencode(alias), native_workspace.BIND)
            try:
                require_mount_refusal(lambda: roots.release(roots.reserve(project, filtered=True)))
            finally:
                unmount(alias)

            code = b"F"
            kernel.mount(b"tmpfs", os.fsencode(foreign), 0, b"tmpfs", b"size=1m")
            cleanup.callback(unmount, foreign)
            require_mount_refusal(lambda: roots.release(roots.reserve(foreign, filtered=True)))

        code = b"C"
        worker = native_accounts.load()["worker"]
        child = os.fork()
        if child == 0:
            try:
                os.setgroups([])
                os.setgid(worker.gid)
                os.setuid(worker.uid)
                projects.require_no_mount_capability()
            except BaseException:
                os._exit(1)
            os._exit(0)
        if os.waitpid(child, 0)[1]:
            raise ValueError("worker mount capability check failed")
    except Exception:
        os.write(1, code)
        return False
    return True


def require_mount_refusal(action):
    try:
        action()
    except projects.ProjectMountRefused:
        return
    raise ValueError("fixture mount admission unexpectedly succeeded")


def cross_uid_visibility():
    worker = native_accounts.load()["worker"]
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            os.setgroups([])
            os.setgid(worker.gid)
            os.setuid(worker.uid)
            os.write(writer, b"R")
            while True:
                signal.pause()
        finally:
            os._exit(1)
    os.close(writer)
    try:
        ready = select.select((reader,), (), (), 5)[0] and os.read(reader, 1) == b"R"
        return bool(ready and child in protected_stock.load_stock("lane").tree(os.getpid()))
    finally:
        os.close(reader)
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)


def pid_namespace_child():
    if os.getpid() != 1:
        raise ValueError("namespace init differs")
    if not mount_model_proof():
        return 1
    if not cross_uid_visibility():
        os.write(1, b"U")
        return 1
    try:
        with claude_exec_guard.guard() as guard:
            with exec_witness(guard, BINARY, os.environ) as (witness, check_exec):
                command = [sys.executable, "-I", "-c", "import time; time.sleep(20)"]
                with claude.terminal(command, os.environ, lambda: None, exec_guard=witness):
                    check_exec()
    except Exception:
        os.write(1, b"E")
        return 1
    if os.fork() == 0:
        os.setsid()
        os.write(1, b"R")
    while True:
        signal.pause()


def prove_pid_namespace():
    global PHASE
    PHASE = "pid-init"
    parent, terminal = socket.socketpair()
    with parent, terminal, open(os.devnull, "rb") as broker:
        parent.settimeout(10)
        command = [sys.executable, "-IB", __file__, "--pid-proof"]
        child = protected_pid_namespace.launch(command, os.environ, terminal.fileno(), broker.fileno())
        terminal.close()
        try:
            ready = parent.recv(1)
            if ready in MOUNT_PROOF_PHASES:
                PHASE = MOUNT_PROOF_PHASES[ready]
                raise ValueError("workspace mount model proof failed")
            if ready == b"U":
                PHASE = "pid-crossuid"
                raise ValueError("supervisor cannot see worker UID")
            if ready == b"E":
                PHASE = "pid-exec-guard"
                raise ValueError("exec guard attribution mismatch")
            if ready != b"R":
                raise ValueError("namespace descendant did not start")
            PHASE = "pid-reap"
            child.terminate()
            if child.wait(5) != -signal.SIGKILL or parent.recv(1) != b"":
                raise ValueError("namespace tree still alive")
        finally:
            child.terminate()
            child.wait(5)


if __name__ == "__main__":
    if sys.argv[1:] == ["--pid-proof"]:
        raise SystemExit(pid_namespace_child())
    try:
        assert os.geteuid() == 0 and protected_stock._interfaces() == ["lo"]
        prove_pid_namespace()
        with tempfile.TemporaryDirectory(prefix="claude-oauth-", dir=SCRATCH_PARENT) as temp:
            root = Path(temp)
            root.chmod(0o755)
            probe(root)
    except Exception as error:
        raise SystemExit(failure_annotation(PHASE, error)) from None
    print("PASS guarded synthetic Claude OAuth and pinned Edit through FUSE")
