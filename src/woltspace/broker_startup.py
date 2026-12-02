"""Opt-in trusted Docker startup owner; the ordinary node supervisor stays separate."""
import grp
import json
import os
import pwd
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

from . import dummy_broker, owner_startup, protected_launcher

SERVICE = 990
CONFIG = Path("/etc/woltspace/broker-dummy")
STORE = Path("/var/lib/woltspace-broker/store")
FOLDERS = Path("/var/lib/woltspace-private-folders")  # opt-in: present only when its volume is mounted
SUDO_PATHS = (Path("/usr/bin/sudo"), Path("/etc/sudoers.d/node"))
READY_SECONDS, DRAIN_SECONDS, BROKER_SECONDS = 5.0, 5.0, 1.0
NATIVE_READY_SECONDS = 15.0


def protected(path: Path) -> None:
    """Validate the resolved object and every path component, including symlink locations."""
    for target in (path.absolute(), path.resolve(strict=True)):
        for part in (target, *target.parents):
            info = part.lstat()
            if info.st_uid != 0 or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
                raise ValueError("unsafe broker launch path")


def preflight() -> None:
    uid, gid = int(os.environ.get("HOST_UID") or "1000"), int(os.environ.get("HOST_GID") or "1000")
    if (uid <= 0 or gid <= 0 or {uid, gid} & {SERVICE, protected_launcher.WORKER_UID}
            or os.environ.get("WOLTSPACE_DIR")):
        raise ValueError("unsafe broker startup identity or install override")
    reserved = {SERVICE, protected_launcher.WORKER_UID}
    if any(p.pw_uid in reserved for p in pwd.getpwall()) or any(g.gr_gid in reserved for g in grp.getgrall()):
        raise ValueError("broker identity collision")
    if any(g.gr_name in {"root", "sudo", "wheel", "admin", "docker"} and
           (g.gr_gid == gid or "node" in g.gr_mem) for g in grp.getgrall()):
        raise ValueError("privileged node group")
    for path in (CONFIG, Path(__file__), Path(dummy_broker.__file__),
                 Path(protected_launcher.__file__), Path(sys.executable)):
        protected(path)
    if not CONFIG.is_file() or CONFIG.read_text() not in {"dummy\n", "dummy\ntelegram\n"}:
        raise ValueError("missing or unsafe dummy configuration")
    if any(path.exists() for path in SUDO_PATHS):
        raise ValueError("broker startup requires the no-sudo image")


def owned(info, service_owner=None) -> bool:
    return (info.st_uid, info.st_gid) in {(0, 0), service_owner or (SERVICE, SERVICE)}


def fresh_store(*, service_owner=None) -> None:
    service = service_owner or (SERVICE, SERVICE)
    protected(STORE.parent.parent)
    STORE.parent.mkdir(mode=0o700, exist_ok=True)
    info = STORE.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or not owned(info, service):
        raise ValueError("unsafe stale dummy directory")
    if {path.name for path in STORE.parent.iterdir()} - {STORE.name}:
        raise ValueError("unexpected dummy directory contents")
    if STORE.exists() or STORE.is_symlink():
        info = STORE.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not owned(info, service):
            raise ValueError("unsafe stale dummy store")
        STORE.unlink()  # only this validated exact file; never read/adopt the old credential
    fd = os.open(STORE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "w") as stream:
        os.fchmod(stream.fileno(), 0o400)
        stream.write(secrets.token_hex(16))
        os.fchown(stream.fileno(), *service)
    os.chown(STORE.parent, *service)


def prepare_policy(*, require_mount=True, service_owner=None) -> None:
    """The opt-in policy volume: a real mount, root-owned and empty on first use, then service-only."""
    path, run = dummy_broker.POLICY_DIR, dummy_broker.SOCKET.parent
    service = service_owner or (SERVICE, SERVICE)
    protected(path.parent)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or (require_mount and not os.path.ismount(path)):
        raise ValueError("broker policy volume missing")
    if require_mount and (info.st_uid, info.st_gid) == (0, 0) and not any(path.iterdir()):
        os.chmod(path, 0o700)  # tighten first: an interrupted start stays root's, private and retryable
        os.chown(path, *service)
    info = path.lstat()
    if (info.st_uid, info.st_gid) != service or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("unsafe broker policy volume")
    protected(run.parent)
    run.mkdir(mode=0o711, exist_ok=True)  # searchable for the ordinary create socket, never listable
    info = run.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o711 or not owned(info, service):
        raise ValueError("unsafe broker socket directory")
    os.chown(run, *service)


def prepare_folders(*, require_mount=True, service_owner=None) -> list[str]:
    """The opt-in private folder volume, prepared like the policy volume and handed to the broker only."""
    service = service_owner or (SERVICE, SERVICE)
    protected(FOLDERS.parent)
    if not os.path.lexists(FOLDERS):
        return []  # unconfigured: no private storage at all
    info = FOLDERS.lstat()
    if not stat.S_ISDIR(info.st_mode) or (require_mount and not os.path.ismount(FOLDERS)):
        raise ValueError("private folder volume missing")
    if require_mount and (info.st_uid, info.st_gid) == (0, 0) and not any(FOLDERS.iterdir()):
        os.chmod(FOLDERS, 0o700)
        os.chown(FOLDERS, *service)
    info = FOLDERS.lstat()
    if (info.st_uid, info.st_gid) != service or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("unsafe private folder volume")
    return [f"folders={FOLDERS}"]


def _ready(child, stopping, *, stream=None, timeout=READY_SECONDS):
    if stream is None:
        stream = child.stdout
    deadline = time.monotonic() + timeout
    reply = b""
    while b"\n" not in reply:
        remaining = deadline - time.monotonic()
        if stopping() or child.poll() is not None or remaining <= 0:
            return b""
        if not select.select([stream], [], [], min(.05, remaining))[0]:
            continue
        chunk = os.read(stream.fileno(), 128)
        if not chunk or len(reply) + len(chunk) > 128:
            return b""
        reply += chunk
    return reply if not stopping() and child.poll() is None else b""


def _native_node(native, ready_fd, *, restored=False):
    from . import native_start_guard

    account = pwd.getpwuid(native.node.uid)
    if account.pw_gid != native.node.gid:
        raise ValueError("protected node is unavailable")
    env = {
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": account.pw_dir,
        "WOLTSPACE_WOLTS_DIR": str(native.managed_prefix), "WOLTSPACE_ENTRYPOINT": "1",
        "WOLTSPACE_FEATURE_ISOLATION": "true", "WOLTSPACE_PROTECTED_NATIVE": "1",
        native_start_guard.READY_ENV: str(ready_fd),
        "WOLTSPACE_BROKER_TELEGRAM_UID": str(native.service.uid),
    }
    logical = getattr(native, "logical_prefix", None)
    if getattr(native, "box", False):
        logical = native.managed_prefix
        env["WOLTSPACE_PROTECTED_BOX"] = "1"
    if logical is not None:
        env["WOLTSPACE_NATIVE_LOGICAL_PREFIX"] = str(logical)
    if restored:
        from .backup import RESTORED_TMUX_NAME

        env["TMUX_TMPDIR"] = str(native.managed_prefix.parent / RESTORED_TMUX_NAME)
    issuer, node = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with issuer, node:
        issuer.sendall(native_start_guard.FRAME)
        env[native_start_guard.FD_ENV] = str(node.fileno())
        return subprocess.Popen([sys.executable, "-I", "-m", "woltspace", "serve", "--no-doctor"],
                                env=env, cwd="/", user=native.node.uid, group=native.node.gid,
                                extra_groups=[], close_fds=True, pass_fds=(node.fileno(), ready_fd))


def _notify_ready():
    address = os.environ.get("NOTIFY_SOCKET", "")
    if address.startswith("@"):
        address = "\0" + address[1:]
    elif not address.startswith("/"):
        raise ValueError("native notification socket unavailable")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier:
        notifier.settimeout(1)
        notifier.sendto(b"READY=1", address)


def supervise(node_argv: list[str], *, native=None, admitted=False, restored=False, notify_systemd=True) -> int:
    if native is not None and admitted is not True:
        return 1
    telegram = native is not None or CONFIG.read_text() == "dummy\ntelegram\n"
    service = (SERVICE, SERVICE) if native is None else (native.service.uid, native.service.gid)
    children = []
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGTERM, signal.SIGINT)}
    created = served = False
    owners = node = bridge = None
    try:
        fresh_store(service_owner=service)
        created = True
        if native is None:
            prepare_policy()
            served = True
            folders = prepare_folders()
        else:
            prepare_policy(require_mount=False, service_owner=service)
            served = True
            folders = prepare_folders(require_mount=False, service_owner=service)
            if not folders:
                return 1
        # Docker: opt-in by its own file. Native: the enrolled operator, bridge and port, with the isolation flag.
        settings = (owner_startup.read_config() if native is None
                    else (native.operator.uid, native.bridge.uid, native.owner_port))
        if settings is not None:
            owners = owner_startup.reserve(*settings, bridge_gid=native.bridge.gid if native is not None else None)
        owner_fds = owners.broker_fds() if owners else ()

        identity_args = [] if native is None else [f"node={native.node.uid}", f"worker={native.worker.uid}"]
        broker = subprocess.Popen([sys.executable, "-I", "-S", dummy_broker.__file__, str(STORE),
                                   str(dummy_broker.POLICY_DIR), str(dummy_broker.SOCKET),
                                   *(["telegram"] if telegram else []), *folders,
                                   *identity_args,
                                   *([owners.broker_option()] if owners else [])],
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, cwd="/",
            user=service[0], group=service[1], extra_groups=[],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, pass_fds=owner_fds)
        children.append(broker)
        ready = _ready(broker, lambda: stopping)
        if not ready or json.loads(ready) != {"result": "accepted"}:
            return 1
        launcher = subprocess.Popen(
            [sys.executable, "-I", "-m", "woltspace.protected_launcher", "serve" if native is None else "serve-native"],
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, cwd="/",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
        )
        children.append(launcher)
        if _ready(launcher, lambda: stopping) != b"accepted\n":
            return 1
        if owners:
            bridge = owner_startup.start_bridge(owners)  # None unless it reported ready in time
            if bridge is None:
                return 1
            children.append(bridge)
            owner_startup.announce(owners)  # only now may the broker issue or redeem a code
        if telegram:
            effect = dummy_broker.SOCKET.with_name(dummy_broker.EFFECT)
            node_gid = pwd.getpwnam("node").pw_gid if native is None else native.node.gid
            os.chown(effect, service[0], node_gid)
        if native is None:
            node_env = os.environ.copy()
            node_env.pop("WOLTSPACE_BROKER_TELEGRAM", None)
            node_env.pop("WOLTSPACE_BROKER_TELEGRAM_UID", None)
            if telegram:
                node_env["WOLTSPACE_BROKER_TELEGRAM"] = "1"
            node = subprocess.Popen(node_argv, env=node_env, close_fds=True)
            children.append(node)
        else:
            from .native_start_guard import READY_FRAME

            read_fd, write_fd = os.pipe()
            with os.fdopen(read_fd, "rb") as reader:
                try:
                    node = _native_node(native, write_fd, restored=restored)
                    children.append(node)
                finally:
                    os.close(write_fd)
                ready = _ready(node, lambda: stopping or any(child.poll() is not None for child in children[:-1]),
                               stream=reader, timeout=NATIVE_READY_SECONDS)  # broker, launcher, bridge all alive
            if ready != READY_FRAME:
                return 0 if stopping else 1
            if notify_systemd:
                _notify_ready()
        while not stopping and all(child.poll() is None for child in children):
            time.sleep(.05)
        if stopping:
            return 0
        return 1 if node.returncode is None or (native is not None and node.returncode == 0) else node.returncode
    finally:
        cleanup_failed = False
        if owners:  # any exit, the bridge's included, ends pairing in the broker before anything else stops
            owners.control.close()
        # Reverse creation order: preserve node's connector drain before stopping its broker.
        for child in reversed(children):
            try:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=DRAIN_SECONDS if child is node else BROKER_SECONDS)
                    except subprocess.TimeoutExpired:
                        child.kill()
                child.wait(timeout=BROKER_SECONDS)
            except (OSError, subprocess.TimeoutExpired):
                cleanup_failed = True  # still attempt the other owned child; never claim successful cleanup
            if child.stdout:
                child.stdout.close()
        if owners:
            try:
                owner_startup.release(owners)  # its listeners and channel, and only the names it created
            except OSError:
                cleanup_failed = True
        if created:
            try:
                STORE.unlink(missing_ok=True)
                STORE.parent.rmdir()  # unexpected contents refuse; no recursive deletion
                if served:  # only the socket directory this start validated
                    dummy_broker.SOCKET.unlink(missing_ok=True)
                    dummy_broker.SOCKET.with_name(dummy_broker.CREATE).unlink(missing_ok=True)
                    dummy_broker.SOCKET.with_name(dummy_broker.LAUNCH).unlink(missing_ok=True)
                    dummy_broker.SOCKET.with_name(dummy_broker.EFFECT).unlink(missing_ok=True)
                    dummy_broker.SOCKET.parent.rmdir()
            except OSError:
                cleanup_failed = True
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if cleanup_failed:
            raise RuntimeError("broker startup cleanup failed")
