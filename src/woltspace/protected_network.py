"""A protected launch can reach only its own loopback CONNECT listener."""

import array
from contextlib import contextmanager
import ctypes
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import threading
import time
from types import MappingProxyType


# Browser-only sign-in endpoints are outside this worker network.
PROVIDER_HOSTS = MappingProxyType({
    # Claude Code "Network access requirements": API, account auth, exchange and refresh.
    "claude": frozenset({"api.anthropic.com", "claude.ai", "platform.claude.com"}),
    # Codex "Authentication" and the pinned login issuer and ChatGPT backend defaults.
    "codex": frozenset({"chatgpt.com", "auth.openai.com"}),
})
HEADER_LIMIT = 8192
HEADER_SECONDS = 5
STREAM_IDLE_SECONDS = 120
MAX_TUNNELS = 8
SET_PARENT_DEATH_SIGNAL = 1
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+")
HEADER_VALUE = re.compile(rb"[\t\x20-\x7e]*")


NEWNET = 0x40000000
GET_FLAGS, SET_FLAGS = 0x8913, 0x8914
IFF_UP, IFF_LOOPBACK = 1, 8
IFREQ = struct.Struct("16sh22x")  # Linux x86_64 interface name, flags and remaining union space


def interfaces():
    devices = Path("/proc/net/dev").read_text().splitlines()[2:]
    return [line.partition(":")[0].strip() for line in devices]


def isolated_network():
    """Create an anonymous namespace before any fixture thread or TCP listener starts."""
    inherited = os.readlink("/proc/self/ns/net")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(ctypes.c_int(NEWNET)) or os.readlink("/proc/self/ns/net") == inherited:
        return False
    if interfaces() != ["lo"]:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        device = IFREQ.pack(b"lo", 0)
        _, flags = IFREQ.unpack(fcntl.ioctl(control, GET_FLAGS, device))
        if not flags & IFF_LOOPBACK:
            return False
        fcntl.ioctl(control, SET_FLAGS, IFREQ.pack(b"lo", flags | IFF_UP))
        _, current = IFREQ.unpack(fcntl.ioctl(control, GET_FLAGS, device))
    return (current & (IFF_UP | IFF_LOOPBACK)) == (IFF_UP | IFF_LOOPBACK) and interfaces() == ["lo"]



def offer_listener(channel):
    """Trusted pre-worker code creates the sole TCP listener in a fresh network namespace."""
    if not isolated_network():
        raise ValueError("protected network unavailable")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(MAX_TUNNELS)
        port = listener.getsockname()[1]
        fd = array.array("i", [listener.fileno()])
        if channel.sendmsg([b"listen"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fd)]) != 6:
            raise ValueError("protected listener handoff failed")
        return port


def receive_listener(channel):
    integers = array.array("i")
    data, ancillary, flags, _ = channel.recvmsg(
        8, socket.CMSG_SPACE(integers.itemsize), socket.MSG_CMSG_CLOEXEC,
    )
    for level, kind, raw in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            integers.frombytes(raw)
    try:
        if data != b"listen" or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(integers) != 1:
            raise ValueError("protected listener handoff refused")
        listener = socket.socket(fileno=integers[0])
        integers.pop()
        try:
            if (listener.family != socket.AF_INET or listener.type != socket.SOCK_STREAM
                    or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
                    or listener.getsockname()[0] != "127.0.0.1"):
                raise ValueError("protected listener handoff refused")
            return listener
        except BaseException:
            listener.close()
            raise
    finally:
        for fd in integers:
            os.close(fd)


def authority(client, allowed):
    """Parse a single exact CONNECT authority without consuming any payload."""
    deadline = time.monotonic() + HEADER_SECONDS
    data = bytearray()
    while len(data) < HEADER_LIMIT and not data.endswith(b"\r\n\r\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        client.settimeout(remaining)
        byte = client.recv(1)
        if not byte:
            return None
        data.extend(byte)
    if not data.endswith(b"\r\n\r\n"):
        return None
    request, *headers = data[:-4].split(b"\r\n")
    host_fields = []
    for header in headers:
        name, colon, value = header.partition(b":")
        if not colon or not HEADER_NAME.fullmatch(name) or not HEADER_VALUE.fullmatch(value):
            return None
        name = name.lower()
        if name in (b"content-length", b"transfer-encoding"):
            return None
        if name == b"host":
            host_fields.append(value.strip(b" \t"))
    for host in allowed:
        authority = f"{host}:443".encode()
        if request == b"CONNECT " + authority + b" HTTP/1.1" and host_fields == [authority]:
            return host
    return None


def dial_public(host):
    """Resolve only the selected provider in the trusted namespace and pin one public sockaddr."""
    for family, kind, protocol, _, address in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global or ip.is_multicast:
            continue
        peer = socket.socket(family, kind, protocol)
        try:
            peer.settimeout(HEADER_SECONDS)
            peer.connect(address)
            return peer
        except OSError:
            peer.close()
    raise OSError("protected provider unavailable")


def tunnel(client, allowed, dial):
    with client:
        host = authority(client, allowed)
        if host is None:
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        with dial(host) as peer:
            client.settimeout(HEADER_SECONDS)
            peer.settimeout(HEADER_SECONDS)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            readers = {client: peer, peer: client}
            while readers:
                ready, _, _ = select.select(tuple(readers), (), (), STREAM_IDLE_SECONDS)
                if not ready:
                    return
                for source in ready:
                    destination = readers[source]
                    payload = source.recv(65536)
                    if payload:
                        destination.sendall(payload)
                    else:
                        destination.shutdown(socket.SHUT_WR)
                        del readers[source]


def _serve(listener, allowed, dial):
    slots = threading.BoundedSemaphore(MAX_TUNNELS)

    def relay(client):
        try:
            tunnel(client, allowed, dial)
        except (OSError, ValueError):
            pass
        finally:
            slots.release()

    while True:
        client, _ = listener.accept()
        if not slots.acquire(blocking=False):
            client.close()
            continue
        try:
            threading.Thread(target=relay, args=(client,), daemon=True).start()
        except RuntimeError:
            client.close()
            slots.release()
            raise


@contextmanager
def launch_proxy(channel, harness, *, dial=dial_public):
    """Own the proxy process for one launch. Call before starting supervisor threads."""
    allowed = PROVIDER_HOSTS[harness]
    channel.settimeout(10)
    owner = os.getpid()
    with receive_listener(channel) as listener:
        pid = os.fork()
        if pid == 0:
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                if (libc.prctl(SET_PARENT_DEATH_SIGNAL, signal.SIGKILL, 0, 0, 0)
                        or os.getppid() != owner):
                    os._exit(1)
                fd = listener.fileno()
                os.closerange(3, fd)
                os.closerange(fd + 1, os.sysconf("SC_OPEN_MAX"))
                _serve(listener, allowed, dial)
            except BaseException:
                os._exit(1)
            os._exit(0)
    try:
        yield
    finally:
        # The child is owned and has not been waited on, so its PID cannot
        # have been recycled. Killing also interrupts a stalled system resolver.
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
