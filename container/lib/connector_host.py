"""Starts the lodge's connector broker inside the server process (RFC #617).

The launcher (the channel supervisor) decides which folder connectors run and
who owns each one, and writes that to `.space/run/connectors/lodge.json`
(0600). The server reads it at startup and serves one socket per connector,
each answered by a ChatLodge. Owner ids come from the lodge's own settings,
never from a connector's manifest.

lodge.json is a handoff between two lodge processes, not a boundary: code
running as the same OS user (a connector included) can read or change it,
as it can the lodge's config. Turning a connector on is trusting its code.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import struct
import sys
from pathlib import Path

import connector_broker

logger = logging.getLogger(__name__)

LODGE_FILE = "lodge.json"
EFFECT_SOCKET = "/run/woltspace-broker/effect.sock"
EFFECT_SERVICE_UID = 990
_effect_task: asyncio.Task | None = None


async def _telegram_handoff(broker, destination: str, service_uid: int) -> None:
    while True:
        if broker.connected("telegram"):
            try:
                await _telegram_once(broker, destination, service_uid)
            except (OSError, ValueError, asyncio.TimeoutError):
                pass
        await asyncio.sleep(0.25)  # reconnect only; a handed-off effect is never replayed


async def _telegram_once(broker, destination: str, service_uid: int) -> None:
    reader, writer = await asyncio.wait_for(
        asyncio.open_unix_connection(EFFECT_SOCKET, limit=5), 1)
    try:
        peer = writer.get_extra_info("socket")
        _, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != service_uid or not broker.connected("telegram"):
            return
        writer.write(b"ready\n")
        await asyncio.wait_for(writer.drain(), 1)
        while broker.connected("telegram"):
            try:
                frame = await asyncio.wait_for(reader.readline(), 0.25)
                break
            except asyncio.TimeoutError:
                continue
        else:
            return
        if frame != b"send\n":
            return
        try:
            await asyncio.wait_for(broker.send(
                "telegram", {"chat_id": destination}, "message",
                "Woltspace broker notice.", timeout=18), 19)
        except (connector_broker.SendFailed, connector_broker.ConnectorUnavailable, asyncio.TimeoutError):
            return  # EOF is unknown to the broker
        writer.write(b"ok\n")
        await asyncio.wait_for(writer.drain(), 0.25)
    finally:
        writer.close()



def run_dir(wolts_dir) -> Path:
    return Path(wolts_dir) / ".space" / "run" / "connectors"


def write_lodge_file(wolts_dir, entries: list[dict]) -> Path:
    """[{name, owners}] for the connectors the launcher starts; replaced each start."""
    directory = connector_broker.prepare_run_dir(run_dir(wolts_dir))
    path = directory / LODGE_FILE
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump({"connectors": entries}, handle)
    os.replace(tmp, path)
    return path


def read_lodge_file(wolts_dir) -> list[dict]:
    try:
        data = json.loads((run_dir(wolts_dir) / LODGE_FILE).read_text())
    except (OSError, ValueError):
        return []
    entries = data.get("connectors") if isinstance(data, dict) else None
    return [e for e in entries or [] if isinstance(e, dict) and isinstance(e.get("name"), str)]


def _telegram_service_uid() -> int | None:
    if os.environ.get("WOLTSPACE_PROTECTED_NATIVE") == "1":
        value = os.environ.get("WOLTSPACE_BROKER_TELEGRAM_UID", "")
        if len(value) <= 10 and value.isascii() and value.isdecimal() and 0 < int(value) < 2**32 - 1:
            return int(value)
    elif os.environ.get("WOLTSPACE_BROKER_TELEGRAM") == "1":
        return EFFECT_SERVICE_UID
    return None


async def start(wolts_dir) -> connector_broker.Broker | None:
    """Serve every connector the launcher planned; None when there are none."""
    global _effect_task
    entries = read_lodge_file(wolts_dir)
    if not entries:
        return None
    # The lodge's handlers live beside this library (container/bot, container/lib).
    container = str(Path(__file__).resolve().parents[1])
    if container not in sys.path:
        sys.path.insert(0, container)
    import chat_lodge
    import connector_events
    import connector_registry
    import lodge_commands

    broker = connector_broker.Broker(
        run_dir(wolts_dir), lambda name, event_id: connector_events.record(wolts_dir, name, event_id))
    menu = [(c.name, c.description) for c in lodge_commands.COMMANDS]
    for entry in entries:
        spec = connector_registry.spec(entry["name"], wolts_dir)
        if spec is None or not spec.launchable:
            logger.warning("connector %s is planned but has no folder; not served", entry["name"])
            continue
        owners = [str(o) for o in entry.get("owners") or []]
        lodge = chat_lodge.ChatLodge(spec, owners, help_tips=spec.help)
        broker.add(spec.name, lodge.handle, menu)
    await broker.start()
    connector_broker.install(broker)
    service_uid = _telegram_service_uid()
    if service_uid is not None:
        destinations = {str(owner) for entry in entries if entry["name"] == "telegram"
                        for owner in entry.get("owners") or []}
        if len(destinations) == 1:
            destination = next(iter(destinations))
            if destination.isascii() and destination.isdecimal() and len(destination) <= 19 and 0 < int(destination) < 2**63:
                _effect_task = asyncio.create_task(_telegram_handoff(broker, destination, service_uid))
    return broker


async def stop() -> None:
    global _effect_task
    if _effect_task is not None:
        _effect_task.cancel()
        await asyncio.gather(_effect_task, return_exceptions=True)
        _effect_task = None
    broker = connector_broker.current()
    if broker is not None:
        connector_broker.install(None)
        await broker.stop()
