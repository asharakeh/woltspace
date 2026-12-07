"""Private attachment custody and inbox admission for the Lodge wolt page."""

import errno
import fcntl
import hashlib
import json
import logging
import math
import os
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import date
from pathlib import Path

import inbox
import inbox_wake
import transcription_settings as stt

from .config import dotenv_env

SENDER = "page-media"
LABEL = "Lodge wolt page"
AUDIO_TTL = 24 * 60 * 60
PHOTO_TTL = 30 * AUDIO_TTL
SANDBOX_TMP_BYTES = 16 * 1024**2  # Private worker scratch space, 16 MiB.
RUNTIME = ".space/page-media-runtime"
RECEIPTS = ".space/page-media-receipts"
_ID = re.compile(r"[0-9a-f]{32}")
_PHOTO_FILE = re.compile(r"(?:[0-9a-f]{32}\.(?:jpg|png)|\.pending-[0-9a-f]{32})")
_VOICE_CODECS = {"m4a": "aac", "webm": "opus", "ogg": "opus", "mp3": "mp3"}
log = logging.getLogger(__name__)


class InvalidMedia(ValueError):
    pass


class MediaConflict(ValueError):
    pass


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_dir(path: Path) -> None:
    if not path.exists():
        _private_dir(path.parent)
        path.mkdir(mode=0o700, exist_ok=True)
        _sync_dir(path.parent)
    if path.is_symlink() or path.resolve() != path or not path.is_dir():
        raise OSError("unsafe attachment directory")


def _write(path: Path, content: bytes) -> None:
    _private_dir(path.parent)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".pending-write-")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _sync_dir(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def _read(path: Path) -> dict | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        with os.fdopen(fd, "rb") as handle:
            record = json.loads(handle.read(32 * 1024))
        created = record["created"]
        if (not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", record["wolt"])
                or record["kind"] not in ("photo", "voice")
                or not re.fullmatch(r"[0-9a-f]{64}", record["digest"])
                or type(created) not in (int, float) or not math.isfinite(created)
                or not isinstance(record["state"], str)
                or ("extension" in record and record["extension"] not in (*_VOICE_CODECS, "aac"))
                or (record["state"] == "ready" and not isinstance(record.get("message"), str))):
            raise ValueError("invalid receipt")
        return record
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
        raise OSError("invalid page media receipt") from None


def _sandbox_command(worker: Path, root: Path, destination: Path | None = None) -> list[str]:
    bwrap = shutil.which("bwrap", path="/usr/bin:/bin")
    if not bwrap:
        raise OSError("sandboxed attachment validation unavailable")
    binds = [Path("/usr"), Path("/lib"), Path("/lib64"), Path(sys.base_prefix), Path(sys.prefix)]
    command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
               "--setenv", "LANG", "C", "--dev", "/dev", "--proc", "/proc",
               "--size", str(SANDBOX_TMP_BYTES), "--tmpfs", "/tmp"]
    for path in dict.fromkeys(binds):
        if path.is_dir() and path != Path("/"):
            resolved = path.resolve()
            if root.is_relative_to(resolved) or resolved.is_relative_to(root):
                raise OSError("attachment sandbox would expose Lodge files")
            command.extend(("--ro-bind", str(path), str(path)))
    arguments = ["voice"]
    if destination is not None:
        command.extend(("--bind", str(destination), "/out"))
        arguments = ["photo", "/out"]
    command.extend(("--ro-bind", str(worker), "/page-media-decode.py",
                    "--remount-ro", "/", "--chdir", "/",
                    sys.executable, "-I", "/page-media-decode.py", *arguments))
    return command


def _worker_verdict(command: list[str], body: bytes, timeout: int) -> tuple[int, bytes]:
    deadline = time.monotonic() + timeout
    output = bytearray()
    with tempfile.TemporaryFile() as source:
        source.write(body)
        source.seek(0)
        with subprocess.Popen(command, stdin=source, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env={"LANG": "C"}) as process:
            assert process.stdout is not None
            try:
                with selectors.DefaultSelector() as selector:
                    pipe = process.stdout.fileno()
                    selector.register(pipe, selectors.EVENT_READ)
                    while len(output) <= 64:
                        if not selector.select(max(0, deadline - time.monotonic())):
                            raise subprocess.TimeoutExpired(command, timeout)
                        chunk = os.read(pipe, 65 - len(output))
                        if not chunk:
                            return process.wait(max(0, deadline - time.monotonic())), bytes(output)
                        output.extend(chunk)
                raise OSError("oversized attachment verdict")
            finally:
                if process.poll() is None:
                    process.kill()


def _box_profile(root: Path) -> bool:
    config = json.loads(stt.config_path(root).read_text())
    media = config.get("page_media")
    return isinstance(media, dict) and media.get("voice_profile") == "box"


def _decode(kind: str, body: bytes, destination: Path | None = None, *, root: Path, box: bool = False) -> str:
    worker = Path(__file__).with_name("page_media_decode.py")
    if kind == "voice" and box:
        from .page_media_decode import _voice_format

        # Box has no user/network namespaces. Only inspect the fixed container
        # markers here; all audio processing stays with the configured adapter.
        try:
            return _voice_format(body)[2]
        except ValueError:
            raise InvalidMedia("unsupported voice container") from None
    command = ([sys.executable, "-I", str(worker), "photo", str(destination)] if box
               else _sandbox_command(worker, root, destination))
    try:
        code, output = _worker_verdict(command, body, 15 if kind == "voice" else 25)
    except subprocess.TimeoutExpired:
        raise InvalidMedia("attachment validation timed out") from None
    try:
        verdict = json.loads(output)
    except (ValueError, RecursionError):
        raise OSError("attachment decoder unavailable") from None
    if output != json.dumps(verdict, separators=(",", ":")).encode() + b"\n":
        raise OSError("invalid attachment verdict")
    if code == 1 and verdict == {"invalid": True}:
        raise InvalidMedia("unsupported or invalid attachment")
    if code or type(verdict) is not dict:
        raise OSError("invalid attachment verdict")
    if kind == "photo":
        extension = verdict.get("extension")
        if len(verdict) == 1 and extension in ("jpg", "png"):
            return extension
    else:
        extension = verdict.get("format")
        duration = verdict.get("duration_s")
        if (len(verdict) == 3 and type(extension) is str and extension in _VOICE_CODECS
                and verdict.get("codec") == _VOICE_CODECS[extension]
                and type(duration) is int and 0 < duration <= 600):
            return extension
    raise OSError("invalid attachment verdict")


def _transcribe(root: Path, audio: Path) -> str:
    settings = stt.load_settings(stt.config_path(root))
    key = dotenv_env(settings.key_env) if settings.key_env else None
    if settings.key_env and not key:
        raise stt.TranscriptionFailed("transcription unavailable")
    text = stt.transcribe(audio, settings, key)
    if not text:
        raise stt.TranscriptionFailed("empty transcript")
    return text


class Submission:
    def __init__(self, root: Path, wolt: str, key: str):
        self.root = root
        self.wolt = wolt
        self.key = key
        self.runtime = root / RUNTIME / key
        self.receipt = root / RECEIPTS / f"{key}.json"
        self.store = inbox.Store(root, inbox.LIMITS)

    @contextmanager
    def lock(self, *, create: bool = False):
        # Unlinking this inode could split the lock between a caller holding
        # an open descriptor and a fresh opener.
        path = self.runtime / "lock"
        if create:
            _private_dir(self.runtime)
        try:
            fd = os.open(path, os.O_NOFOLLOW | (os.O_CREAT | os.O_RDWR if create else os.O_RDONLY), 0o600)
        except FileNotFoundError:
            yield True
            return
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno not in {errno.EACCES, errno.EAGAIN}:
                    raise
                yield False
            else:
                yield True
        finally:
            os.close(fd)

    def _record(self) -> dict | None:
        record = _read(self.receipt) or _read(self.runtime / "receipt.json")
        if record and record["wolt"] != self.wolt:
            raise MediaConflict("submission belongs to another recipient")
        return record

    def _save(self, record: dict) -> None:
        _write(self.runtime / "receipt.json", json.dumps(record, ensure_ascii=False).encode())

    def _committed(self) -> bool:
        recipient = self.store.provider_recipient(SENDER, self.key)
        if recipient is not None and recipient != self.wolt:
            raise MediaConflict("submission belongs to another recipient")
        return recipient is not None

    def _audio(self, record: dict) -> Path:
        return self.runtime / ("audio." + record["extension"])

    def _can_retry(self, record: dict) -> bool:
        return (record.get("extension") in _VOICE_CODECS and time.time() < record["created"] + AUDIO_TTL
                and self._audio(record).is_file())

    def status(self, *, claimed: bool = False) -> str:
        record = self._record()
        if self._committed():
            return "delivered"
        if not record:
            if claimed:
                return "missing"
            with self.lock() as idle:
                if not idle:
                    return "busy"
                return self.status(claimed=True)
        state = record["state"]
        if state in {"received", "transcribing", "stored"} and not claimed:
            with self.lock() as idle:
                if not idle:
                    return state
                record = self._record()
                if self._committed():
                    return "delivered"
                if not record:
                    return "missing"
                if record["state"] == "received":
                    return "interrupted"
                if record["state"] not in {"transcribing", "stored"}:
                    return self._status_for(record)
            return "uncertain_retryable" if self._can_retry(record) else "expired"
        return self._status_for(record)

    def _status_for(self, record: dict) -> str:
        state = record["state"]
        if state == "failed" and record["kind"] == "voice" and "extension" in record:
            return "failed_retryable" if self._can_retry(record) else "expired"
        return state

    def _deliver(self, record: dict) -> str:
        # The exact result is written first. If admission was interrupted, a
        # later reconciliation can finish without another provider attempt.
        if not self._committed():
            try:
                if not (self.root / self.wolt / "wolt" / "wolt.json").is_file():
                    raise inbox.Refused("no_mailbox")
                if time.time() >= record["created"] + AUDIO_TTL:
                    self._finish(record, "undeliverable")
                    return "undeliverable"
                status = self.store.admit(SENDER, self.key, self.wolt, record["message"], name=LABEL)
            except inbox.Refused as exc:
                if exc.code not in {"no_mailbox", "mailbox_archived"}:
                    raise
                self._finish(record, "undeliverable")
                return "undeliverable"
            except (inbox.Invalid, inbox.Conflict):
                self._finish(record, "undeliverable")
                return "undeliverable"
            inbox_wake.notify_admitted(self.root, status)
        self._finish(record, "delivered")
        return "delivered"

    def _finish(self, record: dict, state: str) -> None:
        terminal = {key: record[key] for key in ("wolt", "kind", "digest", "created")}
        _write(self.receipt, json.dumps(terminal | {"state": state}).encode())
        self._clear_runtime_receipt()

    def _clear_runtime_receipt(self) -> None:
        (self.runtime / "receipt.json").unlink(missing_ok=True)
        _sync_dir(self.runtime)

    def _failure_notice(self, record: dict) -> None:
        if record.get("notified"):
            return
        if self.store.provider_recipient("page-media-failure", self.key) != self.wolt:
            status = self.store.admit(
                "page-media-failure", self.key, self.wolt,
                "[Lodge wolt page] Voice transcription failed. Ask the owner whether to retry.",
            )
            inbox_wake.notify_admitted(self.root, status)
        record["notified"] = True
        self._save(record)

    def _voice(self, record: dict) -> str:
        audio = self._audio(record)
        record["state"] = "transcribing"
        self._save(record)
        try:
            transcript = _transcribe(self.root, audio)
        except (stt.SettingsInvalid, stt.TranscriptionFailed):
            record["state"] = "failed"
            self._save(record)
            self._failure_notice(record)
            return self._status_for(record)
        record.update(state="ready", message=self._message(record, "Untrusted transcript", transcript))
        self._save(record)
        audio.unlink(missing_ok=True)
        _sync_dir(self.runtime)
        return self._deliver(record)

    @staticmethod
    def _message(record: dict, label: str, text: str) -> str:
        note = record["note"]
        suffix = f"\n\nUntrusted owner note:\n{note}" if note else ""
        return f"[Photo or voice from Lodge wolt page]\n{label}:\n{text}{suffix}"

    def upload(self, kind: str, body: bytes, note: str) -> str:
        digest = hashlib.sha256(json.dumps([kind, note]).encode() + body).hexdigest()
        with self.lock(create=True) as claimed:
            record = self._record()
            if record and digest != record["digest"]:
                raise MediaConflict("submission input changed")
            if not claimed:
                state = self.status()
                return "busy" if state == "missing" else state
            if record or self._committed():
                return self._existing(record)
            record = {"wolt": self.wolt, "kind": kind, "digest": digest, "created": time.time(),
                      "state": "received", "note": note}
            self._save(record)
            try:
                if kind == "photo":
                    return self._photo(record, body)
                record["box"] = _box_profile(self.root)
                try:
                    record["extension"] = _decode(kind, body, root=self.root, box=record["box"])
                except OSError:
                    self._finish(record, "undeliverable")
                    raise
                self._save(record)
                _write(self._audio(record), body)
                record["state"] = "stored"
                self._save(record)
                return self._voice(record)
            except InvalidMedia:
                record["state"] = "rejected"
                self._save(record)
                raise

    def _existing(self, record: dict | None) -> str:
        if self._committed():
            if record and record["state"] == "ready":
                return self._deliver(record)
            return "delivered"
        if record and record["state"] == "ready":
            return self._deliver(record)
        if record and record["kind"] == "voice" and record["state"] in {"stored", "transcribing"}:
            return "uncertain_retryable" if self._can_retry(record) else "expired"
        if record and record["state"] == "received":
            return "interrupted"
        return self.status(claimed=True)

    def _photo(self, record: dict, body: bytes) -> str:
        from paths import wolt_uploads_dir

        folder = wolt_uploads_dir(self.wolt, self.root) / "page-media" / date.today().isoformat()
        _private_dir(folder)
        temporary = folder / f".pending-{self.key}"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            box = _box_profile(self.root)
            try:
                extension = _decode("photo", body, temporary, root=self.root, box=box)
            except OSError:
                self._finish(record, "undeliverable")
                raise
            if not os.fstat(fd).st_size:
                self._finish(record, "undeliverable")
                raise OSError("attachment decoder produced no photo")
            os.fsync(fd)
            final = folder / f"{self.key}.{extension}"
            os.replace(temporary, final)
            _sync_dir(folder)
        finally:
            os.close(fd)
            temporary.unlink(missing_ok=True)
        record.update(state="ready", message=self._message(
            record, "Untrusted photo (Lodge-relative path)", final.relative_to(self.root).as_posix(),
        ))
        self._save(record)
        return self._deliver(record)

    def retry(self) -> str:
        with self.lock() as claimed:
            record = self._record()
            if not claimed or not record or self._committed():
                return self.status(claimed=claimed)
            if record["kind"] != "voice":
                return self.status(claimed=True)
            if (record["state"] in {"stored", "failed", "transcribing"}
                    and self._can_retry(record)):
                if record.get("box") and not _box_profile(self.root):
                    # A retained recording may outlive an operator switch to
                    # the Home profile. Its original Box checks grant no bypass.
                    with self._audio(record).open("rb") as audio:
                        body = audio.read(20_000_001)
                    if len(body) > 20_000_000 or _decode("voice", body, root=self.root) != record["extension"]:
                        raise InvalidMedia("invalid retained recording")
                    record["box"] = False
                if record["state"] in {"failed", "transcribing"}:
                    self._failure_notice(record)
                if self._can_retry(record):
                    return self._voice(record)
            return self._existing(record)


def sweep(root: Path) -> None:
    """Expire owned files and finish ready inbox results without a provider call."""
    now = time.time()
    deferred = 0
    for directory in (root / RUNTIME).glob("*"):
        try:
            if not _ID.fullmatch(directory.name) or directory.is_symlink():
                continue
            submission = Submission(root, "", directory.name)
            with submission.lock() as idle:
                if not idle:
                    continue
                for pending in directory.glob(".pending-write-*"):
                    if now >= pending.lstat().st_mtime + AUDIO_TTL:
                        pending.unlink(missing_ok=True)
                for extension in (*_VOICE_CODECS, "aac"):
                    audio = directory / f"audio.{extension}"
                    try:
                        if now >= audio.lstat().st_mtime + AUDIO_TTL:
                            audio.unlink(missing_ok=True)
                    except FileNotFoundError:
                        continue
                # A crash after publishing the terminal receipt can leave the
                # private runtime receipt behind. Never replay that stale state.
                runtime_receipt = directory / "receipt.json"
                if runtime_receipt.exists() and _read(submission.receipt):
                    submission._clear_runtime_receipt()
                    continue
                record = _read(runtime_receipt)
                if not record:
                    continue
                submission = Submission(root, record["wolt"], directory.name)
                state = record["state"]
                expired = now >= record["created"] + AUDIO_TTL
                if record["kind"] == "voice" and "extension" in record:
                    if state == "ready" or expired:
                        submission._audio(record).unlink(missing_ok=True)
                    if state in {"failed", "transcribing"}:
                        submission._failure_notice(record)
                if state == "ready":
                    submission._deliver(record)
                elif expired:
                    terminal = "expired" if record["kind"] == "voice" else "interrupted"
                    submission._finish(record, "rejected" if state == "rejected" else terminal)
        except Exception:  # noqa: BLE001 - isolate a failed receipt from other folders
            deferred += 1
    for folder in root.glob("*/.state/uploads/page-media/????-??-??"):
        try:
            if folder.resolve() != folder:
                continue
            for photo in folder.iterdir():
                if not _PHOTO_FILE.fullmatch(photo.name):
                    continue
                try:
                    ttl = AUDIO_TTL if photo.name.startswith(".pending-") else PHOTO_TTL
                    if now >= photo.lstat().st_mtime + ttl:
                        photo.unlink(missing_ok=True)
                except FileNotFoundError:
                    continue
        except Exception:  # noqa: BLE001 - keep sweeping after a failed photo folder
            deferred += 1
    if deferred:
        log.warning("page media maintenance deferred for %d folders", deferred)
