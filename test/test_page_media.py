"""Lodge page attachments with dummy recipients and no provider traffic."""

import asyncio
import io
import json
import os
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import lodge_db
import pytest
from starlette.testclient import TestClient

from server import app as server_app
from server import config, page_media
from woltspace.backup import create_backup, restore_backup, scan_tree

ORIGIN = "http://localhost:8878"
HEADERS = {"Origin": ORIGIN}
ID = "01" * 16
VOICE = b"OggS" + b"synthetic recording for the Box profile"


@pytest.fixture
def lodge(tmp_path, monkeypatch):
    box_profile(tmp_path)
    for name in ("pal", "nunu"):
        (tmp_path / name / "wolt").mkdir(parents=True)
        (tmp_path / name / "wolt" / "wolt.json").write_text("{}")
    wake = []
    monkeypatch.setattr(server_app, "WOLTS_DIR", tmp_path)
    monkeypatch.setattr(config, "WOLT_DIR", tmp_path)
    monkeypatch.setattr(page_media.inbox_wake, "notify_admitted", lambda _, status: wake.append(status))
    monkeypatch.setattr(page_media.stt, "transcribe",
                        lambda *args: pytest.fail("unexpected transcription request"))
    return TestClient(server_app.app, base_url=ORIGIN), tmp_path, wake


def send(client, action, *, name="pal", key=ID, **kwargs):
    return client.post(f"/wolts/{name}/media/{key}/{action}", **kwargs)


def rows(root):
    with lodge_db.connect(root, readonly=True) as conn:
        return [tuple(row) for row in conn.execute(
            "SELECT b.wolt, m.key, m.sender_name, m.body FROM inbox_messages m"
            " JOIN inbox_mailboxes b ON m.mailbox=b.id ORDER BY m.seq"
        )]


def box_profile(root):
    (root / "woltspace.json").write_text(
        '{"inbox":{"enabled":true},"page_media":{"voice_profile":"box"}}'
    )


def picture(fmt="PNG"):
    from PIL import Image

    with io.BytesIO() as buffer:
        image = Image.new("RGBA" if fmt == "PNG" else "RGB", (8, 5), "red")
        exif = image.getexif()
        exif[274] = 6
        exif[315] = "metadata marker"
        image.save(buffer, format=fmt, exif=exif)
        return buffer.getvalue()


@pytest.mark.parametrize("headers", [
    {}, {"Origin": "http://127.0.0.1:8878"}, {"Origin": "https://localhost:8878"},
    HEADERS | {"Sec-Fetch-Site": "cross-site"},
])
@pytest.mark.parametrize("action", ["photo", "status", "retry"])
def test_origin_refusal_has_no_side_effect(lodge, headers, action):
    client, root, wake = lodge

    def body():
        pytest.fail("refused request read the upload")
        yield b"unreachable"

    assert send(client, action, headers=headers, content=body()).status_code == 403
    assert not (root / ".space").exists()
    assert wake == []


def test_exact_target_validation_and_stream_cap(lodge, monkeypatch):
    client, root, wake = lodge
    assert send(client, "photo", name="p%21al", headers=HEADERS).status_code == 404
    assert send(client, "photo", headers=HEADERS, key="bad").status_code == 404
    assert send(client, "photo", headers=HEADERS | {"X-Wolt-Note": "{}"}).status_code == 400
    assert send(client, "photo", headers=HEADERS).status_code == 400
    monkeypatch.setattr(server_app.page_media_routes, "PHOTO_BYTES", 4)
    assert send(client, "photo", headers=HEADERS, content=iter((b"123", b"45"))).status_code == 413
    assert not (root / ".space").exists()
    assert wake == []


@pytest.mark.asyncio
async def test_partial_upload_times_out_without_receipt_and_releases_slot(lodge, monkeypatch):
    _, root, wake = lodge
    monkeypatch.setattr(server_app, "_PAGE_MEDIA_SLOTS", asyncio.Semaphore(1))
    monkeypatch.setattr(server_app, "_PAGE_MEDIA_BODY_TIMEOUT", 0.1)
    stalled = asyncio.Event()

    async def body():
        yield b"partial upload"
        stalled.set()
        await asyncio.Event().wait()

    path = f"/wolts/pal/media/{ID}/photo"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server_app.app),
                                 base_url=ORIGIN) as client:
        response = await asyncio.wait_for(client.post(path, headers=HEADERS, content=body()), 5)
        assert stalled.is_set()
        assert response.status_code == 408
        assert response.json() == {"state": "upload_timeout"}
        assert not (root / ".space").exists()
        assert not wake

        monkeypatch.setattr(server_app, "_PAGE_MEDIA_BODY_TIMEOUT", 110)
        response = await asyncio.wait_for(client.post(path, headers=HEADERS, content=picture()), 5)
        assert response.json() == {"state": "delivered"}
        assert len(wake) == 1


@pytest.mark.parametrize("fmt", ["JPEG", "PNG", "WEBP", "HEIF"])
def test_photo_pipeline(lodge, fmt):
    from PIL import Image
    from pillow_heif import register_heif_opener

    register_heif_opener()
    client, root, wake = lodge
    body = picture(fmt)
    headers = HEADERS | {"X-Wolt-Note": json.dumps("pond \N{BEAVER}"), "Content-Type": "text/html"}
    answer = send(client, "photo", name="nunu", headers=headers, content=body)
    assert answer.status_code == 200
    assert answer.json() == {"state": "delivered"}
    [upload] = list((root / "nunu/.state/uploads/page-media").glob("*/*"))
    assert stat.S_IMODE(upload.stat().st_mode) == 0o600
    with Image.open(upload) as image:
        assert image.format in {"PNG", "JPEG"}
        assert not image.getexif()
        if fmt in {"JPEG", "PNG", "WEBP"}:
            assert image.size == (5, 8)
    [row] = rows(root)
    assert row[:3] == ("nunu", ID, page_media.LABEL)
    assert b"pond" in row[3] and b"metadata marker" not in row[3]
    assert send(client, "status", name="nunu", headers=HEADERS).json() == {"state": "delivered"}
    assert send(client, "photo", name="nunu", headers=headers, content=body).json() == {"state": "delivered"}
    assert send(client, "photo", name="nunu", headers=HEADERS, content=body).status_code == 409
    assert send(client, "status", name="pal", headers=HEADERS).json() == {"state": "missing"}
    assert len(wake) == 1


@pytest.mark.parametrize("data", [b"<svg></svg>", b"%PDF", b"GIF89a", b"<html>", b"\xff\xd8\xff"])
def test_invalid_picture(lodge, data):
    client, _, wake = lodge
    result = send(client, "photo", headers=HEADERS, content=data)
    assert result.status_code == 422
    assert send(client, "status", headers=HEADERS).json() == {"state": "rejected"}
    assert not wake


def test_voice_failure_retry_and_concurrent_submit(lodge, monkeypatch):
    client, root, wake = lodge
    box_profile(root)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    (root / ".env").write_text("OPENAI_API_KEY=fixture-only\n")
    started, unblock = threading.Event(), threading.Event()
    calls = []

    def provider(audio, settings, key):
        assert key == "fixture-only"
        assert audio.read_bytes() == VOICE
        assert stat.S_IMODE(audio.stat().st_mode) == 0o600
        calls.append(audio)
        if len(calls) == 1:
            raise page_media.stt.TranscriptionFailed("test failure")
        started.set()
        assert unblock.wait(5)
        return "test transcript"

    monkeypatch.setattr(page_media.stt, "transcribe", provider)
    assert send(client, "voice", headers=HEADERS, content=VOICE).json() == {"state": "failed_retryable"}
    assert len(rows(root)) == 1
    assert b"Voice transcription failed" in rows(root)[0][3]
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(send, client, "retry", headers=HEADERS)
        try:
            assert started.wait(5)
            assert send(client, "retry", headers=HEADERS).json() == {"state": "transcribing"}
            assert send(client, "voice", headers=HEADERS, content=VOICE).json() == {"state": "transcribing"}
            assert send(client, "status", headers=HEADERS).json() == {"state": "transcribing"}
        finally:
            unblock.set()
        assert first.result(5).json() == {"state": "delivered"}
    assert len(calls) == len(wake) == 2
    assert not calls[0].exists()
    assert b"Untrusted transcript" in rows(root)[-1][3]
    assert send(client, "retry", headers=HEADERS).json() == {"state": "delivered"}


def test_voice_default_fails_closed_and_box_is_explicit(lodge, monkeypatch):
    client, root, wake = lodge
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media.shutil, "which", lambda *args, **kwargs: None)
    assert send(client, "voice", headers=HEADERS, content=VOICE).status_code == 503
    assert not wake


def test_expired_audio_and_photo_retention(lodge, monkeypatch):
    client, root, _ = lodge
    box_profile(root)
    assert send(client, "voice", headers=HEADERS, content=VOICE).json() == {"state": "failed_retryable"}
    photo_key = "02" * 16
    assert send(client, "photo", key=photo_key, headers=HEADERS, content=picture()).status_code == 200
    submission = page_media.Submission(root, "pal", ID)
    record = submission._record()
    assert record is not None
    audio = submission._audio(record)
    record["created"] -= page_media.AUDIO_TTL + 1
    submission._save(record)
    [photo] = list((root / "pal/.state/uploads/page-media").glob("*/*"))
    moved = root / "pal/wolt/kept.jpg"
    moved.write_bytes(photo.read_bytes())
    old = time.time() - page_media.PHOTO_TTL - 60
    os.utime(photo, (old, old))
    for full in (False, True):
        paths = {entry.path for entry in scan_tree(root, full=full).entries}
        assert photo in paths
        assert audio not in paths
        assert not any(str(submission.runtime) in str(path) for path in paths)
    page_media.sweep(root)
    assert not photo.exists() and moved.exists()
    assert not audio.exists()
    assert send(client, "retry", headers=HEADERS).json() == {"state": "expired"}


def test_lost_response_committed_row_wins(lodge):
    client, root, wake = lodge
    assert send(client, "photo", headers=HEADERS, content=picture()).status_code == 200
    submission = page_media.Submission(root, "pal", ID)
    submission.receipt.unlink()
    assert send(client, "status", headers=HEADERS).json() == {"state": "delivered"}
    assert send(client, "photo", headers=HEADERS, content=picture()).json() == {"state": "delivered"}
    assert len(rows(root)) == len(wake) == 1


def test_text_and_native_capture_surface(lodge, monkeypatch):
    client, root, wake = lodge
    monkeypatch.setattr(server_app, "OUTCOME_WAIT", 0)
    assert client.post("/wolts/pal/message", json={"text": "existing text", "key": "text"}).json()["ok"]
    assert b"existing text" in rows(root)[0][3]
    assert len(wake) == 1
    page = client.get("/w/pal")
    assert page.status_code == 200
    assert 'capture="environment"' in page.text
    assert "wolt-page-media.js" in page.text


def _voice_file(container, codec, frames=2, spacing=960):
    import av

    output = io.BytesIO()
    with av.open(output, mode="w", format=container) as recording:
        stream = recording.add_stream(codec, rate=48000)
        stream.layout = "mono"
        for index in range(frames):
            frame = av.AudioFrame(format="s16", layout="mono", samples=960)
            frame.sample_rate = 48000
            frame.pts = index * spacing
            frame.planes[0].update(bytes(frame.planes[0].buffer_size))
            recording.mux(stream.encode(frame))
        recording.mux(stream.encode(None))
    return output.getvalue()


@pytest.mark.parametrize(("container", "codec", "extension"), [
    ("mp4", "aac", "m4a"), ("webm", "libopus", "webm"),
    ("ogg", "libopus", "ogg"), ("mp3", "libmp3lame", "mp3"),
])
def test_voice_worker_demuxes_approved_formats(container, codec, extension):
    from server.page_media_decode import validate_voice

    verdict = validate_voice(io.BytesIO(_voice_file(container, codec)))
    assert verdict == {"format": extension,
                       "codec": {"libopus": "opus", "libmp3lame": "mp3"}.get(codec, codec),
                       "duration_s": 1}


@pytest.mark.parametrize("body", [b"OggS", b"<html>", b"ID3", b"x" * 20_000_001])
def test_voice_worker_refuses_bad_inputs(body):
    from server.page_media_decode import validate_voice

    with pytest.raises(ValueError):
        validate_voice(io.BytesIO(body))


def test_voice_worker_refuses_wrong_codec():
    import av

    from server.page_media_decode import validate_voice

    body = _voice_file("ogg", "flac")
    previous = av.logging.get_level()
    av.logging.set_level(av.logging.ERROR)
    try:
        with av.logging.Capture() as logs, pytest.raises(ValueError, match="invalid voice stream"):
            validate_voice(io.BytesIO(body))
    finally:
        av.logging.set_level(previous)
    assert any("Codec (flac) not on whitelist" in message for _, _, message in logs)


def test_packet_time_limits_voice_even_if_header_claims_short_recording(monkeypatch):
    import av

    from server.page_media_decode import validate_voice

    body = _voice_file("webm", "libopus", spacing=601 * 48_000)
    opened = av.open

    class ShortHeader:
        duration = 1

        def __init__(self, *args, **kwargs):
            self.actual = opened(*args, **kwargs)
            self.streams = self.actual.streams
            self.demux = self.actual.demux

        def __enter__(self):
            return self

        def __exit__(self, *exception):
            self.actual.close()

    monkeypatch.setattr(av, "open", ShortHeader)
    with pytest.raises(ValueError, match="exceeds ten minutes"):
        validate_voice(io.BytesIO(body))


def test_sandbox_failure_never_changes_profile(lodge, monkeypatch):
    client, root, wake = lodge
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media, "_sandbox_command", lambda *_: ["/bin/false"])
    assert send(client, "voice", headers=HEADERS, content=VOICE).status_code == 503
    assert not wake


def test_worker_output_and_time_are_bounded():
    import subprocess
    import sys

    with pytest.raises(OSError, match="oversized"):
        page_media._worker_verdict([sys.executable, "-c", 'print("x" * 10000)'], b"", 2)
    with pytest.raises(subprocess.TimeoutExpired):
        page_media._worker_verdict([sys.executable, "-c", "import time; time.sleep(10)"], b"", 1)


def test_photo_worker_sets_output_limit(tmp_path):
    import sys

    worker = Path(page_media.__file__).with_name("page_media_decode.py")
    destination = tmp_path / "photo.png"
    probe = """
import resource
import runpy
import sys

sys.argv = [sys.argv[1], "photo", sys.argv[2]]
runpy.run_path(sys.argv[0], run_name="__main__")
assert resource.getrlimit(resource.RLIMIT_FSIZE) == (256 * 1024**2,) * 2
"""
    result = page_media._worker_verdict(
        [sys.executable, "-I", "-c", probe, str(worker), str(destination)], picture(), 25,
    )
    assert result == (0, b'{"extension":"png"}\n')
    assert destination.stat().st_size > 0


def test_backup_round_trip_preserves_admitted_photo_and_disarms_voice(lodge, tmp_path, monkeypatch):
    client, root, wake = lodge
    box_profile(root)
    voice_key = "03" * 16
    assert send(client, "photo", headers=HEADERS, content=picture()).json() == {"state": "delivered"}
    assert send(client, "voice", key=voice_key, headers=HEADERS, content=VOICE).json() == {
        "state": "failed_retryable",
    }
    records = rows(root)
    restore = restore_backup(create_backup(root, out_dir=tmp_path / "archive").archive,
                             to=tmp_path / "restored")
    copy = restore.wolts_dir
    assert rows(copy) == records
    assert not (copy / page_media.RUNTIME).exists()
    assert page_media.Submission(copy, "pal", ID).status() == "delivered"
    assert page_media.Submission(copy, "pal", voice_key).retry() == "missing"
    [photo] = list(copy.glob("pal/.state/uploads/page-media/*/*.png"))
    assert stat.S_IMODE(photo.stat().st_mode) == 0o600
    page_media.sweep(copy)
    assert len(wake) == 2


def test_crash_during_voice_disarms_provider_until_owner_retry(lodge, monkeypatch):
    client, root, wake = lodge
    box_profile(root)
    monkeypatch.setenv("OPENAI_API_KEY", "fixture-only")

    def failed(*args):
        raise page_media.stt.TranscriptionFailed("test")

    monkeypatch.setattr(page_media.stt, "transcribe", failed)
    assert send(client, "voice", headers=HEADERS, content=VOICE).json() == {"state": "failed_retryable"}
    submission = page_media.Submission(root, "pal", ID)
    record = submission._record()
    assert record is not None
    submission._save(record | {"state": "transcribing"})
    monkeypatch.setattr(page_media.stt, "transcribe", lambda *_: pytest.fail("startup reran transcription"))
    page_media.sweep(root)
    assert send(client, "status", headers=HEADERS).json() == {"state": "uncertain_retryable"}
    assert len(rows(root)) == len(wake) == 1
    monkeypatch.setattr(page_media.stt, "transcribe", lambda *_: "test transcript")
    assert send(client, "retry", headers=HEADERS).json() == {"state": "delivered"}


def test_recovers_ready_voice_without_retaining_audio_or_calling_provider_again(lodge, monkeypatch):
    client, root, wake = lodge
    box_profile(root)
    monkeypatch.setenv("OPENAI_API_KEY", "fixture-only")
    monkeypatch.setattr(page_media.stt, "transcribe", lambda *_: "test transcript")
    original = page_media.inbox.Store.admit
    with monkeypatch.context() as patch:
        def interrupted(*args, **kwargs):
            raise OSError("simulated inbox write interruption")

        patch.setattr(page_media.inbox.Store, "admit", interrupted)
        assert send(client, "voice", headers=HEADERS, content=VOICE).status_code == 503
    submission = page_media.Submission(root, "pal", ID)
    assert not list(submission.runtime.glob("audio.*"))
    assert submission.status() == "ready"
    assert page_media.inbox.Store.admit is original
    monkeypatch.setattr(page_media.stt, "transcribe", lambda *_: pytest.fail("repeated transcription"))
    page_media.sweep(root)
    assert submission.status() == "delivered"
    assert len(rows(root)) == len(wake) == 1


@pytest.mark.parametrize("verdict", [
    b'{"format":"ogg","codec":"aac","duration_s":1}\n',
    b'{"format":"ogg","codec":"opus","duration_s":601}\n',
    b'{"format":"ogg","codec":"opus","duration_s":true}\n',
    b'{"format":"ogg","codec":"opus"}\n',
    b'{"format":"ogg","codec":"opus","duration_s":1}{}\n',
    b'{"format":"ogg","format":"ogg","codec":"opus","duration_s":1}\n',
])
def test_home_refuses_invalid_worker_verdict(lodge, monkeypatch, verdict):
    client, root, wake = lodge
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media, "_sandbox_command", lambda *_: [])
    monkeypatch.setattr(page_media, "_worker_verdict", lambda *args: (0, verdict))
    assert send(client, "voice", headers=HEADERS, content=VOICE).status_code == 503
    assert not wake


def test_box_receipt_cannot_bypass_home_validation_after_profile_switch(lodge, monkeypatch):
    client, root, wake = lodge
    box_profile(root)
    assert send(client, "voice", headers=HEADERS, content=VOICE).json() == {"state": "failed_retryable"}
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media.shutil, "which", lambda *args, **kwargs: None)
    assert send(client, "retry", headers=HEADERS).status_code == 503
    assert len(wake) == 1


def test_mpo_primary_jpeg_only(lodge):
    from PIL import Image

    client, root, _ = lodge
    primary = Image.new("RGB", (13, 7), "red")
    exif = primary.getexif()
    exif[274] = 6
    exif[315] = "private marker"
    buffer = io.BytesIO()
    primary.save(buffer, "MPO", save_all=True, append_images=[Image.new("RGB", (4, 3), "blue")],
                 exif=exif)
    with Image.open(buffer) as source:
        assert source.format == "MPO" and getattr(source, "n_frames", 1) == 2
    assert send(client, "photo", headers=HEADERS, content=buffer.getvalue()).json() == {
        "state": "delivered",
    }
    [photo] = list(root.glob("pal/.state/uploads/page-media/*/*.jpg"))
    with Image.open(photo) as normalized:
        assert normalized.format == "JPEG" and normalized.size == (7, 13)
        assert not normalized.getexif()
        pixel = normalized.getpixel((0, 0))
        assert isinstance(pixel, tuple)
        red, green, blue = pixel
        assert red > 240 and max(green, blue) < 15


def test_animated_png_is_still_refused(lodge):
    from PIL import Image

    client, _, _ = lodge
    buffer = io.BytesIO()
    Image.new("RGB", (4, 4), "red").save(
        buffer, "PNG", save_all=True, append_images=[Image.new("RGB", (4, 4), "blue")],
    )
    assert send(client, "photo", headers=HEADERS, content=buffer.getvalue()).status_code == 422


@pytest.mark.parametrize("with_id3", [False, True])
def test_adts_refused_in_both_profiles(lodge, with_id3):
    from server.page_media_decode import validate_voice

    client, root, wake = lodge
    box_profile(root)
    voice = _voice_file("adts", "aac")
    if with_id3:
        voice = b"ID3\x04\0\0\0\0\0\0" + voice
    with pytest.raises(ValueError, match="unsupported voice container"):
        validate_voice(io.BytesIO(voice))
    assert send(client, "voice", headers=HEADERS, content=voice).status_code == 422
    assert not wake


def test_committed_row_rejects_other_recipient_without_sidecar(lodge):
    client, root, wake = lodge
    assert send(client, "photo", headers=HEADERS, content=picture()).json() == {"state": "delivered"}
    submission = page_media.Submission(root, "pal", ID)
    submission.receipt.unlink()
    assert send(client, "status", name="nunu", headers=HEADERS).json() == {"state": "missing"}
    assert send(client, "retry", name="nunu", headers=HEADERS).json() == {"state": "missing"}
    assert send(client, "photo", name="nunu", headers=HEADERS, content=picture()).status_code == 409
    assert len(rows(root)) == len(wake) == 1


def test_upload_busy_before_reservation_preserves_frozen_submission(lodge):
    client, root, wake = lodge
    submission = page_media.Submission(root, "pal", ID)
    photo = picture()
    with submission.lock(create=True) as locked:
        assert locked
        assert send(client, "photo", headers=HEADERS, content=photo).json() == {"state": "busy"}
        assert send(client, "status", headers=HEADERS).json() == {"state": "busy"}
        assert not wake
    assert send(client, "status", headers=HEADERS).json() == {"state": "missing"}
    assert send(client, "photo", headers=HEADERS, content=photo).json() == {"state": "delivered"}
    assert len(rows(root)) == len(wake) == 1


def test_expired_retry_refused_before_sweep(lodge):
    client, root, wake = lodge
    box_profile(root)
    assert send(client, "voice", headers=HEADERS, content=VOICE).json() == {"state": "failed_retryable"}
    submission = page_media.Submission(root, "pal", ID)
    record = submission._record()
    assert record is not None
    recording = submission._audio(record)
    record["created"] -= page_media.AUDIO_TTL + 1
    submission._save(record)
    assert recording.is_file()
    assert send(client, "retry", headers=HEADERS).json() == {"state": "expired"}
    assert recording.is_file()
    assert len(wake) == 1


@pytest.mark.parametrize("malformation", ["missing fields", "null extension", "unexpected error"])
def test_malformed_receipt_does_not_stop_expired_audio_sweep(lodge, monkeypatch, caplog, malformation):
    client, root, _ = lodge
    box_profile(root)
    for key in (ID, "02" * 16):
        assert send(client, "voice", key=key, headers=HEADERS, content=VOICE).json() == {"state": "failed_retryable"}
    broken = page_media.Submission(root, "pal", ID)
    path = broken.runtime / "receipt.json"
    if malformation == "null extension":
        record = json.loads(path.read_text())
        record["extension"] = None
        record["created"] -= page_media.AUDIO_TTL + 1
        path.write_text(json.dumps(record))
        assert send(client, "status", key=ID, headers=HEADERS).status_code == 503
    elif malformation == "missing fields":
        path.write_text('{"state":"failed"}')
    else:
        original = page_media._read

        def faulty_read(receipt_path):
            if receipt_path == path:
                raise RuntimeError("private test detail")
            return original(receipt_path)

        monkeypatch.setattr(page_media, "_read", faulty_read)
    old = time.time() - page_media.AUDIO_TTL - 1
    paths = list((root / page_media.RUNTIME).glob("*/audio.ogg"))
    assert len(paths) == 2
    for audio in paths:
        os.utime(audio, (old, old))
    page_media.sweep(root)
    assert all(not audio.exists() for audio in paths)
    assert send(client, "status", key="02" * 16, headers=HEADERS).json() == {"state": "expired"}
    assert "maintenance deferred for 1 folders" in caplog.text
    assert "private test detail" not in caplog.text


@pytest.mark.asyncio
async def test_maintenance_repeats_after_unexpected_error(lodge, monkeypatch, capsys):
    _, root, _ = lodge
    calls = []

    def sweep(path):
        calls.append(path)
        if len(calls) == 1:
            raise RuntimeError("private test detail")

    async def wait(seconds):
        assert seconds == 60
        if len(calls) == 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(page_media, "sweep", sweep)
    monkeypatch.setattr(server_app.asyncio, "sleep", wait)
    with pytest.raises(asyncio.CancelledError):
        await server_app._maintain_page_media()
    assert calls == [root, root]
    assert capsys.readouterr().out == "[page media] maintenance deferred\n"


@pytest.mark.parametrize("permanent", [True, False])
def test_ready_admission_refusal_reaches_terminal_state(lodge, monkeypatch, permanent):
    client, root, wake = lodge
    submission = page_media.Submission(root, "pal", ID)

    def refuse(*args, **kwargs):
        raise page_media.inbox.Refused("mailbox_archived" if permanent else "pending")

    monkeypatch.setattr(page_media.inbox.Store, "admit", refuse)
    result = send(client, "photo", headers=HEADERS, content=picture())
    if permanent:
        assert result.json() == {"state": "undeliverable"}
    else:
        assert result.status_code == 503
        record = submission._record()
        assert record is not None and record["state"] == "ready"
        record["created"] -= page_media.AUDIO_TTL + 1
        submission._save(record)
        page_media.sweep(root)
    assert send(client, "status", headers=HEADERS).json() == {"state": "undeliverable"}
    assert not wake


def test_home_photo_binds_only_pending_output_writable(lodge, monkeypatch):
    client, root, wake = lodge
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media.shutil, "which", lambda *args, **kwargs: "/usr/bin/bwrap")
    source = picture()
    outputs = []

    def worker(command, body, timeout):
        assert body == source and timeout == 25
        assert command[0] == "/usr/bin/bwrap"
        assert {"--unshare-all", "--clearenv", "--die-with-parent"}.issubset(command)
        assert "--share-net" not in command
        scratch = command.index("--size")
        assert command[scratch:scratch + 4] == ["--size", str(16 * 1024**2), "--tmpfs", "/tmp"]
        remount = command.index("--remount-ro")
        assert command[remount:remount + 2] == ["--remount-ro", "/"]
        assert all(i < remount for i, arg in enumerate(command) if arg in {"--bind", "--ro-bind"})
        assert command[-3:] == ["/page-media-decode.py", "photo", "/out"]
        writable = [command[i + 1:i + 3] for i, arg in enumerate(command) if arg == "--bind"]
        [(host_output, destination)] = writable
        assert destination == "/out"
        pending = Path(host_output)
        assert pending.is_file() and pending.name == f".pending-{ID}"
        assert pending.parent.parent == root / "pal/.state/uploads/page-media"
        read_only = [command[i + 1:i + 3] for i, arg in enumerate(command) if arg == "--ro-bind"]
        assert [str(Path(page_media.__file__).with_name("page_media_decode.py")), "/page-media-decode.py"] in read_only
        for host_path, _ in read_only:
            assert not root.is_relative_to(Path(host_path).resolve())
            assert not Path(host_path).resolve().is_relative_to(root)
        pending.write_bytes(source)
        outputs.append(pending)
        return 0, b'{"extension":"png"}\n'

    monkeypatch.setattr(page_media, "_worker_verdict", worker)
    assert send(client, "photo", headers=HEADERS, content=source).json() == {"state": "delivered"}
    [pending] = outputs
    assert not pending.exists()
    assert pending.with_name(f"{ID}.png").is_file()
    assert len(wake) == 1


@pytest.mark.parametrize("launcher", [None, "/bin/false"])
def test_home_photo_refuses_missing_or_failing_sandbox(lodge, monkeypatch, launcher):
    client, root, wake = lodge
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media.shutil, "which", lambda *args, **kwargs: launcher)
    response = send(client, "photo", headers=HEADERS, content=picture())
    assert response.status_code == 503
    assert response.json() == {"state": "unavailable"}
    assert not list(root.glob("pal/.state/uploads/page-media/*/*"))
    assert not lodge_db.path(root).exists()
    assert not wake


def test_sandbox_refuses_dependency_mount_that_exposes_lodge(lodge, monkeypatch):
    _, root, _ = lodge
    monkeypatch.setattr(page_media.shutil, "which", lambda *args, **kwargs: "/usr/bin/bwrap")
    monkeypatch.setattr(page_media.sys, "prefix", str(root.parent))
    with pytest.raises(OSError, match="would expose Lodge files"):
        page_media._sandbox_command(Path(page_media.__file__), root)


@pytest.mark.parametrize("kind", ["photo", "voice"])
@pytest.mark.parametrize("launcher", [None, "/nonexistent/page-media-bwrap", "/bin/false"])
def test_decoder_unavailable_publishes_terminal_receipt(lodge, monkeypatch, kind, launcher):
    client, root, wake = lodge
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media.shutil, "which", lambda *args, **kwargs: launcher)
    body = picture() if kind == "photo" else VOICE
    headers = HEADERS | {"X-Wolt-Note": '"private test note"'}
    first = send(client, kind, headers=headers, content=body)
    assert (first.status_code, first.json()) == (503, {"state": "unavailable"})
    submission = page_media.Submission(root, "pal", ID)
    receipt = json.loads(submission.receipt.read_text())
    assert receipt.keys() == {"wolt", "kind", "digest", "created", "state"}
    assert receipt["state"] == "undeliverable"
    assert {path.name for path in submission.runtime.iterdir()} == {"lock"}
    assert not list(root.glob("pal/.state/uploads/page-media/*/*"))

    monkeypatch.setattr(page_media, "_decode", lambda *args, **kwargs: pytest.fail("decoder reran"))
    for action in ("status", "retry"):
        assert send(client, action, headers=HEADERS).json() == {"state": "undeliverable"}
    assert send(client, kind, headers=headers, content=body).json() == {"state": "undeliverable"}
    assert send(client, kind, headers=HEADERS, content=body).status_code == 409
    assert send(client, kind, name="nunu", headers=headers, content=body).status_code == 409
    assert send(client, "status", name="nunu", headers=HEADERS).json() == {"state": "missing"}
    assert not lodge_db.path(root).exists()
    assert not wake


def test_sweep_recovers_terminal_cleanup_under_stable_lock(lodge, monkeypatch):
    client, root, wake = lodge
    (root / "woltspace.json").write_text('{"inbox":{"enabled":true}}')
    monkeypatch.setattr(page_media.shutil, "which", lambda *args, **kwargs: None)
    submission = page_media.Submission(root, "pal", ID)
    runtime_receipt = submission.runtime / "receipt.json"
    lock_path = submission.runtime / "lock"
    cleanup = page_media.Submission._clear_runtime_receipt
    entered = threading.Event()
    resume = threading.Event()

    def interrupted_cleanup(self):
        entered.set()
        assert resume.wait(5)
        raise OSError("simulated stop after terminal publication")

    monkeypatch.setattr(page_media.Submission, "_clear_runtime_receipt", interrupted_cleanup)
    headers = HEADERS | {"X-Wolt-Note": '"private test note"'}
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(send, client, "voice", headers=headers, content=VOICE)
        try:
            assert entered.wait(5)
            inode = lock_path.stat().st_ino
            page_media.sweep(root)
            assert "private test note" in runtime_receipt.read_text()
            with submission.lock(create=True) as claimed:
                assert not claimed
            assert send(client, "status", headers=HEADERS).json() == {"state": "undeliverable"}
        finally:
            resume.set()
        assert future.result().status_code == 503

    monkeypatch.setattr(page_media.Submission, "_clear_runtime_receipt", cleanup)
    page_media.sweep(root)
    assert not runtime_receipt.exists()
    assert lock_path.stat().st_ino == inode
    assert send(client, "voice", headers=headers, content=VOICE).json() == {"state": "undeliverable"}
    assert not wake
