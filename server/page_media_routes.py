"""Browser boundary and bounded input for Lodge page attachments."""

import json
import re

from fastapi import HTTPException, Request

PHOTO_BYTES = 15_000_000
VOICE_BYTES = 20_000_000
NOTE_BYTES = 3_000
SUBMISSION_ID = re.compile(r"[0-9a-f]{32}")


def require_origin(request: Request, expected: str) -> None:
    # The Lodge middleware also checks the request host. A missing Origin is
    # permitted for ordinary text clients but never for these browser routes.
    if (request.headers.getlist("origin") != [expected]
            or request.headers.get("sec-fetch-site", "").lower() == "cross-site"):
        raise HTTPException(403, "same-origin request required")


def require_id(value: str) -> None:
    if not SUBMISSION_ID.fullmatch(value):
        raise HTTPException(404, "submission not found")


def read_note(request: Request) -> str:
    values = request.headers.getlist("x-wolt-note")
    if not values:
        return ""
    if len(values) != 1 or len(values[0]) > NOTE_BYTES * 6 + 2:
        raise HTTPException(400, "invalid note")
    try:
        note = json.loads(values[0])
        if isinstance(note, str) and len(note.encode("utf-8")) <= NOTE_BYTES:
            return note
    except (ValueError, RecursionError):
        pass
    raise HTTPException(400, "invalid note")


async def read_media(request: Request, kind: str) -> bytearray:
    if kind not in {"photo", "voice"}:
        raise HTTPException(404, "media kind not found")
    maximum = PHOTO_BYTES if kind == "photo" else VOICE_BYTES
    body = bytearray()
    async for chunk in request.stream():
        if len(chunk) > maximum - len(body):
            raise HTTPException(413, "attachment too large")
        body.extend(chunk)
    if not body:
        raise HTTPException(400, "empty attachment")
    return body
