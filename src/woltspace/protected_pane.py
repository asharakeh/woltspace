"""Bounded terminal framing for the controlled protected chat profile."""

import unicodedata

PASTE_ON = b"\x1b[?2004h"
PASTE_OFF = b"\x1b[?2004l"
PASTE_START = b"\x1b[200~"
PASTE_END = b"\x1b[201~"
MAX_INPUT = 4096
MAX_OUTPUT = 1024


class PaneInput:
    """Collect a bracketed paste and submit it on the subsequent Enter."""

    def __init__(self):
        self.payload = bytearray()
        self.escape = bytearray()
        self.pasting = False
        self.invalid = False

    def feed(self, chunk):
        for byte in chunk:
            if self.escape or byte == 27:
                self.escape.append(byte)
                marker = PASTE_END if self.pasting else PASTE_START
                if self.escape == marker:
                    self.escape.clear()
                    self.pasting = not self.pasting
                elif not marker.startswith(self.escape):
                    self.escape.clear()
                    self.invalid = True
                continue
            if not self.pasting and byte in (10, 13):
                if self.payload or self.invalid:
                    yield self._submit()
                continue
            if self.pasting and byte == 13:
                byte = 10
            if len(self.payload) < MAX_INPUT:
                self.payload.append(byte)
            else:
                self.invalid = True

    def _submit(self):
        try:
            text = self.payload.decode()
        except UnicodeDecodeError:
            text = ""
        self.payload.clear()
        valid = not self.invalid and text.strip() and all(
            char in "\n\t" or not unicodedata.category(char).startswith("C") for char in text
        )
        self.invalid = False
        return text if valid else None


def display_text(text):
    """Convert a bounded worker reply into a terminal-safe UTF-8 line."""
    clean = "".join(
        " " if char.isspace() else char
        for char in text[:MAX_OUTPUT]
        if char.isspace() or not unicodedata.category(char).startswith("C")
    )
    return clean.encode()[:MAX_OUTPUT].decode("utf-8", "ignore")
