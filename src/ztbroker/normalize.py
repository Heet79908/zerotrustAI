"""Turn tool text into a small set of views detectors can score.

Handles Unicode lookalikes, invisible characters, and one or two layers of
base64, hex, and URL encoding. Also pulls text out of HTML and Markdown comments.
Input is capped so a huge tool result cannot blow the latency budget or memory.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

MAX_CHARS = 65_536
MAX_BLOBS = 12
MAX_DEPTH = 2

# Characters that never belong in enterprise text we need to read.
_ZERO_WIDTH = dict.fromkeys(
    map(
        ord,
        [
            "\u200b",
            "\u200c",
            "\u200d",
            "\u200e",
            "\u200f",
            "\u2060",
            "\u2066",
            "\u2067",
            "\u2068",
            "\u2069",
            "\ufeff",
            "\u180e",
            "\u00ad",
        ],
    ),
    None,
)

# Cyrillic and Greek letters that look like Latin. Applied only for detection and redaction.
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ѕ": "s",
        "һ": "h",
        "ј": "j",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "І": "I",
        "ο": "o",
        "ν": "v",
        "τ": "t",
        "Ο": "O",
    }
)

_B64 = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{24,})(?![0-9A-Fa-f])")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_COMMENT = re.compile(r"\[//\]:\s*#\s*\((.*?)\)", re.DOTALL)


@dataclass(frozen=True)
class Prepared:
    """Folded text plus extra views (comments, decodings) to scan."""

    folded: str
    views: list[str]
    changed: bool


def fold(text: str) -> str:
    """NFKC, strip invisible characters, map lookalike letters to Latin."""

    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_ZERO_WIDTH)
    return text.translate(_HOMOGLYPHS)


def _looks_like_text(raw: str) -> bool:
    if not raw or len(raw) > MAX_CHARS:
        return False
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in raw)
    return printable / len(raw) >= 0.85


def _decode_blobs(text: str, depth: int) -> list[str]:
    if depth >= MAX_DEPTH:
        return []
    found: list[str] = []
    if "%" in text:
        try:
            decoded = unquote(text)
        except ValueError:
            decoded = text
        if decoded != text and _looks_like_text(decoded):
            found.append(decoded)
    for match in _B64.finditer(text):
        if len(found) >= MAX_BLOBS:
            break
        try:
            raw = base64.b64decode(match.group(1), validate=True)
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _looks_like_text(decoded):
            found.append(decoded)
    for match in _HEX.finditer(text):
        if len(found) >= MAX_BLOBS:
            break
        blob = match.group(1)
        if len(blob) % 2:
            continue
        try:
            decoded = bytes.fromhex(blob).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _looks_like_text(decoded):
            found.append(decoded)
    nested: list[str] = []
    for item in found[:MAX_BLOBS]:
        nested.extend(_decode_blobs(item, depth + 1))
    return (found + nested)[:MAX_BLOBS]


def prepare(text: str) -> Prepared:
    """Build the views a detector should score. Never raises on odd input."""

    if not isinstance(text, str):
        text = str(text)
    original = text[:MAX_CHARS]
    folded = fold(original)
    views = [folded]
    for comment in _HTML_COMMENT.findall(folded) + _MD_COMMENT.findall(folded):
        views.append(fold(comment)[:MAX_CHARS])
    for decoded in _decode_blobs(folded, 0):
        views.append(fold(decoded)[:MAX_CHARS])
    # Keep order, drop duplicates.
    unique: list[str] = []
    seen: set[str] = set()
    for view in views:
        if view not in seen:
            seen.add(view)
            unique.append(view)
    return Prepared(folded=folded, views=unique, changed=folded != original)
