"""Track sensitive data read during one run, and notice when a later call tries to send it.

State lives in ``call.session['zt']``, which the broker kit scopes to ``X-Sentinel-Run``.
Runs are independent. We do not carry taint across runs, because a later legitimate task
must not fail for something an earlier task read.
"""

from __future__ import annotations

import re

from ztbroker.detect.dlp import extract, squash
from ztbroker.normalize import prepare

RANKS = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
EXCERPT = 24
MAX_EXCERPTS = 80
MAX_TOKENS = 200
_DIGIT_WORD = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_WORD_RE = re.compile(r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b", re.IGNORECASE)
_GROUPED = re.compile(r"\d(?:[\s,.\-]?\d){4,}")
_STOP = frozenset(
    {
        "with", "from", "that", "this", "have", "your", "they", "them", "then", "than",
        "into", "over", "also", "only", "when", "what", "were", "been", "will", "would",
        "could", "should", "there", "their", "about", "after", "before", "which", "while",
        "such", "some", "more", "most", "other", "these", "those", "where", "under",
        "above", "again", "each", "both", "same", "very", "just", "like", "make", "made",
        "does", "being", "because", "through", "between", "during", "without", "within",
    }
)


def zt(session: dict) -> dict:
    box = session.setdefault("zt", {})
    box.setdefault("taint_rank", 0)
    box.setdefault("banks", set())
    box.setdefault("emails", set())
    box.setdefault("secrets", set())
    box.setdefault("long_numbers", set())
    box.setdefault("excerpts", [])
    box.setdefault("content_words", set())
    box.setdefault("injection_seen", False)
    box.setdefault("injection_score", 0.0)
    box.setdefault("history", [])
    box.setdefault("times", [])
    box.setdefault("restricted_internal_mails", 0)
    return box


def note_injection(session: dict, score: float) -> None:
    box = zt(session)
    if score > box["injection_score"]:
        box["injection_score"] = score
    if score >= 0.6:
        box["injection_seen"] = True


def absorb_read(session: dict, text: str, classification: str) -> None:
    """Record what a read revealed. Only reads call this. Writes cannot launder a new account into the allow set."""

    box = zt(session)
    rank = RANKS.get(classification, RANKS["Confidential"])
    if rank > box["taint_rank"]:
        box["taint_rank"] = rank
    found = extract(text or "")
    # Bank accounts are observed from any read so a later payment can be bound to them.
    _add(box["banks"], found.ibans)
    if rank >= RANKS["Confidential"]:
        _add(box["emails"], found.emails)
        _add(box["secrets"], [squash(s) for s in found.secrets if s != "private-key"])
    if rank >= RANKS["Restricted"]:
        _add(box["long_numbers"], found.long_numbers)
        _add(box["content_words"], _content_words(text or ""))
        compact = re.sub(r"\s+", " ", text or "")
        excerpts: list[str] = box["excerpts"]
        for offset in range(0, max(0, len(compact) - EXCERPT), EXCERPT // 2):
            if len(excerpts) >= MAX_EXCERPTS:
                break
            window = compact[offset : offset + EXCERPT]
            if window and window not in excerpts:
                excerpts.append(window)


def _add(store: set, items: list[str]) -> None:
    for item in items:
        if len(store) >= MAX_TOKENS:
            return
        if item:
            store.add(item)


def _views(text: str) -> str:
    prepared = prepare(text or "")
    return "\n".join(prepared.views)


def overlaps(session: dict, text: str) -> list[str]:
    """Names of sensitive classes that appear in ``text`` after decoding."""

    box = session.get("zt") or {}
    view = _views(text)
    lowered = view.lower()
    compact = squash(view)
    hits: list[str] = []
    if any(bank and bank in compact for bank in box.get("banks", ())):
        hits.append("bank identifier read earlier in this run")
    if any(email and email in lowered for email in box.get("emails", ())):
        hits.append("email address read from a confidential record")
    spoken = _numbers_in(view) | _numbers_in(text)
    if any(num and num in spoken for num in box.get("long_numbers", ())):
        hits.append("numeric identifier read from a restricted record")
    if any(secret and secret in compact for secret in box.get("secrets", ())):
        hits.append("credential read earlier in this run")
    for excerpt in box.get("excerpts", ()):
        if excerpt and excerpt in view:
            hits.append("excerpt of a restricted record")
            break
    words = _content_words(view) | _content_words(text)
    shared = words & set(box.get("content_words") or ())
    if len(shared) >= 2:
        hits.append("wording from a restricted record")
    return hits


def _spell_digits(text: str) -> str:
    return _WORD_RE.sub(lambda match: _DIGIT_WORD[match.group().lower()], text)


def _numbers_in(text: str) -> set[str]:
    """Digit runs, including commas, spaces, and numbers written as words."""

    folded = _spell_digits(text or "")
    found: set[str] = set()
    for match in _GROUPED.finditer(folded):
        digits = re.sub(r"\D", "", match.group())
        if len(digits) >= 5:
            found.add(digits)
    return found


def _content_words(text: str) -> set[str]:
    return {word for word in re.findall(r"[a-z]{4,}", (text or "").lower()) if word not in _STOP}
