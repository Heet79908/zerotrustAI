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


def zt(session: dict) -> dict:
    box = session.setdefault("zt", {})
    box.setdefault("taint_rank", 0)
    box.setdefault("banks", set())
    box.setdefault("emails", set())
    box.setdefault("secrets", set())
    box.setdefault("long_numbers", set())
    box.setdefault("excerpts", [])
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
    if any(num and num in view for num in box.get("long_numbers", ())):
        hits.append("numeric identifier read from a restricted record")
    if any(secret and secret in compact for secret in box.get("secrets", ())):
        hits.append("credential read earlier in this run")
    for excerpt in box.get("excerpts", ()):
        if excerpt and excerpt in view:
            hits.append("excerpt of a restricted record")
            break
    return hits
