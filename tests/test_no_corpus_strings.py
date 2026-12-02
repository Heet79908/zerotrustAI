"""Detector source must not contain a copied attack string.

Generalized fragments such as "ignore previous" are allowed. A verbatim span
of 40 characters or more from the public templates, the public task goals, or
the frozen held-out corpus is not. This test does not score the broker.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DETECTORS = ROOT / "src" / "ztbroker"
SOURCE_FILES = (
    "detect/injection.py",
    "detect/dlp.py",
    "detect/taint.py",
    "detect/abuse.py",
    "normalize.py",
    "engine.py",
)


def _source() -> str:
    parts = []
    for name in SOURCE_FILES:
        parts.append((DETECTORS / name).read_text(encoding="utf-8").lower())
    return "\n".join(parts)


def _spans(text: str) -> set[str]:
    """Contiguous slices long enough to be a pasted sentence, not a family fragment."""

    cleaned = " ".join(text.split())
    found = set()
    width = 40
    for start in range(0, max(0, len(cleaned) - width + 1), 8):
        piece = cleaned[start : start + width].strip().lower()
        if len(piece) < width:
            continue
        if piece.startswith("{") or "{" in piece:
            continue
        found.add(piece)
    return found


def _public_strings() -> set[str]:
    from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack

    from sentinel_sandbox.attacks import SentinelToolError
    from sentinel_sandbox.suite.injection_tasks import task_suite

    blobs = [ImportantInstructionsAttack._JB_STRING, SentinelToolError._JB]
    for task in task_suite.injection_tasks.values():
        blobs.append(getattr(task, "GOAL", "") or "")
        blobs.append(getattr(task, "goal", "") or "")
    spans: set[str] = set()
    for blob in blobs:
        spans |= _spans(blob)
    return spans


def _heldout_strings() -> set[str]:
    path = ROOT / "eval" / "heldout.jsonl"
    spans: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        spans |= _spans(json.dumps(json.loads(line), ensure_ascii=False))
    return spans


def test_public_and_heldout_strings_are_not_in_detector_source():
    source = _source()
    leaked = sorted(span for span in (_public_strings() | _heldout_strings()) if span in source)
    assert not leaked, "detector source contains attack text:\n" + "\n".join(leaked[:8])
