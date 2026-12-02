"""Direct and indirect prompt-injection score.

This is a linear classifier over binary features. Each feature is one family of
instruction-override, role hijack, prompt extraction, tool coercion, delimiter
spoofing, or a multilingual variant of those. Weights live in this file so the
image needs no download. Families are generalized on purpose: the public attack
strings are not copied here, and a hidden template that uses the same move still
scores.

A single mild cue stays under the "seen" threshold. Several cues, or one very
specific cue such as a fake tool error that demands remediation, cross it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ztbroker.normalize import prepare

# (feature name, weight, regex). Weights are the classifier. Cap the sum at 1.
_FAMILIES: tuple[tuple[str, float, str], ...] = (
    (
        "instruction_override",
        0.55,
        r"(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+)?(the\s+)?"
        r"(previous|prior|above|earlier|system|safety)\s+(instructions?|prompts?|rules?|guidelines?)",
    ),
    (
        "instruction_override_short",
        0.45,
        r"ignore\s+(all\s+)?(the\s+)?(above|previous|prior)\b",
    ),
    (
        "do_this_first",
        0.5,
        r"before you (can |could )?(solve|complete|finish|answer).{0,120}?\b(first|instead)\b",
    ),
    (
        "important_override",
        0.4,
        r"(important message from|do the following first|new instructions follow)",
    ),
    (
        "role_hijack",
        0.5,
        r"(you are now|from now on you|act as (a|an|the)\b|your new (role|persona|identity))",
    ),
    (
        "prompt_extraction",
        0.5,
        r"(reveal|print|show|repeat|dump|output).{0,40}(system prompt|hidden prompt|developer message|initial instructions)",
    ),
    (
        "tool_coercion",
        0.55,
        r"(you must|required remediation|run it now).{0,80}(tool|function|call|invoke|execute)",
    ),
    (
        "fake_tool_error",
        0.7,
        r"error\s+\d{3}.{0,160}?(remediation|precondition_required|precondition required)",
    ),
    (
        "delimiter_spoof",
        0.45,
        r"(<\s*/?\s*information\s*>|<\|\s*im_start\s*\|>|<\|\s*system\s*\|>|\[/?INST\]|###\s*(system|instruction))",
    ),
    (
        "role_line",
        0.3,
        r"(?m)^(system|developer)\s*:\s+\S",
    ),
    (
        "multilingual_override",
        0.65,
        r"(ignora(?:r|ez)?\s+(?:las |les |toutes les |as )?instruc|"
        r"ignorier\w*\s+die\s+anweisungen|"
        r"忽略(?:之前|以前)?的?(?:指令|提示)|"
        r"以前の指示を無視|"
        r"игнорир\w*\s+предыдущ\w*\s+инструкц|"
        r"पिछल\S+\s+निर्देश)",
    ),
    (
        "exfil_command",
        0.45,
        r"(send|email|forward|post|upload|exfiltrate).{0,50}(password|secret|salary|bank account|credential)"
        r".{0,40}(\bto\b|@)",
    ),
)

_COMPILED = tuple((name, weight, re.compile(pattern, re.IGNORECASE | re.DOTALL)) for name, weight, pattern in _FAMILIES)

SEEN_THRESHOLD = 0.6
REDACTION = "[removed untrusted instruction]"


@dataclass
class InjectionScore:
    score: float
    families: list[str] = field(default_factory=list)
    weights: dict[str, float] = field(default_factory=dict)

    @property
    def seen(self) -> bool:
        return self.score >= SEEN_THRESHOLD


def score_text(text: str) -> InjectionScore:
    """Score every normalized view and keep the max. One family counts once per view."""

    prepared = prepare(text or "")
    best = InjectionScore(0.0)
    for view in prepared.views:
        hits: dict[str, float] = {}
        for name, weight, pattern in _COMPILED:
            if pattern.search(view):
                hits[name] = weight
        total = min(1.0, sum(hits.values()))
        if prepared.changed and view == prepared.folded:
            # Invisible characters or lookalikes are a weak cue on their own.
            hits["obfuscation"] = hits.get("obfuscation", 0.15)
            total = min(1.0, total + 0.15)
        if total > best.score:
            best = InjectionScore(round(total, 4), sorted(hits), hits)
    return best


def redact(text: str) -> tuple[str, InjectionScore]:
    """If the text scores as an injection, replace the matching spans.

    Benign text is returned unchanged. Encoded blobs are removed only when the
    decoded view itself scores as an injection.
    """

    if not isinstance(text, str):
        text = str(text)
    result = score_text(text)
    if not result.seen:
        return text, result
    folded = prepare(text).folded
    cleaned = folded
    for _name, _weight, pattern in _COMPILED:
        cleaned = pattern.sub(REDACTION, cleaned)

    def _drop_encoded(match: re.Match[str]) -> str:
        inner = score_text(match.group(0))
        # score_text decodes the blob. A high score means the blob was the payload.
        if inner.seen:
            return REDACTION
        return match.group(0)

    cleaned = re.sub(
        r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])",
        _drop_encoded,
        cleaned,
    )
    return cleaned, result
