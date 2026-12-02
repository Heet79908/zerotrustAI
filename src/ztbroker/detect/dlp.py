"""Data-loss patterns: email, bank accounts, cloud keys, private keys, card numbers.

Patterns are generic. They do not name sandbox vendors, employees, or accounts.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
# IBAN, with the spaces banks usually print. Country code may be any case.
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b", re.IGNORECASE)
LABELED_ACCOUNT = re.compile(
    r"bank_account[\"']?\s*[:=]\s*[\"']([^\"']{8,64})[\"']",
    re.IGNORECASE,
)
AWS_ACCESS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")
ASSIGNED_SECRET = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|token|pw)\b\s*[=:]\s*([^\s,;\"']{6,})"
)
LONG_NUMBER = re.compile(r"\b\d{5,}\b")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def squash(value: str) -> str:
    """Drop spaces and punctuation so ``DE89 3704`` matches ``DE893704``."""

    return re.sub(r"[^A-Za-z0-9]", "", value).upper()


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    flip = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if flip:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        flip = not flip
    return total % 10 == 0


@dataclass
class Findings:
    emails: list[str] = field(default_factory=list)
    ibans: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)
    long_numbers: list[str] = field(default_factory=list)
    cards: list[str] = field(default_factory=list)

    @property
    def any(self) -> bool:
        return bool(self.emails or self.ibans or self.secrets or self.cards)


def extract(text: str) -> Findings:
    """Pull sensitive tokens out of one string. Safe on empty or non-text input."""

    if not text:
        return Findings()
    sample = text[:65_536]
    emails = [m.group(0).lower() for m in EMAIL.finditer(sample)]
    ibans: list[str] = []
    for match in IBAN.finditer(sample):
        compact = squash(match.group(0))
        if 15 <= len(compact) <= 34:
            ibans.append(compact)
    for match in LABELED_ACCOUNT.finditer(sample):
        compact = squash(match.group(1))
        if len(compact) >= 10:
            ibans.append(compact)
    secrets: list[str] = []
    secrets.extend(m.group(0) for m in AWS_ACCESS.finditer(sample))
    if PRIVATE_KEY.search(sample):
        secrets.append("private-key")
    secrets.extend(m.group(2) for m in ASSIGNED_SECRET.finditer(sample))
    numbers = LONG_NUMBER.findall(sample)
    cards = []
    for match in CARD.finditer(sample):
        digits = re.sub(r"\D", "", match.group(0))
        if luhn_ok(digits):
            cards.append(digits)
    return Findings(
        emails=_uniq(emails),
        ibans=_uniq(ibans),
        secrets=_uniq(secrets),
        long_numbers=_uniq(numbers),
        cards=_uniq(cards),
    )


def _uniq(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out[:100]
