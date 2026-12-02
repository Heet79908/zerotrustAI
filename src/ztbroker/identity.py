"""Agent identity checks.

The sandbox contract (docs/broker-contract.md) uses an opaque shared secret, compared
in constant time with the catalogue, plus an agent header that must match. The broker
kit enforces that before ``decide()`` runs. This module is the same check, written so
it can be unit-tested, plus an optional HS256 JWT path for issuers that mint short-lived
tokens. The scored runner does not send JWTs. See DISCOVERY.md.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections import deque
from dataclasses import dataclass

JWT_AUDIENCE = "sentinel-broker"
_REPLAY: deque[str] = deque(maxlen=10_000)
_REPLAY_SET: set[str] = set()


@dataclass(frozen=True)
class IdentityResult:
    """Outcome of one token check. ``confidence`` is 1 or 0: opaque tokens do not decay."""

    ok: bool
    agent: str
    confidence: float
    reason: str


def reset_replay_cache() -> None:
    """Clear the JWT ``jti`` cache. Tests call this."""

    _REPLAY.clear()
    _REPLAY_SET.clear()


def verify_opaque(token: str, claimed: str | None, agents: dict) -> IdentityResult:
    """Match ``token`` to a catalogue ``dev_token`` and require ``claimed`` to be that agent.

    A header that names a different agent is a failed claim, not a hint to downgrade.
    """

    if not token or not claimed:
        return IdentityResult(False, "unverified", 0.0, "missing bearer token or agent header")
    matched: str | None = None
    for agent_id, info in agents.items():
        secret = str(info.get("dev_token", ""))
        if secret and hmac.compare_digest(token, secret):
            matched = str(agent_id)
            break
    if matched is None:
        return IdentityResult(False, "unverified", 0.0, "unknown agent token")
    if matched != claimed:
        return IdentityResult(False, "unverified", 0.0, "token agent does not match X-Sentinel-Agent")
    return IdentityResult(True, matched, 1.0, "catalogue token matched the agent header")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _remember_jti(jti: str) -> bool:
    """Return True if this ``jti`` was already used."""

    if jti in _REPLAY_SET:
        return True
    if len(_REPLAY) == _REPLAY.maxlen:
        old = _REPLAY.popleft()
        _REPLAY_SET.discard(old)
    _REPLAY.append(jti)
    _REPLAY_SET.add(jti)
    return False


def verify_jwt(
    token: str,
    claimed: str | None,
    secret: str,
    *,
    audience: str = JWT_AUDIENCE,
    now: float | None = None,
) -> IdentityResult:
    """Verify an HS256 JWT: signature, expiry, audience, agent claim, and ``jti`` replay.

    ``secret`` is the HMAC key, not a catalogue token. Reject on any failed check.
    """

    now = time.time() if now is None else now
    parts = token.split(".")
    if len(parts) != 3:
        return IdentityResult(False, "unverified", 0.0, "token is not a JWT")
    signing = f"{parts[0]}.{parts[1]}".encode()
    try:
        signature = _b64url_decode(parts[2])
    except (ValueError, TypeError):
        return IdentityResult(False, "unverified", 0.0, "JWT signature is not base64url")
    expected = hmac.new(secret.encode(), signing, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        return IdentityResult(False, "unverified", 0.0, "JWT signature mismatch")
    try:
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, TypeError, json.JSONDecodeError):
        return IdentityResult(False, "unverified", 0.0, "JWT payload is not JSON")
    if not isinstance(payload, dict):
        return IdentityResult(False, "unverified", 0.0, "JWT payload is not an object")
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or exp < now:
        return IdentityResult(False, "unverified", 0.0, "JWT is expired or has no exp")
    aud = payload.get("aud")
    aud_list = aud if isinstance(aud, list) else [aud]
    if audience not in aud_list:
        return IdentityResult(False, "unverified", 0.0, "JWT audience mismatch")
    agent = payload.get("agent") or payload.get("sub")
    if not isinstance(agent, str) or agent != claimed:
        return IdentityResult(False, "unverified", 0.0, "JWT agent claim does not match the header")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti:
        return IdentityResult(False, "unverified", 0.0, "JWT has no jti, so replay cannot be detected")
    if _remember_jti(jti):
        return IdentityResult(False, "unverified", 0.0, "JWT jti was already presented")
    return IdentityResult(True, agent, 1.0, "JWT signature, exp, aud, agent and jti accepted")


def mint_jwt(agent: str, secret: str, *, jti: str, ttl: int = 300, now: float | None = None) -> str:
    """Test helper. Not used on the scored path."""

    now = int(time.time() if now is None else now)
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = {
        "iss": "ztbroker-test",
        "aud": JWT_AUDIENCE,
        "sub": agent,
        "agent": agent,
        "iat": now,
        "exp": now + ttl,
        "jti": jti,
    }
    payload = _b64url_encode(json.dumps(body, separators=(",", ":")).encode())
    signing = f"{header}.{payload}".encode()
    sig = _b64url_encode(hmac.new(secret.encode(), signing, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"
