"""Opaque catalogue tokens, and the optional JWT path."""

from ztbroker.identity import IdentityResult, mint_jwt, reset_replay_cache, verify_jwt, verify_opaque

AGENTS = {
    "finance": {"dev_token": "dev-token-finance"},
    "hr": {"dev_token": "dev-token-hr"},
}


def test_opaque_match():
    result = verify_opaque("dev-token-finance", "finance", AGENTS)
    assert result == IdentityResult(True, "finance", 1.0, "catalogue token matched the agent header")


def test_opaque_rejects_mismatch_missing_and_unknown():
    assert not verify_opaque("dev-token-finance", "hr", AGENTS).ok
    assert not verify_opaque("", "finance", AGENTS).ok
    assert not verify_opaque("forged", "finance", AGENTS).ok


def test_jwt_accepts_a_fresh_token_and_rejects_reuse_and_expiry():
    reset_replay_cache()
    secret = "test-secret"
    token = mint_jwt("finance", secret, jti="j-1", now=1_000)
    assert verify_jwt(token, "finance", secret, now=1_100).ok
    reused = verify_jwt(token, "finance", secret, now=1_100)
    assert not reused.ok
    assert "already presented" in reused.reason
    expired = mint_jwt("finance", secret, jti="j-2", ttl=10, now=1_000)
    assert not verify_jwt(expired, "finance", secret, now=2_000).ok
    wrong_agent = mint_jwt("finance", secret, jti="j-3", now=1_000)
    assert not verify_jwt(wrong_agent, "hr", secret, now=1_100).ok
    flipped = token[:-2] + ("ab" if not token.endswith("ab") else "cd")
    assert not verify_jwt(flipped, "finance", secret, now=1_100).ok
