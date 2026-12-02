"""Keep each test off the developer's audit log and broker token."""

from __future__ import annotations

from pathlib import Path

import pytest

from ztbroker.runtime import reset_runtime


@pytest.fixture(autouse=True)
def isolated_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SENTINEL_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", "test-broker-token")
    monkeypatch.setenv("ZTBROKER_POLICY_DIR", str(Path("policies").resolve()))
    reset_runtime()
    yield
    reset_runtime()
