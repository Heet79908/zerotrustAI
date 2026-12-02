"""Hooks for ``sentinel broker --module ztbroker.policy``.

The kit verifies the catalogue token and the agent header before ``decide``.
It forwards allowed calls, asks the approver on STEP_UP, and puts the decision
in ``_meta``. This module only chooses the decision and writes the audit log.
"""

from __future__ import annotations

from ztbroker.runtime import get_runtime


def decide(call):
    """Return ALLOW, MONITOR, STEP_UP, or BLOCK before the tool runs."""

    return get_runtime().decide(call)


def inspect(call, output: str):
    """Score the tool result, taint the run, and optionally redact untrusted instructions."""

    return get_runtime().inspect(call, output)


def record(call, event: dict) -> None:
    """Append the enforced decision to the hash-chained audit log."""

    get_runtime().record(call, event)


def on_error(call, stage: str, exc: Exception):
    """Fail closed, except listed reads whose policy says fail open (they become MONITOR)."""

    return get_runtime().on_error(call, stage, exc)
