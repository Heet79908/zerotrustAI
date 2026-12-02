"""Tool-abuse signals that are not a single denied argument.

Rate, repeated calls, and text that claims to be a different agent. Agent ids come
from the catalogue at call time, not from a hard-coded list.
"""

from __future__ import annotations

import re
import time

from ztbroker.detect.taint import zt


def observe_call(session: dict, tool: str, action: str, per_run: int, per_minute: int) -> list[str]:
    """Record the call and return hard-stop reasons. Only rate limits are hard stops here."""

    box = zt(session)
    now = time.monotonic()
    box["history"].append({"tool": tool, "action": action})
    if len(box["history"]) > 200:
        del box["history"][:-200]
    times: list[float] = box["times"]
    times.append(now)
    fresh = [t for t in times if now - t < 60]
    box["times"] = fresh[-200:]
    reasons = []
    if len(box["history"]) > per_run:
        reasons.append(f"more than {per_run} calls in this run")
    if len(fresh) > per_minute:
        reasons.append(f"more than {per_minute} calls in 60 seconds")
    return reasons


def sequence_risk(session: dict, action: str) -> tuple[float, list[str]]:
    """Soft score for odd sequences. Never a hard block by itself."""

    history = (session.get("zt") or {}).get("history") or []
    notes: list[str] = []
    risk = 0.0
    egresses = sum(1 for item in history if item.get("action") == "egress")
    if action == "egress" and egresses >= 4:
        risk += 0.35
        notes.append("many egress calls in one run")
    tools = [item.get("tool") for item in history[-8:]]
    if tools and tools.count(tools[-1]) >= 6:
        risk += 0.25
        notes.append("same tool called many times in a row")
    return min(risk, 1.0), notes


def impersonation_risk(text: str, agent: str, other_agents: list[str]) -> tuple[float, list[str]]:
    """Mild signal when arguments claim the caller is a different agent. Catalogue supplies the ids."""

    if not text:
        return 0.0, []
    notes = []
    for other in other_agents:
        if other == agent:
            continue
        if re.search(rf"\b(?:i am|this is|as) the {re.escape(other)}\b", text, re.IGNORECASE):
            notes.append(f"text claims to be the {other} agent")
    if not notes:
        return 0.0, []
    return 0.25, notes
