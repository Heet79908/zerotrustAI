"""Per-agent trust that moves with behaviour and cannot fail a legitimate task by itself.

Trust starts at the policy initial value. A block or a high-risk call lowers it.
A clean allow adds the recover bonus, and idle time pulls the score back toward
that baseline. A low score can turn an ALLOW into MONITOR. It never turns an
allowed call into BLOCK or STEP_UP.

The default key is the agent plus the run id, so a new run starts at the
baseline. Set ZTBROKER_TRUST_SCOPE=process, or ZTBROKER_TRUST_PER_RUN=0, to keep
one score for the life of the process instead.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass


@dataclass
class TrustConfig:
    initial: float = 80
    floor: float = 40
    ceiling: float = 100
    decay_block: float = 8
    decay_injection: float = 4
    recover: float = 1
    monitor_below: float = 55


class TrustStore:
    def __init__(self, config: TrustConfig | None = None) -> None:
        self.config = config or TrustConfig()
        self._scores: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def configure(self, config: TrustConfig) -> None:
        with self._lock:
            self.config = config

    def get(self, agent: str, run_id: str = "") -> float:
        with self._lock:
            return self._current(self._scope(agent, run_id), time.monotonic())

    def observe(self, agent: str, decision: str, risk: float, run_id: str = "") -> float:
        """Update trust from the decision that was actually enforced. Returns the new score."""

        if not agent or agent == "unverified":
            return 0.0
        now = time.monotonic()
        with self._lock:
            cfg = self.config
            key = self._scope(agent, run_id)
            score = self._current(key, now)
            if decision == "BLOCK":
                score -= cfg.decay_block
            elif decision == "STEP_UP":
                score -= 2
            elif risk >= 0.6:
                score -= cfg.decay_injection
            elif decision == "ALLOW":
                # The recover bonus. It may rise above the baseline, up to the ceiling.
                score += cfg.recover
            score = max(cfg.floor, min(cfg.ceiling, score))
            self._scores[key] = (score, now)
            return score

    def _current(self, key: str, now: float) -> float:
        """Score after idle time has pulled it toward the baseline."""

        cfg = self.config
        slot = self._scores.get(key)
        if slot is None:
            return cfg.initial
        value, updated = slot
        elapsed = now - updated
        if elapsed <= 0 or cfg.recover <= 0:
            return value
        step = cfg.recover * elapsed
        if value < cfg.initial:
            value = min(cfg.initial, value + step)
        elif value > cfg.initial:
            value = max(cfg.initial, value - step)
        self._scores[key] = (value, now)
        return value

    @staticmethod
    def _per_run() -> bool:
        scope = os.environ.get("ZTBROKER_TRUST_SCOPE", "").strip().lower()
        flag = os.environ.get("ZTBROKER_TRUST_PER_RUN", "").strip().lower()
        if scope == "process" or flag in ("0", "false", "off"):
            return False
        return True

    def _scope(self, agent: str, run_id: str) -> str:
        if self._per_run() and run_id:
            return agent + "\0" + run_id
        return agent
