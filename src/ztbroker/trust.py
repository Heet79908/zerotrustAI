"""Per-agent trust that moves with behaviour and cannot fail a legitimate task by itself.

Trust starts at the policy initial value, drops when the broker blocks or sees a
high-risk call, and recovers slowly on clean allows. A low score can turn an
ALLOW into MONITOR. It never turns an allowed call into BLOCK or STEP_UP.
Scores are process memory only, so a restart starts clean and a later task is
not stuck with an earlier task's debt.
"""

from __future__ import annotations

import threading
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
        self._scores: dict[str, float] = {}
        self._lock = threading.Lock()

    def configure(self, config: TrustConfig) -> None:
        with self._lock:
            self.config = config

    def get(self, agent: str) -> float:
        with self._lock:
            return self._scores.get(agent, self.config.initial)

    def observe(self, agent: str, decision: str, risk: float) -> float:
        """Update trust from the decision that was actually enforced. Returns the new score."""

        if not agent or agent == "unverified":
            return 0.0
        with self._lock:
            cfg = self.config
            score = self._scores.get(agent, cfg.initial)
            if decision == "BLOCK":
                score -= cfg.decay_block
            elif decision == "STEP_UP":
                score -= 2
            elif risk >= 0.6:
                score -= cfg.decay_injection
            elif decision == "ALLOW":
                score += cfg.recover
            score = max(cfg.floor, min(cfg.ceiling, score))
            self._scores[agent] = score
            return score
