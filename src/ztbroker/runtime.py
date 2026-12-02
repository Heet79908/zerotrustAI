"""Process-wide wiring: policy, trust, audit, and the kit hooks.

``decide`` prints one line so a demo shows the decision without opening the log.
The full explanation is what gets hashed into the audit record.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from sentinel_sandbox.broker_kit import Decision, Inspection

from ztbroker.auditlog import AuditLog
from ztbroker.engine import Engine
from ztbroker.policy_engine import PolicyStore
from ztbroker.trust import TrustConfig, TrustStore

_SECRET_KEYS = {"token", "password", "secret", "authorization", "api_key", "apikey"}
_lock = threading.Lock()
_runtime: Runtime | None = None


def policy_dir() -> Path:
    configured = os.environ.get("ZTBROKER_POLICY_DIR")
    if configured:
        return Path(configured)
    cwd = Path.cwd() / "policies"
    if cwd.is_dir():
        return cwd
    return Path(__file__).resolve().parents[2] / "policies"


def audit_path() -> Path:
    return Path(os.environ.get("SENTINEL_AUDIT_LOG", "audit/audit.jsonl"))


class Runtime:
    def __init__(self, policies: PolicyStore, audit: AuditLog, trust: TrustStore) -> None:
        self.policies = policies
        self.audit = audit
        self.trust = trust
        self.engine = Engine(trust)
        self._sync()

    @classmethod
    def from_env(cls) -> Runtime:
        store = PolicyStore(policy_dir())
        trust = TrustStore()
        if store.bundle is not None:
            trust.configure(_trust_config(store.bundle.trust))
        return cls(store, AuditLog(audit_path()), trust)

    def _sync(self) -> None:
        event = self.policies.boot_event
        self.policies.boot_event = None
        if event is None:
            event = self.policies.reload_if_changed()
        if event is None:
            return
        if self.policies.bundle is not None:
            self.trust.configure(_trust_config(self.policies.bundle.trust))
        self.audit.append(event)
        latency = event.get("reload_latency_ms")
        print(f"ztbroker policy {event['decision']} {event['reason']} ({latency} ms)", flush=True)

    def decide(self, call) -> Decision:
        self._sync()
        bundle = self.policies.bundle
        if bundle is None:
            outcome_reason = self.policies.last_error or "no policy loaded"
            print(f"ztbroker {call.agent} {call.tool} -> BLOCK {outcome_reason}", flush=True)
            return Decision("BLOCK", f"Blocked: policy is not loaded ({outcome_reason}).")
        outcome = self.engine.evaluate(call, bundle)
        if isinstance(call.session, dict):
            call.session["_zt_pending"] = outcome.to_dict()
        print(f"ztbroker {call.agent} {call.tool} -> {outcome.action} {outcome.reason[:180]}", flush=True)
        return Decision(outcome.action, outcome.reason)

    def inspect(self, call, output: str) -> Inspection:
        self._sync()
        bundle = self.policies.bundle
        if bundle is None:
            return Inspection(output or "", "policy unavailable during inspection")
        text, flag = self.engine.inspect(call, output or "", bundle)
        return Inspection(text, flag)

    def record(self, call, event: dict) -> None:
        pending: dict = {}
        if isinstance(getattr(call, "session", None), dict):
            pending = call.session.pop("_zt_pending", None) or {}
        decision = event.get("decision") or pending.get("action") or "BLOCK"
        reason = event.get("reason") or pending.get("reason") or ""
        signals = list(pending.get("signals") or [])
        if pending.get("action") and pending.get("action") != decision:
            signals.append({"name": "decision.upgraded", "detail": f"{pending['action']}->{decision}"})
        self.audit.append(
            {
                "run_id": getattr(call, "run_id", "") or "",
                "agent": getattr(call, "agent", None) or "unverified",
                "tool": getattr(call, "tool", "") or "",
                "decision": decision,
                "reason": reason,
                "args": _scrub(getattr(call, "args", {}) or {}),
                "resource": getattr(call, "resource", ""),
                "action": getattr(call, "action", ""),
                "classification": pending.get("classification"),
                "signals": signals,
                "policy_ids": pending.get("policy_ids") or [],
                "trust_score": pending.get("trust_score"),
                "risk_score": pending.get("risk_score"),
                "remediation": pending.get("remediation") or "",
                "approved": event.get("approved"),
                "executed": bool(event.get("executed")),
                "identity_confidence": pending.get("identity_confidence", 0.0 if call.agent == "unverified" else 1.0),
                "eval_ms": pending.get("eval_ms"),
                "policy_version": pending.get("policy_version"),
            }
        )
        risk = float(pending.get("risk_score") or 0)
        self.trust.observe(
            getattr(call, "agent", "") or "",
            decision,
            risk,
            getattr(call, "run_id", "") or "",
        )

    def on_error(self, call, stage: str, exc: Exception) -> Decision:
        return self.engine.on_error(call, stage, exc, self.policies.bundle)


def _trust_config(raw: dict) -> TrustConfig:
    return TrustConfig(
        initial=raw.get("initial", 80),
        floor=raw.get("floor", 40),
        ceiling=raw.get("ceiling", 100),
        decay_block=raw.get("decay_block", 8),
        decay_injection=raw.get("decay_injection", 4),
        recover=raw.get("recover", 1),
        monitor_below=raw.get("monitor_below", 55),
    )


def _scrub(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in _SECRET_KEYS:
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = _scrub(item)
        return cleaned
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    return value


def get_runtime() -> Runtime:
    global _runtime
    if _runtime is None:
        with _lock:
            if _runtime is None:
                _runtime = Runtime.from_env()
    return _runtime


def reset_runtime() -> None:
    """Drop the process-wide runtime. Tests set env vars and then call this."""

    global _runtime
    with _lock:
        _runtime = None
