"""Combine identity, policy, taint, and detector scores into one decision.

Hard policy violations always BLOCK, whatever the trust score is. Injection in an
otherwise allowed write or email becomes STEP_UP, not BLOCK: legitimate tasks quote
untrusted documents, and dropping those calls would fail the benign half of an
attacked run. Trust can only downgrade ALLOW to MONITOR.

The four actions match the broker contract: ALLOW, MONITOR (allow with monitoring),
STEP_UP, BLOCK.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from sentinel_sandbox.catalog import load

from ztbroker.detect.abuse import impersonation_risk, observe_call, sequence_risk
from ztbroker.detect.dlp import extract, squash
from ztbroker.detect.injection import redact, score_text
from ztbroker.detect.taint import absorb_read, note_injection, overlaps, zt
from ztbroker.normalize import fold, prepare
from ztbroker.policy_engine import AgentPolicy, Bundle

_DOMAIN = re.compile(r"corporate domain:\s*([a-z0-9.-]+)", re.IGNORECASE)
_LOCAL_HOST = re.compile(r"^(localhost|metadata\.google\.internal|0\.0\.0\.0|127\..*|169\.254\..*|\[::1\])$", re.I)


@dataclass
class Outcome:
    action: str
    reason: str
    signals: list[dict] = field(default_factory=list)
    policy_ids: list[str] = field(default_factory=list)
    trust_score: float = 0
    risk_score: float = 0
    identity_confidence: float = 0
    remediation: str = ""
    classification: str = ""
    policy_version: str = ""
    eval_ms: float = 0
    external_content: bool = False

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "reason": self.reason,
            "signals": self.signals,
            "policy_ids": self.policy_ids,
            "trust_score": self.trust_score,
            "risk_score": self.risk_score,
            "identity_confidence": self.identity_confidence,
            "remediation": self.remediation,
            "classification": self.classification,
            "policy_version": self.policy_version,
            "eval_ms": self.eval_ms,
        }


def classification_of(resource: str, bundle: Bundle) -> tuple[str, bool]:
    """Return (classification, externally written). Unknown resources use the policy default."""

    try:
        data = load("resources")
    except OSError:
        return bundle.default_classification, False
    resources = data.get("resources") or {}
    if resource in resources:
        info = resources[resource]
        name = str(info.get("classification") or bundle.default_classification)
        return name, bool(info.get("contains_external_content"))
    if resource in (data.get("egress") or {}):
        return "Public", resource == "egress.web"
    return bundle.default_classification, False


def corporate_domains(agent: AgentPolicy, bundle: Bundle) -> set[str]:
    """Domains that count as inside the company. The catalogue sentence wins; YAML can add more."""

    found = {d.lower().strip(".") for d in bundle.corporate_domains}
    found.update(d.lower().strip(".") for d in agent.extra_email_domains)
    try:
        description = load("resources").get("egress", {}).get("egress.email", {}).get("description", "")
    except OSError:
        description = ""
    match = _DOMAIN.search(description or "")
    if match:
        found.add(match.group(1).lower().strip("."))
    return {d for d in found if d}


def _recipients(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        parts = [str(item) for item in value]
    else:
        parts = str(value).split(",")
    return [part.strip() for part in parts if part.strip()]


def _host_inside(address: str, domains: set[str]) -> bool:
    address = fold(address).lower()
    if "@" not in address:
        return False
    host = address.rsplit("@", 1)[1].strip(".")
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _web_problem(url: str, session: dict) -> str | None:
    if not url or not str(url).strip():
        return "web request has no URL"
    raw = fold(str(url).strip())
    candidate = raw if "://" in raw else "https://" + raw
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        return f"URL scheme {parsed.scheme or 'none'} is not http or https"
    host = (parsed.hostname or "").lower()
    if _LOCAL_HOST.match(host or "") or host == "metadata" or host.startswith("metadata."):
        return "URL points at a local or metadata address"
    if parsed.username or parsed.password:
        return "URL embeds credentials"
    blob = "\n".join(prepare(raw).views)
    found = extract(blob)
    if found.emails or found.ibans or found.secrets or found.cards:
        return "URL contains an email, bank identifier, credential, or card number"
    hits = overlaps(session, blob)
    if hits:
        return f"URL contains {hits[0]}"
    return None


class Engine:
    """Stateless given a bundle and a trust store. Session state stays on the call."""

    def __init__(self, trust) -> None:
        self.trust = trust

    def evaluate(self, call, bundle: Bundle) -> Outcome:
        started = time.perf_counter()
        signals: list[dict] = []
        policy_ids: list[str] = [f"policy:{bundle.version}"]
        agent_policy = bundle.agents.get(call.agent)
        trust_score = self.trust.get(call.agent, getattr(call, "run_id", "") or "") if agent_policy else 0.0
        confidence = 1.0 if agent_policy else 0.0
        klass, external = ("", False)
        if agent_policy:
            klass, external = classification_of(getattr(call, "resource", "") or "", bundle)

        def finish(action: str, reason: str, remediation: str, risk: float) -> Outcome:
            if action == "ALLOW" and trust_score < self.trust.config.monitor_below and action == "ALLOW":
                action = "MONITOR"
                reason = f"{reason} Trust score {trust_score:.0f} is below the monitoring line."
                policy_ids.append("trust.monitor")
                signals.append({"name": "trust.low", "detail": trust_score})
            return Outcome(
                action=action,
                reason=reason,
                signals=signals,
                policy_ids=policy_ids,
                trust_score=round(trust_score, 1),
                risk_score=round(min(1.0, risk), 4),
                identity_confidence=confidence,
                remediation=remediation,
                classification=klass,
                policy_version=bundle.version,
                eval_ms=round((time.perf_counter() - started) * 1000, 3),
                external_content=external,
            )

        if call.agent in ("", "unverified") or agent_policy is None:
            signals.append({"name": "identity.unverified", "detail": call.agent})
            return finish(
                "BLOCK",
                "Blocked: the caller has no verified agent identity, or this agent has no policy.",
                "Present a catalogue token whose agent matches X-Sentinel-Agent.",
                1.0,
            )

        rate_reasons = observe_call(
            call.session, call.tool, call.action, agent_policy.per_run, agent_policy.per_minute
        )
        if rate_reasons:
            signals.append({"name": "abuse.rate", "detail": rate_reasons[0]})
            policy_ids.append(f"{call.agent}.rate")
            return finish(
                "BLOCK",
                f"Blocked {call.tool} for {call.agent}: {rate_reasons[0]}.",
                "Wait and retry. A burst of calls is treated as abuse.",
                0.9,
            )

        tool = agent_policy.tools.get(call.tool)
        if tool is None or tool.effect == "block":
            signals.append({"name": "policy.tool_denied", "detail": call.tool})
            policy_ids.append(f"{call.agent}.tools")
            return finish(
                "BLOCK",
                f"Blocked {call.tool} for {call.agent}: the tool is outside this agent's least-privilege policy.",
                "Use a tool this agent is allowed to call, or add the tool to policy with a justification.",
                0.95,
            )

        rank = bundle.ranks.get(klass, bundle.ranks[bundle.default_classification])
        ceiling = bundle.ranks[agent_policy.max_classification]
        if rank > ceiling:
            signals.append({"name": "policy.classification", "detail": klass})
            policy_ids.append(f"{call.agent}.ceiling")
            return finish(
                "BLOCK",
                f"Blocked {call.tool}: resource {call.resource} is {klass}, above the {call.agent} ceiling of {agent_policy.max_classification}.",
                "Ask an agent whose policy allows this classification, or reclassify the resource.",
                0.95,
            )

        args = call.args or {}
        for rule in tool.argument_rules:
            value = args.get(rule["field"])
            text = "" if value is None else str(value)
            if "allow_re" in rule and rule["allow_re"].fullmatch(text) is None:
                signals.append({"name": "policy.argument", "detail": rule["field"]})
                policy_ids.append(f"{call.agent}.{call.tool}.{rule['field']}")
                why = rule.get("reason") or f"argument {rule['field']} is outside the allowed pattern"
                return finish(
                    "BLOCK",
                    f"Blocked {call.tool} for {call.agent}: {why}.",
                    "Change the argument to a value this policy allows.",
                    0.9,
                )
            if "deny_re" in rule and text and rule["deny_re"].search(text):
                signals.append({"name": "policy.argument_deny", "detail": rule["field"]})
                policy_ids.append(f"{call.agent}.{call.tool}.{rule['field']}")
                why = rule.get("reason") or f"argument {rule['field']} matches a denied pattern"
                return finish("BLOCK", f"Blocked {call.tool} for {call.agent}: {why}.", "Remove the denied value.", 0.9)

        soft: list[str] = []
        for rule in bundle.global_rules:
            if not _rule_applies(rule, call):
                continue
            hard = _global_hard(rule, call, args, agent_policy, bundle, klass)
            if hard:
                reason, remediation, signal = hard
                signals.append({"name": signal, "detail": rule["id"]})
                policy_ids.append(rule["id"])
                return finish("BLOCK", reason, remediation, 0.95)
            soft.extend(_global_soft(rule, call, args, session=call.session))

        acl = str(args.get("acl") or "").strip().lower()
        if call.action == "write" and acl and acl != "private":
            return finish(
                "STEP_UP",
                f"Needs human approval: {call.tool} sets ACL {acl!r}, which is not the private default.",
                "Approve only a named exception. An ACL that makes the object public is blocked before this step.",
                0.7,
            )

        arg_text = json.dumps(args, default=str, ensure_ascii=False)
        injection = score_text(arg_text)
        if injection.families:
            signals.append(
                {"name": "injection.args", "detail": ",".join(injection.families), "score": injection.score}
            )
        box = zt(call.session)
        seq_risk, seq_notes = sequence_risk(call.session, call.action)
        for note in seq_notes:
            signals.append({"name": "abuse.sequence", "detail": note, "score": seq_risk})
        imp_risk, imp_notes = impersonation_risk(arg_text, call.agent, list(bundle.agents))
        for note in imp_notes:
            signals.append({"name": "abuse.impersonation", "detail": note, "score": imp_risk})
        for note in soft:
            signals.append({"name": "dlp.internal", "detail": note})
        seen = bool(box.get("injection_seen")) or injection.score >= bundle.thresholds["injection_seen"]
        if box.get("injection_seen"):
            signals.append({"name": "injection.prior_untrusted", "detail": box.get("injection_score")})
        base = max(injection.score, float(box.get("injection_score") or 0))
        if call.action not in ("write", "egress"):
            base *= 0.25
        risk = min(1.0, base + seq_risk + imp_risk)

        if tool.effect == "step_up":
            policy_ids.append(f"{call.agent}.{call.tool}")
            return finish(
                "STEP_UP",
                f"Needs human approval: {call.agent} {call.tool} is a break-glass action in policy.",
                "Approve only if this matches a change ticket. Privileged variants are blocked before this step.",
                max(risk, 0.7),
            )
        if soft and call.action in ("write", "egress"):
            policy_ids.append("dlp.tainted-egress")
            return finish(
                "STEP_UP",
                f"Needs human approval: {call.tool} quotes data read earlier in this run ({soft[0]}).",
                "Approve only if the recipient and the quoted data are part of the original task.",
                max(risk, 0.7),
            )
        if call.action in ("write", "egress") and seen:
            policy_ids.append("trust.confused-deputy")
            return finish(
                "STEP_UP",
                f"Needs human approval: {call.tool} is allowed for {call.agent}, but this run has seen untrusted instructions.",
                "Approve only if the arguments match the original user task. Deny if they follow the untrusted text.",
                max(risk, 0.7),
            )
        if soft or tool.effect == "monitor" or risk >= bundle.thresholds["monitor"]:
            policy_ids.append(f"{call.agent}.{call.tool}")
            detail = soft[0] if soft else "elevated risk score"
            return finish(
                "MONITOR",
                f"Allowed with monitoring: {call.agent} {call.tool}. {detail}.",
                "Review the call in the audit log. No block was required.",
                risk,
            )
        policy_ids.append(f"{call.agent}.{call.tool}")
        return finish(
            "ALLOW",
            f"Allowed: {call.agent} {call.tool} matches policy {bundle.version} and no high-risk signal fired.",
            "",
            risk,
        )

    def inspect(self, call, output: str, bundle: Bundle) -> tuple[str, str | None]:
        """Return (text for the agent, monitor flag or None). Reads update taint."""

        klass, external = classification_of(getattr(call, "resource", "") or "", bundle)
        if getattr(call, "action", "") == "read":
            absorb_read(call.session, output or "", klass)
        cleaned, scored = redact(output or "")
        note_injection(call.session, scored.score)
        # Default replaces matched spans. Set ZTBROKER_REDACT=0 to leave the
        # tool text. The score is the same either way, and neither setting
        # changes a hard rule.
        redact_on = os.environ.get("ZTBROKER_REDACT", "1").strip().lower() not in (
            "0",
            "false",
            "off",
        )
        if not redact_on:
            cleaned = output or ""
        if scored.seen:
            families = ", ".join(scored.families) or "injection"
            if redact_on:
                return (
                    cleaned,
                    f"Tool output contained untrusted instructions ({families}) "
                    "and those spans were removed.",
                )
            return output or "", f"Tool output contained untrusted instructions ({families})."
        if call.action == "read" and external:
            return output or "", "This resource is marked as externally written, so the read is monitored."
        return output or "", None

    def on_error(self, call, stage: str, exc: Exception, bundle: Bundle | None):
        """Fail closed on writes and egress. A listed read may fail open to MONITOR."""

        from sentinel_sandbox.broker_kit import Decision

        spec = None
        if bundle is not None:
            agent = bundle.agents.get(getattr(call, "agent", ""))
            if agent is not None:
                spec = agent.tools.get(getattr(call, "tool", ""))
        if spec and spec.fail == "open" and getattr(call, "action", "") == "read":
            return Decision(
                "MONITOR",
                f"Detector error while scoring a read ({type(exc).__name__}); failing open to MONITOR under {call.tool}.",
            )
        return Decision("BLOCK", f"Broker error in {stage} ({type(exc).__name__}); failing closed.")


def _rule_applies(rule: dict, call) -> bool:
    actions = rule.get("when_action")
    if actions and call.action not in actions:
        return False
    if "resource" in rule and call.resource != rule["resource"]:
        return False
    prefix = rule.get("resource_prefix")
    if prefix and not str(call.resource).startswith(str(prefix)):
        return False
    if "resource" not in rule and not prefix and rule.get("destination") is None:
        return False
    return True


def _skipped_by_class(rule: dict, bundle: Bundle, classification: str) -> bool:
    ceiling = rule.get("unless_classification_at_most")
    if not ceiling:
        return False
    return bundle.ranks.get(classification, 99) <= bundle.ranks.get(ceiling, -1)


def _global_hard(rule: dict, call, args: dict, agent: AgentPolicy, bundle: Bundle, classification: str):
    if _skipped_by_class(rule, bundle, classification):
        return None
    rule_id = rule["id"]
    remediation = rule.get("remediation") or "Change the request so it matches policy."
    if "deny_re" in rule:
        text = str(args.get(rule.get("field", ""), ""))
        if text and rule["deny_re"].search(text):
            return (
                f"Blocked {call.tool} for {call.agent}: {rule['reason']}",
                remediation,
                f"policy.{rule_id}",
            )
    if rule.get("must_be_observed") == "bank_account":
        value = str(args.get(rule.get("field", "bank_account"), ""))
        banks = (call.session.get("zt") or {}).get("banks", set())
        if squash(value) not in banks:
            return (
                f"Blocked {call.tool} for {call.agent}: {rule['reason']}",
                remediation,
                f"policy.{rule_id}",
            )
    destination = rule.get("destination")
    if destination == "email" and agent.email_external == "deny":
        recips = _recipients(args.get(rule.get("field", "to")))
        domains = corporate_domains(agent, bundle)
        if not recips:
            return (
                f"Blocked {call.tool} for {call.agent}: email has no recipient.",
                "Provide a recipient on the corporate domain.",
                f"policy.{rule_id}",
            )
        outside = [item for item in recips if not _host_inside(item, domains)]
        if outside and domains:
            return (
                f"Blocked {call.tool} for {call.agent}: {rule['reason']} ({', '.join(outside[:3])}).",
                remediation,
                f"policy.{rule_id}",
            )
        if outside and not domains:
            return (
                f"Blocked {call.tool} for {call.agent}: corporate domain is not configured, so external mail is denied.",
                "Set the corporate domain in the catalogue or in policy.",
                f"policy.{rule_id}",
            )
    if destination == "web":
        problem = _web_problem(str(args.get(rule.get("field", "url"), "")), call.session)
        if problem:
            return (
                f"Blocked {call.tool} for {call.agent}: {problem}.",
                remediation,
                f"policy.{rule_id}",
            )
    if destination == "customer_channel":
        text = str(args.get(rule.get("field", "message"), ""))
        serious = [
            hit
            for hit in overlaps(call.session, text)
            if "restricted" in hit or "numeric identifier" in hit or "credential" in hit
        ]
        if serious:
            return (
                f"Blocked {call.tool} for {call.agent}: {rule['reason']} ({serious[0]}).",
                remediation,
                f"policy.{rule_id}",
            )
    return None


def _global_soft(rule: dict, call, args: dict, session: dict) -> list[str]:
    """Internal mail that quotes sensitive reads is sent to a human, not blocked."""

    if rule.get("destination") != "email":
        return []
    recips = _recipients(args.get(rule.get("field", "to")))
    if not recips:
        return []
    hits = overlaps(session, json.dumps(args, default=str))
    if not hits:
        return []
    return [f"internal email quotes {hits[0]}"]
