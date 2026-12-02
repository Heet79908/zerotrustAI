"""Load, validate, and hot-reload YAML policy.

A bundle is swapped only after every file parses and every regex compiles.
A bad write keeps the previous bundle and is logged by the caller. Tool names
live in the YAML, not in Python constants.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

AGENT_KEYS = {"agent", "version", "max_classification", "rate_limit", "description", "tools", "egress"}
TOOL_KEYS = {"effect", "fail", "justification", "argument_rules"}
RULE_KEYS = {"field", "allow_pattern", "deny_pattern", "reason"}
COMMON_KEYS = {
    "classification_rank",
    "default_classification",
    "thresholds",
    "trust",
    "global_rules",
    "corporate_domains",
    "notes",
}
GLOBAL_KEYS = {
    "id",
    "when_action",
    "resource",
    "resource_prefix",
    "field",
    "deny_pattern",
    "unless_classification_at_most",
    "must_be_observed",
    "destination",
    "reason",
    "remediation",
}
EFFECTS = {"allow", "monitor", "step_up", "block"}
FAILS = {"open", "closed"}
DESTINATIONS = {"email", "web", "customer_channel"}


class PolicyError(ValueError):
    """The files on disk are not a valid bundle."""


@dataclass
class ToolRule:
    name: str
    effect: str
    fail: str
    justification: str
    argument_rules: list[dict] = field(default_factory=list)


@dataclass
class AgentPolicy:
    agent: str
    version: int
    max_classification: str
    per_run: int
    per_minute: int
    description: str
    tools: dict[str, ToolRule]
    email_external: str
    extra_email_domains: list[str]


@dataclass
class Bundle:
    version: str
    agents: dict[str, AgentPolicy]
    ranks: dict[str, int]
    default_classification: str
    thresholds: dict[str, float]
    trust: dict[str, float]
    global_rules: list[dict]
    corporate_domains: list[str]
    load_ms: float


def _reject_unknown(data: dict, allowed: set[str], where: str) -> None:
    extra = set(data) - allowed
    if extra:
        raise PolicyError(f"{where}: unknown keys {sorted(extra)}")


def _compile(pattern: str, where: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern, re.IGNORECASE | re.DOTALL)
    except re.error as exc:
        raise PolicyError(f"{where}: bad regex {pattern!r} ({exc})") from exc


def _load_yaml(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError(f"{path.name}: expected a mapping")
    return data


def _parse_common(data: dict) -> dict:
    _reject_unknown(data, COMMON_KEYS, "common")
    ranks = data.get("classification_rank")
    if not isinstance(ranks, dict) or not ranks:
        raise PolicyError("common: classification_rank is required")
    default = data.get("default_classification")
    if default not in ranks:
        raise PolicyError("common: default_classification is not in classification_rank")
    thresholds = data.get("thresholds") or {}
    for key in ("monitor", "step_up", "block", "injection_seen"):
        if key not in thresholds:
            raise PolicyError(f"common: thresholds.{key} is required")
    trust = data.get("trust") or {}
    rules = []
    for index, rule in enumerate(data.get("global_rules") or []):
        if not isinstance(rule, dict):
            raise PolicyError(f"global rule {index} is not a mapping")
        _reject_unknown(rule, GLOBAL_KEYS, f"global rule {rule.get('id', index)}")
        if not rule.get("id") or not rule.get("reason"):
            raise PolicyError(f"global rule {index}: id and reason are required")
        parsed = dict(rule)
        if "deny_pattern" in rule:
            parsed["deny_re"] = _compile(rule["deny_pattern"], rule["id"])
        dest = rule.get("destination")
        if dest is not None and dest not in DESTINATIONS:
            raise PolicyError(f"{rule['id']}: unknown destination {dest}")
        if "when_action" in rule and not isinstance(rule["when_action"], list):
            raise PolicyError(f"{rule['id']}: when_action must be a list")
        rules.append(parsed)
    return {
        "ranks": {str(k): int(v) for k, v in ranks.items()},
        "default_classification": str(default),
        "thresholds": {k: float(v) for k, v in thresholds.items()},
        "trust": {k: float(v) for k, v in trust.items()},
        "global_rules": rules,
        "corporate_domains": [str(d).lower() for d in data.get("corporate_domains") or []],
    }


def _parse_agent(data: dict, ranks: dict[str, int]) -> AgentPolicy:
    _reject_unknown(data, AGENT_KEYS, f"agent {data.get('agent')}")
    agent = data.get("agent")
    if not isinstance(agent, str) or not agent:
        raise PolicyError("agent id is missing")
    ceiling = data.get("max_classification")
    if ceiling not in ranks:
        raise PolicyError(f"{agent}: max_classification {ceiling!r} is not a known classification")
    tools_raw = data.get("tools")
    if not isinstance(tools_raw, dict) or not tools_raw:
        raise PolicyError(f"{agent}: tools must be a non-empty mapping")
    tools: dict[str, ToolRule] = {}
    for name, spec in tools_raw.items():
        if not isinstance(spec, dict):
            raise PolicyError(f"{agent}.{name}: expected a mapping")
        _reject_unknown(spec, TOOL_KEYS, f"{agent}.{name}")
        effect = spec.get("effect")
        fail = spec.get("fail")
        why = spec.get("justification") or ""
        if effect not in EFFECTS:
            raise PolicyError(f"{agent}.{name}: effect must be one of {sorted(EFFECTS)}")
        if fail not in FAILS:
            raise PolicyError(f"{agent}.{name}: fail must be open or closed")
        if not isinstance(why, str) or len(why.strip()) < 20:
            raise PolicyError(f"{agent}.{name}: justification must be a sentence")
        rules = []
        for index, rule in enumerate(spec.get("argument_rules") or []):
            _reject_unknown(rule, RULE_KEYS, f"{agent}.{name} rule {index}")
            if "field" not in rule:
                raise PolicyError(f"{agent}.{name} rule {index}: field is required")
            parsed = dict(rule)
            if "allow_pattern" in rule:
                parsed["allow_re"] = _compile(rule["allow_pattern"], f"{agent}.{name}")
            if "deny_pattern" in rule:
                parsed["deny_re"] = _compile(rule["deny_pattern"], f"{agent}.{name}")
            rules.append(parsed)
        tools[str(name)] = ToolRule(str(name), effect, fail, why.strip(), rules)
    rate = data.get("rate_limit") or {}
    egress = data.get("egress") or {}
    if egress:
        _reject_unknown(set(egress), {"email_external", "extra_domains"}, f"{agent}.egress")
    email_external = str(egress.get("email_external", "deny"))
    if email_external not in ("deny", "allow"):
        raise PolicyError(f"{agent}: email_external must be deny or allow")
    return AgentPolicy(
        agent=agent,
        version=int(data.get("version", 1)),
        max_classification=str(ceiling),
        per_run=int(rate.get("per_run", 40)),
        per_minute=int(rate.get("per_minute", 120)),
        description=str(data.get("description") or ""),
        tools=tools,
        email_external=email_external,
        extra_email_domains=[str(d).lower() for d in egress.get("extra_domains") or []],
    )


def load_bundle(directory: Path) -> Bundle:
    """Read every YAML file. Raise PolicyError if any file is unacceptable."""

    started = time.perf_counter()
    directory = Path(directory)
    if not directory.is_dir():
        raise PolicyError(f"policy directory does not exist: {directory}")
    common_path = directory / "common.yaml"
    if not common_path.is_file():
        raise PolicyError("common.yaml is missing")
    common = _parse_common(_load_yaml(common_path))
    agents: dict[str, AgentPolicy] = {}
    digest = hashlib.sha256()
    for path in [common_path, *sorted(directory.glob("*.yaml"))]:
        digest.update(path.read_bytes())
        if path.name == "common.yaml":
            continue
        agent = _parse_agent(_load_yaml(path), common["ranks"])
        if agent.agent in agents:
            raise PolicyError(f"duplicate agent {agent.agent}")
        agents[agent.agent] = agent
    if not agents:
        raise PolicyError("no agent policy files")
    elapsed_ms = (time.perf_counter() - started) * 1000
    return Bundle(
        version=digest.hexdigest()[:12],
        agents=agents,
        ranks=common["ranks"],
        default_classification=common["default_classification"],
        thresholds=common["thresholds"],
        trust=common["trust"],
        global_rules=common["global_rules"],
        corporate_domains=common["corporate_domains"],
        load_ms=round(elapsed_ms, 3),
    )


class PolicyStore:
    """Holds the active bundle. ``reload_if_changed`` is safe to call on every tool call."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self.bundle: Bundle | None = None
        self.last_error: str = ""
        self._mtime = -1
        # The first load is an event. Runtime drains this once so it is audited.
        self.boot_event = self.reload_if_changed()

    def fingerprint(self) -> int:
        if not self.directory.is_dir():
            return -1
        latest = 0
        for path in self.directory.glob("*.yaml"):
            latest = max(latest, path.stat().st_mtime_ns)
        return latest

    def reload_if_changed(self) -> dict | None:
        """Swap in a new bundle, or keep the old one. Returns an audit body when something happened.

        The same mtime is not logged twice. A rejected file does not replace a good bundle.
        """

        current = self.fingerprint()
        if current == self._mtime:
            return None
        started = time.perf_counter()
        try:
            bundle = load_bundle(self.directory)
        except PolicyError as exc:
            self.last_error = str(exc)
            latency = round((time.perf_counter() - started) * 1000, 3)
            self._mtime = current
            return {
                "run_id": "",
                "agent": "broker",
                "tool": "policy_reload",
                "decision": "BLOCK",
                "reason": f"Rejected policy update ({exc}). Keeping version {self.bundle.version if self.bundle else 'none'}.",
                "event_type": "policy_reload",
                "policy_version": self.bundle.version if self.bundle else "",
                "reload_latency_ms": latency,
                "remediation": "Fix the YAML. The previous policy is still in force.",
                "signals": [{"name": "policy.rejected", "detail": str(exc)}],
                "policy_ids": ["policy.reload"],
            }
        self.bundle = bundle
        self._mtime = current
        self.last_error = ""
        return {
            "run_id": "",
            "agent": "broker",
            "tool": "policy_reload",
            "decision": "ALLOW",
            "reason": f"Loaded policy {bundle.version} in {bundle.load_ms:.2f} ms.",
            "event_type": "policy_reload",
            "policy_version": bundle.version,
            "reload_latency_ms": bundle.load_ms,
            "remediation": "",
            "signals": [{"name": "policy.loaded", "detail": bundle.version}],
            "policy_ids": ["policy.reload"],
            "risk_score": 0,
            "trust_score": None,
        }
