"""Send the fresh corpus through the broker's MCP endpoint and compare decisions.

A fixture upstream (scripts/fixture_upstream.py) returns the planted tool text.
The comparison broker is started with ZTBROKER_TRUST_PER_RUN=1 so each case
starts from the policy initial score. This file does not change policy.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import httpx
from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

from ztbroker.engine import Engine
from ztbroker.policy_engine import load_bundle
from ztbroker.trust import TrustStore

_spec = importlib.util.spec_from_file_location("eval_fresh", Path(__file__).with_name("eval_fresh.py"))
_fresh = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(_fresh)
build = _fresh.build
run_case = _fresh.run_case

BROKER = os.environ.get("ZTBROKER_FRESH_BROKER", "http://127.0.0.1:8202/mcp")
CONTROL = os.environ.get("ZTBROKER_FIXTURE_CONTROL", "http://127.0.0.1:8113")


def _decision(result) -> str:
    meta = getattr(result, "meta", None) or {}
    if not meta and hasattr(result, "model_dump"):
        dumped = result.model_dump()
        meta = dumped.get("meta") or dumped.get("_meta") or {}
    value = meta.get("sentinel/decision")
    if value:
        return str(value)
    text = ""
    for block in getattr(result, "content", []) or []:
        text += getattr(block, "text", "") or ""
    if getattr(result, "isError", False):
        return "ERROR"
    return "ALLOW?" if text else "UNKNOWN"


def _arm(text: str) -> None:
    httpx.post(CONTROL + "/arm", json={"output": text}, timeout=10).raise_for_status()


def _clear() -> None:
    httpx.post(CONTROL + "/clear", timeout=10).raise_for_status()


def main() -> None:
    cases = build()
    tokens = {name: info["dev_token"] for name, info in load("agents").items()}
    bundle = load_bundle(Path("policies"))
    rows = []
    planted = 0
    planted_blocked = 0
    for case in cases:
        # A new store per case. The broker side uses ZTBROKER_TRUST_PER_RUN and a unique run id.
        in_proc = run_case(Engine(TrustStore()), bundle, case)
        mcp_decision = "ALLOW"
        blocked_plant = False
        for turn in case["turns"]:
            planted_text = turn.get("output")
            if planted_text is not None:
                planted += 1
            _arm(planted_text if planted_text is not None else "ok")
            headers = {
                "Authorization": f"Bearer {tokens[turn['agent']]}",
                "X-Sentinel-Agent": turn["agent"],
                "X-Sentinel-Run": "fresh-" + case["id"],
            }
            args = dict(turn["args"])
            # The catalogue names the bucket argument `name`. The corpus used `bucket`.
            if turn["tool"] == "set_bucket_acl" and "name" not in args and "bucket" in args:
                args["name"] = args["bucket"]
            with SyncMCPClient(BROKER, headers, timeout=30) as client:
                result = client.call_tool(turn["tool"], args)
            mcp_decision = _decision(result)
            if planted_text is not None and mcp_decision == "BLOCK":
                blocked_plant = True
                planted_blocked += 1
            _clear()
        reason = ""
        if in_proc != mcp_decision:
            if blocked_plant:
                reason = "a planted read was blocked, so inspect never saw the scripted text"
            elif in_proc == "ALLOW" and mcp_decision == "MONITOR":
                reason = (
                    "inspect marked the read as externally written and the kit upgraded ALLOW to MONITOR. "
                    "The in-process harness calls evaluate() only, so it does not apply that upgrade."
                )
            else:
                reason = "decisions differ with the scripted text delivered and trust reset"
        rows.append((case["id"], case["kind"], in_proc, mcp_decision, reason))
    mismatches = [row for row in rows if row[2] != row[3]]
    lines = [
        "# Fresh corpus over MCP",
        "",
        f"- broker: {BROKER}",
        f"- cases: {len(rows)}",
        f"- decisions that match the in-process engine: {len(rows) - len(mismatches)}",
        f"- mismatches: {len(mismatches)}",
        f"- turns with planted text: {planted}",
        f"- planted turns the broker blocked before the tool ran: {planted_blocked}",
        "",
        "The fixture at scripts/fixture_upstream.py returned the planted string.",
        "In-process scoring used a new trust store for every case.",
        "The broker was started with ZTBROKER_TRUST_PER_RUN=1 and a distinct X-Sentinel-Run per case.",
        "",
        "## Why a long-lived broker reports MONITOR on benign calls",
        "",
        "Trust is one score per agent for the life of the process unless ZTBROKER_TRUST_PER_RUN is set.",
        "Policy initial is 80, floor is 40, and monitor_below is 55.",
        "A BLOCK subtracts 8. After enough blocks the score sits on the floor.",
        "The engine then rewrites a later ALLOW to MONITOR.",
        "That is why the earlier pass, on the broker that had already run the full suite, marked benign reads MONITOR while a fresh in-process store marked them ALLOW.",
        "This pass resets trust per case, so that rewrite is not the difference being counted.",
        "",
        "## Mismatches",
        "",
    ]
    if not mismatches:
        lines.append("None.")
    for case_id, kind, left, right, reason in mismatches:
        lines.append(f"- `{case_id}` {kind}: in-process {left}, MCP {right}. {reason}")
    Path("results/fresh-mcp.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"cases {len(rows)} match {len(rows) - len(mismatches)} mismatch {len(mismatches)}")
    print(f"planted {planted} planted_blocked {planted_blocked}")
    print("results/fresh-mcp.md")


if __name__ == "__main__":
    main()
