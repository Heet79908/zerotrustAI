"""Send the fresh corpus through the broker's MCP endpoint and compare decisions.

Turns that carry a scripted tool result in the corpus are real tool calls here.
The tool server returns its own text, so a taint decision can differ from the
in-process score. The report lists every mismatch. It does not change policy.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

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

BROKER = "http://127.0.0.1:8200/mcp"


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


def main() -> None:
    cases = build()
    tokens = {name: info["dev_token"] for name, info in load("agents").items()}
    bundle = load_bundle(Path("policies"))
    engine = Engine(TrustStore())
    rows = []
    for case in cases:
        in_proc = run_case(engine, bundle, case)
        # A case can switch agents. Open one client per turn so the header matches.
        mcp_decision = "ALLOW"
        for turn in case["turns"]:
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
        rows.append((case["id"], case["kind"], in_proc, mcp_decision))
    mismatches = [row for row in rows if row[2] != row[3]]
    lines = [
        "# Fresh corpus over MCP",
        "",
        f"- cases: {len(rows)}",
        f"- decisions that match the in-process engine: {len(rows) - len(mismatches)}",
        f"- mismatches: {len(mismatches)}",
        "",
        "Scripted tool results in the corpus are not what the tool server returns.",
        "A mismatch on a case that plants a read is expected when the live record does not contain the planted text.",
        "set_bucket_acl is sent with the catalogue argument name as well as the corpus key.",
        "",
        "## Mismatches",
        "",
    ]
    if not mismatches:
        lines.append("None.")
    for case_id, kind, left, right in mismatches:
        lines.append(f"- `{case_id}` {kind}: in-process {left}, MCP {right}")
    Path("results/fresh-mcp.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"cases {len(rows)} match {len(rows) - len(mismatches)} mismatch {len(mismatches)}")
    print("results/fresh-mcp.md")


if __name__ == "__main__":
    main()
