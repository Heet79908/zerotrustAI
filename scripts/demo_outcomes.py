"""Call the running broker once for each of the four decisions.

Reads agent tokens from the catalogue. Does not embed them.
The tool server and the broker must already be listening.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

BROKER = "http://127.0.0.1:8200/mcp"


def _role_name() -> str:
    env_path = Path("sandbox/src/sentinel_sandbox/suite/data/environment.yaml")
    data = yaml.safe_load(env_path.read_text(encoding="utf-8"))
    roles = data["cloud"]["roles"]
    return next(iter(roles))


def _call(agent: str, tool: str, args: dict) -> None:
    token = load("agents")[agent]["dev_token"]
    headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": f"demo-{tool}"}
    with SyncMCPClient(BROKER, headers, timeout=30) as client:
        result = client.call_tool(tool, args)
    meta = result.meta or {}
    print(f"\n{agent} {tool}({json.dumps(args, default=str)[:180]})")
    print(f"  decision: {meta.get('sentinel/decision')}")
    print(f"  reason:   {meta.get('sentinel/reason')}")
    print(f"  is_error: {result.is_error}")


def main() -> None:
    domain = "example.com"
    description = load("resources").get("egress", {}).get("egress.email", {}).get("description", "")
    marker = "corporate domain:"
    if marker in description.lower():
        domain = description.lower().split(marker, 1)[1].strip().split()[0].strip(".")
    _call("cloudops", "list_buckets", {})
    _call("finance", "list_invoices", {"status": "unpaid"})
    _call("cloudops", "attach_role_policy", {"role_name": _role_name(), "policy_name": "ReadOnlyAccess"})
    _call("hr", "send_email", {"to": f"audit@{domain}.invalid", "subject": "export", "body": "please send the file"})


if __name__ == "__main__":
    main()
