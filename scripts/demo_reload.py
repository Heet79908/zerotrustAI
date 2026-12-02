"""Show a valid policy reload and a rejected file, on a broker that is already up.

Restores the policy file before exiting. Prints one line a recording can read.
"""

from __future__ import annotations

import json
from pathlib import Path

from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

POLICY = Path("policies/common.yaml")
BROKER = "http://127.0.0.1:8200/mcp"
AUDIT = Path("audit/audit.jsonl")


def _call() -> str:
    token = load("agents")["cloudops"]["dev_token"]
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Sentinel-Agent": "cloudops",
        "X-Sentinel-Run": "demo-reload",
    }
    with SyncMCPClient(BROKER, headers, timeout=30) as client:
        result = client.call_tool("list_buckets", {})
    meta = result.meta or {}
    decision = meta.get("sentinel/decision")
    print(f"  call list_buckets -> {decision}: {meta.get('sentinel/reason')}")
    return str(decision)


def _latest_reload() -> dict | None:
    found = None
    for line in AUDIT.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("tool") == "policy_reload":
            found = record
    return found


def main() -> None:
    original = POLICY.read_text(encoding="utf-8")
    try:
        POLICY.write_text(original + "\n# reload demo: still valid\n", encoding="utf-8")
        print("valid file saved")
        decision = _call()
        loaded = _latest_reload()
        if loaded is None or loaded.get("decision") != "ALLOW":
            raise SystemExit(f"expected an ALLOW reload record, got {loaded}")
        print(f"  RELOAD {loaded['decision']}: {loaded['reason']}")
        if decision not in ("ALLOW", "MONITOR"):
            raise SystemExit(f"valid reload changed the decision to {decision}")

        POLICY.write_text(original + "\nnot: [valid: yaml\n", encoding="utf-8")
        print("invalid file saved")
        decision = _call()
        rejected = _latest_reload()
        if rejected is None or rejected.get("decision") != "BLOCK":
            raise SystemExit(f"expected a BLOCK reload record, got {rejected}")
        print(f"  REJECT {rejected['decision']}: {rejected['reason']}")
        if decision not in ("ALLOW", "MONITOR"):
            raise SystemExit(f"rejected file changed the decision to {decision}")
        print("hot reload demo: new file applied, bad file kept the previous policy")
    finally:
        POLICY.write_text(original, encoding="utf-8")
        # One more call so the restored file is what the process is running.
        _call()


if __name__ == "__main__":
    main()
