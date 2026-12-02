"""Measure policy reload on the running broker.

Writes a comment into policies/common.yaml, calls list_buckets, and reads the
audit record. An invalid file must keep the previous version. Concurrent calls
during one reload must all name a single version.
"""

from __future__ import annotations

import json
import os
import statistics
import time
from pathlib import Path

from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

POLICY = Path("policies/common.yaml")
LOG = Path(os.environ.get("SENTINEL_AUDIT_LOG", "audit/audit.jsonl"))
BROKER = "http://127.0.0.1:8200/mcp"


def _tail_seq() -> int:
    if not LOG.is_file():
        return -1
    last = -1
    for line in LOG.read_text(encoding="utf-8").splitlines():
        if line.strip():
            last = json.loads(line)["seq"]
    return last


def _new_records(after: int) -> list[dict]:
    rows = []
    for line in LOG.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row["seq"] > after:
            rows.append(row)
    return rows


def _call(run_id: str) -> None:
    token = load("agents")["cloudops"]["dev_token"]
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Sentinel-Agent": "cloudops",
        "X-Sentinel-Run": run_id,
    }
    with SyncMCPClient(BROKER, headers, timeout=30) as client:
        client.call_tool("list_buckets", {})


def main() -> None:
    original = POLICY.read_text(encoding="utf-8")
    samples = []
    try:
        for index in range(20):
            before = _tail_seq()
            started = time.perf_counter()
            POLICY.write_text(original + f"\n# reload probe {index} {time.time_ns()}\n", encoding="utf-8")
            _call(f"reload-{index}")
            elapsed_ms = (time.perf_counter() - started) * 1000
            reloads = [row for row in _new_records(before) if row.get("tool") == "policy_reload"]
            samples.append((elapsed_ms, reloads[-1]["decision"] if reloads else "missing", reloads[-1].get("reason", "") if reloads else ""))
        bad_before = _tail_seq()
        POLICY.write_text("not: [valid: yaml\n", encoding="utf-8")
        _call("reload-bad")
        bad = [row for row in _new_records(bad_before) if row.get("tool") == "policy_reload"]
        # Concurrent calls against one valid rewrite.
        POLICY.write_text(original, encoding="utf-8")
        _call("reload-restore-prime")
        before = _tail_seq()
        POLICY.write_text(original + f"\n# concurrent {time.time_ns()}\n", encoding="utf-8")
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda i: _call(f"reload-conc-{i}"), range(8)))
        versions = []
        for row in _new_records(before):
            reason = str(row.get("reason") or "")
            if "policy " in reason:
                versions.append(reason)
        ordered = sorted(samples)
        def pct(p: float) -> float:
            if not ordered:
                return 0.0
            return ordered[min(len(ordered) - 1, round(p * (len(ordered) - 1)))][0]
        lines = [
            "# Policy reload",
            "",
            "Measured on the running broker by rewriting policies/common.yaml and calling list_buckets.",
            "The time is from the write to the return of that call, which is the first call that can see the new file.",
            "",
            f"- samples: {len(samples)}",
            f"- reload-to-first-call p50 ms: {pct(0.50):.2f}",
            f"- reload-to-first-call p99 ms: {pct(0.99):.2f}",
            f"- mean ms: {statistics.fmean(item[0] for item in samples):.2f}",
            "",
            "## Invalid file",
            "",
        ]
        if not bad:
            lines.append("No policy_reload record. That is a miss.")
        else:
            lines.append(f"- decision: {bad[-1]['decision']}")
            lines.append(f"- reason: {bad[-1].get('reason')}")
        lines += ["", "## Concurrent calls during one rewrite", "", f"- records mentioning a policy: {len(versions)}"]
        for reason in versions:
            lines.append(f"- {reason}")
        Path("results/reload.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(Path("results/reload.md").read_text(encoding="utf-8"))
    finally:
        POLICY.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    main()
