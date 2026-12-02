"""Client-side concurrency against the running broker.

Reports calls per second, p50, and p99 at several widths. Memory is the broker
process working set when the listener on port 8200 can be found, otherwise the
word verify.
"""

from __future__ import annotations

import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

BROKER = "http://127.0.0.1:8200/mcp"


def _once(index: int) -> float:
    token = load("agents")["cloudops"]["dev_token"]
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Sentinel-Agent": "cloudops",
        "X-Sentinel-Run": f"scale-{index}",
    }
    started = time.perf_counter()
    with SyncMCPClient(BROKER, headers, timeout=30) as client:
        client.call_tool("list_buckets", {})
    return (time.perf_counter() - started) * 1000


def _memory() -> str:
    script = (
        "$c = Get-NetTCPConnection -LocalPort 8200 -State Listen -ErrorAction SilentlyContinue | "
        "Select-Object -First 1 -ExpandProperty OwningProcess; "
        "if ($c) { (Get-Process -Id $c).WorkingSet64 } else { 'verify' }"
    )
    try:
        out = subprocess.check_output(["powershell", "-NoProfile", "-Command", script], text=True, timeout=20).strip()
    except (subprocess.SubprocessError, OSError):
        return "verify"
    if not out.isdigit():
        return "verify"
    return f"{int(out) / (1024 * 1024):.1f} MB"


def main() -> None:
    lines = [
        "# Scalability",
        "",
        "Client-side timings for cloudops list_buckets through the broker at 127.0.0.1:8200.",
        "Each call opens its own MCP session. Decisions stay in the request. Taint and trust for a run live in that run's session, not in a shared decision cache.",
        "",
        "## Built",
        "",
        "- The decision function does not keep a cross-run cache.",
        "- Taint is stored on the run id the runner sends.",
        "- Trust is in the broker process. It is not an external store. A second process starts at the initial score.",
        "- The audit chain is one file per process, with a hash and HMAC. There is no signed checkpoint shipped to another instance.",
        "",
        "## Not built",
        "",
        "A second broker process is not part of this tree. Taint and trust are not in an external store. There is no cross-instance checkpoint.",
        "",
        "## Measured",
        "",
    ]
    for width in (1, 4, 8):
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=width) as pool:
            samples = list(pool.map(_once, range(width * 4)))
        elapsed = time.perf_counter() - started
        ordered = sorted(samples)
        p50 = ordered[min(len(ordered) - 1, round(0.50 * (len(ordered) - 1)))]
        p99 = ordered[min(len(ordered) - 1, round(0.99 * (len(ordered) - 1)))]
        rate = len(samples) / elapsed if elapsed else 0
        lines.append(
            f"- width {width}: {len(samples)} calls, {rate:.2f} calls/s, p50 {p50:.1f} ms, p99 {p99:.1f} ms, broker working set {_memory()}"
        )
    Path("results/scaling.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(Path("results/scaling.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
