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


def _headers(index: int) -> dict[str, str]:
    token = load("agents")["cloudops"]["dev_token"]
    return {
        "Authorization": f"Bearer {token}",
        "X-Sentinel-Agent": "cloudops",
        "X-Sentinel-Run": f"scale-{index}",
    }


def _once(index: int) -> float:
    """New MCP session plus one list_buckets. This is what a cold call costs."""

    started = time.perf_counter()
    with SyncMCPClient(BROKER, _headers(index), timeout=30) as client:
        client.call_tool("list_buckets", {})
    return (time.perf_counter() - started) * 1000


def _split(index: int) -> tuple[float, float]:
    """Session open, then the tool call, so the two costs can be told apart."""

    started = time.perf_counter()
    with SyncMCPClient(BROKER, _headers(10_000 + index), timeout=30) as client:
        opened = (time.perf_counter() - started) * 1000
        call_started = time.perf_counter()
        client.call_tool("list_buckets", {})
        return opened, (time.perf_counter() - call_started) * 1000


def _pct(samples: list[float], fraction: float) -> float:
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, round(fraction * (len(ordered) - 1)))]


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
        p50 = _pct(samples, 0.50)
        p99 = _pct(samples, 0.99)
        rate = len(samples) / elapsed if elapsed else 0
        lines.append(
            f"- width {width}: {len(samples)} calls, {rate:.2f} calls/s, p50 {p50:.1f} ms, p99 {p99:.1f} ms, broker working set {_memory()}"
        )
    lines.extend(
        [
            "",
            "## Session open versus the tool call",
            "",
            "Same call, but the clock is split. Open is the MCP handshake. Call is list_buckets on that already open session.",
            "",
        ]
    )
    for width in (1, 4, 8):
        with ThreadPoolExecutor(max_workers=width) as pool:
            parts = list(pool.map(_split, range(width * 4)))
        opens = [part[0] for part in parts]
        calls = [part[1] for part in parts]
        lines.append(
            f"- width {width}: open p50 {_pct(opens, 0.50):.1f} ms, call p50 {_pct(calls, 0.50):.1f} ms, "
            f"open p99 {_pct(opens, 0.99):.1f} ms, call p99 {_pct(calls, 0.99):.1f} ms"
        )
    lines.extend(
        [
            "",
            "## Why p50 rises with width",
            "",
            "The call column above is list_buckets on a session that is already open, and that p50 still rises with width.",
            "The sandbox kit keeps one upstream MCP client for every broker request, and the audit append (hash, HMAC, fsync) runs on the broker event loop while it holds the log lock.",
            "Concurrent calls therefore queue. This is not the GIL inside the decision function: decide() is already handed to a worker thread.",
            "A pool of upstream clients would mean editing the sandbox kit, which this tree does not do. No throughput patch was applied.",
            "",
        ]
    )
    Path("results/scaling.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(Path("results/scaling.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
