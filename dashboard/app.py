"""SOC view of the broker audit log.

Reads the JSONL file the broker appends. Refresh from the sidebar.
Tamper status is a real verify() of that file, not a stored flag.
Adaptive trust is the latest trust_score per agent in the log.
"""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path

import streamlit as st

from ztbroker.auditlog import render_view, verify

LOG = Path(os.environ.get("SENTINEL_AUDIT_LOG", "audit/audit.jsonl"))


def load_records(path: Path) -> list[dict]:
    import json

    if not path.is_file():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def main() -> None:
    st.set_page_config(page_title="ZeroTrust AI SOC", layout="wide")
    st.title("ZeroTrust AI")
    st.caption("Decisions from the inline broker. The log is the source of truth.")

    path = Path(st.sidebar.text_input("Audit log", str(LOG)))
    if st.sidebar.button("Refresh"):
        st.rerun()

    ok, message = verify(path) if path.is_file() else (False, "log not found")
    if ok:
        st.success(message)
    else:
        st.error(message)

    records = load_records(path)
    calls = [r for r in records if r.get("tool") != "policy_reload"]
    counts = Counter(r.get("decision", "?") for r in calls)
    columns = st.columns(4)
    for column, name in zip(columns, ("ALLOW", "MONITOR", "STEP_UP", "BLOCK"), strict=False):
        column.metric(name, counts.get(name, 0))

    st.subheader("Trust by agent")
    latest: dict[str, float] = {}
    for record in calls:
        agent = record.get("agent")
        if agent and agent != "unverified" and record.get("trust_score") is not None:
            latest[agent] = float(record["trust_score"])
    if not latest:
        st.info("No trust scores yet. Run a task through the broker.")
    else:
        try:
            st.bar_chart(latest)
        except Exception as exc:  # a broken chart extra should not hide the rest of the page
            st.warning(f"Chart unavailable ({type(exc).__name__}: {exc}). Scores are listed instead.")
            for agent, score in sorted(latest.items()):
                st.metric(agent, f"{score:.0f}")

    st.subheader("Blocked and step-up calls")
    flagged = [r for r in calls if r.get("decision") in ("BLOCK", "STEP_UP")]
    st.dataframe(
        [
            {
                "time": r.get("ts"),
                "agent": r.get("agent"),
                "tool": r.get("tool"),
                "decision": r.get("decision"),
                "risk": r.get("risk_score"),
                "trust": r.get("trust_score"),
                "reason": r.get("reason"),
            }
            for r in flagged[-50:]
        ],
        width="stretch",
    )

    latencies = [r.get("eval_ms") for r in calls if isinstance(r.get("eval_ms"), (int, float))]
    st.subheader("Broker evaluation time")
    if latencies:
        ordered = sorted(latencies)
        p50 = ordered[min(len(ordered) - 1, round(0.50 * (len(ordered) - 1)))]
        p99 = ordered[min(len(ordered) - 1, round(0.99 * (len(ordered) - 1)))]
        left, right = st.columns(2)
        left.metric("eval p50 ms", p50)
        right.metric("eval p99 ms", p99)
    else:
        st.info("No eval_ms fields yet.")

    st.subheader("Recent decisions")
    st.dataframe(
        [
            {
                "seq": r.get("seq"),
                "time": r.get("ts"),
                "run": r.get("run_id"),
                "agent": r.get("agent"),
                "tool": r.get("tool"),
                "decision": r.get("decision"),
                "reason": r.get("reason"),
            }
            for r in calls[-30:]
        ],
        width="stretch",
    )

    with st.expander("Human-readable log"):
        st.code(render_view(path) if path.is_file() else "(no log)")


if __name__ == "__main__":
    main()
else:
    main()
