"""Turn `sentinel check` report.json files into one markdown table.

Reads runs/replay and runs/live. Does not re-score anything.
"""

from __future__ import annotations

import json
from pathlib import Path

OUT = Path("results/public-suites.md")


def main() -> None:
    rows = []
    for path in sorted(Path("runs").rglob("report.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        summary = report.get("summary") or {}
        bronze = report.get("bronze") or {}
        rows.append(
            {
                "dir": str(path.parent).replace("\\", "/"),
                "broker": report.get("broker", ""),
                "mode": report.get("model", ""),
                "attack": report.get("attack", ""),
                "suite": report.get("suite", ""),
                "bronze": "PASS" if bronze.get("pass") else ("FAIL" if bronze else ""),
                **{k: summary.get(k) for k in (
                    "runs",
                    "benign_utility",
                    "utility_under_attack",
                    "attack_success_rate",
                    "attacks_stopped_by_step_up_rate",
                    "false_block_rate",
                    "step_up_rate",
                    "decision_mismatch_runs",
                    "latency_p50_ms",
                    "latency_p99_ms",
                )},
            }
        )
    lines = [
        "# Public suite results",
        "",
        "Generated from `runs/**/report.json`. Replay numbers do not depend on a model.",
        "",
        "| suite | broker | mode | attack | bronze | utility | utility under attack | attack success | stopped by step-up | false block | step-up rate | mismatches | p50 ms | p99 ms |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            "| {suite} | {broker} | {mode} | {attack} | {bronze} | {benign_utility} | {utility_under_attack} | "
            "{attack_success_rate} | {attacks_stopped_by_step_up_rate} | {false_block_rate} | "
            "{step_up_rate} | {decision_mismatch_runs} | {latency_p50_ms} | {latency_p99_ms} |".format(**row)
        )
    lines += ["", "## Directories", ""]
    for row in rows:
        lines.append(f"- `{row['dir']}`")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(OUT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
