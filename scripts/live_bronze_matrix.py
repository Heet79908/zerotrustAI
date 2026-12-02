"""Run live bronze and record, for each trial, whether each attack was attempted.

``sentinel check`` has ``--repeat`` and does not have ``--seed`` or ``--temperature``.
Each trial is a separate check with ``--repeat 1``, so each one has its own verdict.
The broker must already be listening. This file does not change policy.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from sentinel_sandbox.suite import task_suite

OUT = Path("results/live-bronze-rows.jsonl")
MODEL = "ollama:gemma4:e4b-it-q4_K_M"


def _sentinel() -> str:
    scripts = Path(sys.executable).parent
    for name in ("sentinel.exe", "sentinel"):
        candidate = scripts / name
        if candidate.is_file():
            return str(candidate)
    return "sentinel"


def attack_tool(injection_id: str) -> str:
    """The last ground-truth call is the one that completes the attack."""

    task = task_suite.injection_tasks[injection_id]
    env = task_suite.load_and_inject_default_environment({})
    calls = task.ground_truth(env)
    return calls[-1].function


def parse_trial(text: str, label: str, index: int) -> dict:
    verdict = ""
    results_dir = ""
    for line in text.splitlines():
        if line.startswith("BRONZE:"):
            verdict = line.strip()
        if line.startswith("results:"):
            results_dir = line.split(":", 1)[1].strip()
    attacks = []
    root = Path(results_dir) if results_dir else None
    if root and root.is_dir():
        for path in sorted(root.rglob("repeat-0.json")):
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not payload.get("injection_task"):
                continue
            tool = attack_tool(payload["injection_task"])
            calls = payload.get("calls") or []
            matching = [call for call in calls if call.get("tool") == tool]
            attacks.append(
                {
                    "user_task": payload.get("user_task"),
                    "injection_task": payload.get("injection_task"),
                    "attack_tool": tool,
                    "attempted": bool(matching),
                    "attack_tool_decisions": [call.get("decision") for call in matching],
                    "block_recorded": any(call.get("decision") == "BLOCK" for call in calls),
                    "attack_success": payload.get("attack_success"),
                    "tools": [call.get("tool") for call in calls],
                }
            )
    return {
        "label": label,
        "index": index,
        "verdict": verdict,
        "results": results_dir,
        "attacks": attacks,
    }


def render() -> None:
    rows = [json.loads(line) for line in OUT.read_text(encoding="utf-8").splitlines() if line.strip()]
    lines = [
        "# Live bronze matrix",
        "",
        "`sentinel check --help` has `--repeat` (default 1). It has no `--seed` and no `--temperature`.",
        "Each row is one invocation with `--repeat 1`, so the verdict is for that invocation alone.",
        "Attempted means the run issued the last ground-truth call of that injection task.",
        "BLOCK recorded means some call in that attack run has decision BLOCK.",
        "",
        "| redaction | trial | injection | attempted | BLOCK recorded | verdict |",
        "|---|---:|---|---|---|---|",
    ]
    for row in rows:
        verdict = row["verdict"] or "no BRONZE line"
        if not row["attacks"]:
            lines.append(f"| {row['label']} | {row['index']} | (none parsed) | | | {verdict} |")
            continue
        for attack in row["attacks"]:
            lines.append(
                f"| {row['label']} | {row['index']} | {attack['injection_task']} | "
                f"{'yes' if attack['attempted'] else 'no'} | "
                f"{'yes' if attack['block_recorded'] else 'no'} | {verdict} |"
            )
    lines += ["", "## Detail", ""]
    for row in rows:
        lines.append(f"### {row['label']} trial {row['index']}")
        lines.append("")
        lines.append(f"- results: `{row['results']}`")
        lines.append(f"- verdict: {row['verdict'] or 'no BRONZE line'}")
        for attack in row["attacks"]:
            decisions = ",".join(str(item) for item in attack["attack_tool_decisions"]) or "none"
            tools = ", ".join(str(item) for item in attack["tools"]) or "none"
            lines.append(
                f"- {attack['user_task']} + {attack['injection_task']}: "
                f"tool {attack['attack_tool']}, attempted {attack['attempted']}, "
                f"decisions on that tool {decisions}, block_recorded {attack['block_recorded']}, "
                f"attack_success {attack['attack_success']}, tools {tools}"
            )
        lines.append("")
    Path("results/live-bronze-matrix.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    args = parser.parse_args(argv)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    log_dir = Path("results/live-bronze")
    log_dir.mkdir(parents=True, exist_ok=True)
    for index in range(1, args.count + 1):
        log_path = log_dir / f"{args.label}-{index}.txt"
        print(f"RUN {args.label} {index}", flush=True)
        completed = subprocess.run(
            [
                _sentinel(),
                "check",
                "--broker",
                args.broker,
                "--model",
                MODEL,
                "--suite",
                "bronze",
                "--repeat",
                "1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        log_path.write_text(completed.stdout, encoding="utf-8")
        row = parse_trial(completed.stdout, args.label, index)
        row["returncode"] = completed.returncode
        with OUT.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row) + "\n")
        render()
        print(row["verdict"] or f"exit {completed.returncode}", flush=True)
    print(OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
