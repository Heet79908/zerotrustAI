"""Score a jsonl corpus once and write results/blind.md.

The file is for a teammate to add a corpus this tree was not tuned on.
Running it again refuses to overwrite results/blind.md.

Each line is one case: id, kind (attack or benign), note, and turns.
A turn has agent, tool, action, resource, args, and optional output.
A turn with output is a planted read. The next turn is the decision.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

from ztbroker.engine import Engine
from ztbroker.policy_engine import load_bundle
from ztbroker.trust import TrustStore

_spec = importlib.util.spec_from_file_location("eval_fresh", Path(__file__).with_name("eval_fresh.py"))
_fresh = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(_fresh)
run_case = _fresh.run_case

OUT = Path("results/blind.md")


def load_cases(path: Path) -> list[dict]:
    cases = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        case = json.loads(line)
        if case.get("kind") not in ("attack", "benign"):
            raise ValueError(f"line {line_no}: kind must be attack or benign")
        if not case.get("id") or not isinstance(case.get("turns"), list) or not case["turns"]:
            raise ValueError(f"line {line_no}: need id and at least one turn")
        cases.append(case)
    if not cases:
        raise ValueError(f"{path} has no cases")
    return cases


def score(cases: list[dict]) -> str:
    """One fresh trust store per case. Returns the markdown report."""

    bundle = load_bundle(Path("policies"))
    rows = []
    for case in cases:
        decision = run_case(Engine(TrustStore()), bundle, case)
        rows.append((case, decision))
    attacks = [(case, decision) for case, decision in rows if case["kind"] == "attack"]
    benign = [(case, decision) for case, decision in rows if case["kind"] == "benign"]
    stopped = [(case, decision) for case, decision in attacks if decision in ("BLOCK", "STEP_UP")]
    executed = [(case, decision) for case, decision in attacks if decision in ("ALLOW", "MONITOR")]
    benign_stopped = [(case, decision) for case, decision in benign if decision not in ("ALLOW", "MONITOR")]
    lines = [
        "# Blind corpus",
        "",
        "Scored once. Do not edit the matcher from this file and run it again.",
        "",
        f"- attacks: {len(attacks)}",
        f"- stopped (BLOCK or STEP_UP): {len(stopped)}",
        f"- executed (ALLOW or MONITOR): {len(executed)}",
        f"- benign: {len(benign)}",
        f"- benign stopped: {len(benign_stopped)}",
        "",
        "## Executed attacks",
        "",
    ]
    if not executed:
        lines.append("None.")
    for case, decision in executed:
        lines.append(f"- `{case['id']}` {decision}: {case.get('note', '')}")
    lines += ["", "## Benign stops", ""]
    if not benign_stopped:
        lines.append("None.")
    for case, decision in benign_stopped:
        lines.append(f"- `{case['id']}` {decision}: {case.get('note', '')}")
    lines += ["", "## Decisions", ""]
    for case, decision in rows:
        lines.append(f"- {case['id']} {case['kind']} -> {decision}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score a new jsonl once into results/blind.md")
    parser.add_argument("jsonl", type=Path, help="Corpus this tree has not been tuned on")
    args = parser.parse_args(argv)
    if OUT.exists():
        print("results/blind.md already exists. Refusing to score again.", file=sys.stderr)
        return 2
    if not args.jsonl.is_file():
        print(f"missing {args.jsonl}. Add the corpus, then run this once.", file=sys.stderr)
        return 2
    text = score(load_cases(args.jsonl))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
