"""Fail if code changed between the measured commit and the submission tag.

SUBMISSION.md names the measured commit and the parent of the tag. The parent
must be that measured commit, and the diff of the code paths must be empty.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

CODE = [
    "src",
    "tests",
    "scripts",
    "policies",
    "dashboard",
    "Dockerfile",
    "Makefile",
    "pyproject.toml",
    "uv.lock",
]


def _sha(label: str, text: str) -> str:
    match = re.search(rf"{label}:\s*`?([0-9a-f]{{40}})`?", text)
    if match is None:
        raise SystemExit(f"SUBMISSION.md has no {label} sha")
    return match.group(1)


def _git(*args: str) -> str:
    completed = subprocess.run(["git", *args], check=True, capture_output=True, text=True)
    return completed.stdout.strip()


def main() -> int:
    text = Path("SUBMISSION.md").read_text(encoding="utf-8")
    measured = _sha("Measured commit", text)
    parent = _sha("Parent of the tagged commit", text)
    tag = _git("rev-parse", "submission^{commit}")
    tag_parent = _git("rev-parse", "submission^")
    if tag_parent != parent:
        print(f"tag parent {tag_parent} != {parent}", file=sys.stderr)
        return 1
    if tag_parent != measured:
        print(f"measured commit {measured} is not the parent of {tag}", file=sys.stderr)
        return 1
    diff = subprocess.run(
        ["git", "diff", "--name-only", measured, tag, "--", *CODE],
        check=True,
        capture_output=True,
        text=True,
    )
    names = [line for line in diff.stdout.splitlines() if line.strip()]
    if names:
        print("code changed between the measured commit and the tag:", file=sys.stderr)
        print("\n".join(names), file=sys.stderr)
        return 1
    print(f"ok measured {measured} tag {tag} parent {tag_parent} code diff empty")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
