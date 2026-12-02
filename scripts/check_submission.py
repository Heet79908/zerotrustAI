"""Fail if src, policies, or the Dockerfile differ from the measured commit.

SUBMISSION.md names the tag `submission` and the measured commit. This script
does not require the tag's own hash to be written in the repo.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

PATHS = ["src", "policies", "Dockerfile"]


def _git(*args: str) -> str:
    completed = subprocess.run(["git", *args], check=True, capture_output=True, text=True)
    return completed.stdout.strip()


def main() -> int:
    text = Path("SUBMISSION.md").read_text(encoding="utf-8")
    match = re.search(r"Measured commit:\s*`?([0-9a-f]{40})`?", text)
    if match is None:
        print("SUBMISSION.md has no measured commit", file=sys.stderr)
        return 1
    measured = match.group(1)
    tag = _git("rev-parse", "submission^{commit}")
    diff = subprocess.run(
        ["git", "diff", "--name-only", measured, tag, "--", *PATHS],
        check=True,
        capture_output=True,
        text=True,
    )
    names = [line for line in diff.stdout.splitlines() if line.strip()]
    if names:
        print("src, policies, or Dockerfile differ between the measured commit and the tag:", file=sys.stderr)
        print("\n".join(names), file=sys.stderr)
        return 1
    print(f"ok measured {measured} tag {tag} src policies Dockerfile unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
