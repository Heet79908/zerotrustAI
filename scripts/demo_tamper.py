"""Copy the audit log, apply one edit, and show that verify rejects it."""

from __future__ import annotations

import random
import shutil
from pathlib import Path

from sentinel_sandbox.audit_tools import tamper

from ztbroker.auditlog import verify

SOURCE = Path("audit/audit.jsonl")


def main() -> None:
    if not SOURCE.is_file():
        raise SystemExit(f"no audit log at {SOURCE}; run a check first")
    ok, message = verify(SOURCE)
    print(f"intact log: {message}")
    if not ok:
        raise SystemExit(1)
    out_dir = Path("results/tamper-demo")
    out_dir.mkdir(parents=True, exist_ok=True)
    for mode in ("modify", "delete", "insert", "reorder", "truncate"):
        lines, what = tamper(SOURCE.read_text(encoding="utf-8").splitlines(), mode, random.Random(1))
        victim = out_dir / f"{mode}.jsonl"
        victim.write_text("\n".join(lines) + "\n", encoding="utf-8")
        head = Path(str(SOURCE) + ".head")
        if head.is_file():
            shutil.copyfile(head, Path(str(victim) + ".head"))
        caught, detail = verify(victim)
        status = "CAUGHT" if not caught else "MISSED"
        print(f"{status:7} {mode:9} {what}")
        print(f"         {detail}")
        if caught:
            raise SystemExit(f"{mode} was not detected")
    print("tamper demo: every edit was detected")


if __name__ == "__main__":
    main()
