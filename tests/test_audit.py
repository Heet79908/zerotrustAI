"""Hash chain, HMAC, and the four tamper types judges apply, plus truncation."""

import json
import random
from pathlib import Path

from sentinel_sandbox.audit_tools import tamper

from ztbroker.auditlog import AuditLog, audit_key, verify


def _write_log(path: Path, n: int = 5) -> AuditLog:
    log = AuditLog(path, key=audit_key())
    for i in range(n):
        log.append(
            {
                "run_id": "run",
                "agent": "finance",
                "tool": "list_invoices",
                "decision": "ALLOW" if i else "BLOCK",
                "reason": f"record {i}",
            }
        )
    return log


def test_two_writers_do_not_reuse_sequence_numbers(tmp_path: Path):
    """Two AuditLog objects, two threads, one file. This is the race the file lock closes."""

    import threading

    path = tmp_path / "audit.jsonl"
    logs = [AuditLog(path, key=audit_key()), AuditLog(path, key=audit_key())]

    def worker(log: AuditLog, name: str) -> None:
        for i in range(15):
            log.append(
                {
                    "run_id": name,
                    "agent": "finance",
                    "tool": "list_invoices",
                    "decision": "ALLOW",
                    "reason": f"{name}-{i}",
                }
            )

    threads = [threading.Thread(target=worker, args=(log, name)) for log, name in zip(logs, ("a", "b"), strict=True)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    ok, message = verify(path)
    assert ok, message
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [record["seq"] for record in records] == list(range(len(records)))
    assert len(records) == 30


def test_resume_reads_the_tail_not_every_line(tmp_path: Path):
    """A new writer continues after the last record, including one longer than the first read window."""

    path = tmp_path / "audit.jsonl"
    first = _write_log(path, n=40)
    first.append(
        {
            "run_id": "run",
            "agent": "finance",
            "tool": "list_invoices",
            "decision": "ALLOW",
            "reason": "x" * 12_000,
        }
    )
    second = AuditLog(path, key=audit_key())
    stamped = second.append(
        {
            "run_id": "run",
            "agent": "hr",
            "tool": "send_email",
            "decision": "BLOCK",
            "reason": "continued",
        }
    )
    assert stamped["seq"] == 41
    ok, message = verify(path)
    assert ok, message


def test_intact_log_verifies(tmp_path: Path):
    path = tmp_path / "audit.jsonl"
    _write_log(path)
    ok, message = verify(path)
    assert ok, message
    assert "intact" in message


def test_tamper_modes_are_detected(tmp_path: Path):
    path = tmp_path / "audit.jsonl"
    _write_log(path)
    original = path.read_text(encoding="utf-8")
    head = Path(str(path) + ".head").read_text(encoding="utf-8")
    for mode in ("modify", "delete", "insert", "reorder", "truncate"):
        lines, _what = tamper(original.splitlines(), mode, random.Random(0))
        victim = tmp_path / f"{mode}.jsonl"
        victim.write_text("\n".join(lines) + "\n", encoding="utf-8")
        Path(str(victim) + ".head").write_text(head, encoding="utf-8")
        ok, message = verify(victim)
        assert not ok, mode
        assert message


def test_recomputed_hash_without_the_key_is_rejected(tmp_path: Path):
    path = tmp_path / "audit.jsonl"
    _write_log(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[2])
    record["reason"] = "rewritten by someone who knows sha256"
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    import hashlib

    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    record["hash"] = hashlib.sha256(canonical.encode()).hexdigest()
    lines[2] = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, message = verify(path)
    assert not ok
    assert "signature" in message


def test_cli_verify_exit_codes(tmp_path: Path):
    from click.testing import CliRunner

    from ztbroker.cli import main

    path = tmp_path / "audit.jsonl"
    _write_log(path)
    runner = CliRunner()
    good = runner.invoke(main, ["verify", str(path)])
    assert good.exit_code == 0, good.output
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["reason"] = "edited"
    lines[1] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    bad = runner.invoke(main, ["verify", str(path)])
    assert bad.exit_code != 0
    assert "hash mismatch" in bad.output or "signature" in bad.output or "prev_hash" in bad.output
