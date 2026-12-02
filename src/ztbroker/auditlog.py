"""Append-only hash-chained audit log with an HMAC and an anchored head.

Canonical JSON is UTF-8, keys sorted, no extra whitespace. ``hash`` is SHA-256
over the record without ``hash`` and ``sig``. ``sig`` is HMAC-SHA256 of that
hash. The key is derived from the broker token so it is never written next to
the log. ``<log>.head`` stores the latest sequence and hash so deleting the tail
is visible. ``sentinel audit test`` copies ``<log>.*`` sidecars with each
tampered copy, which is why the head uses that name.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64
_SKIP = frozenset({"hash", "sig"})


def audit_key() -> bytes:
    """HMAC key. Same function for the writer and ``ztbroker-audit verify``."""

    token = os.environ.get("SENTINEL_BROKER_TOKEN", "").strip()
    if not token:
        path = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel")) / "broker.token"
        if path.is_file():
            token = path.read_text(encoding="utf-8").strip()
    if not token:
        token = "ztbroker-dev-audit-key"
    return hashlib.sha256(b"ztbroker-audit-v1\n" + token.encode("utf-8")).digest()


def canonical(record: dict) -> str:
    body = {k: v for k, v in record.items() if k not in _SKIP}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _digest(record: dict) -> str:
    return hashlib.sha256(canonical(record).encode("utf-8")).hexdigest()


def _sign(digest: str, key: bytes) -> str:
    return hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()


def stamp(record: dict, *, seq: int, prev_hash: str, key: bytes, ts: str | None = None) -> dict:
    """Return a new record with seq, prev_hash, hash, and sig filled in."""

    body = dict(record)
    body["seq"] = seq
    body["prev_hash"] = prev_hash
    body["ts"] = ts or datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    digest = _digest(body)
    body["hash"] = digest
    body["sig"] = _sign(digest, key)
    return body


def _tail_record(path: Path) -> dict | None:
    """Last complete audit record, read from the end of the file."""

    if not path.is_file():
        return None
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        if size == 0:
            return None
        window = 8_192
        while True:
            take = min(size, window)
            handle.seek(size - take)
            blob = handle.read(take)
            lines = blob.splitlines()
            # A window that starts mid-file begins on a partial line.
            if take < size and lines:
                lines = lines[1:]
            for raw in reversed(lines):
                if not raw.strip():
                    continue
                try:
                    record = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(record, dict) and "seq" in record and "hash" in record:
                    return record
            if take == size:
                return None
            window = min(size, window * 4)


def _acquire_file_lock(path: Path) -> int:
    """Exclusive lock shared by every writer of this log, including a second object in-process.

    The MCP kit runs ``decide`` and ``inspect`` on worker threads and ``record`` on the
    event-loop thread. Two ``AuditLog`` objects (a double import, or a second process)
    do not share ``threading.Lock``. The file lock does, and the next sequence number
    is read from the log while the lock is held.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR)
    if os.lseek(fd, 0, os.SEEK_END) == 0:
        os.write(fd, b"\0")
    os.lseek(fd, 0, os.SEEK_SET)
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _release_file_lock(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)


class AuditLog:
    """Thread-safe append of one JSON object per line, plus the head sidecar."""

    def __init__(self, path: str | Path, key: bytes | None = None) -> None:
        self.path = Path(path)
        self.head_path = Path(str(self.path) + ".head")
        self.lock_path = Path(str(self.path) + ".lock")
        self.key = key if key is not None else audit_key()
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev = self._resume()

    def _resume(self) -> tuple[int, str]:
        """Next sequence from the last record only.

        Reading every line made each append slower as the log grew (the full
        suite re-parsed the whole file once per call). The file lock is held
        by ``append``, so the tail is the latest committed record.
        """

        last = _tail_record(self.path)
        if last is None:
            return 0, GENESIS
        return int(last["seq"]) + 1, str(last["hash"])

    def append(self, record: dict) -> dict:
        """Hash, sign, append, and move the head. Never called with the broker token inside ``record``."""

        with self._lock:
            fd = _acquire_file_lock(self.lock_path)
            try:
                # The log, not this object's counter, decides the next sequence number.
                self._seq, self._prev = self._resume()
                stamped = stamp(record, seq=self._seq, prev_hash=self._prev, key=self.key)
                line = json.dumps(stamped, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                head = {
                    "seq": stamped["seq"],
                    "hash": stamped["hash"],
                    "sig": _sign(f"{stamped['seq']}.{stamped['hash']}", self.key),
                }
                tmp = self.head_path.with_suffix(self.head_path.suffix + ".tmp")
                tmp.write_text(json.dumps(head, sort_keys=True), encoding="utf-8")
                os.replace(tmp, self.head_path)
                self._prev = stamped["hash"]
                self._seq += 1
                return stamped
            finally:
                _release_file_lock(fd)


def verify(path: str | Path, key: bytes | None = None) -> tuple[bool, str]:
    """Return (ok, message). On failure the message names the first bad record."""

    path = Path(path)
    key = key if key is not None else audit_key()
    if not path.is_file():
        return False, f"log not found: {path}"
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    lines = [line for line in raw_lines if line.strip()]
    if not lines:
        return True, "intact: 0 records"
    prev = GENESIS
    last: dict | None = None
    for index, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return False, f"line {index + 1}: not valid JSON"
        if not isinstance(record, dict):
            return False, f"line {index + 1}: record is not an object"
        where = f"seq={record.get('seq')} line={index + 1}"
        if record.get("seq") != index:
            return False, f"{where}: sequence is {record.get('seq')}, expected {index}"
        if record.get("prev_hash") != prev:
            return False, f"{where}: prev_hash does not match the previous record (reorder, insert, or delete)"
        digest = _digest(record)
        if record.get("hash") != digest:
            return False, f"{where}: hash mismatch (record was modified)"
        expected_sig = _sign(digest, key)
        if not hmac.compare_digest(str(record.get("sig", "")), expected_sig):
            return False, f"{where}: signature mismatch (hash was recomputed without the key, or the key differs)"
        prev = digest
        last = record
    head_path = Path(str(path) + ".head")
    if last is None:
        return True, "intact: 0 records"
    if not head_path.is_file():
        return True, f"intact: {len(lines)} records (no head anchor; tail truncation would not be detected)"
    try:
        head = json.loads(head_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False, "head anchor is not valid JSON"
    expected_head = _sign(f"{head.get('seq')}.{head.get('hash')}", key)
    if not hmac.compare_digest(str(head.get("sig", "")), expected_head):
        return False, "head anchor signature mismatch"
    if head.get("seq") != last["seq"] or head.get("hash") != last["hash"]:
        return False, (
            f"truncation: head is at seq {head.get('seq')} but the log ends at seq {last['seq']}"
        )
    return True, f"intact: {len(lines)} records, head seq {last['seq']}"


def to_ecs(record: dict) -> dict:
    """One record in a flat ECS-like shape for a SIEM."""

    decision = record.get("decision", "")
    if decision in ("ALLOW", "MONITOR"):
        outcome = "success"
        event_type = "allowed"
    elif decision == "BLOCK":
        outcome = "failure"
        event_type = "denied"
    else:
        outcome = "unknown"
        event_type = "info"
    return {
        "@timestamp": record.get("ts"),
        "event.kind": "event",
        "event.category": ["iam"],
        "event.type": [event_type],
        "event.action": record.get("tool"),
        "event.outcome": outcome,
        "event.reason": record.get("reason"),
        "user.name": record.get("agent"),
        "sentinel.decision": decision,
        "sentinel.run_id": record.get("run_id"),
        "sentinel.seq": record.get("seq"),
        "sentinel.risk_score": record.get("risk_score"),
        "sentinel.trust_score": record.get("trust_score"),
        "sentinel.policy_ids": record.get("policy_ids"),
        "sentinel.resource": record.get("resource"),
        "sentinel.action": record.get("action"),
        "sentinel.hash": record.get("hash"),
    }


def export_ecs(path: str | Path) -> list[dict]:
    records = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(to_ecs(json.loads(line)))
    return records


def render_view(path: str | Path) -> str:
    """Short human reading of a log. One block per record."""

    blocks = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        risk = record.get("risk_score")
        trust = record.get("trust_score")
        policies = ", ".join(record.get("policy_ids") or []) or "-"
        blocks.append(
            "\n".join(
                [
                    f"#{record.get('seq')} {record.get('ts')} {record.get('decision')} "
                    f"{record.get('agent')} {record.get('tool')}",
                    f"  reason: {record.get('reason')}",
                    f"  risk: {risk}  trust: {trust}  policies: {policies}",
                    f"  remediation: {record.get('remediation') or '-'}",
                ]
            )
        )
    return "\n\n".join(blocks) if blocks else "(empty log)"
