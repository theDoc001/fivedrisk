"""One-shot approvals for held calls, stored beside the decision log.

A record binds one approval to the exact scored call: the tool name, the input,
the session and the policy content, through ``call_digest``. ``consume`` turns an
approved record into ``used`` with one UPDATE, so only one caller can run it.

Limits: same host and same user. ``--by`` is a name the approver states, not an
identity anyone checked. Code that can write the database file can approve.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sqlite3
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

DEFAULT_TTL_SECONDS = 900

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    log_id INTEGER,
    tool_name TEXT NOT NULL,
    call_digest TEXT NOT NULL,
    session_id TEXT,
    config_hash TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, expires_at);
"""

_FIELDS = ("approval_id", "log_id", "tool_name", "call_digest", "session_id", "config_hash",
           "created_at", "expires_at", "status", "decided_by", "decided_at", "reason")

#: A DecisionLog (its public ``path`` is used) or the path of its database file.
LogOrPath = Any


class ApprovalError(Exception):
    """An approval cannot be created or decided. The message says why."""


@dataclass(frozen=True)
class PendingApproval:
    approval_id: str
    log_id: Optional[int]
    tool_name: str
    call_digest: str
    session_id: Optional[str]
    config_hash: Optional[str]
    created_at: str
    expires_at: str
    status: str
    decided_by: Optional[str] = None
    decided_at: Optional[str] = None
    reason: Optional[str] = None


@dataclass(frozen=True)
class ConsumeResult:
    """``ok`` is True for the one caller that turned the record into ``used``."""
    ok: bool
    reason: str
    approval_id: str


def _stamp(now: Optional[float]) -> str:
    """UTC time in one fixed-width form, so text order is time order in SQL."""
    t = time.time() if now is None else now
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="microseconds")


def _check_plain(value: Any, path: str = "$") -> None:
    """Accept only values that JSON round-trips to the same value and type."""
    kind = type(value)
    if value is None or kind in (str, bool, int):
        return
    if kind is float:
        if value != value or value in (float("inf"), float("-inf")):
            raise ApprovalError(f"input is not plain JSON: {path} is not a finite number")
        return
    if kind is list:
        for i, item in enumerate(value):
            _check_plain(item, f"{path}[{i}]")
        return
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ApprovalError(f"input is not plain JSON: {path} has a key that is not a string")
            _check_plain(item, f"{path}.{key}")
        return
    raise ApprovalError(f"input is not plain JSON: {path} is {kind.__name__}")


def call_digest(tool_name: str, tool_input: Any, session_id: Optional[str],
                config_hash: Optional[str]) -> str:
    """Full SHA-256 of canonical JSON of the call. Raises ApprovalError on other input."""
    body = {"tool_name": tool_name, "tool_input": tool_input,
            "session_id": session_id, "config_hash": config_hash}
    try:
        _check_plain(body)
    except RecursionError:
        raise ApprovalError("input is not plain JSON: nested too deep") from None
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _connect(path: Union[str, Path]) -> sqlite3.Connection:
    """Autocommit connection; every write below is a single statement."""
    conn = sqlite3.connect(path, isolation_level=None, timeout=5.0)
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        conn.execute("PRAGMA synchronous = FULL")
    except sqlite3.DatabaseError:
        pass
    conn.executescript(_SCHEMA)
    return conn


def _path(log: LogOrPath) -> Union[str, Path]:
    return getattr(log, "path", log)


def _row(conn: sqlite3.Connection, approval_id: str) -> Optional[PendingApproval]:
    row = conn.execute(f"SELECT {', '.join(_FIELDS)} FROM approvals WHERE approval_id = ?",
                       (approval_id,)).fetchone()
    return PendingApproval(*row) if row else None


def get(log: LogOrPath, approval_id: str) -> Optional[PendingApproval]:
    conn = _connect(_path(log))
    try:
        return _row(conn, approval_id)
    finally:
        conn.close()


def create(log: LogOrPath, log_id: Optional[int], tool_name: str, tool_input: Any,
           session_id: Optional[str], config_hash: Optional[str],
           ttl_seconds: float = DEFAULT_TTL_SECONDS, now: Optional[float] = None,
           ) -> PendingApproval:
    """Store a pending record for one held call. Raises ApprovalError for input
    that is not plain JSON: such a call gets no record and stays held."""
    digest = call_digest(tool_name, tool_input, session_id, config_hash)
    t = time.time() if now is None else now
    rec = PendingApproval(secrets.token_hex(16), log_id, tool_name, digest, session_id,
                          config_hash, _stamp(t), _stamp(t + ttl_seconds), "pending")
    conn = _connect(_path(log))
    try:
        conn.execute(f"INSERT INTO approvals ({', '.join(_FIELDS)}) "
                     f"VALUES ({', '.join('?' * len(_FIELDS))})",
                     tuple(getattr(rec, f) for f in _FIELDS))
    finally:
        conn.close()
    return rec


def expire(log: LogOrPath, now: Optional[float] = None) -> int:
    """Mark pending and approved records past their expiry. Returns the count."""
    conn = _connect(_path(log))
    try:
        cur = conn.execute("UPDATE approvals SET status = 'expired' "
                           "WHERE status IN ('pending', 'approved') AND expires_at <= ?",
                           (_stamp(now),))
        return cur.rowcount
    finally:
        conn.close()


def pending(log: LogOrPath, now: Optional[float] = None) -> list[PendingApproval]:
    """Records waiting for a decision, oldest first. Expires stale records first."""
    expire(log, now)
    conn = _connect(_path(log))
    try:
        rows = conn.execute(f"SELECT {', '.join(_FIELDS)} FROM approvals "
                            "WHERE status = 'pending' ORDER BY created_at, approval_id"
                            ).fetchall()
    finally:
        conn.close()
    return [PendingApproval(*r) for r in rows]


def _decide(log: LogOrPath, approval_id: str, status: str, by: str,
            reason: Optional[str], now: Optional[float]) -> PendingApproval:
    if not isinstance(by, str) or not by.strip():
        raise ApprovalError("an approver name is needed (--by)")
    stamp = _stamp(now)
    conn = _connect(_path(log))
    try:
        cur = conn.execute("UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, "
                           "reason = ? WHERE approval_id = ? AND status = 'pending' "
                           "AND expires_at > ?",
                           (status, by.strip(), stamp, reason, approval_id, stamp))
        if cur.rowcount == 1:
            return _row(conn, approval_id)
        rec = _row(conn, approval_id)
    finally:
        conn.close()
    if rec is None:
        raise ApprovalError(f"unknown approval id: {approval_id}")
    if rec.status == "pending":
        expire(log, now)
        raise ApprovalError(f"approval {approval_id} is expired")
    raise ApprovalError(f"approval {approval_id} is {rec.status}, not pending")


def approve(log: LogOrPath, approval_id: str, by: str, reason: Optional[str] = None,
            now: Optional[float] = None) -> PendingApproval:
    return _decide(log, approval_id, "approved", by, reason, now)


def refuse(log: LogOrPath, approval_id: str, by: str, reason: Optional[str] = None,
           now: Optional[float] = None) -> PendingApproval:
    return _decide(log, approval_id, "refused", by, reason, now)


def consume(log: LogOrPath, approval_id: str, tool_name: str, tool_input: Any,
            session_id: Optional[str], config_hash: Optional[str],
            now: Optional[float] = None) -> ConsumeResult:
    """Use an approved record for exactly this call. One atomic UPDATE; one caller wins.

    On failure ``reason`` is one of: unknown approval id, not approved, refused,
    used, expired, different call, or a "not plain JSON" message.
    """
    try:
        digest = call_digest(tool_name, tool_input, session_id, config_hash)
    except ApprovalError as exc:
        return ConsumeResult(False, str(exc), approval_id)
    stamp = _stamp(now)
    conn = _connect(_path(log))
    try:
        cur = conn.execute("UPDATE approvals SET status = 'used' WHERE approval_id = ? "
                           "AND status = 'approved' AND expires_at > ? AND call_digest = ?",
                           (approval_id, stamp, digest))
        if cur.rowcount == 1:
            return ConsumeResult(True, "approved", approval_id)
        rec = _row(conn, approval_id)
    finally:
        conn.close()
    return ConsumeResult(False, _why_not(log, rec, stamp, digest, now), approval_id)


def _why_not(log: LogOrPath, rec: Optional[PendingApproval], stamp: str, digest: str,
             now: Optional[float]) -> str:
    if rec is None:
        return "unknown approval id"
    if rec.status in ("pending", "approved") and rec.expires_at <= stamp:
        expire(log, now)
        return "expired"
    if rec.status == "pending":
        return "not approved"
    if rec.status != "approved":
        return rec.status
    return "different call" if rec.call_digest != digest else "not approved"


# CLI: fivedrisk approvals list | approve ID --by NAME | refuse ID --by NAME

def add_parser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p = sub.add_parser("approvals", help="List, approve or refuse held calls")
    verbs = p.add_subparsers(dest="approvals_command", required=True)
    verbs.add_parser("list", help="Show pending approval ids")
    for verb in ("approve", "refuse"):
        v = verbs.add_parser(verb, help=f"{verb.capitalize()} one pending call")
        v.add_argument("approval_id")
        v.add_argument("--by", required=True, help="Name of the person who decides")
        v.add_argument("--reason", default=None)
    p.set_defaults(func=run)
    return p


def run(args: argparse.Namespace) -> None:
    from fivedrisk.logger import DecisionLog

    log = DecisionLog(getattr(args, "log_path", None))
    if args.approvals_command == "list":
        recs = pending(log)
        if getattr(args, "format", "text") == "json":
            print(json.dumps([r.__dict__ for r in recs], indent=2))
            return
        for r in recs:
            print(f"{r.approval_id}  {r.tool_name}  expires {r.expires_at}")
        return
    action = approve if args.approvals_command == "approve" else refuse
    try:
        rec = action(log, args.approval_id, by=args.by, reason=args.reason)
    except ApprovalError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    print(f"{rec.approval_id} {rec.status} by {rec.decided_by}")
