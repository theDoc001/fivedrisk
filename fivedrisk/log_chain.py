"""Hash chain over the decision log: which fields a row hash covers, how it is computed,
how a row is chained on insert, and how a log and an anchor are verified.

`DecisionLog` in `logger.py` keeps the table, the writes and the queries. This module keeps
the chain, so a change to what the chain covers is made in one place.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Iterable, Optional

#: Fields covered by `record_hash`, in this order. Adding a column to the table does NOT
#: extend the chain: an existing log's hashes must stay verifiable, so this tuple is a
#: compatibility surface and changing it starts a new chain rather than fixing an old one.
#:
#: 🔴 DECISION-TIME FACTS ONLY, and the omissions are deliberate rather than accidental.
#: `outcome` and `outcome_history` are legitimately mutated after the row is written, by
#: `update_outcome`. Including them would make the chain fail on ordinary, authorised use:
#: an integrity alarm that fires on correct work is one people learn to ignore, and a
#: verifier nobody trusts protects nothing. The trade is stated plainly here and in
#: `verify_chain`: **the chain does not attest to the outcome fields.** What it attests to is
#: that the decision as recorded (who, what, which policy, what band, which rule) has not
#: been altered or removed since it was written.
CHAINED_FIELDS = (
    "timestamp", "tool_name", "tool_input_hash", "band", "composite_score",
    "rationale", "source", "policy_version", "session_id",
    "fired_rule_id", "floor_band", "acting_principal_id", "config_hash",
    "policy_preset",
)
#: Fields added to the chain only on a row where they hold a value. A row without them
#: hashes exactly as it did before they existed, so an older log still verifies; a value
#: set at write time cannot later be edited or nulled without breaking the chain.
#: `metadata` stays outside the chain: adding it would change the hash of existing rows.
CHAINED_WHEN_SET = ("call_id", "call_origin", "context_hash", "input_normalization",
                    "session_state", "rule_id", "matched_rules")


def chain_hash(prev_hash: Optional[str], values: dict) -> str:
    """`record_hash` for one row: the previous hash folded into this row's fields.

    Deterministic and dependency-free (sha256 over a canonical JSON encoding). The previous
    hash is included so an edit or deletion anywhere invalidates every later row rather than
    only its own. That is the whole difference between a chain and a per-row checksum.
    """
    row = {k: values.get(k) for k in CHAINED_FIELDS}
    row.update({k: values[k] for k in CHAINED_WHEN_SET
                if values.get(k) is not None})
    payload = {"prev": prev_hash or "", "row": row}
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def insert_chained(conn: sqlite3.Connection, row: dict) -> int:
    """Chain and insert one row, inside the caller's BEGIN IMMEDIATE transaction, so a
    concurrent writer waits instead of forking the chain or the session state."""
    prev = conn.execute(
        "SELECT record_hash FROM decisions WHERE record_hash IS NOT NULL "
        "ORDER BY id DESC LIMIT 1"
    ).fetchone()
    row["prev_hash"] = prev[0] if prev else None
    row["record_hash"] = chain_hash(row["prev_hash"], row)
    cols = list(row)
    cursor = conn.execute(
        f"INSERT INTO decisions ({', '.join(cols)}) "
        f"VALUES ({', '.join('?' for _ in cols)})",
        tuple(row[c] for c in cols),
    )
    return cursor.lastrowid  # type: ignore[return-value]


def chain_head(conn: sqlite3.Connection) -> dict:
    """The last chained row's id and ``record_hash``, plus the chained row count."""
    row = conn.execute(
        "SELECT id, record_hash FROM decisions WHERE record_hash IS NOT NULL "
        "ORDER BY id DESC LIMIT 1"
    ).fetchone()
    count = conn.execute(
        "SELECT COUNT(*) FROM decisions WHERE record_hash IS NOT NULL"
    ).fetchone()[0]
    if row is None:
        return {"id": None, "record_hash": None, "count": 0}
    return {"id": row[0], "record_hash": row[1], "count": count}


def anchor_problem(anchor: object) -> Optional[str]:
    """Why ``anchor`` is not a usable anchor, or None. Strict: the anchor is a trust input."""
    if not isinstance(anchor, dict):
        return "anchor is not a JSON object"
    missing = [k for k in ("id", "record_hash", "count") if k not in anchor]
    if missing:
        return "anchor lacks key(s): " + ", ".join(missing)
    a_id, a_hash, a_count = anchor["id"], anchor["record_hash"], anchor["count"]
    if isinstance(a_count, bool) or not isinstance(a_count, int) or a_count < 0:
        return "anchor count is not a non-negative integer"
    if a_id is None and a_hash is None:
        if a_count != 0:
            return "anchor has no row id but a non-zero count"
        return None
    if isinstance(a_id, bool) or not isinstance(a_id, int) or a_id < 1:
        return "anchor id is not a positive integer"
    if not isinstance(a_hash, str) or not a_hash:
        return "anchor record_hash is not a non-empty string"
    return None


def _result(ok: bool, checked: int, skipped: int, bad: Optional[int],
            reason: Optional[str]) -> dict:
    return {"ok": ok, "checked": checked, "skipped_pre_chain": skipped,
            "first_bad_id": bad, "reason": reason}


def _anchor_mismatch(anchor: dict, seen: bool, anchored_hash: Optional[str],
                     anchored_count: int) -> Optional[str]:
    """The reason the anchored row does not match the anchor, or None."""
    if not seen:
        return ("anchored row is missing: the log was truncated or "
                "replaced after the anchor was taken")
    if anchored_hash != anchor["record_hash"]:
        return ("anchored row record_hash differs from the anchor: rows "
                "were rewritten after the anchor was taken")
    if anchored_count != anchor["count"]:
        return (f"anchor count differs: the anchor says {anchor['count']} "
                f"chained rows up to the anchored row, the log has "
                f"{anchored_count}")
    return None


def verify_rows(rows: Iterable[dict], anchor: Optional[dict] = None) -> dict:
    """Re-compute the chain over ``rows`` (in id order). See ``DecisionLog.verify_chain``."""
    problem = anchor_problem(anchor) if anchor is not None else None
    if problem is not None:
        return _result(False, 0, 0, None, "anchor malformed: " + problem)

    checked = skipped = 0
    prev_hash: Optional[str] = None
    anchored_hash: Optional[str] = None
    anchored_count = 0
    anchor_seen = False
    for d in rows:
        if d.get("record_hash") is None:
            skipped += 1
            continue
        expected = chain_hash(prev_hash, d)
        if expected != d["record_hash"]:
            return _result(False, checked, skipped, d["id"],
                           "record_hash does not recompute — this row or an earlier one "
                           "was changed after it was written")
        prev_hash = d["record_hash"]
        checked += 1
        if anchor is not None and d["id"] == anchor["id"]:
            anchor_seen = True
            anchored_hash = d["record_hash"]
            anchored_count = checked
    if anchor is not None and anchor["id"] is not None:
        reason = _anchor_mismatch(anchor, anchor_seen, anchored_hash, anchored_count)
        if reason is not None:
            return _result(False, checked, skipped, anchor["id"], reason)
    return _result(True, checked, skipped, None, None)
