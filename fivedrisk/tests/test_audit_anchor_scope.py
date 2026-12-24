"""The anchor count check, the empty anchor file, and the exact set of fields the row hash covers."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from fivedrisk import cli
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog

DOC = Path(__file__).resolve().parents[2] / "docs" / "audit-trail.md"

COVERED = [
    "timestamp", "tool_name", "tool_input_hash", "band", "composite_score", "rationale", "source",
    "policy_version", "session_id", "fired_rule_id", "floor_band", "acting_principal_id",
    "config_hash", "policy_preset",
]
COVERED_WHEN_SET = ["call_id", "call_origin", "context_hash", "input_normalization", "session_state",
                    "rule_id", "matched_rules"]
NOT_COVERED = [
    "data_sensitivity", "tool_privilege", "reversibility", "external_impact", "autonomy_context",
    "max_dimension", "outcome", "routing_model", "routing_floor", "metadata",
    "acting_principal_type", "outcome_history", "prev_hash",
]


def _fill(log, n):
    for i in range(n):
        to_verdict("Read", {"file_path": f"f{i}"}, log=log)


def _columns(db):
    conn = sqlite3.connect(db)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(decisions)")]
    conn.close()
    return cols


def test_hash_field_lists_are_pinned():
    assert list(DecisionLog._CHAINED_FIELDS) == COVERED
    assert list(DecisionLog._CHAINED_WHEN_SET) == COVERED_WHEN_SET


def test_every_column_is_covered_or_named_as_not_covered(tmp_path):
    db = tmp_path / "a.db"
    DecisionLog(db)
    accounted = set(COVERED) | set(COVERED_WHEN_SET) | set(NOT_COVERED) | {"id", "record_hash"}
    assert set(_columns(db)) == accounted


@pytest.mark.parametrize("field", COVERED)
def test_editing_a_covered_field_fails_verify(tmp_path, field):
    db = tmp_path / "a.db"
    log = DecisionLog(db)
    _fill(log, 3)
    conn = sqlite3.connect(db)
    conn.execute(f"UPDATE decisions SET {field}=? WHERE id=2", ("changed",))
    conn.commit()
    conn.close()
    assert log.verify_chain(anchor=log.chain_head())["ok"] is False


@pytest.mark.parametrize("field", NOT_COVERED)
def test_editing_an_uncovered_field_still_passes_verify(tmp_path, field):
    db = tmp_path / "a.db"
    log = DecisionLog(db)
    _fill(log, 3)
    head = log.chain_head()
    conn = sqlite3.connect(db)
    conn.execute(f"UPDATE decisions SET {field}=? WHERE id=2", ("changed",))
    conn.commit()
    conn.close()
    assert log.verify_chain(anchor=head)["ok"] is True


def test_audit_doc_names_every_covered_and_uncovered_field():
    text = DOC.read_text(encoding="utf-8")
    start = text.index("## What the row hash covers")
    end = text.index("\n## ", start + 5)
    section = text[start:end]
    for field in COVERED + COVERED_WHEN_SET + NOT_COVERED:
        assert f"`{field}`" in section, field
    assert "every row up to the anchored one is unchanged" not in text


@pytest.mark.parametrize("count", [0, 1, 2, 4, 999])
def test_anchor_count_that_does_not_match_fails_with_its_own_reason(tmp_path, count):
    log = DecisionLog(tmp_path / "a.db")
    _fill(log, 3)
    head = log.chain_head()
    assert head["count"] == 3
    res = log.verify_chain(anchor={**head, "count": count})
    assert res["ok"] is False
    assert "count" in res["reason"] and not res["reason"].startswith("anchor malformed")


def test_count_is_taken_at_the_anchored_row_not_at_the_end(tmp_path):
    log = DecisionLog(tmp_path / "a.db")
    _fill(log, 3)
    head = log.chain_head()
    _fill(log, 4)
    assert log.verify_chain(anchor=head)["ok"] is True


def test_middle_row_deleted_with_a_consistent_rewrite_fails(tmp_path):
    db = tmp_path / "a.db"
    log = DecisionLog(db)
    _fill(log, 5)
    head = log.chain_head()
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    conn.execute("DELETE FROM decisions WHERE id=3")
    prev = conn.execute("SELECT record_hash FROM decisions WHERE id=2").fetchone()[0]
    for r in conn.execute("SELECT * FROM decisions WHERE id>3 ORDER BY id").fetchall():
        d = dict(r)
        new = DecisionLog._chain_hash(prev, d)
        conn.execute("UPDATE decisions SET prev_hash=?, record_hash=? WHERE id=?", (prev, new, d["id"]))
        prev = new
    conn.commit()
    conn.close()
    assert log.verify_chain()["ok"] is True
    res = log.verify_chain(anchor=head)
    assert res["ok"] is False


def test_middle_row_deleted_and_hash_kept_fails_the_count_check_too(tmp_path):
    """Anchor id and hash both still match when the anchored row is the first chained row."""
    db = tmp_path / "a.db"
    log = DecisionLog(db)
    _fill(log, 3)
    head = log.chain_head()
    assert log.verify_chain(anchor={**head, "count": head["count"] - 1})["ok"] is False


def _run(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["fivedrisk", *argv])
    try:
        cli.main()
        code = 0
    except SystemExit as exc:
        code = exc.code or 0
    return code, capsys.readouterr()


@pytest.mark.parametrize("content", ["", "   \n", "null", "NULL", "{}", "[]", "0", "false"])
def test_cli_anchor_file_that_is_empty_or_null_exits_nonzero(tmp_path, monkeypatch, capsys, content):
    db = tmp_path / "a.db"
    _fill(DecisionLog(db), 2)
    anchor = tmp_path / "anchor.json"
    anchor.write_text(content)
    code, _ = _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify", "--anchor", str(anchor))
    assert code == 1


def test_cli_unreadable_anchor_exits_nonzero(tmp_path, monkeypatch, capsys):
    db = tmp_path / "a.db"
    _fill(DecisionLog(db), 2)
    code, _ = _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify",
                   "--anchor", str(tmp_path / "missing.json"))
    assert code == 1


def test_cli_empty_string_anchor_argument_is_not_a_silent_pass(tmp_path, monkeypatch, capsys):
    db = tmp_path / "a.db"
    _fill(DecisionLog(db), 2)
    code, _ = _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify", "--anchor", "")
    assert code != 0
