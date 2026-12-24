"""The chain anchor: a head stored off the host catches a tail rewritten with consistent hashes."""

from __future__ import annotations

import json
import sqlite3
import sys

import pytest

from fivedrisk import cli
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog


def _fill(log: DecisionLog, n: int) -> None:
    for i in range(n):
        to_verdict("Read", {"file_path": f"f{i}"}, log=log)


def _rewrite_tail(db, from_id: int) -> None:
    """Change rows from `from_id` on and re-chain them, the way a same-host writer would."""
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    prev = conn.execute(
        "SELECT record_hash FROM decisions WHERE id < ? ORDER BY id DESC LIMIT 1", (from_id,)
    ).fetchone()
    prev_hash = prev[0] if prev else None
    for r in conn.execute("SELECT * FROM decisions WHERE id >= ? ORDER BY id", (from_id,)).fetchall():
        d = dict(r)
        d["band"] = "RED"
        d["prev_hash"] = prev_hash
        d["record_hash"] = DecisionLog._chain_hash(prev_hash, d)
        conn.execute("UPDATE decisions SET band=?, prev_hash=?, record_hash=? WHERE id=?",
                     (d["band"], d["prev_hash"], d["record_hash"], d["id"]))
        prev_hash = d["record_hash"]
    conn.commit()
    conn.close()


def test_rewritten_tail_passes_plain_verify_but_fails_the_anchor(tmp_path):
    db = tmp_path / "a.db"
    log = DecisionLog(db)
    _fill(log, 5)
    head = log.chain_head()
    _rewrite_tail(db, 4)
    assert log.verify_chain()["ok"] is True
    res = log.verify_chain(anchor=head)
    assert res["ok"] is False
    assert res["first_bad_id"] == head["id"]
    assert "differs from the anchor" in res["reason"]


def test_head_is_plain_json_and_empty_log_is_defined(tmp_path):
    log = DecisionLog(tmp_path / "a.db")
    assert log.chain_head() == {"id": None, "record_hash": None, "count": 0}
    _fill(log, 3)
    head = log.chain_head()
    assert json.loads(json.dumps(head)) == head
    assert head["id"] == 3 and head["count"] == 3 and isinstance(head["record_hash"], str)


def test_no_anchor_keeps_the_old_shape(tmp_path):
    log = DecisionLog(tmp_path / "a.db")
    _fill(log, 2)
    assert log.verify_chain() == {"ok": True, "checked": 2, "skipped_pre_chain": 0,
                                  "first_bad_id": None, "reason": None}


def test_untouched_log_and_appended_rows_pass(tmp_path):
    log = DecisionLog(tmp_path / "a.db")
    _fill(log, 3)
    head = log.chain_head()
    assert log.verify_chain(anchor=head)["ok"] is True
    _fill(log, 2)
    assert log.verify_chain(anchor=head)["ok"] is True


def test_truncation_below_the_anchor_fails(tmp_path):
    db = tmp_path / "a.db"
    log = DecisionLog(db)
    _fill(log, 5)
    head = log.chain_head()
    conn = sqlite3.connect(db)
    conn.execute("DELETE FROM decisions WHERE id >= 4")
    conn.commit()
    conn.close()
    assert log.verify_chain()["ok"] is True
    res = log.verify_chain(anchor=head)
    assert res["ok"] is False and "missing" in res["reason"]


def test_anchor_from_another_log_fails(tmp_path):
    a, b = DecisionLog(tmp_path / "a.db"), DecisionLog(tmp_path / "b.db")
    _fill(a, 3)
    to_verdict("Bash", {"command": "ls"}, log=b)
    to_verdict("Bash", {"command": "pwd"}, log=b)
    to_verdict("Bash", {"command": "date"}, log=b)
    assert a.verify_chain(anchor=b.chain_head())["ok"] is False


@pytest.mark.parametrize("bad", [
    "x", [], 5, {}, {"id": 1}, {"id": "1", "record_hash": "h", "count": 1},
    {"id": True, "record_hash": "h", "count": 1}, {"id": 1, "record_hash": 7, "count": 1},
    {"id": 1, "record_hash": "", "count": 1}, {"id": 0, "record_hash": "h", "count": 1},
    {"id": 1, "record_hash": "h", "count": "1"}, {"id": 1, "record_hash": "h", "count": -1},
    {"id": None, "record_hash": None, "count": 2},
])
def test_malformed_anchor_fails_closed(tmp_path, bad):
    log = DecisionLog(tmp_path / "a.db")
    _fill(log, 2)
    res = log.verify_chain(anchor=bad)
    assert res["ok"] is False and res["reason"].startswith("anchor malformed")


def _run(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["fivedrisk", *argv])
    try:
        cli.main()
        code = 0
    except SystemExit as exc:
        code = exc.code or 0
    return code, capsys.readouterr()


def test_cli_head_and_verify_with_anchor(tmp_path, monkeypatch, capsys):
    db = tmp_path / "a.db"
    _fill(DecisionLog(db), 4)
    code, out = _run(monkeypatch, capsys, "--log-path", str(db), "log", "--head")
    assert code == 0
    head = json.loads(out.out)
    assert head["id"] == 4
    anchor = tmp_path / "anchor.json"
    anchor.write_text(out.out)
    assert _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify")[0] == 0
    assert _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify",
                "--anchor", str(anchor))[0] == 0
    _rewrite_tail(db, 3)
    assert _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify")[0] == 0
    code, out = _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify",
                     "--anchor", str(anchor))
    assert code == 1 and json.loads(out.out)["ok"] is False


@pytest.mark.parametrize("content", [None, "not json", "null", "[1]", '{"id": 1}'])
def test_cli_bad_anchor_file_exits_nonzero(tmp_path, monkeypatch, capsys, content):
    db = tmp_path / "a.db"
    _fill(DecisionLog(db), 2)
    anchor = tmp_path / "anchor.json"
    if content is not None:
        anchor.write_text(content)
    code, _ = _run(monkeypatch, capsys, "--log-path", str(db), "log", "--verify",
                   "--anchor", str(anchor))
    assert code != 0


def test_cli_anchor_without_verify_is_refused(tmp_path, monkeypatch, capsys):
    db = tmp_path / "a.db"
    _fill(DecisionLog(db), 1)
    assert _run(monkeypatch, capsys, "--log-path", str(db), "log", "--anchor", "x")[0] != 0
