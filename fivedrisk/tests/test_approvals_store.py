"""The approval store: one-shot records bound to the exact scored call."""

from __future__ import annotations

import argparse
import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from fivedrisk import approvals
from fivedrisk.approvals import ApprovalError, call_digest
from fivedrisk.logger import DecisionLog
from fivedrisk.schema import Action, Band, ScoredAction

CALL = ("issue_refund", {"order": "A-1", "amount": 40}, "s1", "cfg1")


@pytest.fixture
def log(tmp_path):
    return DecisionLog(tmp_path / "d.db")


def _approved(log, now=1000.0):
    rec = approvals.create(log, 7, *CALL, now=now)
    approvals.approve(log, rec.approval_id, by="ana", now=None if now is None else now + 1)
    return rec


def _consume(log, approval_id, tool_name="issue_refund", tool_input=None,
             session_id="s1", config_hash="cfg1", now=1002.0):
    if tool_input is None:
        tool_input = {"order": "A-1", "amount": 40}
    return approvals.consume(log, approval_id, tool_name, tool_input,
                             session_id, config_hash, now=now)


def test_approved_record_is_consumed_once(log):
    rec = _approved(log)
    assert _consume(log, rec.approval_id).ok
    second = _consume(log, rec.approval_id)
    assert not second.ok and second.reason == "used"


def test_record_fields(log):
    rec = approvals.create(log, 7, *CALL, ttl_seconds=60, now=1000.0)
    assert len(rec.approval_id) == 32 and int(rec.approval_id, 16) >= 0
    assert rec.status == "pending" and rec.log_id == 7
    assert rec.call_digest == call_digest(*CALL)
    assert len(rec.call_digest) == 64
    assert rec.expires_at > rec.created_at
    assert rec.decided_by is None and rec.decided_at is None


def test_ids_come_from_secrets(log, monkeypatch):
    monkeypatch.setattr(approvals.secrets, "token_hex", lambda n: "ab" * n)
    assert approvals.create(log, None, *CALL).approval_id == "ab" * 16


@pytest.mark.parametrize("change, reason", [
    ({"tool_input": {"order": "A-1", "amount": 41}}, "different call"),
    ({"tool_input": {"order": "A-2", "amount": 40}}, "different call"),
    ({"tool_name": "issue_refunD"}, "different call"),
    ({"session_id": "s2"}, "different call"),
    ({"session_id": None}, "different call"),
    ({"config_hash": "cfg2"}, "different call"),
])
def test_any_change_fails(log, change, reason):
    rec = _approved(log)
    result = _consume(log, rec.approval_id, **change)
    assert not result.ok and result.reason == reason
    assert _consume(log, rec.approval_id).ok  # the record is still usable for the real call


def test_one_byte_change_in_a_string(log):
    rec = approvals.create(log, 1, "Bash", {"command": "ls -la"}, "s1", "c", now=1000.0)
    approvals.approve(log, rec.approval_id, by="ana", now=1001.0)
    bad = approvals.consume(log, rec.approval_id, "Bash", {"command": "ls -lb"}, "s1", "c",
                            now=1002.0)
    assert not bad.ok


def test_expired_record_fails(log):
    rec = approvals.create(log, 1, *CALL, ttl_seconds=10, now=1000.0)
    approvals.approve(log, rec.approval_id, by="ana", now=1005.0)
    result = _consume(log, rec.approval_id, now=1010.0)
    assert not result.ok and result.reason == "expired"
    assert approvals.get(log, rec.approval_id).status == "expired"


def test_expired_pending_cannot_be_approved(log):
    rec = approvals.create(log, 1, *CALL, ttl_seconds=10, now=1000.0)
    with pytest.raises(ApprovalError, match="expired"):
        approvals.approve(log, rec.approval_id, by="ana", now=1011.0)


def test_refused_record_fails(log):
    rec = approvals.create(log, 1, *CALL, now=1000.0)
    refused = approvals.refuse(log, rec.approval_id, by="ana", reason="no", now=1001.0)
    assert refused.status == "refused" and refused.reason == "no"
    result = _consume(log, rec.approval_id)
    assert not result.ok and result.reason == "refused"
    with pytest.raises(ApprovalError):
        approvals.approve(log, rec.approval_id, by="ana")


def test_pending_record_cannot_be_consumed(log):
    rec = approvals.create(log, 1, *CALL, now=1000.0)
    result = _consume(log, rec.approval_id)
    assert not result.ok and result.reason == "not approved"


def test_unknown_id_fails(log):
    assert _consume(log, "0" * 32).reason == "unknown approval id"
    with pytest.raises(ApprovalError, match="unknown"):
        approvals.approve(log, "0" * 32, by="ana")


def test_approve_needs_a_name(log):
    rec = approvals.create(log, 1, *CALL)
    with pytest.raises(ApprovalError):
        approvals.approve(log, rec.approval_id, by="  ")


def test_pending_lists_only_live_pending(log):
    a = approvals.create(log, 1, *CALL, now=1000.0)
    b = approvals.create(log, 2, *CALL, ttl_seconds=5, now=1000.0)
    c = approvals.create(log, 3, *CALL, now=1000.0)
    approvals.approve(log, c.approval_id, by="ana", now=1001.0)
    ids = [r.approval_id for r in approvals.pending(log, now=1006.0)]
    assert ids == [a.approval_id]
    assert approvals.get(log, b.approval_id).status == "expired"


def test_twenty_threads_one_winner(log):
    rec = _approved(log, now=None)
    barrier = threading.Barrier(20)
    wins = []

    def worker():
        barrier.wait()
        result = approvals.consume(log, rec.approval_id, *CALL)
        if result.ok:
            wins.append(1)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1
    assert approvals.get(log, rec.approval_id).status == "used"


class _Weird:
    pass


@pytest.mark.parametrize("tool_input", [
    {"a": _Weird()},
    {"a": float("nan")},
    {"a": float("inf")},
    {1: "int key"},
    {"a": (1, 2)},
    {"a": b"bytes"},
    {"a": {1, 2}},
])
def test_input_that_is_not_plain_json_gets_no_record(log, tool_input):
    with pytest.raises(ApprovalError, match="not plain JSON"):
        approvals.create(log, 1, "t", tool_input, "s", "c")
    assert approvals.pending(log) == []


def test_digest_is_canonical_and_full():
    a = call_digest("t", {"x": 1, "y": [1, "é"]}, "s", "c")
    b = call_digest("t", {"y": [1, "é"], "x": 1}, "s", "c")
    assert a == b and len(a) == 64
    assert call_digest("t", {"x": 1}, "s", "c") != call_digest("t", {"x": "1"}, "s", "c")
    assert call_digest("t", {"x": 1}, None, "c") != call_digest("t", {"x": 1}, "None", "c")


def test_consume_is_one_update(log, monkeypatch):
    rec = _approved(log)
    statements = []
    real_connect = approvals._connect

    def tracing(path):
        conn = real_connect(path)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(approvals, "_connect", tracing)
    assert _consume(log, rec.approval_id).ok
    writes = [s for s in statements if s.lstrip().upper().startswith(("UPDATE", "INSERT", "DELETE"))]
    assert len(writes) == 1
    assert "status = 'approved'" in writes[0] and "expires_at >" in writes[0]


def test_two_processes_create_the_table_at_once(tmp_path):
    db = tmp_path / "race.db"
    code = (
        "import sys; from fivedrisk import approvals;"
        "approvals.create(sys.argv[1], None, 't', {'a': 1}, 's', 'c')"
    )
    env = dict(os.environ, PYTHONPATH=str(Path(approvals.__file__).parent.parent))
    procs = [subprocess.Popen([sys.executable, "-c", code, str(db)], env=env,
                              stderr=subprocess.PIPE) for _ in range(6)]
    errors = [p.communicate(timeout=60)[1] for p in procs]
    assert [p.returncode for p in procs] == [0] * 6, errors
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 6


def test_verify_chain_unaffected(log):
    action = Action(tool_name="issue_refund", tool_input={"amount": 40})
    scored = ScoredAction(action=action, band=Band.ORANGE, composite_score=2.0,
                          max_dimension=3, rationale="test", policy_version="t",
                          session_id="s1")
    log_id = log.log(scored)
    rec = approvals.create(log, log_id, *CALL)
    approvals.approve(log, rec.approval_id, by="ana")
    _consume(log, rec.approval_id, now=None)
    log.log(scored)
    result = log.verify_chain()
    assert result["ok"] and result["checked"] == 2


def test_path_and_log_open_the_same_store(log):
    rec = approvals.create(log, 1, *CALL)
    assert approvals.get(str(log.path), rec.approval_id) == rec


# CLI

def _run(log, *argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--log-path")
    parser.add_argument("--format", default="text")
    sub = parser.add_subparsers(dest="command", required=True)
    approvals.add_parser(sub)
    args = parser.parse_args(["--log-path", str(log.path), *argv])
    return args.func(args)


def test_cli_list_prints_pending_ids(log, capsys):
    a = approvals.create(log, 1, *CALL)
    b = approvals.create(log, 2, *CALL)
    approvals.refuse(log, b.approval_id, by="ana")
    _run(log, "approvals", "list")
    out = capsys.readouterr().out
    assert a.approval_id in out and b.approval_id not in out


def test_cli_approve_and_refuse(log, capsys):
    a = approvals.create(log, 1, *CALL)
    b = approvals.create(log, 2, *CALL)
    _run(log, "approvals", "approve", a.approval_id, "--by", "ana")
    _run(log, "approvals", "refuse", b.approval_id, "--by", "ana", "--reason", "no")
    assert approvals.get(log, a.approval_id).status == "approved"
    assert approvals.get(log, a.approval_id).decided_by == "ana"
    assert approvals.get(log, b.approval_id).reason == "no"


@pytest.mark.parametrize("verb", ["approve", "refuse"])
def test_cli_needs_by(log, verb):
    rec = approvals.create(log, 1, *CALL)
    with pytest.raises(SystemExit) as exc:
        _run(log, "approvals", verb, rec.approval_id)
    assert exc.value.code == 2
    assert approvals.get(log, rec.approval_id).status == "pending"


@pytest.mark.parametrize("verb", ["approve", "refuse"])
def test_cli_unknown_id_exits_1(log, verb, capsys):
    with pytest.raises(SystemExit) as exc:
        _run(log, "approvals", verb, "f" * 32, "--by", "ana")
    assert exc.value.code == 1
    assert "unknown" in capsys.readouterr().err
