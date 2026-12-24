"""A session budget cap cannot be tracked without a session id, so @gate refuses the call."""

from __future__ import annotations

import argparse
import json
import sqlite3

import pytest

from fivedrisk import hooks
from fivedrisk.errors import BudgetExceededError, SessionRequiredError
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy
from fivedrisk.policy_lint import _surface_control_warnings


def _rows(db):
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT source FROM decisions").fetchall()
    finally:
        conn.close()


def _wrapped(policy, db, ran):
    @hooks.gate(tool_name="Read", policy=policy, log=DecisionLog(db))
    def run(path, session_id=None):
        ran.append(path)
        return "ran"
    return run


def test_cap_without_session_id_refuses_and_writes_one_row(tmp_path):
    db, ran = tmp_path / "x.db", []
    run = _wrapped(Policy(max_session_budget_tokens=10), db, ran)
    with pytest.raises(SessionRequiredError):
        run("a.txt")
    assert ran == []
    assert _rows(db) == [("gate-session-block",)]


def test_cap_with_empty_session_id_refuses(tmp_path):
    db, ran = tmp_path / "x.db", []
    run = _wrapped(Policy(max_session_budget_tokens=10), db, ran)
    with pytest.raises(SessionRequiredError):
        run("a.txt", session_id="")
    assert ran == []


def test_cap_with_session_id_still_admits(tmp_path):
    db, ran = tmp_path / "x.db", []
    run = _wrapped(Policy(max_session_budget_tokens=10_000_000), db, ran)
    assert run("a.txt", session_id="s1") == "ran"
    assert ran == ["a.txt"]


def test_cap_with_session_id_over_budget_still_raises_budget_error(tmp_path):
    db, ran = tmp_path / "x.db", []
    run = _wrapped(Policy(max_session_budget_tokens=1), db, ran)
    with pytest.raises(BudgetExceededError):
        run("a.txt", session_id="s-over")
    assert ran == []


def test_no_cap_without_session_id_is_unchanged(tmp_path):
    db, ran = tmp_path / "x.db", []
    run = _wrapped(Policy(), db, ran)
    assert run("a.txt") == "ran"
    assert ran == ["a.txt"]


# Every other surface refuses a policy that sets a cap, with or without a session id.

@pytest.mark.parametrize("session_id", [None, "s1"])
def test_to_verdict_refuses_a_cap(tmp_path, session_id):
    from fivedrisk.adapters import to_verdict
    v = to_verdict("Read", {"file_path": "a"}, Policy(max_session_budget_tokens=10),
                   session_id=session_id, log=DecisionLog(tmp_path / "x.db"))
    assert v.blocked and v.sentinel == "block"
    assert "max_session_budget_tokens" in v.reason


@pytest.mark.parametrize("session_id", [None, "s1"])
def test_gateway_refuses_a_cap(tmp_path, session_id):
    from fivedrisk import gateway
    req = {"tool_name": "Read", "params": {"file_path": "a"}}
    if session_id:
        req["session_id"] = session_id
    out = gateway.score_action_dict(req, Policy(max_session_budget_tokens=10),
                                    log=DecisionLog(tmp_path / "x.db"))
    assert out["error_type"] == "UnsupportedPolicyControls"
    assert "max_session_budget_tokens" in out["error"]


@pytest.mark.parametrize("session_id", [None, "s1"])
def test_mcp_check_call_refuses_a_cap(tmp_path, session_id):
    from fivedrisk.mcp_server import check_call
    out = check_call("Read", {"file_path": "a"}, session_id, Policy(max_session_budget_tokens=10),
                     DecisionLog(tmp_path / "x.db"))
    assert "max_session_budget_tokens" in json.dumps(out)


def test_sdk_hook_refuses_a_cap(tmp_path, monkeypatch):
    import asyncio
    from fivedrisk.sdk_hooks import fivedrisk_pre_tool
    monkeypatch.setattr(hooks, "_policy", Policy(max_session_budget_tokens=10))
    monkeypatch.setattr(hooks, "_default_log", DecisionLog(tmp_path / "x.db"))
    out = asyncio.run(fivedrisk_pre_tool(
        {"tool_name": "Read", "tool_input": {"file_path": "a"}}, "tu-1"))
    assert out.get("decision") == "block"
    assert "max_session_budget_tokens" in out["reason"]


# validate warning

def test_validate_warns_that_a_cap_refuses_calls_without_a_session_id(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("max_session_budget_tokens: 1000\n")
    warnings = _surface_control_warnings(str(p), "gate")
    assert any("max_session_budget_tokens" in w and "without a session id" in w
               and "0.9.0" in w for w in warnings), warnings


def test_validate_is_quiet_without_a_cap(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("retry_budget: null\n")
    assert _surface_control_warnings(str(p), "gate") == []


def test_cmd_validate_prints_the_warning(tmp_path, capsys):
    from fivedrisk.cli import cmd_validate
    p = tmp_path / "policy.yaml"
    p.write_text("max_session_budget_tokens: 1000\n")
    with pytest.raises(SystemExit):
        cmd_validate(argparse.Namespace(input=str(p), format="json", audit=False, surface="gate"))
    assert "without a session id" in capsys.readouterr().out
