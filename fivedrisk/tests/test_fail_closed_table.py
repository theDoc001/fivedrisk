"""One table: every surface times every failure. See docs/fail-closed.md.

A cell passes when the call does not run and exactly one audit row is written. A cell
where no row can be written (the log is busy or unwritable) states instead what the
surface does. A cell that does not fail closed today is a strict xfail with its reason.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import stat
from dataclasses import dataclass
from typing import Optional

import pytest

from fivedrisk import claude_code, gateway, hooks
from fivedrisk import adapters
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy

GOOD = {"content": "hello"}


@dataclass
class Out:
    ran: bool = False
    blocked: bool = False
    raised: Optional[BaseException] = None


@pytest.fixture(autouse=True)
def _fresh_state():
    hooks.configure()
    yield
    hooks.configure()


def _rows(db) -> int:
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    finally:
        conn.close()


# ─── the five surfaces: each returns an Out ────────────────────

def _gate(db, tool_input, policy, bad):
    out = Out()

    @hooks.gate(tool_name="Write", policy=policy, log=DecisionLog(db),
                on_block=lambda reason: "blocked")
    def run(payload, session_id=None):
        out.ran = True
        return "ran"
    try:
        result = run(float("nan") if bad else tool_input, session_id="s1")
        out.blocked = result == "blocked"
    except Exception as exc:
        out.raised = exc
    return out


def _to_verdict(db, tool_input, policy, bad):
    out = Out()
    try:
        out.blocked = to_verdict("Write", tool_input, policy, session_id="s1",
                                 log=DecisionLog(db)).blocked
    except Exception as exc:
        out.raised = exc
    return out


def _sdk(db, tool_input, policy, bad):
    out = Out()
    hooks._policy, hooks._log = policy, DecisionLog(db)
    try:
        result = asyncio.run(hooks.fivedrisk_pre_tool(
            {"tool_name": "Write", "tool_input": tool_input, "session_id": "s1"}, "tu-1"))
        out.blocked = result.get("decision") == "block"
    except Exception as exc:
        out.raised = exc
    return out


def _gateway(db, tool_input, policy, bad):
    out = Out()
    try:
        result = gateway.score_action_dict(
            {"tool_name": "Write", "params": tool_input, "session_id": "s1"}, policy,
            DecisionLog(db))
        out.blocked = "error" in result or bool(result.get("blocked"))
    except Exception as exc:
        out.raised = exc
    return out


def _claude_code(db, tool_input, policy, bad):
    out = Out()
    try:
        result, _ = claude_code.pretooluse_hook(
            {"tool_name": "Write", "tool_input": tool_input, "session_id": "s1"},
            policy, DecisionLog(db))
        out.blocked = result["hookSpecificOutput"]["permissionDecision"] == "deny"
    except Exception as exc:
        out.raised = exc
    return out


SURFACES = {"gate": _gate, "to_verdict": _to_verdict, "sdk_hook": _sdk,
            "gateway": _gateway, "claude_code_hook": _claude_code}


def _boom(*args, **kwargs):
    raise RuntimeError("boom")


# ─── the five failures: each sets up the failure and returns the call it makes ──

def _bad_input(db, monkeypatch):
    return [1], Policy(), True


def _classify_error(db, monkeypatch):
    monkeypatch.setattr(hooks, "classify_tool_call", _boom)
    monkeypatch.setattr(adapters, "classify_tool_call", _boom)
    return GOOD, Policy(), False


def _score_error(db, monkeypatch):
    monkeypatch.setattr(hooks, "score", _boom)
    monkeypatch.setattr(adapters, "score", _boom)
    return GOOD, Policy(), False


def _log_busy(db, monkeypatch):
    real = DecisionLog._connect

    def quick(self):
        conn = real(self)
        conn.execute("PRAGMA busy_timeout = 50")
        return conn
    DecisionLog(db)  # create the schema first
    monkeypatch.setattr(DecisionLog, "_connect", quick)
    holder = sqlite3.connect(db, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    _CLEANUP.append(holder)
    return GOOD, Policy(), False


def _log_unwritable(db, monkeypatch):
    DecisionLog(db)
    for suffix in ("", "-wal", "-shm"):
        path = str(db) + suffix
        if os.path.exists(path):
            os.chmod(path, stat.S_IRUSR)
    return GOOD, Policy(), False


def _unsupported_control(db, monkeypatch):
    return GOOD, Policy(identity_required=True), False


FAILURES = {"bad_input": _bad_input, "classify_error": _classify_error,
            "score_error": _score_error, "log_busy": _log_busy,
            "log_unwritable": _log_unwritable, "unsupported_control": _unsupported_control}

_CLEANUP: list = []


@pytest.fixture(autouse=True)
def _release():
    yield
    while _CLEANUP:
        _CLEANUP.pop().close()


LOG_FAILURES = ("log_busy", "log_unwritable")
RAISES_INSTEAD_OF_BLOCKING = ("to_verdict", "gateway", "claude_code_hook")
OPEN_GAP = ("open gap: with the log busy or unwritable this surface raises sqlite3.OperationalError "
            "instead of returning a block; a host that does not treat the raise as a deny runs "
            "the call")


def _cell(surface, failure):
    marks = []
    if failure in LOG_FAILURES and surface in RAISES_INSTEAD_OF_BLOCKING:
        marks.append(pytest.mark.xfail(strict=True, reason=OPEN_GAP))
    return pytest.param(surface, failure, marks=marks, id=f"{surface}-{failure}")


CELLS = [_cell(s, f) for f in FAILURES for s in SURFACES]


def _finish(db):
    while _CLEANUP:
        _CLEANUP.pop().close()
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(str(db) + suffix):
            os.chmod(str(db) + suffix, stat.S_IRUSR | stat.S_IWUSR)


@pytest.mark.parametrize("surface,failure", CELLS)
def test_a_failure_never_runs_the_call(tmp_path, monkeypatch, surface, failure):
    db = tmp_path / "x.db"
    tool_input, policy, bad = FAILURES[failure](db, monkeypatch)
    out = SURFACES[surface](db, tool_input, policy, bad)
    _finish(db)
    rows = _rows(db)
    assert not out.ran
    if failure in LOG_FAILURES:
        assert rows == 0  # no row can be written
        if surface == "gate":
            assert isinstance(out.raised, sqlite3.OperationalError)
        else:
            assert out.blocked and out.raised is None
        return
    assert rows == 1
    if surface == "gate":  # @gate raises a denial, or re-raises the original error
        assert out.blocked or out.raised is not None
    else:
        assert out.blocked and out.raised is None
