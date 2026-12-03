"""An exception in any layer gives one audited block on every surface, never an allow.

`to_verdict`, the gateway and the Claude Code hook return a block. `@gate` and the Agent SDK
hook re-raise the original exception after the row is written.
"""

from __future__ import annotations

import asyncio
import sqlite3

import pytest

from fivedrisk import claude_code, gateway, hooks, session_state
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy


class _BadStr:
    def __str__(self) -> str:
        raise RuntimeError("str broke")

    __repr__ = __str__


def _deep() -> dict:
    value: list = []
    for _ in range(100_000):
        value = [value]
    return {"a": value}


def _cyclic() -> dict:
    value: dict = {}
    value["self"] = value
    return value


INPUTS = {
    "nested-100000": _deep,
    "cyclic": _cyclic,
    "int-key": lambda: {1: "x", "b": "y"},
    "int-5000-digits": lambda: {"n": 10 ** 5000},
    "raising-str": lambda: {"o": _BadStr()},
}


@pytest.fixture(autouse=True)
def _fresh_state():
    hooks.configure()
    yield
    hooks.configure()


def _rows(path) -> list:
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT band FROM decisions ORDER BY id").fetchall()
    conn.close()
    return rows


def _tv(db, tool_input):
    verdict = to_verdict("Write", tool_input, Policy(), session_id="s1", log=DecisionLog(db))
    assert verdict.band == "RED" and verdict.blocked and verdict.sentinel == "block"


def _gw(db, tool_input):
    out = gateway.score_action_dict({"tool_name": "Write", "params": tool_input,
                                     "session_id": "s1"}, Policy(), DecisionLog(db))
    assert "error" in out or out.get("blocked"), out


def _cc(db, tool_input):
    output, _ = claude_code.pretooluse_hook(
        {"tool_name": "Write", "tool_input": tool_input, "session_id": "s1"},
        Policy(), DecisionLog(db))
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"


def _sdk(db, tool_input):
    hooks._log = DecisionLog(db)
    try:
        out = asyncio.run(hooks.fivedrisk_pre_tool(
            {"tool_name": "Write", "tool_input": tool_input, "session_id": "s1"}, "tu-1"))
    except Exception:
        return  # re-raised after the row
    assert out.get("decision") == "block", out


def _gate(db, tool_input):
    ran = []

    @hooks.gate(tool_name="Write", policy=Policy(), log=DecisionLog(db),
                on_block=lambda reason: "blocked")
    def run(payload, session_id=None):
        ran.append(1)
    try:
        run(tool_input, session_id="s1")
    except Exception:
        pass  # re-raised after the row
    assert not ran


SURFACES = [_tv, _gw, _cc, _sdk, _gate]


@pytest.mark.parametrize("surface", SURFACES, ids=lambda f: f.__name__)
@pytest.mark.parametrize("name", INPUTS)
def test_a_hostile_input_gives_one_audited_block(tmp_path, surface, name):
    db = tmp_path / "x.db"
    surface(db, INPUTS[name]())
    assert _rows(db) == [("RED",)]


@pytest.mark.parametrize("surface", SURFACES, ids=lambda f: f.__name__)
def test_a_drift_error_gives_one_audited_block(tmp_path, surface, monkeypatch):
    def broken(*args):
        raise RuntimeError("drift broke")
    monkeypatch.setattr(session_state, "_fold", broken)
    db = tmp_path / "x.db"
    surface(db, {"content": "hello"})
    assert _rows(db) == [("RED",)]


def test_to_verdict_names_the_error(tmp_path):
    verdict = to_verdict("Write", _cyclic(), Policy(), log=DecisionLog(tmp_path / "x.db"))
    assert verdict.error_type == "ValueError" and verdict.blocked


def test_the_sdk_hook_returns_a_block_on_an_internal_error(tmp_path, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("classify broke")
    monkeypatch.setattr(hooks, "classify_tool_call", broken)
    db = tmp_path / "x.db"
    hooks._log = DecisionLog(db)
    out = asyncio.run(hooks.fivedrisk_pre_tool(
        {"tool_name": "Read", "tool_input": {"file_path": "a"}, "session_id": "s"}, "tu-1"))
    assert out["decision"] == "block" and "RuntimeError" in out["reason"]
    assert _rows(db) == [("RED",)]


def test_the_sdk_hook_returns_a_block_when_the_log_is_locked(tmp_path):
    import time
    db = tmp_path / "locked.db"
    hooks._log = DecisionLog(db)
    lock = sqlite3.connect(db, isolation_level=None)
    lock.execute("BEGIN EXCLUSIVE")
    try:
        start = time.monotonic()
        out = asyncio.run(hooks.fivedrisk_pre_tool(
            {"tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "x"}, "t"))
        elapsed = time.monotonic() - start
    finally:
        lock.execute("ROLLBACK")
        lock.close()
    assert out["decision"] == "block" and "audit log unavailable" in out["reason"]
    assert elapsed < 8.0, elapsed     # one busy timeout (5 s), not two
    assert _rows(db) == []            # the row could not be written


def test_busy_log_is_recognised_without_python_311_sqlite_names():
    """Python 3.10 has no sqlite3.SQLITE_BUSY and no sqlite_errorcode on the exception."""
    import pathlib
    import sqlite3
    import sys

    from fivedrisk import core

    assert "sqlite3.SQLITE_" not in pathlib.Path(core.__file__).read_text()
    busy = sqlite3.OperationalError("database is locked")
    if sys.version_info >= (3, 11):
        busy.sqlite_errorcode = 5
    assert core._log_is_busy(busy)
    assert not core._log_is_busy(sqlite3.OperationalError("no such table: decisions"))
    assert not core._log_is_busy(RuntimeError("database is locked"))
