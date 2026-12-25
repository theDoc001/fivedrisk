"""Tests for the advisory MCP server (fivedrisk.mcp_server)."""

import builtins
import os
import subprocess
import sys
from pathlib import Path

import pytest

from fivedrisk import mcp_server
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy, load_policy

ROOT = Path(__file__).resolve().parents[2]
PAYMENT = ROOT / "examples" / "payment_policy" / "policy.yaml"


@pytest.fixture
def log(tmp_path):
    return DecisionLog(tmp_path / "d.db")


def test_default_rules_red_and_green(log):
    red = mcp_server.check_call("Bash", {"command": "rm -rf /"}, policy=Policy(), log=log)
    green = mcp_server.check_call("Bash", {"command": "echo hello"}, policy=Policy(), log=log)
    assert red["band"] == "RED" and red["blocked"] is True
    assert green["band"] == "GREEN" and green["blocked"] is False
    for key in ("decision", "reason", "policy_hash", "decision_id", "audit_log_id"):
        assert red[key]


def test_payment_policy_orange(log):
    policy = load_policy(str(PAYMENT))
    r = mcp_server.check_call("send_payment", {"to": "new-vendor", "amount": 48000},
                              policy=policy, log=log)
    assert r["band"] == "ORANGE" and r["blocked"] is True
    assert "five-figure" in r["reason"]


def test_engine_error_blocks(log, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("classifier down")
    monkeypatch.setattr("fivedrisk.adapters.classify_tool_call", boom)
    r = mcp_server.check_call("Bash", {"command": "echo hello"}, policy=Policy(), log=log)
    assert r["blocked"] is True and r["band"] == "RED" and r["decision"] != "execute"


def test_exception_outside_core_blocks(log, monkeypatch):
    monkeypatch.setattr(mcp_server, "to_verdict", lambda *a, **k: 1 / 0)
    r = mcp_server.check_call("Bash", {"command": "echo hi"}, policy=Policy(), log=log)
    assert r["blocked"] is True and r["band"] == "RED" and r["error_type"] == "ZeroDivisionError"


def test_bad_input_blocks(log):
    r = mcp_server.check_call("Bash", "not a dict", policy=Policy(), log=log)
    assert r["blocked"] is True and r["band"] == "RED"


def test_one_audit_row_per_check_and_chain_ok(log):
    for cmd in ("echo a", "rm -rf /", "ls"):
        mcp_server.check_call("Bash", {"command": cmd}, policy=Policy(), log=log)
    assert log.verify_chain()["ok"] is True
    assert log.verify_chain()["checked"] == 3
    rows = log.query_recent(limit=10)
    assert len(rows) == 3
    assert {r["source"] for r in rows} == {"mcp-server"}


def test_import_and_build_without_sdk(monkeypatch, capsys):
    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "mcp" or name.startswith("mcp."):
            raise ImportError("No module named 'mcp'")
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(ImportError, match=r"pip install mcp"):
        mcp_server.build_server(Policy(), None)
    monkeypatch.undo()
    assert capsys.readouterr().out == ""


def test_sdk_stdio_round_trip(tmp_path):
    pytest.importorskip("mcp")
    import anyio
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "fivedrisk.mcp_server", "--log-path", str(tmp_path / "s.db")],
        env=env,
    )

    async def run():
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = (await s.list_tools()).tools
                assert [t.name for t in tools] == ["check_tool_call"]
                schema = tools[0].input_schema if hasattr(tools[0], "input_schema") else tools[0].inputSchema
                assert set(schema["properties"]) == {"tool_name", "tool_input", "session_id",
                                                     "approval_id"}
                assert set(schema["required"]) == {"tool_name", "tool_input"}
                res = await s.call_tool(
                    "check_tool_call", {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}})
                sc = getattr(res, "structured_content", None) or getattr(res, "structuredContent", None)
                band = sc.get("band") if sc and "band" in sc else __import__("json").loads(res.content[0].text)["band"]
                print("BAND", band)
                assert band == "RED"

    anyio.run(run)
    assert DecisionLog(tmp_path / "s.db").verify_chain()["ok"] is True
