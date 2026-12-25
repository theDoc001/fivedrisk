"""A held (ORANGE) call can be approved and then run on every surface except Claude Code.

One scenario per surface, through one small driver each: the held call returns an id, the
approved call with the id runs once and writes one chained row, and a second use, a changed
input and a refused id block. With an event path set, each decision row has one event.
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import sys

import pytest

from fivedrisk import approvals, gateway, hooks, litellm_guardrail as lg
from fivedrisk import framework_adapters as fa
from fivedrisk import mcp_server
from fivedrisk.adapters import EXECUTE
from fivedrisk.langgraph_node import fivedrisk_gate_node, route_by_band
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy

HELD = {"command": "docker ps"}
CHANGED = {"command": "docker pS"}
RED = {"command": "rm -rf /"}
ID = re.compile(r"\b[0-9a-f]{32}\b")


class _Ctx:
    """The context object each framework fake hands to the adapter."""

    def __init__(self, name, tool_input, approval_id=None):
        self.tool_name, self.tool_input, self.arguments = name, tool_input, tool_input
        self.function = type("F", (), {"name": name})()
        self.name, self.approval_id, self.result = name, approval_id, None


class _Aborted(Exception):
    def __init__(self, reason=None, source=None):
        super().__init__(reason)
        self.reason = reason


class _Out:
    def __init__(self, kind, message=None, output_info=None):
        self.kind, self.message, self.output_info = kind, message, output_info

    @classmethod
    def reject_content(cls, message, output_info=None):
        return cls("reject", message, output_info)

    @classmethod
    def allow(cls, output_info=None):
        return cls("allow", None, output_info)


def _found(text):
    m = ID.search(text or "")
    return m.group(0) if m else None


class Driver:
    """attempt(tool_input, approval_id) -> (allowed, approval id the surface reported)."""

    def __init__(self, log, policy):
        self.log, self.policy = log, policy


class GatewayDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        req = {"tool_name": name, "params": tool_input, "session_id": "s1"}
        if approval_id:
            req["approval_id"] = approval_id
        out = gateway.score_action_dict(req, self.policy, log=self.log)
        if "error" in out:  # an error frame is a block
            return False, None
        return out.get("approved") is True, out.get("approval_id")


class LiteLLMDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        g = type("G", (lg.FiveDRiskGuardrailMixin, type("B", (), {"__init__": lambda s, **k: None})), {})()
        g._init_fivedrisk(None, str(self.log.path), True, "s1")
        g._policy = self.policy
        call = {"id": "c1", "type": "function",
                "function": {"name": name, "arguments": json.dumps(tool_input)}}
        data = {"fivedrisk_approval_ids": {"c1": approval_id}} if approval_id else {}
        try:
            asyncio.run(g.apply_guardrail({"tool_calls": [call]}, data, "response"))
        except lg._Blocked as exc:
            return False, _found(str(exc))
        return True, approval_id


class CrewDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        hook = fa.make_crewai_pre_tool_hook(self.policy, log=self.log, session_id="s1",
                                            approval_id_resolver=lambda c: c.approval_id,
                                            _hook_aborted=_Aborted)
        try:
            hook(_Ctx(name, tool_input, approval_id))
        except _Aborted as exc:
            return False, _found(exc.reason)
        return True, approval_id


class AdkDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        cb = fa.make_adk_before_tool_callback(self.policy, log=self.log, session_id="s1",
                                              approval_id_resolver=lambda c: c.approval_id)
        out = cb(tool=_Ctx(name, tool_input), args=tool_input,
                 tool_context=_Ctx(name, tool_input, approval_id))
        if out is None:
            return True, approval_id
        assert out["fivedrisk_approval_id"] == _found(out["reason"]) or "fivedrisk_approval_id" not in out
        return False, out.get("fivedrisk_approval_id")


class OpenAIDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        g = fa.make_openai_tool_input_guardrail(self.policy, log=self.log, session_id="s1",
                                                approval_id_resolver=lambda d: d.approval_id,
                                                _output_cls=_Out)
        data = type("D", (), {"approval_id": approval_id, "context": type(
            "C", (), {"tool_name": name, "tool_arguments": json.dumps(tool_input)})()})()
        out = g(data)
        if out.kind == "allow":
            return True, approval_id
        return False, out.output_info.get("fivedrisk_approval_id")


class PydanticDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        ran = []

        async def call_tool(n, a, *rest, **kw):
            ran.append(n)
            return "ran"

        cb = fa.make_pydantic_process_tool_call(self.policy, log=self.log, session_id="s1",
                                                approval_id_resolver=lambda c: c.approval_id)
        out = asyncio.run(cb(_Ctx(name, tool_input, approval_id), call_tool, name, tool_input))
        if ran:
            assert out == "ran"
            return True, approval_id
        return False, _found(out)


class MsDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        ran = []

        async def call_next():
            ran.append(1)

        mw = fa.make_ms_agent_framework_middleware(self.policy, log=self.log, session_id="s1",
                                                   approval_id_resolver=lambda c: c.approval_id)
        ctx = _Ctx(name, tool_input, approval_id)
        asyncio.run(mw(ctx, call_next))
        return bool(ran), (approval_id if ran else _found(ctx.result))


class McpDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        out = mcp_server.check_call(name, tool_input, "s1", self.policy, self.log,
                                    approval_id=approval_id)
        return out["decision"] == EXECUTE, out.get("approval_id")


class NodeDriver(Driver):
    def attempt(self, tool_input, approval_id=None, name="Bash"):
        state = {"tool_name": name, "tool_input": tool_input, "session_id": "s1"}
        if approval_id:
            state["approval_id"] = approval_id
        out = fivedrisk_gate_node(state, policy=self.policy, log=self.log)
        if route_by_band(out) == "approved":
            assert out["fivedrisk_approved"] is True
            return True, out.get("fivedrisk_approval_id")
        assert out["fivedrisk_approved"] is False
        return False, out.get("fivedrisk_approval_id")


DRIVERS = [GatewayDriver, LiteLLMDriver, CrewDriver, AdkDriver, OpenAIDriver, PydanticDriver,
           MsDriver, McpDriver, NodeDriver]


@pytest.fixture(params=DRIVERS, ids=lambda c: c.__name__.replace("Driver", "").lower())
def drv(request, tmp_path, monkeypatch):
    events = tmp_path / "events.ndjson"
    monkeypatch.setattr(hooks, "_event_channel", hooks._channel_from(str(events)))
    monkeypatch.setattr(hooks, "_on_pending", None)
    d = request.param(DecisionLog(tmp_path / "d.db"), Policy())
    d.events = events
    return d


def _rows(log):
    with sqlite3.connect(log.path) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM decisions ORDER BY id")]


def _events(drv):
    if not drv.events.exists():
        return []
    return [json.loads(x) for x in drv.events.read_text().splitlines()]


def _hold(drv):
    allowed, approval_id = drv.attempt(HELD)
    assert not allowed and approval_id and len(approval_id) == 32
    return approval_id


def test_held_call_returns_an_id_and_red_does_not(drv):
    approval_id = _hold(drv)
    assert approvals.get(drv.log, approval_id).status == "pending"
    allowed, red_id = drv.attempt(RED)
    assert not allowed and red_id is None
    assert len(approvals.pending(drv.log)) == 1


def test_approved_call_runs_once_with_one_chained_row(drv):
    approval_id = _hold(drv)
    approvals.approve(drv.log, approval_id, by="tester")
    before = len(_rows(drv.log))
    allowed, _ = drv.attempt(HELD, approval_id)
    rows = _rows(drv.log)
    assert allowed and len(rows) == before + 1
    assert rows[-1]["source"] == "approval-used" and approval_id in rows[-1]["rationale"]
    assert drv.log.verify_chain()["ok"]
    assert approvals.get(drv.log, approval_id).status == "used"


def test_second_use_changed_input_and_refused_id_block(drv):
    first = _hold(drv)
    approvals.approve(drv.log, first, by="tester")
    assert drv.attempt(CHANGED, first)[0] is False
    assert drv.attempt(HELD, first)[0] is True
    assert drv.attempt(HELD, first)[0] is False
    second = _hold(drv)
    approvals.refuse(drv.log, second, by="tester")
    assert drv.attempt(HELD, second)[0] is False
    assert drv.log.verify_chain()["ok"]


def test_a_pending_or_unknown_id_blocks(drv):
    approval_id = _hold(drv)
    assert drv.attempt(HELD, approval_id)[0] is False
    assert drv.attempt(HELD, "0" * 32)[0] is False


def test_each_decision_row_has_one_event(drv):
    approval_id = _hold(drv)
    approvals.approve(drv.log, approval_id, by="tester")
    drv.attempt(CHANGED, approval_id)
    drv.attempt(HELD, approval_id)
    drv.attempt(RED)
    drv.attempt({"command": "ls"})
    rows, events = _rows(drv.log), _events(drv)
    assert len(events) == len(rows) >= 5
    for row, ev in zip(rows, events):
        assert ev["log_id"] == row["id"] and ev["record_hash"] == row["record_hash"]


@pytest.mark.filterwarnings("ignore::RuntimeWarning")
def test_a_store_that_cannot_be_reached_blocks(drv, monkeypatch):
    approval_id = _hold(drv)
    approvals.approve(drv.log, approval_id, by="tester")

    def broken(*a, **k):
        raise sqlite3.OperationalError("store unreachable")

    monkeypatch.setattr(approvals, "consume", broken)
    assert drv.attempt(HELD, approval_id)[0] is False
    monkeypatch.setattr(approvals, "create", broken)
    allowed, new_id = drv.attempt({"command": "docker images"})
    assert not allowed and new_id is None


def test_the_review_example_runs_a_held_call_once(tmp_path, monkeypatch):
    pytest.importorskip("langgraph")
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "examples" / "langgraph_review.py"
    spec = importlib.util.spec_from_file_location("langgraph_review", path)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "langgraph_review", mod)
    spec.loader.exec_module(mod)
    approved = mod.run("approve", tmp_path)
    assert approved["outcome"] == "ran" and approved["runs"] == 1
    assert approved["chain_ok"] and approved["status"] == "used"
    (tmp_path / "r").mkdir()
    refused = mod.run("refuse", tmp_path / "r")
    assert refused["outcome"] == "denied" and refused["runs"] == 0
    assert refused["status"] == "refused"


def test_blocks_written_outside_the_core_have_one_event(tmp_path, monkeypatch):
    events = tmp_path / "e.ndjson"
    monkeypatch.setattr(hooks, "_event_channel", hooks._channel_from(str(events)))
    log, policy = DecisionLog(tmp_path / "d.db"), Policy()
    assert "error" in gateway.score_action_dict({"tool_name": "Bash", "params": []}, policy, log)
    hook = fa.make_crewai_pre_tool_hook(policy, log=log, session_id_resolver=lambda c: 5,
                                        _hook_aborted=_Aborted)
    with pytest.raises(_Aborted):
        hook(_Ctx("Bash", HELD))
    monkeypatch.setattr(hooks, "_require_session_id", True)
    out = fivedrisk_gate_node({"tool_name": "Bash", "tool_input": HELD}, policy=policy, log=log)
    assert out["fivedrisk_band"] == "RED"
    rows = _rows(log)
    lines = [json.loads(x) for x in events.read_text().splitlines()]
    assert len(rows) == len(lines) == 3
    for row, ev in zip(rows, lines):
        assert ev["log_id"] == row["id"] and ev["record_hash"] == row["record_hash"]
