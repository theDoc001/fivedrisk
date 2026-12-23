"""LiteLLM guardrail tests.

Part 1 runs against an in-repo fake base class, so it needs no litellm. Part 2 is
skipped unless litellm is installed; it subclass-checks against the real
``CustomGuardrail`` and drives ``apply_guardrail`` with constructed litellm objects.
No proxy is started and no model is called. Not validated against a live proxy.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from fivedrisk import litellm_guardrail as lg
from fivedrisk.logger import DecisionLog

PAYMENT_POLICY = str(Path(__file__).resolve().parents[2] / "examples" / "payment_policy" / "policy.yaml")


class _FakeBase:
    """Stand-in for litellm CustomGuardrail: only what the mixin touches."""

    def __init__(self, guardrail_name=None, **kwargs):
        self.guardrail_name = guardrail_name


class _Fake(lg.FiveDRiskGuardrailMixin, _FakeBase):
    pass


def _make(tmp_path, policy_path=None, **kw):
    g = _Fake(guardrail_name="5d")
    g._init_fivedrisk(policy_path, str(tmp_path / "log.db"), kw.get("allow_yellow", True), None)
    return g


def _call(name, args):
    return {"id": "c1", "type": "function",
            "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}


def _run(g, calls=None, input_type="response", request_data=None):
    inputs = {"tool_calls": calls} if calls is not None else {"texts": []}
    return asyncio.run(g.apply_guardrail(inputs, request_data or {}, input_type))


def _rows(tmp_path):
    return DecisionLog(str(tmp_path / "log.db")).query_recent(50)


def test_rm_rf_is_refused_as_red_with_reason(tmp_path):
    g = _make(tmp_path)
    with pytest.raises(lg._Blocked) as exc:
        _run(g, [_call("Bash", {"command": "rm -rf /"})])
    assert "RED" in str(exc.value) and "blocked" in str(exc.value)
    assert exc.value.status_code == 400
    assert len(_rows(tmp_path)) == 1


def test_harmless_call_passes_unchanged(tmp_path):
    g = _make(tmp_path, PAYMENT_POLICY)
    inputs = {"tool_calls": [_call("read_balance", {"account": "ops-eur"})]}
    out = asyncio.run(g.apply_guardrail(inputs, {}, "response"))
    assert out is inputs
    assert len(_rows(tmp_path)) == 1


def test_five_figure_payment_is_refused_as_orange(tmp_path):
    g = _make(tmp_path, PAYMENT_POLICY)
    with pytest.raises(lg._Blocked) as exc:
        _run(g, [_call("send_payment", {"to": "new-vendor", "amount": 48000})])
    assert "ORANGE" in str(exc.value) and "second person" in str(exc.value)
    assert len(_rows(tmp_path)) == 1


@pytest.mark.parametrize("bad", ["{not json", "[1, 2]", '"text"'])
def test_malformed_arguments_are_refused(tmp_path, bad):
    g = _make(tmp_path, PAYMENT_POLICY)
    with pytest.raises(lg._Blocked):
        _run(g, [_call("read_balance", bad)])
    assert len(_rows(tmp_path)) == 1


def test_missing_function_is_refused(tmp_path):
    g = _make(tmp_path)
    with pytest.raises(lg._Blocked):
        _run(g, [{"id": "x", "type": "function"}])


def test_second_call_blocks_the_whole_response(tmp_path):
    g = _make(tmp_path, PAYMENT_POLICY)
    with pytest.raises(lg._Blocked):
        _run(g, [_call("read_balance", {"account": "a"}), _call("delete_backups", {"env": "prod"})])
    assert len(_rows(tmp_path)) == 2


def test_mcp_call_is_scored_on_request_input(tmp_path):
    g = _make(tmp_path, PAYMENT_POLICY)
    data = {"mcp_tool_name": "delete_backups", "mcp_arguments": {"env": "prod"}}
    with pytest.raises(lg._Blocked) as exc:
        _run(g, None, "request", data)
    assert "RED" in str(exc.value) and "MCP gateway" in str(exc.value)
    assert len(_rows(tmp_path)) == 1
    ok = {"mcp_tool_name": "read_balance", "mcp_arguments": {"account": "a"}}
    _run(g, None, "request", ok)
    assert len(_rows(tmp_path)) == 2


def test_plain_request_and_empty_response_are_not_scored(tmp_path):
    g = _make(tmp_path)
    _run(g, None, "request", {"messages": []})
    _run(g, [], "response")
    assert _rows(tmp_path) == []


def test_import_without_litellm_and_one_line_error(monkeypatch):
    monkeypatch.setattr(lg, "_HAVE_LITELLM", False)
    with pytest.raises(RuntimeError) as exc:
        lg.FiveDRiskGuardrail()
    assert "\n" not in str(exc.value) and "litellm" in str(exc.value)


# ── Part 2: real litellm base class ─────────────────────────────────────────
def _real(tmp_path, **kw):
    pytest.importorskip("litellm")
    return lg.FiveDRiskGuardrail(
        guardrail_name="5d", event_hook="post_call",
        policy_path=PAYMENT_POLICY, log_path=str(tmp_path / "log.db"), **kw)


def test_real_subclass_and_signature(tmp_path):
    pytest.importorskip("litellm")
    import inspect
    from litellm.integrations.custom_guardrail import CustomGuardrail
    g = _real(tmp_path)
    assert isinstance(g, CustomGuardrail)
    real = inspect.signature(CustomGuardrail.apply_guardrail)
    ours = inspect.signature(lg.FiveDRiskGuardrail.apply_guardrail)
    assert list(real.parameters) == list(ours.parameters)
    assert lg._Blocked.__module__.startswith("litellm")


def test_real_unsupported_mode_is_rejected(tmp_path):
    pytest.importorskip("litellm")
    with pytest.raises(ValueError):
        lg.FiveDRiskGuardrail(guardrail_name="5d", event_hook="pre_call",
                              log_path=str(tmp_path / "l.db"))


def test_real_response_objects(tmp_path):
    pytest.importorskip("litellm")
    from litellm.types.utils import ChatCompletionMessageToolCall, Function
    g = _real(tmp_path)
    bad = ChatCompletionMessageToolCall(
        id="a", function=Function(name="delete_backups", arguments='{"env": "prod"}'))
    good = ChatCompletionMessageToolCall(
        id="b", function=Function(name="read_balance", arguments='{"account": "a"}'))
    asyncio.run(g.apply_guardrail({"tool_calls": [good]}, {}, "response"))
    with pytest.raises(__import__("litellm").exceptions.GuardrailRaisedException) as exc:
        asyncio.run(g.apply_guardrail({"tool_calls": [bad]}, {}, "response"))
    assert "RED" in str(exc.value) and exc.value.status_code == 400
    assert exc.value.blocked_content is True


def test_real_mcp_handler_path(tmp_path):
    pytest.importorskip("fastapi")  # the MCP handler is part of the litellm proxy extra
    from litellm.proxy.mcp_server.guardrail_translation.handler import MCPGuardrailTranslationHandler
    g = _real(tmp_path)
    handler = MCPGuardrailTranslationHandler()
    ok = {"mcp_tool_name": "read_balance", "mcp_arguments": {"account": "a"}}
    asyncio.run(handler.process_input_messages(ok, g))
    bad = {"mcp_tool_name": "delete_backups", "mcp_arguments": {"env": "prod"}}
    with pytest.raises(__import__("litellm").exceptions.GuardrailRaisedException) as exc:
        asyncio.run(handler.process_input_messages(bad, g))
    assert "RED" in str(exc.value)
