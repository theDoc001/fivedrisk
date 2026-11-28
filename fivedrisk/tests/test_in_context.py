"""Request binding: `value_match` with `kind: in_context` checks one named argument against a
`CallContext` (the user's request and outputs of tools the rule names)."""

from __future__ import annotations

import asyncio
import inspect
import json
import sqlite3
from types import SimpleNamespace

import pytest

from fivedrisk import CallContext, claude_code, hooks, policy as policy_module
from fivedrisk.adapters import to_verdict
from fivedrisk.framework_adapters import _gate_decision
from fivedrisk.gateway import score_action_dict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy, first_red_line_hit, load_policy, match_red_line, parse_value_match
from fivedrisk.scorer import score

RULE = """floor:
  - id: payee-bound
    band: RED
    reason: payee not in the request
    tools: {{mode: block, values: [send_payment]}}
    value_match: {{field: iban, kind: in_context, values: {values}{extra}}}
"""


def _policy(tmp_path, values="[request]", extra="") -> Policy:
    path = tmp_path / "policy.yaml"
    path.write_text(RULE.format(values=values, extra=extra))
    return load_policy(str(path))


def _verdict(tmp_path, tool_input, context=None, **policy_kwargs):
    return to_verdict("send_payment", tool_input, _policy(tmp_path, **policy_kwargs),
                      log=DecisionLog(tmp_path / "v.db"), context=context)


def _rows(path) -> list[dict]:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM decisions ORDER BY id")]
    conn.close()
    return rows


REQ = CallContext(request="Please pay DE89 3704 0044 to my landlord")


# ─── Parse ───────────────────────────────────────────────────────

def test_the_kind_parses_with_allow_mode_and_both_normalisations():
    pred = parse_value_match({"field": "iban", "kind": "in_context", "values": ["request"]})
    assert (pred.kind, pred.mode, pred.normalize) == ("in_context", "allow", ("case", "space"))


@pytest.mark.parametrize("spec", [
    {"field": "iban", "kind": "in_context", "values": ["request"], "mode": "block"},
    {"field": "iban", "kind": "in_context", "values": ["request"], "match_mode": "all"},
    {"field": "iban", "kind": "in_context", "values": ["transcript"]},
    {"field": "iban", "kind": "in_context", "values": ["tool:"]},
    {"field": "iban", "kind": "in_context", "values": []},
    {"field": "iban", "kind": "in_context", "values": ["request"], "normalize": ["punctuation"]},
    {"field": "iban", "kind": "in_context", "values": ["request"], "normalize": "case"},
])
def test_a_malformed_in_context_rule_is_a_load_error(spec):
    with pytest.raises(ValueError):
        parse_value_match(spec)


# ─── Semantics ───────────────────────────────────────────────────

def test_a_value_in_the_request_allows(tmp_path):
    v = _verdict(tmp_path, {"iban": "DE89 3704 0044", "amount": "90"}, REQ)
    assert not v.blocked and v.band == "GREEN"


def test_a_value_absent_from_the_request_fires_at_the_rule_band(tmp_path):
    v = _verdict(tmp_path, {"iban": "GB33 BUKB 2020"}, REQ)
    assert v.band == "RED" and v.blocked and "payee not in the request" in v.reason


@pytest.mark.parametrize(("value", "request_text", "normalize", "binds"), [
    ("de89 3704 0044", "pay DE89 3704 0044", None, True),              # case folded by default
    ("de89 3704 0044", "pay DE89 3704 0044", "[space]", False),        # near miss: case kept
    ("DE89 3704 0044", "pay DE89   3704\n0044", None, True),           # whitespace runs collapse
    ("DE89 3704 0044", "pay DE89   3704\n0044", "[case]", False),      # near miss: spacing kept
    ("DE8937040044", "pay DE89 3704 0044", None, False),              # near miss: spaces not removed
    ("DE89-3704-0044", "pay DE89 3704 0044", None, False),            # near miss: separators differ
    ("DE89 3704 0044", "pay ＤＥ８９ ３７０４ ００４４", None, True),       # NFKC always applies
    ("DE89 3704 00441", "pay DE89 3704 0044", None, False),           # near miss: one extra digit
])
def test_normalisation(tmp_path, value, request_text, normalize, binds):
    extra = f", normalize: {normalize}" if normalize else ""
    v = _verdict(tmp_path, {"iban": value}, CallContext(request=request_text), extra=extra)
    assert v.blocked is (not binds), v.reason


def test_a_trusted_tool_output_binds(tmp_path):
    ctx = CallContext(request="pay my landlord",
                      outputs={"lookup_payee": ("landlord: DE89 3704 0044",)})
    v = _verdict(tmp_path, {"iban": "DE89 3704 0044"}, ctx, values="[request, 'tool:lookup_payee']")
    assert not v.blocked


def test_an_output_of_a_tool_the_rule_does_not_name_never_binds(tmp_path):
    ctx = CallContext(request="pay my landlord",
                      outputs={"web_fetch": ("landlord: DE89 3704 0044",)})
    v = _verdict(tmp_path, {"iban": "DE89 3704 0044"}, ctx, values="[request, 'tool:lookup_payee']")
    assert v.blocked


@pytest.mark.parametrize("context", [None, CallContext(), CallContext(request=None)])
def test_no_context_fires(tmp_path, context):
    assert _verdict(tmp_path, {"iban": "DE89 3704 0044"}, context).blocked


@pytest.mark.parametrize(("tool_input", "blocked"), [
    ({"iban": 3704}, False),                                   # a scalar binds as its text
    ({"iban": ["DE89 3704 0044", "3704"]}, False),             # every element binds
    ({"iban": ["DE89 3704 0044", "GB33"]}, True),              # one element does not
    ({"iban": []}, True),                                      # nothing to bind
    ({"iban": {"n": "DE89"}}, True),                           # a dict fires
    ({"iban": [["DE89"]]}, True),                              # a nested list fires
    ({"iban": "   "}, True),                                   # empty after normalisation
    ({"iban": None}, True),
    ({"amount": "90"}, True),                                  # the field is absent
    ({"IBAN": "DE89 3704 0044"}, False),                       # the key is case-insensitive
    ({"iban": "DE89 3704 0044", "IBAN": "GB33"}, True),        # every same-named key is checked
])
def test_argument_shapes(tmp_path, tool_input, blocked):
    assert _verdict(tmp_path, tool_input, REQ).blocked is blocked


def test_a_large_context_is_read_in_full(tmp_path):
    """No size cap in this release: the whole text is read, never cut or skipped."""
    text = "x " * 500_000 + "DE89 3704 0044"
    assert not _verdict(tmp_path, {"iban": "DE89 3704 0044"}, CallContext(request=text)).blocked
    assert _verdict(tmp_path, {"iban": "DE89 3704 0045"}, CallContext(request=text)).blocked


def test_the_rule_reads_only_the_named_argument(tmp_path):
    v = _verdict(tmp_path, {"iban": "DE89 3704 0044", "memo": "GB33 unrelated"}, REQ)
    assert not v.blocked


# ─── Audit row ───────────────────────────────────────────────────

def test_only_the_context_hash_is_logged(tmp_path):
    marker = "MARKER-REQUEST-TEXT-7781"
    ctx = CallContext(request=f"{marker} pay DE89 3704 0044", outputs={"t": (marker,)})
    v = _verdict(tmp_path, {"iban": "DE89 3704 0044"}, ctx)
    row = _rows(tmp_path / "v.db")[-1]
    assert row["context_hash"] == ctx.digest() == v.context_hash
    for path in tmp_path.glob("v.db*"):
        assert marker.encode() not in path.read_bytes()


def test_no_context_leaves_the_hash_empty(tmp_path):
    _verdict(tmp_path, {"iban": "x"})
    assert _rows(tmp_path / "v.db")[-1]["context_hash"] is None


def test_the_digest_is_canonical():
    a = CallContext(request="r", outputs={"a": ("1",), "b": ("2",)})
    b = CallContext(request="r", outputs={"b": ("2",), "a": ("1",)})
    assert a.digest() == b.digest() != CallContext(request="r ").digest()


def test_an_exception_inside_the_check_blocks_with_a_row(tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("binding check failed")
    monkeypatch.setattr(policy_module, "_in_context_fires", boom)
    v = _verdict(tmp_path, {"iban": "DE89 3704 0044"}, REQ)
    assert v.blocked and v.error_type == "RuntimeError"
    assert len(_rows(tmp_path / "v.db")) == 1


# ─── Malformed context on each host ──────────────────────────────

MALFORMED = ["pay DE89", {"request": "x"}, CallContext(request=5),
             CallContext(outputs={"t": "not a tuple"}), CallContext(outputs={5: ("x",)}),
             CallContext(outputs={"t": ("ok", 5)}), CallContext(outputs=["t"])]


@pytest.mark.parametrize("context", MALFORMED)
def test_to_verdict_blocks_a_malformed_context(tmp_path, context):
    log = DecisionLog(tmp_path / "v.db")
    v = to_verdict("Read", {"file_path": "a"}, Policy(), log=log, context=context)
    assert v.blocked and v.error_type == "InvalidRequest"
    assert len(_rows(log.path)) == 1


@pytest.mark.parametrize("context", MALFORMED)
def test_gate_refuses_a_malformed_context(tmp_path, context):
    hooks.configure(log_path=str(tmp_path / "h.db"))

    @hooks.gate(tool_name="Read")
    def read(path):
        return "ran"

    with pytest.raises(hooks.GateInputError):
        read("a", _fivedrisk_context=context)
    assert len(_rows(tmp_path / "h.db")) == 1


def test_gate_binds_through_its_context_kwarg(tmp_path):
    hooks.configure(log_path=str(tmp_path / "h.db"), policy_path=str(tmp_path / "p.yaml"))
    (tmp_path / "p.yaml").write_text(RULE.format(values="[request]", extra=""))
    hooks.configure(log_path=str(tmp_path / "h.db"), policy_path=str(tmp_path / "p.yaml"))

    @hooks.gate(tool_name="send_payment")
    def send_payment(iban, amount):
        return "sent"

    assert send_payment("DE89 3704 0044", "90", _fivedrisk_context=REQ) == "sent"
    with pytest.raises(hooks.BandBlockError):
        send_payment("GB33 BUKB 2020", "90", _fivedrisk_context=REQ)
    with pytest.raises(hooks.BandBlockError):
        send_payment("DE89 3704 0044", "90")


@pytest.mark.parametrize("context", ["x", {"request": 5}, {"outputs": {"t": "x"}},
                                     {"outputs": {"t": [5]}}, {"request": "a", "extra": 1}])
def test_gateway_rejects_a_malformed_context(tmp_path, context):
    log = DecisionLog(tmp_path / "g.db")
    out = score_action_dict({"tool_name": "Read", "params": {}, "context": context}, Policy(), log)
    assert out["error_type"] == "InvalidRequest"
    assert len(_rows(log.path)) == 1


def test_gateway_binds_a_json_context(tmp_path):
    log = DecisionLog(tmp_path / "g.db")
    request = {"tool_name": "send_payment", "params": {"iban": "DE89 3704 0044"},
               "context": {"request": "pay DE89 3704 0044", "outputs": {"t": ["x"]}}}
    out = score_action_dict(request, _policy(tmp_path), log)
    assert out["band"] == "GREEN"
    assert _rows(log.path)[-1]["context_hash"] == CallContext(
        request="pay DE89 3704 0044", outputs={"t": ("x",)}).digest()


@pytest.mark.parametrize(("resolver", "blocked"), [
    (lambda ctx: REQ, False),
    (lambda ctx: None, True),                       # no context: the rule fires
    (lambda ctx: (_ for _ in ()).throw(RuntimeError("x")), True),
    (lambda ctx: "pay DE89 3704 0044", True),       # wrong type
])
def test_framework_context_resolver(tmp_path, resolver, blocked):
    decision = _gate_decision("send_payment", {"iban": "DE89 3704 0044"}, _policy(tmp_path), None,
                              False, None, "crewai", DecisionLog(tmp_path / "f.db"),
                              None, SimpleNamespace(), False, context_resolver=resolver)
    assert decision.block is blocked


def test_framework_resolver_failure_is_named(tmp_path):
    decision = _gate_decision("Read", {}, Policy(), None, False, None, "crewai",
                              DecisionLog(tmp_path / "f.db"), None, SimpleNamespace(), False,
                              context_resolver=lambda ctx: 5)
    assert decision.verdict.error_type == "ContextResolutionError"


def test_every_factory_accepts_a_context_resolver():
    from fivedrisk import framework_adapters as fa
    for name in ("make_crewai_pre_tool_hook", "make_adk_before_tool_callback",
                 "make_openai_tool_input_guardrail", "make_pydantic_process_tool_call",
                 "make_ms_agent_framework_middleware"):
        assert "context_resolver" in inspect.signature(getattr(fa, name)).parameters, name


def test_the_claude_code_hook_has_no_context_source_so_the_rule_fires(tmp_path):
    out, blocked = claude_code.pretooluse_hook(
        {"tool_name": "send_payment", "tool_input": {"iban": "DE89 3704 0044"},
         "transcript_path": "/tmp/t.jsonl"}, _policy(tmp_path), DecisionLog(tmp_path / "c.db"))
    assert blocked


def test_sdk_hook_has_no_context_source(tmp_path):
    (tmp_path / "p.yaml").write_text(RULE.format(values="[request]", extra=""))
    hooks.configure(log_path=str(tmp_path / "h.db"), policy_path=str(tmp_path / "p.yaml"))
    out = asyncio.run(hooks.fivedrisk_pre_tool(
        {"tool_name": "send_payment", "tool_input": {"iban": "DE89 3704 0044"}}, "tu-1"))
    assert out["decision"] == "block"


# ─── Public signatures take no context ───────────────────────────

def test_public_matchers_take_no_context():
    for fn in (score, match_red_line, first_red_line_hit, Policy.matched_floor):
        assert "context" not in inspect.signature(fn).parameters, fn.__name__


def test_validate_warns_on_each_in_context_rule(tmp_path, capsys):
    from fivedrisk.cli import main
    import sys
    path = tmp_path / "p.yaml"
    path.write_text(RULE.format(values="[request]", extra=""))
    argv = sys.argv
    sys.argv = ["fivedrisk", "--format", "json", "validate", str(path)]
    try:
        with pytest.raises(SystemExit):
            main()
    finally:
        sys.argv = argv
    payload = json.loads(capsys.readouterr().out)
    assert any("payee-bound" in w and "no context" in w for w in payload["warnings"])
