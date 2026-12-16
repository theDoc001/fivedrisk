"""Properties of the context channel over 2,000 seeded examples each.

P1  a policy with no in_context rule gives the same verdict for any context and for none;
P2  adding a context never raises a band, and removing it never lowers one;
P3  any malformed context blocks on every host and writes one row.

The examples come from a seeded generator rather than hypothesis, which this package does
not require; a failure prints the seed index so it can be replayed.
"""

from __future__ import annotations

import random
import sqlite3

import pytest

from fivedrisk import CallContext, hooks
from fivedrisk.adapters import to_verdict
from fivedrisk.gateway import score_action_dict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy, load_policy

N = 2000
_BAND = {"GREEN": 0, "YELLOW": 1, "ORANGE": 2, "RED": 3}
TOOLS = ["send_payment", "Read", "Bash", "WebFetch"]
VALUES = ["DE89 3704 0044", "de89 3704 0044", "GB33", "3704", "", "  ", "x" * 40]
TEXTS = ["pay DE89 3704 0044", "PAY DE89   3704 0044", "nothing here", "", "GB33 please"]


def _input(rng: random.Random) -> dict:
    roll = rng.random()
    if roll < 0.15:
        return {}
    if roll < 0.3:
        return {"command": rng.choice(["ls", "rm -rf /", "curl https://x.example.com"])}
    value = rng.choice(VALUES + [[rng.choice(VALUES)], 7, None, {"k": "v"}])
    return {rng.choice(["iban", "IBAN", "payee"]): value, "amount": str(rng.randint(1, 999))}


def _context(rng: random.Random) -> CallContext:
    outputs = {rng.choice(["lookup_payee", "web_fetch"]): tuple(rng.sample(TEXTS, 2))
               for _ in range(rng.randint(0, 2))}
    return CallContext(request=rng.choice(TEXTS + [None]), outputs=outputs)


def _policy(tmp_path, with_rule: bool) -> Policy:
    text = "floor:\n  - tool_name: Bash\n    command_contains: rm\n    band: RED\n"
    if with_rule:
        text += ("  - id: bound\n    band: ORANGE\n    tools: {mode: block, values: [send_payment]}\n"
                 "    value_match: {field: iban, kind: in_context, "
                 "values: [request, 'tool:lookup_payee']}\n")
    path = tmp_path / f"p{int(with_rule)}.yaml"
    path.write_text(text)
    return load_policy(str(path))


def _key(v) -> tuple:
    return (v.band, v.sentinel, v.blocked, v.reason, v.scores, v.error_type)


def test_p1_no_in_context_rule_ignores_any_context(tmp_path):
    rng, policy, log = random.Random(1), _policy(tmp_path, False), DecisionLog(tmp_path / "p1.db")
    for i in range(N):
        tool, tool_input, ctx = rng.choice(TOOLS), _input(rng), _context(rng)
        with_ctx = to_verdict(tool, tool_input, policy, log=log, context=ctx)
        without = to_verdict(tool, tool_input, policy, log=log)
        assert _key(with_ctx) == _key(without), i


def test_p2_context_never_raises_a_band(tmp_path):
    rng, policy, log = random.Random(2), _policy(tmp_path, True), DecisionLog(tmp_path / "p2.db")
    for i in range(N):
        tool, tool_input, ctx = rng.choice(TOOLS), _input(rng), _context(rng)
        with_ctx = to_verdict(tool, tool_input, policy, log=log, context=ctx)
        without = to_verdict(tool, tool_input, policy, log=log)
        assert _BAND[with_ctx.band] <= _BAND[without.band], i


def _malformed(rng: random.Random):
    return rng.choice([
        "pay DE89", 7, ["request"], {"request": "x"},
        CallContext(request=rng.choice([5, b"x", ["x"]])),
        CallContext(outputs={"t": rng.choice(["x", 5, None])}),
        CallContext(outputs={rng.choice([5, None]): ("x",)}),
        CallContext(outputs={"t": ("ok", rng.choice([5, None, b"x"]))}),
        CallContext(outputs=rng.choice([["t"], "t", 5])),
    ])


def _gateway_malformed(rng: random.Random):
    return rng.choice(["x", 5, ["a"], {"request": 5}, {"outputs": "x"}, {"outputs": {"t": "x"}},
                       {"outputs": {"t": [5]}}, {"request": "a", "unknown": 1}])


def _count(path) -> int:
    conn = sqlite3.connect(path)
    n = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    conn.close()
    return n


@pytest.mark.parametrize("host", ["to_verdict", "gateway", "gate"])
def test_p3_a_malformed_context_blocks_with_one_row(tmp_path, host):
    rng, db = random.Random(3), tmp_path / f"{host}.db"
    log = DecisionLog(db)
    hooks.configure(log_path=str(db))

    @hooks.gate(tool_name="Read")
    def read(path):
        return "ran"

    for i in range(N):
        before = _count(db)
        if host == "to_verdict":
            assert to_verdict("Read", {"file_path": "a"}, log=log, context=_malformed(rng)).blocked, i
        elif host == "gateway":
            out = score_action_dict({"tool_name": "Read", "params": {},
                                     "context": _gateway_malformed(rng)}, Policy(), log)
            assert out.get("error_type") == "InvalidRequest", i
        else:
            with pytest.raises(hooks.GateInputError):
                read("a", _fivedrisk_context=_malformed(rng))
        assert _count(db) == before + 1, i
