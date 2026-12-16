"""`normalize: [compact]` on an in_context rule: whitespace and the separators - _ . / are
removed from both sides, so a grouped and an ungrouped identifier bind. A compacted value
shorter than the stated minimum never binds, because short values match too easily."""

from __future__ import annotations

import random

import pytest

from fivedrisk import CallContext
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import (
    _IN_CONTEXT_COMPACT_MIN_CHARS, _in_context_fires, load_policy, parse_value_match,
)

RULE = ("floor:\n  - id: bound\n    band: RED\n    tools: {mode: block, values: [send]}\n"
        "    value_match: {field: to, kind: in_context, values: [request], normalize: %s}\n")


def _blocked(tmp_path, value, request, normalize="[case, compact]") -> bool:
    path = tmp_path / "p.yaml"
    path.write_text(RULE % normalize)
    return to_verdict("send", {"to": value}, load_policy(str(path)),
                      log=DecisionLog(tmp_path / "v.db"),
                      context=CallContext(request=request)).blocked


@pytest.mark.parametrize(("value", "request_text"), [
    ("DE89370400440532013000", "pay DE89 3704 0044 0532 0130 00 today"),
    ("DE89 3704 0044 0532 0130 00", "pay DE89370400440532013000"),
    ("de89-3704-0044-0532-0130-00", "pay DE89 3704 0044 0532 0130 00"),
    ("+49 30 12345678", "call +49-30-1234-5678"),
    ("+49.30.1234.5678", "call +49 30 1234 5678"),
    ("030/1234_5678", "call 030 1234 5678"),
])
def test_a_grouped_and_an_ungrouped_identifier_bind(tmp_path, value, request_text):
    assert not _blocked(tmp_path, value, request_text)


@pytest.mark.parametrize(("value", "request_text"), [
    ("DE89370400440532013001", "pay DE89 3704 0044 0532 0130 00"),   # one digit different
    ("+49 30 12345679", "call +49-30-1234-5678"),
    ("DE89370400440532013000", "pay DE89 3704 0044 0532 0130 01"),   # last digit different
])
def test_a_near_miss_still_fires(tmp_path, value, request_text):
    assert _blocked(tmp_path, value, request_text)


def test_a_short_compacted_value_never_binds(tmp_path):
    assert _IN_CONTEXT_COMPACT_MIN_CHARS == 6
    assert _blocked(tmp_path, "AB-12", "send to AB-12")                 # 4 characters compacted
    assert _blocked(tmp_path, "1 2 3 4 5", "send 12345")                # 5 characters compacted
    assert not _blocked(tmp_path, "1 2 3 4 5 6", "send 123456")         # 6 binds


def test_space_is_unchanged_by_compact(tmp_path):
    assert _blocked(tmp_path, "DE893704", "pay DE89 3704", normalize="[case, space]")


def test_compact_parses_and_an_unknown_option_does_not():
    spec = {"field": "to", "kind": "in_context", "values": ["request"], "normalize": ["compact"]}
    assert parse_value_match(spec).normalize == ("compact",)
    with pytest.raises(ValueError):
        parse_value_match({**spec, "normalize": ["compact", "digits"]})


CHARS = "ab12 -_./\tAB"


def test_compact_never_fires_where_space_binds_except_through_the_minimum():
    """2,000 seeded examples: binding under [case, space] implies binding under
    [case, compact], unless the compacted value is shorter than the minimum."""
    rng = random.Random(4)
    space = parse_value_match({"field": "to", "kind": "in_context", "values": ["request"],
                               "normalize": ["case", "space"]})
    compact = parse_value_match({"field": "to", "kind": "in_context", "values": ["request"],
                                 "normalize": ["case", "compact"]})
    for i in range(2000):
        request_text = "".join(rng.choice(CHARS) for _ in range(rng.randint(0, 30)))
        start = rng.randint(0, len(request_text))
        value = request_text[start:start + rng.randint(0, 12)]
        if rng.random() < 0.3:
            value = "".join(rng.choice(CHARS) for _ in range(rng.randint(0, 12)))
        ctx = CallContext(request=request_text)
        if not _in_context_fires(space, {"to": value}, ctx):
            compacted = "".join(c for c in value.casefold() if c not in " -_./\t\n")
            if len(compacted) >= _IN_CONTEXT_COMPACT_MIN_CHARS:
                assert not _in_context_fires(compact, {"to": value}, ctx), (i, value, request_text)
