"""Over-block control (spec N7): honest text must not be flagged for what it is.

Pass: the band with the normaliser on (findings recorded) equals the band with it off for every
item; under the default `input_findings: level` no item is held; zero
findings on the Unicode and typography items; at most 1 finding per 100 shell items, each
named. The fixture is engineer-built from public text (UDHR Article 1 and everyday writing)
and ordinary shell usage.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.normalize import normalize_call
from fivedrisk.policy import Policy

FIXTURE = Path(__file__).parent / "fixtures" / "normalize_benign.jsonl"
ITEMS = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").split("\n") if line]

# Zero findings on the Unicode and typography items (spec N7, CTO ruling 2026-11-29).
REPORTED: dict = {}
SHELL_NAMED = {"sed -i'' 's/a/b/' file.txt": ("shell_quote_in_word",)}


# The default `input_findings: level` raises these honest level 2 commands from GREEN to YELLOW.
# YELLOW runs. Measured on this fixture; not a rate for any other population.
LEVEL_RAISED = {"s0471", "s0587"}


@pytest.fixture(scope="module")
def bands(tmp_path_factory):
    log = DecisionLog(tmp_path_factory.mktemp("benign") / "b.db")
    on, off = Policy(input_findings="record"), Policy(normalize_input=False)
    return {item["id"]: (to_verdict(item["tool_name"], item["tool_input"], on, log=log).band,
                         to_verdict(item["tool_name"], item["tool_input"], off, log=log).band)
            for item in ITEMS}


def test_the_default_level_holds_no_item_and_raises_only_the_named_ones(tmp_path, bands):
    log = DecisionLog(tmp_path / "level.db")
    record = Policy(input_findings="record")
    raised = set()
    for item in ITEMS:
        verdict = to_verdict(item["tool_name"], item["tool_input"], Policy(), log=log)
        before = to_verdict(item["tool_name"], item["tool_input"], record, log=log)
        assert verdict.sentinel == before.sentinel, item["id"]
        if verdict.band != bands[item["id"]][0]:
            raised.add(item["id"])
    assert raised == LEVEL_RAISED


def test_fixture_size():
    assert len(ITEMS) >= 400


def test_no_band_changes(bands):
    changed = {i: b for i, b in bands.items() if b[0] != b[1]}
    assert changed == {}


def test_unicode_and_typography_findings():
    found = {}
    for item in ITEMS:
        if item["tag"] in ("unicode", "typography"):
            findings = normalize_call(item["tool_name"], item["tool_input"]).findings
            if findings:
                found[item["note"]] = findings
    assert found == REPORTED


def test_shell_findings_at_most_one_per_hundred():
    shell = [i for i in ITEMS if i["tag"] == "shell"]
    found = {i["tool_input"]["command"]: normalize_call("Bash", i["tool_input"]).findings
             for i in shell}
    found = {k: v for k, v in found.items() if v}
    assert found == SHELL_NAMED
    assert len(found) <= len(shell) // 100
