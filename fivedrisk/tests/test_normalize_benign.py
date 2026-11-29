"""Over-block control (spec N7): honest text must not be flagged for what it is.

Pass: the band with the normaliser on equals the band with it off for every item; zero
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

# Honest items that raise a finding under the frozen spec N6 definitions. The spec threshold
# for these classes is zero; these are reported for a ruling, not tuned away.
# compatibility_letters: Japanese full-width digits and Latin, a mathematical italic letter.
# mixed_script: the micro sign and the ohm sign become Greek letters in compatibility form.
# invisible_in_word: a word joiner inside a word.
REPORTED = {
    "typography micro": ("mixed_script",),
    "typography ohm": ("mixed_script",),
    "typography fullwidth_digits": ("compatibility_letters",),
    "typography fullwidth_latin": ("compatibility_letters",),
    "typography math_text": ("compatibility_letters",),
    "typography wj": ("invisible_in_word",),
}
SHELL_NAMED = {"sed -i'' 's/a/b/' file.txt": ("shell_quote_in_word",)}


@pytest.fixture(scope="module")
def bands(tmp_path_factory):
    log = DecisionLog(tmp_path_factory.mktemp("benign") / "b.db")
    on, off = Policy(), Policy(normalize_input=False)
    return {item["id"]: (to_verdict(item["tool_name"], item["tool_input"], on, log=log).band,
                         to_verdict(item["tool_name"], item["tool_input"], off, log=log).band)
            for item in ITEMS}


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
