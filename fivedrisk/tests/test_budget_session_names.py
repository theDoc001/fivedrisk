"""The messages about a missing session id name only what @gate reads: a parameter named `session_id`."""

from __future__ import annotations

import pytest

from fivedrisk import hooks
from fivedrisk.errors import SessionRequiredError
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy
from fivedrisk.policy_lint import _surface_control_warnings

OTHER_NAMES = ("thread_id", "conversation_id", "run_id")


def _gate(tmp_path, fn):
    return hooks.gate(tool_name="Read", policy=Policy(max_session_budget_tokens=10_000_000),
                      log=DecisionLog(tmp_path / "x.db"))(fn)


def test_a_parameter_named_session_id_works(tmp_path):
    def run(path, session_id=None):
        return "ran"
    assert _gate(tmp_path, run)("a", session_id="s1") == "ran"


@pytest.mark.parametrize("name", OTHER_NAMES)
def test_the_other_names_are_not_read_so_the_call_is_refused(tmp_path, name):
    ran = []

    def run(path, **extra):
        ran.append(path)
    wrapped = _gate(tmp_path, run)
    with pytest.raises(SessionRequiredError):
        wrapped("a", **{name: "s1"})
    assert ran == []


def test_a_kwargs_wrapper_is_refused_even_with_session_id(tmp_path):
    def run(path, **kwargs):
        return "ran"
    with pytest.raises(SessionRequiredError):
        _gate(tmp_path, run)("a", session_id="s1")


def test_refusal_message_names_session_id_and_no_name_that_gate_ignores():
    message = hooks._budget_session_required_message("Read")
    assert "`session_id`" in message or "session_id" in message
    for name in OTHER_NAMES:
        assert name not in message


def test_validate_warning_names_session_id_and_no_name_that_gate_ignores(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("max_session_budget_tokens: 100\n")
    warnings = _surface_control_warnings(str(p), "gate")
    text = " ".join(warnings)
    assert "session_id" in text
    for name in OTHER_NAMES:
        assert name not in text


def test_cost_doc_names_only_session_id():
    from pathlib import Path
    doc = (Path(__file__).resolve().parents[2] / "docs" / "cost-management.md").read_text(encoding="utf-8")
    start = doc.index("**A call needs a session id.**")
    paragraph = doc[start:doc.index("\n\n", start)]
    assert "session_id" in paragraph
    for name in OTHER_NAMES:
        assert name not in paragraph
