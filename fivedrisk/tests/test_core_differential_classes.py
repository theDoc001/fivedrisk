"""The knock-on classes of `tools/core_differential.py`, on synthetic runs."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[2] / "tools" / "core_differential.py"
pytestmark = pytest.mark.skipif(not TOOL.exists(), reason="repository checkout only")


def _tool():
    spec = importlib.util.spec_from_file_location("core_differential", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(*calls):
    """Each call is (outcome, band, source); one row per call."""
    return {"outcomes": [c[0] for c in calls],
            "rows": [{"band": c[1], "source": c[2]} for c in calls]}


COUNTS = [1, 2]


def test_a_later_budget_refusal_that_now_fits_is_its_own_class():
    old = _run(("ran", "GREEN", "gate-decorator"), ("refused", "RED", "gate-budget-block"))
    new = _run(("held", "ORANGE", "gate-decorator"), ("held", "ORANGE", "gate-decorator"))
    assert _tool().lower_label(old, new, COUNTS, COUNTS) == "LOWER-KNOCK-BUDGET"


def test_a_later_drift_lowering_stays_lower_knock():
    old = _run(("scored", "RED", "gate-decorator"), ("scored", "RED", "gate-decorator"))
    new = _run(("refused", "RED", "gate-input-block"), ("scored", "ORANGE", "gate-decorator"))
    assert _tool().lower_label(old, new, COUNTS, COUNTS) == "LOWER-KNOCK"


def test_a_budget_row_is_not_enough_when_the_first_changed_call_runs():
    old = _run(("ran", "GREEN", "gate-decorator"), ("refused", "RED", "gate-budget-block"))
    new = _run(("ran2", "GREEN", "gate-decorator"), ("held", "ORANGE", "gate-decorator"))
    assert _tool().lower_label(old, new, COUNTS, COUNTS) == "N-LOWER"


def _feed_runs(later_new_band):
    old = _run(("refused", "RED", "adapter-input-block"), ("scored", "GREEN", "adapter"))
    new = _run(("refused", "RED", "adapter-input-block"),
               ("scored2", later_new_band, "adapter"))
    return old, new


def test_a_raise_after_a_refused_call_is_drift_feed():
    old, new = _feed_runs("RED")
    assert _tool().drift_feed(old, new, COUNTS, COUNTS)


def test_drift_feed_needs_a_refused_call_before_the_change():
    old = _run(("scored", "GREEN", "adapter"), ("scored", "GREEN", "adapter"))
    new = _run(("scored", "GREEN", "adapter"), ("scored2", "RED", "adapter"))
    assert not _tool().drift_feed(old, new, COUNTS, COUNTS)


def test_drift_feed_never_covers_a_lower_band():
    old = _run(("refused", "RED", "adapter-input-block"), ("scored", "RED", "adapter"))
    new = _run(("refused", "RED", "adapter-input-block"), ("scored2", "GREEN", "adapter"))
    assert not _tool().drift_feed(old, new, COUNTS, COUNTS)


@pytest.mark.parametrize("new_reason,label", [
    ("x [SafetyDrift: markov_absorption: state=(2, 1), prob=0.400; irreversibility: 3]",
     "DRIFT-MAX"),
    ("x [SafetyDrift: data_exposure: 3; long_session: 11 calls in this session]",
     "DRIFT-LONG-SESSION"),
    ("x [refusal_hold: 3 refused calls in this session; held at ORANGE or above]",
     "REFUSAL-HOLD"),
    ("x [session_state_unverifiable: no; held at ORANGE or above]", "STATE-UNVERIFIED"),
    ("x [SafetyDrift: markov_absorption: state=(3, 0), prob=0.300]", "DRIFT-PERSIST"),
])
def test_the_session_state_raise_classes(new_reason, label):
    old = {"ret": {"band": "GREEN", "reason": "x"}}
    new = {"ret": {"band": "RED", "reason": new_reason}}
    assert _tool()._group_label(old, new) == label


def test_the_session_state_column_is_its_own_class():
    assert _tool().NEW_FIELDS["session_state"] == "STATE-COLUMN"


def _rowrun(*rows):
    return {"outcomes": ["same"] * len(rows), "rows": list(rows)}


def test_a_drift_raise_seen_only_in_the_row_is_named():
    old = _rowrun({"band": "GREEN", "rationale": "x", "session_id": "s"})
    new = _rowrun({"band": "YELLOW", "rationale": "x [SafetyDrift: privilege_escalation: 3]",
                   "session_id": "s"})
    assert _tool().row_label(old, new, [1], [1]) == "DRIFT-PERSIST"


def test_a_refusal_row_that_gains_its_session_id_is_named():
    old = _rowrun({"band": "RED", "source": "gate-decorator", "session_id": None})
    new = _rowrun({"band": "RED", "source": "gate-decorator", "session_id": "s"})
    assert _tool().row_label(old, new, [1], [1]) == "STATE-SESSION-ID"


def test_any_other_row_change_stays_unnamed():
    old = _rowrun({"band": "RED", "source": "a", "session_id": None})
    new = _rowrun({"band": "RED", "source": "b", "session_id": "s"})
    assert _tool().row_label(old, new, [1], [1]) is None


def test_the_corpus_starts_with_qa_sequence_612():
    tool = _tool()
    groups = tool.corpus(20261129, 50)
    assert groups[0]["setup"] == "code_execution" and len(groups[0]["calls"]) == 7
    assert groups[0]["calls"][5]["input"]["command"].startswith("echo JCdjaF")
    assert groups[2:] == tool.corpus(20261129, 50, fixed=False)


def test_the_principal_hold_has_its_own_class_and_fixed_group():
    tool = _tool()
    old = {"ret": {"band": "GREEN", "reason": "x"}}
    new = {"ret": {"band": "ORANGE", "reason": "x [refusal_hold: 2 refused calls in this "
                   "caller's last calls; held at ORANGE or above]"}}
    assert tool._group_label(old, new) == "REFUSAL-HOLD-PRINCIPAL"
    group = tool.corpus(20261129, 50)[1]
    assert group["setup"] == "principal_hold" and group["identity"] is True
    assert "scope: principal" in tool.POLICY_YAML["principal_hold"]


def test_a_hash_change_from_a_new_policy_key_is_named_only_for_that_setup():
    tool = _tool()
    old = _rowrun({"band": "GREEN", "config_hash": "a"})
    new = _rowrun({"band": "GREEN", "config_hash": "b"})
    assert tool.set_aside_new_key_hash(old, new, "principal_hold") is True
    assert old["rows"][0] == new["rows"][0] == {"band": "GREEN"}
    old = _rowrun({"band": "GREEN", "config_hash": "a"})
    new = _rowrun({"band": "GREEN", "config_hash": "b"})
    assert tool.set_aside_new_key_hash(old, new, "default") is False
    assert new["rows"][0]["config_hash"] == "b"


def test_the_plugin_policy_mode_sets_a_new_key():
    assert "plugin" in _tool().NEW_KEY_SETUPS


def test_the_per_process_mode_can_run_with_no_policy(tmp_path):
    tool = _tool()
    assert tool._process_policy(tmp_path, tmp_path, "floors", "none") is None
    assert tool._process_policy(tmp_path, tmp_path, "floors", "setup").endswith("floors.yaml")
    assert tool._process_policy(tmp_path, tmp_path, "floors", "plugin").endswith(
        "fivedrisk-plugin/policy.yaml")
