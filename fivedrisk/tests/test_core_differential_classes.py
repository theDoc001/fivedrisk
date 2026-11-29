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
