"""The normaliser benchmark gate in `benchmarks/bench_minimal.py`, on synthetic results."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "benchmarks" / "bench_minimal.py"
pytestmark = pytest.mark.skipif(not SCRIPT.exists(), reason="repository checkout only")


def _bench():
    spec = importlib.util.spec_from_file_location("bench_minimal", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(p99=1.3, median=1.3, mean=1.3, p99_gc_off=1.3, big_median=1.2):
    small = {"median": median, "mean": mean, "p99": p99, "p99_gc_off": p99_gc_off}
    return {"decide_bash_quoted": dict(small), "decide_text_nonascii_3k": dict(small),
            "decide_text_1m": {"median": big_median, "mean": big_median, "p99": big_median,
                               "p99_gc_off": big_median}}


def test_the_default_is_the_proposed_clause_set_and_spec_stays_available():
    bench = _bench()
    assert bench.DEFAULT_GATE == "proposed"
    gated = [c[1] for c in bench.GATES["proposed"]["clauses"]]
    assert gated.count("median") == 2 and "mean" in gated and "p99_gc_off" in gated
    assert "p99" not in gated     # the slow tail with collection on is printed, not gated
    names = [c[0] for c in bench.GATES["spec"]["clauses"]]
    assert "p99 ratio, collection on, at most 2.0" in names


def test_a_passing_result_exits_0_and_names_the_gate(capsys):
    bench = _bench()
    assert bench.report_gate([_run()], "spec") == 0
    assert "GATE spec: PASS" in capsys.readouterr().out


def test_the_spec_gate_fails_on_the_p99_ratio_and_names_the_clause(capsys):
    bench = _bench()
    assert bench.report_gate([_run(p99=2.6, p99_gc_off=1.2)], "spec") == 1
    out = capsys.readouterr().out
    assert "GATE spec: FAIL" in out and "p99 ratio, collection on, at most 2.0" in out


def test_the_proposed_gate_ignores_the_collection_on_p99(capsys):
    bench = _bench()
    runs = [_run(p99=2.6, p99_gc_off=1.2) for _ in range(5)]
    assert bench.report_gate(runs, "proposed") == 0
    assert "GATE proposed: PASS" in capsys.readouterr().out


@pytest.mark.parametrize("bad,clause", [
    ({"median": 1.6}, "(a) median ratio, at most 1.5"),
    ({"mean": 1.6}, "(b) mean ratio, collection on, at most 1.5"),
    ({"p99_gc_off": 2.1}, "(c) p99 ratio, collection off, at most 2.0"),
    ({"big_median": 2.1}, "(a) median ratio at 1,000,000 characters, at most 2.0"),
])
def test_the_proposed_gate_fails_when_one_run_fails(capsys, bad, clause):
    bench = _bench()
    runs = [_run() for _ in range(4)] + [_run(**bad)]
    assert bench.report_gate(runs, "proposed") == 1
    out = capsys.readouterr().out
    assert "GATE proposed: FAIL" in out and clause in out


def test_the_proposed_gate_needs_five_runs(capsys):
    bench = _bench()
    assert bench.report_gate([_run()], "proposed") == 1
    assert "5 runs" in capsys.readouterr().out


def test_the_session_state_bound_passes_and_fails_by_clause(capsys):
    bench = _bench()
    ok = [{"median_ms": 0.4, "p99_ms": 1.2}] * 5
    assert bench.report_session_bound(ok) == 0
    assert "SESSION STATE: PASS" in capsys.readouterr().out
    slow = ok[:4] + [{"median_ms": 0.4, "p99_ms": 3.5}]
    assert bench.report_session_bound(slow) == 1
    assert "p99 added, at most 3.0 ms" in capsys.readouterr().out
    assert bench.report_session_bound(ok[:3]) == 1
