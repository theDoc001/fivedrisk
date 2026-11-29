"""Two threads recording on one drift tracker must not lose an update."""

from __future__ import annotations

import threading
import time

from fivedrisk import markov
from fivedrisk.markov import MarkovDriftTracker, make_default_transition_matrix
from fivedrisk.schema import Action, Band, ScoredAction


def _scored(sensitivity: int, band: Band) -> ScoredAction:
    action = Action(tool_name="Read", tool_input={"path": "x"}, data_sensitivity=sensitivity)
    return ScoredAction(action=action, band=band, composite_score=0.0, max_dimension=sensitivity,
                        rationale="test", policy_version="test")


def test_concurrent_record_keeps_the_sequential_maximum(monkeypatch):
    real = markov.data_tier_from_action

    def slow_tier(scored):
        # The low-tier call reads the old state first and writes last: a lost update
        # unless record() holds a lock for its whole read-modify-write.
        time.sleep(0.2 if scored.action.data_sensitivity == 1 else 0.02)
        return real(scored)

    monkeypatch.setattr(markov, "data_tier_from_action", slow_tier)
    tracker = MarkovDriftTracker(make_default_transition_matrix(), session_id="race")
    low, high = _scored(1, Band.GREEN), _scored(3, Band.GREEN)
    first = threading.Thread(target=tracker.record, args=(low,))
    second = threading.Thread(target=tracker.record, args=(high,))
    first.start()
    time.sleep(0.05)
    second.start()
    first.join()
    second.join()

    assert tracker.current_state == (3, 0)
    assert tracker._fallback.action_count == 2


def test_reset_waits_for_a_record_in_flight(monkeypatch):
    real = markov.data_tier_from_action
    monkeypatch.setattr(markov, "data_tier_from_action",
                        lambda scored: (time.sleep(0.1), real(scored))[1])
    tracker = MarkovDriftTracker(make_default_transition_matrix(), session_id="race")
    worker = threading.Thread(target=tracker.record, args=(_scored(3, Band.GREEN),))
    worker.start()
    time.sleep(0.03)
    tracker.reset()
    worker.join()

    # reset() ran after the record, never in the middle of it.
    assert tracker.current_state == (0, 0)
    assert tracker._fallback.action_count == 0
