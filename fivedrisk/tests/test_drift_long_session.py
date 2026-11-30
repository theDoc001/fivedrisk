"""The runway rule counts calls in the session, so an earlier raise never lowers a later call.

Before, the rule counted consecutive GREEN calls: an earlier call that is now held reset the
streak, and a later call dropped from held to run. The examples come from a seeded generator
rather than hypothesis, which this package does not require.
"""

from __future__ import annotations

import random

from fivedrisk.markov import MarkovDriftTracker, make_default_transition_matrix
from fivedrisk.schema import Band
from fivedrisk.tests.test_drift_repair import scored

_BANDS = [Band.GREEN, Band.YELLOW, Band.ORANGE, Band.RED]


def _final_bands(calls):
    """The band of each call after drift, on one tracker."""
    tracker = MarkovDriftTracker(make_default_transition_matrix(), session_id="p")
    out = []
    for band, dims in calls:
        bump = tracker.record(scored(band, **dims))
        out.append(bump.escalated_band if bump else band)
    return out


def _runway_calls(raised_call=None):
    calls = [(Band.GREEN, {"rev": 3 if i < 3 else 0}) for i in range(11)]
    if raised_call is not None:
        calls[raised_call] = (Band.ORANGE, calls[raised_call][1])
    return calls


def test_an_earlier_hold_does_not_lower_the_last_call():
    assert _final_bands(_runway_calls())[-1] == Band.ORANGE
    assert _final_bands(_runway_calls(raised_call=5))[-1] == Band.ORANGE


def test_the_rule_names_the_session_length():
    tracker = MarkovDriftTracker(make_default_transition_matrix(), session_id="n")
    bump = None
    for band, dims in _runway_calls(raised_call=5):
        bump = tracker.record(scored(band, **dims))
    assert bump is not None and "long_session: 11 calls" in bump.reason


def _sequence(rng):
    # Mostly GREEN, long enough for the runway rule, so the property reaches it.
    return [(Band.GREEN if rng.random() < 0.8 else rng.choice(_BANDS),
             {"data": rng.choice([0, 0, 0, 1, 2, 3]), "rev": rng.choice([0, 0, 0, 3]),
              "ext": rng.choice([0, 0, 0, 2]), "priv": rng.choice([0, 1, 2, 2, 3])})
            for _ in range(rng.randint(2, 16))]


def test_raising_an_earlier_band_never_lowers_a_later_band():
    order = {b: i for i, b in enumerate(_BANDS)}
    for seed in range(3000):
        rng = random.Random(seed)
        calls = _sequence(rng)
        i = rng.randrange(len(calls) - 1)
        band, dims = calls[i]
        raised = list(calls)
        raised[i] = (_BANDS[rng.randint(order[band], 3)], dims)
        before, after = _final_bands(calls), _final_bands(raised)
        for k in range(i + 1, len(calls)):
            assert order[after[k]] >= order[before[k]], (seed, i, k, calls)
