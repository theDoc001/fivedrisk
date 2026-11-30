"""The `session_state` column: migration, chaining when set, and the tracker round trip."""

from __future__ import annotations

import json
import random
import sqlite3

import pytest

from fivedrisk.logger import DecisionLog
from fivedrisk.markov import MarkovDriftTracker, make_default_transition_matrix
from fivedrisk.schema import Band
from fivedrisk.tests.test_drift_repair import scored
from fivedrisk.tests.test_migrate_072 import _columns, _old_log

STATE = json.dumps({"v": 1, "data_tier": 2, "band_tier": 1, "calls": 3}, sort_keys=True,
                   separators=(",", ":"))


def _exec(db, sql: str) -> None:
    conn = sqlite3.connect(db)
    conn.execute(sql)
    conn.commit()
    conn.close()


def test_an_072_log_gains_the_column_and_the_index_and_verifies(tmp_path):
    db = _old_log(tmp_path)
    log = DecisionLog(db)
    assert "session_state" in _columns(db)
    conn = sqlite3.connect(db)
    indexes = {row[1] for row in conn.execute("PRAGMA index_list(decisions)")}
    conn.close()
    assert "idx_decisions_session" in indexes
    assert log.verify_chain()["ok"]
    log.log_egress_block("Read", "r", "s1", session_state=STATE)
    result = log.verify_chain()
    assert result["ok"] and result["checked"] == 5


def test_a_row_without_the_column_hashes_as_before():
    values = {"band": "RED", "session_id": "s"}
    assert DecisionLog._chain_hash("p", values) == DecisionLog._chain_hash(
        "p", {**values, "session_state": None})
    assert DecisionLog._chain_hash("p", values) != DecisionLog._chain_hash(
        "p", {**values, "session_state": STATE})


@pytest.mark.parametrize("edit", ["UPDATE decisions SET session_state = NULL",
                                  "UPDATE decisions SET session_state = replace("
                                  "session_state, '\"data_tier\":2', '\"data_tier\":0')"])
def test_the_column_is_chained_when_set(tmp_path, edit):
    db = tmp_path / "x.db"
    log = DecisionLog(db)
    log.log_egress_block("Read", "r", "s1", session_state=STATE)
    assert log.verify_chain()["ok"]
    _exec(db, edit)
    assert not log.verify_chain()["ok"]


def test_the_tracker_round_trip_equals_the_live_state():
    matrix = make_default_transition_matrix()
    bands = [Band.GREEN, Band.YELLOW, Band.ORANGE, Band.RED]
    for seed in range(500):
        rng = random.Random(seed)
        live = MarkovDriftTracker(matrix, session_id="live")
        state = MarkovDriftTracker(matrix, session_id="rebuilt").to_state()
        for _ in range(rng.randint(1, 15)):
            call = scored(rng.choice(bands), data=rng.randint(0, 3), rev=rng.randint(0, 4),
                          ext=rng.randint(0, 4), priv=rng.randint(0, 4))
            rebuilt = MarkovDriftTracker.from_state(matrix, "rebuilt", state)
            a, b = live.record(call), rebuilt.record(call)
            assert (a and (a.escalated_band, a.reason)) == (b and (b.escalated_band, b.reason))
            state = rebuilt.to_state()
            assert state == live.to_state(), seed
            assert json.loads(json.dumps(state)) == state
