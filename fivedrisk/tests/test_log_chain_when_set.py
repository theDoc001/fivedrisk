"""context_hash, call_id and call_origin join the hash chain only on a row where they are set."""

from __future__ import annotations

import sqlite3

import pytest

from fivedrisk import CallContext
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog

NEW_COLUMNS = ("context_hash", "call_id", "call_origin")


def _exec(path, sql: str) -> None:
    conn = sqlite3.connect(path)
    conn.execute(sql)
    conn.commit()
    conn.close()


def test_an_old_format_log_migrates_and_still_verifies(tmp_path):
    db = tmp_path / "old.db"
    log = DecisionLog(db)
    to_verdict("Read", {"file_path": "a"}, log=log)
    to_verdict("Bash", {"command": "rm -rf /"}, log=log)
    for column in NEW_COLUMNS:  # make the file look like one written before these columns
        _exec(db, f"ALTER TABLE decisions DROP COLUMN {column}")
    reopened = DecisionLog(db)
    assert reopened.verify_chain()["ok"]
    to_verdict("Read", {"file_path": "a"}, log=reopened, context=CallContext(request="r"),
               call_id="repl_1", call_origin="nested")
    result = reopened.verify_chain()
    assert result["ok"] and result["checked"] == 3


@pytest.mark.parametrize("edit", [
    "UPDATE decisions SET context_hash = NULL",
    "UPDATE decisions SET context_hash = 'f' || substr(context_hash, 2)",
])
def test_editing_or_nulling_a_set_context_hash_breaks_the_chain(tmp_path, edit):
    log = DecisionLog(tmp_path / "c.db")
    to_verdict("Read", {"file_path": "a"}, log=log, context=CallContext(request="r"))
    assert log.verify_chain()["ok"]
    _exec(log.path, edit)
    assert not log.verify_chain()["ok"]


def test_setting_a_context_hash_on_an_unset_row_breaks_the_chain(tmp_path):
    log = DecisionLog(tmp_path / "c.db")
    to_verdict("Read", {"file_path": "a"}, log=log)
    _exec(log.path, "UPDATE decisions SET context_hash = 'abc'")
    assert not log.verify_chain()["ok"]


def test_the_chained_field_list_is_unchanged():
    assert DecisionLog._CHAINED_FIELDS == (
        "timestamp", "tool_name", "tool_input_hash", "band", "composite_score",
        "rationale", "source", "policy_version", "session_id",
        "fired_rule_id", "floor_band", "acting_principal_id", "config_hash",
        "policy_preset",
    )
    # 0.8.0 (spec N6): the input_normalization column joins the chain when set; so does
    # session_state, the session snapshot that drift reads back.
    # 0.9.0: rule_id and matched_rules join the chain when set.
    assert set(DecisionLog._CHAINED_WHEN_SET) == set(NEW_COLUMNS) | {
        "input_normalization", "session_state", "rule_id", "matched_rules"}
