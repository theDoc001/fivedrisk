"""A log written by 0.7.2 opens under 0.8.0: it gains the four new columns and still verifies.

`fixtures/log_072.sql` is the SQL dump of a log that the 0.7.2 tree (b973c80) wrote: a GREEN
read, a RED command, an input-scan block and an ORANGE command, chained.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy

FIXTURE = Path(__file__).parent / "fixtures" / "log_072.sql"
NEW_COLUMNS = ("call_id", "call_origin", "context_hash", "input_normalization")


def _old_log(tmp_path) -> Path:
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.executescript(FIXTURE.read_text(encoding="utf-8"))
    conn.close()
    return db


def _columns(db) -> list[str]:
    conn = sqlite3.connect(db)
    cols = [row[1] for row in conn.execute("PRAGMA table_info(decisions)")]
    conn.close()
    return cols


def _exec(db, sql: str) -> None:
    conn = sqlite3.connect(db)
    conn.execute(sql)
    conn.commit()
    conn.close()


def test_the_fixture_has_the_072_shape(tmp_path):
    cols = _columns(_old_log(tmp_path))
    assert not set(NEW_COLUMNS) & set(cols)
    assert "record_hash" in cols


def test_old_log_gains_the_four_columns_and_verifies(tmp_path):
    db = _old_log(tmp_path)
    log = DecisionLog(db)
    assert set(NEW_COLUMNS) <= set(_columns(db))
    result = log.verify_chain()
    assert result["ok"] and result["checked"] == 4


def test_new_rows_chain_when_set(tmp_path):
    db = _old_log(tmp_path)
    log = DecisionLog(db)
    to_verdict("Bash", {"command": "r''m -rf /"}, Policy(), log=log, call_id="repl_1",
               call_origin="nested")
    to_verdict("Read", {"file_path": "a"}, Policy(normalize_input=False), log=log)
    conn = sqlite3.connect(db)
    rows = conn.execute("SELECT input_normalization, call_origin FROM decisions "
                        "ORDER BY id").fetchall()
    conn.close()
    assert rows[:4] == [(None, None)] * 4                  # old rows read NULL
    assert rows[4][0] is not None and rows[4][1] == "nested"
    assert rows[5] == (None, None)                         # normaliser off: NULL
    result = log.verify_chain()
    assert result["ok"] and result["checked"] == 6


@pytest.mark.parametrize("column", NEW_COLUMNS[1:2] + NEW_COLUMNS[3:])
def test_nulling_a_set_value_breaks_the_chain(tmp_path, column):
    db = _old_log(tmp_path)
    log = DecisionLog(db)
    to_verdict("Bash", {"command": "r''m -rf /"}, Policy(), log=log, call_origin="nested")
    assert log.verify_chain()["ok"]
    _exec(db, f"UPDATE decisions SET {column} = NULL WHERE id = 5")
    result = log.verify_chain()
    assert not result["ok"] and result["first_bad_id"] == 5


def test_editing_the_normalization_record_breaks_the_chain(tmp_path):
    db = _old_log(tmp_path)
    log = DecisionLog(db)
    to_verdict("Bash", {"command": "r''m -rf /"}, Policy(), log=log)
    _exec(db, "UPDATE decisions SET input_normalization = "
              "replace(input_normalization, 'shell', 'text') WHERE id = 5")
    assert not log.verify_chain()["ok"]


def test_migration_note_names_the_four_columns():
    for column in NEW_COLUMNS:
        assert column in DecisionLog.MIGRATION_NOTE
