"""Several processes writing one audit log keep one linear hash chain.

The previous-hash read and the insert run in one write transaction, so a second writer
waits and chains onto the first writer's row instead of forking the chain.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from fivedrisk.logger import DecisionLog

ROOT = Path(__file__).resolve().parents[2]
WRITER = """
import sys
sys.path.insert(0, sys.argv[1])
from fivedrisk.logger import DecisionLog
log = DecisionLog(sys.argv[2])
for i in range(int(sys.argv[3])):
    log.log_egress_block("Read", f"w{sys.argv[4]}-{i}", "one-session", source="test-writer")
"""
PROCESSES, ROWS = 4, 200


def run_writers(db: Path, processes: int = PROCESSES, rows: int = ROWS) -> list:
    procs = [subprocess.Popen([sys.executable, "-I", "-c", WRITER, str(ROOT), str(db), str(rows),
                               str(k)], stderr=subprocess.PIPE, text=True)
             for k in range(processes)]
    return [(p.wait(timeout=300), p.stderr.read()) for p in procs]


def test_concurrent_writers_keep_one_linear_chain(tmp_path):
    db = tmp_path / "shared.db"
    DecisionLog(db)  # create the schema once, before the writers race
    results = run_writers(db)
    assert all(code == 0 for code, _ in results), results
    log = DecisionLog(db)
    import sqlite3
    conn = sqlite3.connect(db)
    count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    dupes = conn.execute("SELECT COUNT(*) - COUNT(DISTINCT prev_hash) FROM decisions "
                         "WHERE prev_hash IS NOT NULL").fetchone()[0]
    conn.close()
    assert count == PROCESSES * ROWS
    assert dupes == 0
    assert log.verify_chain()["ok"], log.verify_chain()
