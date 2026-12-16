"""A call with no `tool_name` is refused on every surface, with one audit row."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from fivedrisk import hooks
from fivedrisk.logger import DecisionLog

ROOT = Path(__file__).resolve().parents[2]
BOOT = ("import sys; sys.path.insert(0, sys.argv.pop(1)); sys.argv[0] = 'fivedrisk'; "
        "from fivedrisk.cli import main; main()")


def _rows(path) -> list:
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT band, source FROM decisions ORDER BY id").fetchall()
    conn.close()
    return rows


@pytest.mark.parametrize("payload", [{"tool_input": {"command": "rm -rf /"}},
                                     {"tool": "Bash", "command": "rm -rf /"},
                                     {"tool": "Bash", "tool_input": {"command": "ls"}}],
                         ids=["no-name", "tool-key", "tool-key-benign"])
def test_score_refuses_a_call_with_no_tool_name(tmp_path, payload):
    db = tmp_path / "c.db"
    proc = subprocess.run([sys.executable, "-I", "-c", BOOT, str(ROOT), "--log-path", str(db),
                           "--format", "json", "score", json.dumps(payload)],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "tool_name must be a non-empty string" in proc.stdout
    rows = _rows(db)
    assert len(rows) == 1 and rows[0][0] == "RED"


def test_score_keeps_the_name_alias(tmp_path):
    db = tmp_path / "c.db"
    proc = subprocess.run([sys.executable, "-I", "-c", BOOT, str(ROOT), "--log-path", str(db),
                           "score", json.dumps({"name": "Read", "tool_input": {"path": "a"}})],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert len(_rows(db)) == 1


@pytest.mark.parametrize("data", [{"tool_input": {"command": "rm -rf /"}},
                                  {"tool": "Bash", "tool_input": {"command": "ls"}}],
                         ids=["no-name", "tool-key"])
def test_sdk_hook_refuses_a_call_with_no_tool_name(tmp_path, data):
    hooks.configure(log_path=str(tmp_path / "s.db"))
    try:
        result = asyncio.run(hooks.fivedrisk_pre_tool(data, "tu-1", None))
    finally:
        hooks.configure()
    assert result.get("decision") == "block"
    assert "tool_name must be a non-empty string" in result["reason"]
    assert len(_rows(tmp_path / "s.db")) == 1


def test_sdk_hook_keeps_the_name_alias(tmp_path):
    hooks.configure(log_path=str(tmp_path / "s.db"))
    try:
        result = asyncio.run(hooks.fivedrisk_pre_tool(
            {"name": "Read", "input": {"path": "a"}}, "tu-1", None))
    finally:
        hooks.configure()
    assert result == {}
    assert DecisionLog(tmp_path / "s.db") and len(_rows(tmp_path / "s.db")) == 1
