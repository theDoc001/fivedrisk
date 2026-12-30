"""`fivedrisk score` refuses a payload whose arguments sit under a key it does not read."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BOOT = ("import sys; sys.path.insert(0, sys.argv.pop(1)); sys.argv[0] = 'fivedrisk'; "
        "from fivedrisk.cli import main; main()")


def _run(tmp_path, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-c", BOOT, str(ROOT),
                           "--log-path", str(tmp_path / "c.db"), *argv],
                          capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("key", ["arguments", "args", "params", "parameters", "input"])
def test_score_blocks_arguments_under_an_unknown_key(tmp_path, key):
    raw = json.dumps({"tool_name": "Bash", key: {"command": "rm -rf /"}})
    out = _run(tmp_path, "score", "--dry-run", raw)
    assert out.returncode == 2, out.stdout + out.stderr
    assert "[5D BLOCK]" in out.stderr
    assert f"unknown top-level key '{key}'" in out.stderr
    assert "tool_input" in out.stderr and "tool_name" in out.stderr
    assert "GREEN" not in out.stdout


@pytest.mark.parametrize("raw, code", [
    ({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, 2),
    ({"tool_name": "Bash", "command": "rm -rf /"}, 2),
    ({"tool_name": "Read", "tool_input": {"file_path": "a"}, "session_id": "s",
      "hook_event_name": "PreToolUse", "cwd": "/tmp"}, 0),
    ({"tool_name": "Read", "file_path": "a"}, 0),
    ({"tool_name": "Read", "tool_input": {"file_path": "a"}, "input": "x", "args": []}, 0),
])
def test_score_keeps_the_accepted_shapes(tmp_path, raw, code):
    out = _run(tmp_path, "score", "--dry-run", json.dumps(raw))
    assert out.returncode == code, out.stdout + out.stderr
    assert "unknown top-level key" not in out.stderr


def test_score_help_shows_the_input_shape(tmp_path):
    out = _run(tmp_path, "score", "--help")
    assert out.returncode == 0
    assert '"tool_input"' in out.stdout
    assert "fivedrisk score '{\"tool_name\": \"Bash\"" in out.stdout


def test_log_help_says_where_the_rule_and_reason_are(tmp_path):
    out = _run(tmp_path, "log", "--help")
    assert out.returncode == 0
    assert "fivedrisk --format json log" in out.stdout
    assert "rule_id" in out.stdout and "rationale" in out.stdout
