"""The plugin hook launcher: one shell script, fail closed, same results as the inline command it replaces."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

import pytest

DEV = Path(__file__).resolve().parents[2]
PLUGIN = DEV / "fivedrisk-plugin"
SCRIPT = PLUGIN / "scripts" / "run_hook.sh"
HOOKS = json.loads((PLUGIN / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
HANDLERS = {phase: HOOKS[phase][0]["hooks"][0] for phase in ("PreToolUse", "PostToolUse")}
MODE = {"PreToolUse": "pre", "PostToolUse": "post"}

# The inline command shipped up to 0.7.3, kept here as the reference for the differential test.
LEGACY = (
    'if [ -z "${FIVEDRISK_PYTHON:-}" ] || [ -z "${CLAUDE_PLUGIN_ROOT:-}" ] || [ -z "${FIVEDRISK_AUDIT_PATH:-}" ]; '
    'then echo "fivedrisk: required hook environment is unset; blocking" >&2; exit 2; fi; '
    '"$FIVEDRISK_PYTHON" -I "$CLAUDE_PLUGIN_ROOT/scripts/run_hook.py" %s || exit 2'
)


def _run(command: str, payload: str, cwd: Path, **env_updates) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "FIVEDRISK_PYTHON": sys.executable,
        "CLAUDE_PLUGIN_ROOT": str(PLUGIN),
        "FIVEDRISK_AUDIT_PATH": str((cwd / "audit.db").resolve()),
    }
    for key, value in env_updates.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return subprocess.run(command, shell=True, input=payload, cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("phase", ["PreToolUse", "PostToolUse"])
def test_hook_command_is_one_script_call_and_fails_closed(phase):
    handler = HANDLERS[phase]
    assert handler["type"] == "command"
    assert handler["command"] == f'sh "${{CLAUDE_PLUGIN_ROOT}}/scripts/run_hook.sh" {MODE[phase]} || exit 2'
    assert handler["onFailure"] == "block"
    assert re.findall(r"\$\{?(\w+)", handler["command"]) == ["CLAUDE_PLUGIN_ROOT"]
    assert HOOKS[phase][0]["matcher"] == "*"


def test_launcher_is_plain_sh_and_needs_no_executable_bit():
    assert subprocess.run(["sh", "-n", str(SCRIPT)]).returncode == 0
    text = SCRIPT.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh\n")
    assert "set -e" not in text and "set -u" not in text and "$(" not in text and "`" not in text
    assert not SCRIPT.stat().st_mode & stat.S_IXUSR


CASES = {
    "green_read": {"tool_name": "Read", "tool_input": {"file_path": "/tmp/notes.txt"}, "session_id": "s1"},
    "red_bash": {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}, "session_id": "s1"},
}


@pytest.mark.parametrize("phase", ["PreToolUse", "PostToolUse"])
@pytest.mark.parametrize("case", sorted(CASES) + ["bad_json"])
def test_launcher_gives_the_same_result_as_the_inline_command(phase, case, tmp_path):
    payload = "{not-json" if case == "bad_json" else json.dumps(CASES[case] | {"hook_event_name": phase})
    (tmp_path / "old").mkdir()
    (tmp_path / "new").mkdir()
    old = _run(LEGACY % MODE[phase], payload, tmp_path / "old")
    new = _run(HANDLERS[phase]["command"], payload, tmp_path / "new")
    assert (new.returncode, new.stdout, new.stderr) == (old.returncode, old.stdout, old.stderr)


@pytest.mark.parametrize("phase", ["PreToolUse", "PostToolUse"])
@pytest.mark.parametrize("missing", ["FIVEDRISK_PYTHON", "FIVEDRISK_AUDIT_PATH"])
def test_unset_setting_blocks_with_the_same_message(phase, missing, tmp_path):
    out = _run(HANDLERS[phase]["command"], json.dumps(CASES["green_read"]), tmp_path, **{missing: None})
    assert out.returncode == 2
    assert out.stderr.strip() == "fivedrisk: required hook environment is unset; blocking"


def test_unset_plugin_root_blocks_without_relying_on_the_host(tmp_path):
    """The command cannot find the script. Its own `|| exit 2` refuses; onFailure: block is the second guard."""
    out = _run(HANDLERS["PreToolUse"]["command"], json.dumps(CASES["green_read"]), tmp_path, CLAUDE_PLUGIN_ROOT=None)
    assert out.returncode == 2
    assert HANDLERS["PreToolUse"]["onFailure"] == "block"


@pytest.mark.parametrize("status", [1, 3, 137])
def test_any_interpreter_failure_becomes_exit_2(status, tmp_path):
    fake = tmp_path / "fake-python"
    fake.write_text(f"#!/bin/sh\nexit {status}\n")
    fake.chmod(0o755)
    out = _run(HANDLERS["PreToolUse"]["command"], "{}", tmp_path, FIVEDRISK_PYTHON=str(fake))
    assert out.returncode == 2


def test_missing_interpreter_blocks(tmp_path):
    out = _run(HANDLERS["PreToolUse"]["command"], "{}", tmp_path, FIVEDRISK_PYTHON=str(tmp_path / "no-such-python"))
    assert out.returncode == 2


def test_interpreter_success_passes_stdout_through_unchanged(tmp_path):
    fake = tmp_path / "fake-python"
    fake.write_text('#!/bin/sh\nprintf \'{"ok": true}\\n\'\nexit 0\n')
    fake.chmod(0o755)
    out = _run(HANDLERS["PreToolUse"]["command"], "{}", tmp_path, FIVEDRISK_PYTHON=str(fake))
    assert (out.returncode, out.stdout) == (0, '{"ok": true}\n')
