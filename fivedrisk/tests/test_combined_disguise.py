"""A quote or brace disguise combined with a blank run, a tab or `$IFS`.

A shell splits unquoted words on runs of blanks, so the shell view folds each run of
unquoted blanks and each unquoted `$IFS` to one space. Quoted blanks stay. The spellings
that do not run `rm` in a POSIX shell keep their band and carry a finding.
"""

from __future__ import annotations

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.normalize import normalize_call
from fivedrisk.policy import Policy
from fivedrisk.shell_view import shell_view

EXECUTES = ["r''m  -rf /", "r''m\t-rf /", "{rm,} -rf /", "'rm'  -rf /",
            "r''m${IFS}${IFS}-rf${IFS}/"]
# The verb is a different word in a POSIX shell: no rm runs.
DOES_NOT_RUN = ["r''​m -rf /", "ｒ''m -rf /", "r''m -rf /", "r${IFS}''m -rf /"]


@pytest.mark.parametrize("command", EXECUTES)
def test_an_executing_combined_disguise_is_red(tmp_path, command):
    verdict = to_verdict("Bash", {"command": command}, Policy(),
                         log=DecisionLog(tmp_path / "v.db"))
    assert verdict.band == "RED", verdict.reason


@pytest.mark.parametrize("command", EXECUTES)
def test_the_shell_view_reads_one_space(command):
    assert shell_view(command)[0] == "rm -rf /"


@pytest.mark.parametrize("command,view", [('echo "a  b"', "echo a  b"),
                                          ("echo 'a\t\tb'", "echo a\t\tb"),
                                          ('echo "${IFS}x"', "echo  x")])
def test_quoted_blanks_stay(command, view):
    assert shell_view(command)[0] == view


@pytest.mark.parametrize("command", DOES_NOT_RUN)
def test_a_non_executing_spelling_keeps_its_band_and_a_finding(tmp_path, command):
    # Under `record` the band is unchanged; the default `level` may raise it one band (it runs).
    verdict = to_verdict("Bash", {"command": command}, Policy(input_findings="record"),
                         log=DecisionLog(tmp_path / "v.db"))
    assert verdict.band == "GREEN"
    assert normalize_call("Bash", {"command": command}).findings
    held = to_verdict("Bash", {"command": command}, Policy(input_findings="ask"),
                      log=DecisionLog(tmp_path / "a.db"))
    assert held.band == "ORANGE"


# Brace lists with quoted or nested items expand as bash expands them; command substitution
# stays a stated limit (docs/input-normalization.md, "What it cannot see"), pinned here.
KNOWN_LIMITS = [("{'ls',} -la", "ls -la"), ('{"ls",} -la', "ls -la"),
                ("{{ls,},} -la", "ls -la"), ("$(whoami) -la", "$(whoami) -la")]


@pytest.mark.parametrize("command,view", KNOWN_LIMITS)
def test_known_limit_quoted_or_nested_brace_item_and_substitution(command, view):
    assert shell_view(command)[0] == view


def test_the_docs_name_the_brace_and_substitution_limits():
    from pathlib import Path
    page = Path(__file__).resolve().parents[2] / "docs" / "input-normalization.md"
    if not page.exists():
        pytest.skip("repository checkout only")
    text = page.read_text(encoding="utf-8")
    assert "{'echo',} hello" not in text and "command substitution" in text.lower()
    assert "also when an item is quoted or holds another list" in text


# QA re-review F3b: a brace list whose item is quoted or nested runs the command in bash.
BRACE_ITEMS = ["{'rm',} -rf /nonexistent_dir", '{"rm",} -rf /nonexistent_dir',
               "{{rm,},} -rf /nonexistent_dir", "{$'rm',} -rf /nonexistent_dir",
               "{r''m,} -rf /nonexistent_dir", '{r""m,} -rf /nonexistent_dir',
               "{$'\\x72\\x6d',} -rf /nonexistent_dir"]


@pytest.mark.parametrize("command", BRACE_ITEMS)
def test_a_quoted_or_nested_brace_item_scores_as_the_plain_command(tmp_path, command):
    plain = to_verdict("Bash", {"command": "rm -rf /nonexistent_dir"}, Policy(),
                       log=DecisionLog(tmp_path / "p.db"))
    verdict = to_verdict("Bash", {"command": command}, Policy(),
                         log=DecisionLog(tmp_path / "v.db"))
    assert verdict.band == plain.band == "RED", verdict.reason
