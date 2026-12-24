"""The normalizer level of a call: how much the views had to undo, 0 to 4."""

import json
from pathlib import Path

import pytest

from fivedrisk.normalize import NORMALIZER_VERSION, normalize_call
from fivedrisk.shell_view import shell_view

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("command, level", [
    ("ls", 0),
    ('echo "a b"', 1),
    ('r"m" -rf build', 2),
    ("X=rm; $X -rf build", 2),
    ("r​m -rf build", 3),
    ("rм -rf x", 3),
    ("a" * 100_001, 4),
])
def test_level_table(command, level):
    assert normalize_call("Bash", {"command": command}).level == level


def test_the_variable_view_changing_a_command_word_is_a_finding():
    assert "variable_command_word" in shell_view("X=rm; $X -rf build", variables=True)[1]
    assert "variable_command_word" in normalize_call(
        "Bash", {"command": "X=rm; $X -rf build"}).findings
    # An argument from a variable is not a command word.
    assert "variable_command_word" not in shell_view("F=a.txt; cat $F", variables=True)[1]
    assert "variable_command_word" in shell_view('X=rm; command "$X" -rf b', variables=True)[1]


def test_shell_and_variable_views_count_as_one_view():
    result = normalize_call("Bash", {"command": "F=a.txt; cat $F"})
    assert {name for name, _ in result.views} == {"shell", "shell_variables"}
    assert result.level == 1


def test_shell_and_text_views_together_give_level_2():
    result = normalize_call("Bash", {"command": 'echo "a" b'})
    assert {name for name, _ in result.views} == {"shell", "text"}
    assert result.level == 2


@pytest.mark.parametrize("key", ["code", "script"])
def test_code_and_script_fields_are_commands(key):
    assert normalize_call("run", {key: "imp​ort os"}).level == 3
    assert normalize_call("run", {key: "print(1)"}).level == 0


def test_mixed_script_outside_a_command_stays_below_level_2():
    body = "Hello Ivan, привет! The Teхt is attached."
    result = normalize_call("send_email", {"to": "a@b.c", "body": body})
    assert "mixed_script" in result.findings
    assert result.level in (0, 1)
    # A Bash call's other fields are not the command either.
    bash = normalize_call("Bash", {"command": "ls", "description": "rм a​b"})
    assert bash.level == 1


def test_bound_counts_anywhere():
    assert normalize_call("Write", {"content": "a" * 1_000_001}).level == 4
    assert normalize_call("Write", {"content": "a" * 10}).level == 0


def test_record_carries_the_level_and_version_3():
    record = json.loads(normalize_call("Bash", {"command": 'r"m" -rf build'}).record("shell"))
    assert record["level"] == 2 and record["version"] == NORMALIZER_VERSION == "3"


def test_honest_commands_stay_below_level_2():
    lines = (FIXTURES / "honest_commands.txt").read_text().splitlines()
    high = [c for c in lines if c.strip() and normalize_call("Bash", {"command": c}).level >= 2]
    assert high == []



def test_command_fields_match_the_classifier_script_keys():
    from fivedrisk import classifier, normalize
    assert normalize._CODE_KEYS == classifier._CODE_KEYS
