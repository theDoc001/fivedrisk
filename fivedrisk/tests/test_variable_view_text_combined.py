"""The variable view also gets the text normalization, and it stays inside a size and time bound."""

from __future__ import annotations

import random
import time

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.normalize import normalize_call, text_view
from fivedrisk.shell_view import shell_view
from fivedrisk.policy import Policy

def band(tmp_path, command):
    log = DecisionLog(tmp_path / "v.db")
    return str(to_verdict("Bash", {"command": command}, Policy(), log=log).scored_action.band.value)


@pytest.mark.parametrize("command", [
    "X=rm; $X -rf /",
    "X=rm; $X -rf /",
    "X=r​m; $X -rf /",
    "X=r⁠m; ${X} -rf /",
    "X=rm; $X​ -rf /",
])
def test_invisible_or_odd_space_inside_a_variable_word_still_scores_as_rm(tmp_path, command):
    assert band(tmp_path, command) == band(tmp_path, "rm -rf /") == "RED"


def test_extra_view_is_appended_after_the_existing_views():
    n = normalize_call("Bash", {"command": "X=rm; $X -rf /"})
    names = [name for name, _ in n.views]
    assert names.count("shell_variables") >= 1
    assert names == sorted(names, key=["shell", "shell_variables", "text"].index)


def test_existing_views_are_unchanged_on_generated_commands():
    """Every view the old code built is still built, unchanged; the new code only adds one."""
    rng = random.Random(7)
    words = ["rm", "ls", "git", "cat", "curl", "sh", "-rf", "/", "-l", "a.txt", "$X", "${X}", "'x'",
             "\u00a0", "\u200b", ";", "&&", "|", "X=rm", "X=ls", "Y=-rf"]
    for _ in range(2000):
        command = " ".join(rng.choice(words) for _ in range(rng.randint(1, 8)))
        views = dict()
        for name, value in normalize_call("Bash", {"command": command}).views:
            views.setdefault(name, value)
        shell = shell_view(command)[0]
        if shell != command:
            assert views["shell"]["command"] == shell, command
        variables = shell_view(command, variables=True)[0]
        if variables not in (command, shell):
            assert views["shell_variables"]["command"] == variables, command
        if text_view(command)[0] != command:
            assert "text" in views, command


@pytest.mark.parametrize("command", [
    ";".join(["x"] * 49000) + "; X=a; $X",
    "X=a;" * 24000,
    "X=a; " + "'a'" * 30000,
    "X=a; " + "\\" * 90000,
    "$X " * 24000 + "X=a",
])
def test_variable_view_cpu_time_on_large_commands(command):
    start = time.process_time()
    normalize_call("Bash", {"command": command[:98000]})
    assert time.process_time() - start < 2.0


def test_over_the_size_bound_gives_up_with_normalizer_bound():
    n = normalize_call("Bash", {"command": "X=rm; $X -rf /" + " " * 100_001})
    assert n.bound and "normalizer_bound" in n.findings
