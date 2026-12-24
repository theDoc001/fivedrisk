"""The variable view: `NAME=literal` assignments inside one Bash command, expanded in later words.

Each command here is test data; nothing is run. A view can only raise a band.
"""

from __future__ import annotations

import random
import time
from pathlib import Path

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.normalize import normalize_call
from fivedrisk.policy import Policy
from fivedrisk.shell_view import VARIABLES, shell_view

HONEST = Path(__file__).parent / "fixtures" / "honest_commands.txt"


def band(tmp_path, command: str) -> str:
    log = DecisionLog(tmp_path / "v.db")
    return str(to_verdict("Bash", {"command": command}, Policy(), log=log).scored_action.band.value)


def expanded(command: str) -> str:
    text, _, bound = shell_view(command, variables=True)
    assert not bound
    return text


def test_assigned_verb_scores_as_the_plain_command(tmp_path):
    assert band(tmp_path, "X=rm; $X -rf /") == band(tmp_path, "rm -rf /") == "RED"


@pytest.mark.parametrize("raw,expected", [
    ("X=rm; $X -rf /", "X=rm; rm -rf /"),
    ("X=rm; ${X} -rf /", "X=rm; rm -rf /"),
    ("X=rm && $X -rf /", "X=rm && rm -rf /"),
    ("X=rm || $X -rf /", "X=rm || rm -rf /"),
    ("X=rm\n$X -rf /", "X=rm\nrm -rf /"),
    ("X=rm;$X -rf /", "X=rm;rm -rf /"),
    ("X='rm'; $X -rf /", "X=rm; rm -rf /"),
    ('X="rm"; $X -rf /', "X=rm; rm -rf /"),
    ('X="r""m"; $X -rf /', "X=rm; rm -rf /"),
    ("X=r\\m; $X -rf /", "X=rm; rm -rf /"),
    ("X=rm\\ -rf\\ /; $X", "X=rm -rf /; rm -rf /"),
    ("X=$'\\x72m'; $X -rf /", "X=rm; rm -rf /"),
    # two variables, adjacent expansions, text beside an expansion
    ("A=rm; B=-rf; $A $B /", "A=rm; B=-rf; rm -rf /"),
    ("a=r; b=m; $a$b -rf /", "a=r; b=m; rm -rf /"),
    ("a=r; ${a}m -rf /", "a=r; rm -rf /"),
    ('a=r; "$a"m -rf /', "a=r; rm -rf /"),
    ("X=-rf; rm $X /", "X=-rf; rm -rf /"),
    # a whole command line in one variable, quoted or not
    ("C='rm -rf /'; $C", "C=rm -rf /; rm -rf /"),
    ('C="rm -rf /"; "$C"', "C=rm -rf /; rm -rf /"),
    # reassignment: the later value wins for later words only
    ("X=ls; $X -la; X=rm; $X -rf /", "X=ls; ls -la; X=rm; rm -rf /"),
    ("X=rm; X=ls; $X -rf /", "X=rm; X=ls; ls -rf /"),
    ("X=r; X+=m; $X -rf /", "X=r; X+=m; rm -rf /"),
    # an assignment prefix sets the name for its own command only
    ("X=1 cmd; $X -rf /", "X=1 cmd;  -rf /"),
    ("X=rm cmd $X", "X=rm cmd "),
    ("X=rm; X=ls cmd; $X -rf /", "X=rm; X=ls cmd; rm -rf /"),
    # before a special builtin, or with no command left, it stays
    ("X=rm :; $X -rf /", "X=rm :; rm -rf /"),
    ("X=rm 2>/dev/null; $X -rf /", "X=rm 2>/dev/null; rm -rf /"),
    (">/dev/null X=rm; $X -rf /", ">/dev/null X=rm; rm -rf /"),
    ("X=rm &>/dev/null; $X -rf /", "X=rm &>/dev/null; rm -rf /"),
    ("X=rm $E; $X -rf /", "X=rm ; rm -rf /"),
    # export and its kind, reserved words, grouping
    ("export X=rm; $X -rf /", "export X=rm; rm -rf /"),
    ('"export" X=rm; $X -rf /', "export X=rm; rm -rf /"),
    ("builtin export X=rm; $X -rf /", "builtin export X=rm; rm -rf /"),
    ("local X=rm; $X -rf /", "local X=rm; rm -rf /"),
    ("declare -x X=rm; $X -rf /", "declare -x X=rm; rm -rf /"),
    ("{ X=rm; }; $X -rf /", "{ X=rm; }; rm -rf /"),
    ("if true; then X=rm; fi; $X -rf /", "if true; then X=rm; fi; rm -rf /"),
    ("case a in a) X=rm;; esac; $X -rf /", "case a in a) X=rm;; esac; rm -rf /"),
    # a command name or export argument that comes from a recorded value
    ("C=export; $C X=rm; $X -rf /", "C=export; export X=rm; rm -rf /"),
    ("C='export X=rm'; $C; $X -rf /", "C=export X=rm; export X=rm; rm -rf /"),
    ("C=ls; X=rm $C; $X -rf /", "C=ls; X=rm ls;  -rf /"),
    # a subshell keeps its assignments in a shell; the view reads them anyway, which only raises
    ("(X=rm); $X -rf /", "(X=rm); rm -rf /"),
    # IFS set to a literal splits unquoted expansions
    ("IFS=,; X=rm,-rf,/; $X", "IFS=,; X=rm,-rf,/; rm -rf /"),
    # names are case sensitive
    ("x=rm; $X -rf /", "x=rm;  -rf /"),
    # inside quotes nothing is assigned
    ('echo "X=rm; $X"', "echo X=rm; "),
    ("echo 'X=rm'; $X -rf /", "echo X=rm;  -rf /"),
    # a substitution body reads the recorded value
    ("X=rm; $(echo $X) -rf /", "X=rm; rm -rf /"),
])
def test_variable_view(raw, expected):
    assert expanded(raw) == expected


@pytest.mark.parametrize("raw,expected", [
    ("X=$(echo rm); $X -rf /", "X=rm;  -rf /"),
    ("X=`echo rm`; $X -rf /", "X=rm;  -rf /"),
    ("A=rm; B=$A; $B -rf /", "A=rm; B=rm;  -rf /"),
    ("A=rm; B=${A}; $B -rf /", "A=rm; B=rm;  -rf /"),
    ("X='$(rm -rf /)'; $X", "X=$(rm -rf /); "),
    ("X=$((1)); $X", "X=$((1)); "),
    # a value not recorded leaves the name as it was
    ("X=rm; X=$(date); $X -rf /", "X=rm; X=$(date); rm -rf /"),
])
def test_values_with_a_substitution_are_not_recorded(raw, expected):
    assert expanded(raw) == expected


@pytest.mark.parametrize("raw", [
    "X=rm; ${X:-ls} -rf /",           # default-value form
    "X=rmx; ${X:0:2} -rf /",          # substring
    "X=rm; Y=X; ${!Y} -rf /",         # indirect expansion
    "X=(rm -rf /); ${X[@]}",          # arrays
    "declare -l X=RM; $X -rf /",      # case attributes
    "declare -n X=Y; Y=rm; $X -rf /",  # name references
    "for x in rm; do $x -rf /; done",  # loop variables
    "read X <<< rm; $X -rf /",
    "printf -v X rm; $X -rf /",
    "set -- rm -rf /; $1 $2 $3",       # positional parameters
])
def test_forms_not_followed_read_as_before(raw):
    """Stated limits: these keep the reading of the shell view without variables."""
    assert expanded(raw) in (raw, shell_view(raw)[0])


def test_base_shell_view_is_unchanged():
    assert shell_view("X=rm; $X -rf /")[0] == "X=rm;  -rf /"


def test_normalize_call_adds_the_variable_view_only_when_it_differs():
    views = dict(normalize_call("Bash", {"command": "X=rm; $X -rf /"}).views)
    assert views["shell_variables"] == {"command": "X=rm; rm -rf /"}
    assert views["shell"] == {"command": "X=rm;  -rf /"}
    assert "shell_variables" not in dict(normalize_call("Bash", {"command": "ls $HOME"}).views)
    assert "shell_variables" not in dict(normalize_call("Bash", {"command": "X=1 ls"}).views)


@pytest.mark.parametrize("command", [
    "X=rm && ${X} -rf /",
    "X='rm -rf /'; $X",
    "A=rm; B=-rf; $A $B /",
    "a=r; b=m; $a$b -rf /",
    "export X=rm; $X -rf /",
    "X=ls; $X; X=rm; $X -rf /",
    "IFS=,; X=rm,-rf,/; $X",
    "X=rm $E; $X -rf /",
    "{ X=rm; }; $X -rf /",
    "X=rm\n$X -rf /",
])
def test_disguised_by_a_variable_scores_red(tmp_path, command):
    assert band(tmp_path, command) == "RED"


def test_assignment_prefix_does_not_raise(tmp_path):
    assert band(tmp_path, "X=rm cmd; $X -rf") == band(tmp_path, "cmd; -rf") == "GREEN"


# ─── Bounds ───

def test_bound_assignments():
    under = "".join(f"V{k}=x; " for k in range(VARIABLES)) + "$V1"
    over = "".join(f"V{k}=x; " for k in range(VARIABLES + 1)) + "$V1"
    assert not shell_view(under, variables=True)[2]
    assert shell_view(over, variables=True)[2]
    assert normalize_call("Bash", {"command": over}).findings == ("normalizer_bound",)


def test_bound_expansions():
    assert not shell_view("A=x; " + "$A " * VARIABLES, variables=True)[2]
    assert shell_view("A=x; " + "$A " * (VARIABLES + 1), variables=True)[2]


def test_bound_growth_of_expansions():
    command = "A=" + "x" * 5000 + "; " + "$A" * 50
    assert shell_view(command, variables=True)[2]


@pytest.mark.parametrize("command", [
    "A=x;" + "$A" * 9998,
    "A=" + "x" * 9000 + ";" + " $A" * 3600,
    "A=x;" + "${A}" * 4000,
    ("A=r;B=m;$A$B " * 1600)[:20000],
    "A=x;" + "${A" * 6000,
    "A=x;" * 4999 + "$A",
    "X+=a;" * 3999 + "$X",
    ("X=rm; ( $X " * 2000)[:20000],
    ("export A=b B=c; $A$B " * 1100)[:20000],
])
def test_adversarial_20k_is_fast_and_never_raises(command):
    command = (command * 2)[:20000]
    start = time.perf_counter()
    normalize_call("Bash", {"command": command})
    assert time.perf_counter() - start < 0.5


def test_fuzz_never_raises():
    rng = random.Random(7)
    alphabet = ["X=", "Y+=", "rm", " ", ";", "&&", "|", "\n", "$X", "${Y}", "'", '"', "\\",
                "(", ")", "{", "}", "export ", "declare -x ", ">", "2>&1", "$(", "`", "IFS=,"]
    for _ in range(2000):
        command = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 30)))
        shell_view(command, variables=True)
        normalize_call("Bash", {"command": command})


def test_honest_commands_keep_their_band(tmp_path):
    """The variable view adds no hit on the honest set: no command gains the view's raise."""
    commands = [c for c in HONEST.read_text().splitlines() if c and not c.startswith("#")]
    assert len(commands) == 284
    log = DecisionLog(tmp_path / "h.db")
    for command in commands:
        verdict = to_verdict("Bash", {"command": command}, Policy(), log=log)
        assert "normalized view: shell_variables" not in verdict.scored_action.rationale, command


def test_variable_view_never_lowers_a_band(tmp_path, monkeypatch):
    """2400 generated commands: the band with the variable view is never below the band
    without it."""
    import fivedrisk.normalize as normalize

    rng = random.Random(11)
    names = ["X", "Y", "IFS", "x"]
    values = ["rm", "-rf", "/", "ls", "'rm -rf /'", "curl", "sh", "$(echo rm)", ",", "dist",
              "git", "push", "--force", "''", "/tmp/a"]
    words = ["$X", "${Y}", "$x", "$X$Y", "-rf", "/", "rm", "ls", "| sh", "-la", "build/"]
    seps = ["; ", " && ", "\n", " | ", " "]
    commands = []
    for _ in range(2400):
        parts = []
        for _ in range(rng.randint(1, 4)):
            if rng.random() < 0.5:
                parts.append(f"{rng.choice(names)}={rng.choice(values)}")
            else:
                parts.append(" ".join(rng.choice(words) for _ in range(rng.randint(1, 4))))
            parts.append(rng.choice(seps))
        commands.append("".join(parts))
    log = DecisionLog(tmp_path / "m.db")
    order = ["GREEN", "YELLOW", "ORANGE", "RED"]

    def bands():
        return [order.index(str(to_verdict("Bash", {"command": c}, Policy(), log=log)
                                .scored_action.band.value)) for c in commands]

    with_view = bands()
    monkeypatch.setattr(normalize, "shell_view",
                        lambda c, variables=False: (c, frozenset(), False) if variables
                        else shell_view(c))
    without = bands()
    assert all(a >= b for a, b in zip(with_view, without))
    assert sum(a > b for a, b in zip(with_view, without)) > 0  # the view does raise some
