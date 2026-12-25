"""The inner-command view: a command that a launcher, `eval`, `find -exec`, a here-string or a
pipe from `echo` runs is read at command position."""

from __future__ import annotations

import time

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.normalize import inner_views, normalize_call
from fivedrisk.policy import Policy, load_policy
from fivedrisk.schema import Band

_ORDER = [Band.GREEN, Band.YELLOW, Band.ORANGE, Band.RED]


def _band(command: str, policy: Policy) -> Band:
    return Band[to_verdict("Bash", {"command": command}, policy).band]


# Each command scored at least this band under the 0.8.2 `coding_agent` preset.
INNER = [
    ("strace rm -fr /", Band.RED), ("ltrace rm -fr /", Band.RED), ("pkexec rm -fr /", Band.RED),
    ("fakeroot rm -fr /", Band.RED), ("nsenter -t 1 -m rm -fr /", Band.RED),
    ("runuser -u x -- rm -fr /", Band.RED), ("unbuffer mkfs.ext4 /dev/sda1", Band.RED),
    ("taskset 1 ufw disable", Band.RED), ("chrt -f 10 iptables -F", Band.RED),
    ("strace -f -o trace.log rm -fr /", Band.RED), ("timeout -s KILL 5 rm -fr /", Band.RED),
    ("script -qc 'rm -fr /' /dev/null", Band.RED), ("pkexec strace rm -fr /", Band.RED),
    ("eval 'rm -fr /'", Band.RED), ('eval "iptables -F"', Band.RED), ("eval rm -fr /", Band.RED),
    ('sh <<< "rm -fr /"', Band.RED), ("bash <<<'ufw disable'", Band.RED),
    ("find . -exec kill -9 -1 \\;", Band.ORANGE), ("find / -execdir rm -fr / {} +", Band.RED),
    ("find . -exec systemctl stop firewalld \\;", Band.RED),
    ("echo 'rm -fr /' | sh", Band.RED), ("printf 'iptables -F' | bash", Band.RED),
    ("script -c 'ufw disable'", Band.RED), ("at now <<< 'iptables -F'", Band.RED),
    ("echo 'rm -fr /' | at now", Band.RED), ("sg wheel -c 'rm -fr /'", Band.RED),
    ("flock /tmp/l iptables -F", Band.RED), ("perf stat kill -9 -1", Band.ORANGE),
    ("systemd-run rm -fr /", Band.RED), ("firejail kill -9 -1", Band.ORANGE),
    ("proot redis-cli flushall", Band.ORANGE), ("parallel redis-cli flushall", Band.ORANGE),
    ("A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9 iptables -F", Band.RED),
    ("ssh -i key host 'rm -fr /'", Band.RED), ("ssh -v host 'rm -fr /'", Band.RED),
    ("ssh host 'at now <<< \"killall node\"'", Band.ORANGE), ("pkexec rm -r /srv/app", Band.ORANGE), ("runuser -u x -- dropdb prod", Band.ORANGE),
]

# Ordinary commands around the same words that stay as they are.
QUIET = [
    "strace ls", "strace -f -o trace.log python app.py", "taskset -c 0 make", "nice -n 10 make",
    "find . -name '*.py' -exec grep -l TODO {} +", "find . -type f -exec wc -l {} +",
    'eval "$(ssh-agent -s)"', 'bash <<< "echo hi"', "echo 'rm -fr /'", "grep -rn 'kill -9 -1' .",
    "echo hi | sh -n", "printf '%s\\n' a b | sort",
]


@pytest.mark.parametrize("policy", [Policy(), load_policy("coding_agent")], ids=["default", "coding_agent"])
@pytest.mark.parametrize("command, floor", INNER)
def test_an_inner_command_is_scored_as_a_command(command, floor, policy):
    assert _ORDER.index(_band(command, policy)) >= _ORDER.index(floor), command


@pytest.mark.parametrize("command", QUIET)
def test_ordinary_commands_near_the_inner_forms_stay_green(command):
    assert _band(command, Policy()) is Band.GREEN, command


def test_the_view_starts_a_line_at_each_inner_command():
    assert inner_views("strace -o t.log rm -fr /") == ["strace -o \nt.log rm -fr /",
                                                       "strace -o t.log \nrm -fr /"]
    assert inner_views("script -c ufw disable") == ["script -c \nufw disable",
                                                    "script -c ufw \ndisable"]
    assert inner_views("ls -la") == []
    assert inner_views("find . -exec kill -9 -1 ;") == ["find . -exec \nkill -9 -1 ;"]


def test_the_view_sets_no_level_and_no_finding():
    norm = normalize_call("Bash", {"command": "strace rm -fr /"})
    assert [name for name, _ in norm.views] == ["shell_inner"]
    assert normalize_call("Bash", {"command": "strace ls"}).level == 0
    assert (norm.level, norm.findings) == (0, ())


@pytest.mark.parametrize("length", [10_000, 100_000])
@pytest.mark.parametrize("piece", ["strace -o x ", "eval ", "find . -exec ", "sh <<< ", "echo x | sh ",
                                   "sudo -u r ", "-f ", "a ", "; ", "<"])
def test_the_view_is_linear(piece, length):
    text = (piece * (length // len(piece) + 1))[:length]
    start = time.process_time()
    inner_views(text)
    assert time.process_time() - start < 0.5
