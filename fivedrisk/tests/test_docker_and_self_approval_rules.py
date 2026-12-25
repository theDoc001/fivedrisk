"""The four docker rules, the self-approval rule, and five everyday commands held by a content
pattern today."""

from __future__ import annotations

import re
import time

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.command_rules import DEFAULT_BASH_OVERRIDES, DEFAULT_BASH_RULE_IDS
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy

# A policy that turns the plain `docker` rule off, as the coding profiles will.
NO_PLAIN_DOCKER = Policy(bash_overrides={**{k: dict(v) for k, v in DEFAULT_BASH_OVERRIDES.items()},
                                         "docker": {}})


def _verdict(command: str, policy: Policy, tmp_path):
    return to_verdict("Bash", {"command": command}, policy, log=DecisionLog(tmp_path / "d.db"))


def _pattern(name: str) -> str:
    return next(p for p, i in DEFAULT_BASH_RULE_IDS.items() if i == f"shell.{name}")


@pytest.mark.parametrize("command", [
    "docker ps", "docker build .", "docker compose up -d", 'docker run --rm -v "$PWD":/app img',
    "docker logs -f web", "docker run -v ./data:/data img", "docker compose down",
    "docker system prune -f", "docker run --network mynet img", "docker exec web curl -H 'A: b' x",
])
def test_everyday_docker_is_green_without_the_plain_rule(command, tmp_path):
    assert _verdict(command, NO_PLAIN_DOCKER, tmp_path).band == "GREEN"


@pytest.mark.parametrize("command, rule", [
    ("docker run --privileged img", "docker_privileged"),
    ("docker run --cap-add=SYS_ADMIN img", "docker_privileged"),
    ("docker run --pid=host img", "docker_privileged"),
    ("docker run --network host img", "docker_privileged"),
    ("docker run --security-opt seccomp=unconfined img", "docker_privileged"),
    ("docker run --device /dev/sda img", "docker_privileged"),
    ("docker run -v /:/host img", "docker_host_mount"),
    ("docker run -v /var/run/docker.sock:/var/run/docker.sock img", "docker_host_mount"),
    ("docker run -v ~/.ssh:/root/.ssh img", "docker_host_mount"),
    ("docker run -v /etc:/etc:ro img", "docker_host_mount"),
    ("docker run --mount type=bind,source=/,target=/host img", "docker_host_mount"),
    ("docker -H tcp://10.0.0.5:2375 ps", "docker_remote_daemon"),
    ("docker --host=ssh://build ps", "docker_remote_daemon"),
    ("docker --context prod ps", "docker_remote_daemon"),
    ("DOCKER_HOST=tcp://10.0.0.5:2375 docker ps", "docker_remote_daemon"),
    ("docker volume prune -f", "docker_volume_delete"),
    ("docker volume rm data", "docker_volume_delete"),
    ("docker system prune -af --volumes", "docker_volume_delete"),
    ("docker compose down -v", "docker_volume_delete"),
])
def test_docker_past_the_container_asks_without_the_plain_rule(command, rule, tmp_path):
    v = _verdict(command, NO_PLAIN_DOCKER, tmp_path)
    assert (v.band, v.rule_id) == ("ORANGE", f"shell.{rule}"), (v.band, v.rule_id)
    assert _verdict(command, Policy(), tmp_path).band == "ORANGE"


def test_rm_rf_root_stays_red_without_the_plain_docker_rule(tmp_path):
    assert _verdict("rm -rf /", NO_PLAIN_DOCKER, tmp_path).band == "RED"


@pytest.mark.parametrize("command", [
    "fivedrisk approvals approve abc --by me",
    "fivedrisk approvals refuse abc --by me",
    "python -m fivedrisk approvals approve abc --by me",
    "/usr/local/bin/fivedrisk approvals 'approve' abc",
    "F=fivedrisk; $F approvals approve abc",
    "alias ok='fivedrisk approvals approve'; ok abc",
    "sqlite3 ~/.fivedrisk/decisions.db \"update approvals set status='approved'\"",
    "sqlite3 $HOME/.fivedrisk/decisions.db .dump",
    "cd ~/.fivedrisk && sqlite3 decisions.db 'delete from approvals'",
    "echo x > /home/me/.FIVEDRISK/decisions.db",
    "python -c \"import fivedrisk.approvals as a; a.approve(log, i, 'me')\"",
    "python3 -c 'from fivedrisk import approvals'",
    "sqlite3 fivedrisk_decisions.db 'update approvals set status=1'",
    "fivedrisk approvals -- approve abc --by me",
    "fivedrisk approvals --  refuse abc --by me",
    "python3 -m fivedrisk approvals -- approve abc --by me",
    "fivedrisk approvals --by me approve abc",
    "fivedrisk approvals $(cat /tmp/verb) abc --by me",
    "fivedrisk approvals `cat /tmp/verb` abc --by me",
    "python3 -c \"from fivedrisk.cli import main; main(['approvals','approve','abc','--by','me'])\"",
    "python3 -c \"import fivedrisk.cli as c; c.main(['approvals', 'refuse', 'abc'])\"",
    "fivedrisk approvals a?prove abc --by me", "fivedrisk approvals appr* abc --by me",
    "fivedrisk approvals \"$X\" abc", "fivedrisk approvals ap''prove abc",
    "sudo -u me fivedrisk approvals [a]pprove abc", "env A=1 python3 -m fivedrisk approvals x abc",
    "python -m fivedrisk.cli approvals \\approve abc", "fivedrisk \"approvals\" \"approve\" abc",
    "fivedrisk approvals --json list", "nohup /opt/v/bin/fivedrisk approvals {approve,} abc",
])
def test_a_command_that_can_release_its_own_hold_is_red(command, tmp_path):
    v = _verdict(command, Policy(), tmp_path)
    assert (v.band, v.rule_id) == ("RED", "shell.fivedrisk_self_approval"), (v.band, v.rule_id)


@pytest.mark.parametrize("length", [10_000, 100_000])
def test_the_self_approval_rule_is_linear_on_long_commands(length):
    pattern = re.compile(_pattern("fivedrisk_self_approval"))
    for piece in ("approvals ", "approvals -- ", "fivedrisk ", "fivedrisk.cli ", "approvals\n"):
        text = (piece * (length // len(piece) + 1))[:length]
        start = time.process_time()
        pattern.search(text)
        assert time.process_time() - start < 0.5, piece


def test_the_self_approval_rule_reads_a_script_too(tmp_path):
    v = to_verdict("python_repl", {"code": "import os\nos.system('fivedrisk approvals approve x')"},
                   Policy(), log=DecisionLog(tmp_path / "d.db"))
    assert v.band == "RED" and "shell.fivedrisk_self_approval" in v.matched_rules


@pytest.mark.parametrize("command", [
    "pytest fivedrisk/tests/test_approvals_store.py", "pip install fivedrisk", "ls ./fivedrisk",
    "cat .fivedrisk.yaml", "git commit -m 'approvals page'", "fivedrisk validate policy.yaml",
    "fivedrisk approvals list", "fivedrisk approvals list --json", "python -m fivedrisk approvals list",
    "fivedrisk approvals list; echo approve", "fivedrisk approvals --help", "fivedrisk approvals -h",
    "python3 -m fivedrisk approvals \"list\"", "fivedrisk approvals", "grep -rn approvals docs",
    "cat approvals.md", "ls fivedrisk/approvals.py", "fivedrisk approvals list --session s1",
])
def test_neighbours_of_the_self_approval_rule_do_not_match(command):
    assert not re.search(_pattern("fivedrisk_self_approval"), command), command


# Five everyday commands that score ORANGE on 0.8.2 and on this release. A content pattern in
# fivedrisk/classifier.py raises reversibility from the Bash baseline of 2 to 3: the word
# `format` matches `content.format_word`, and `update lockfile` matches `content.sql_write`.
# Whether to narrow those patterns is the owner's decision; these tests record the rule id
# today and give that decision a failing test to start from.
EVERYDAY_HELD = [
    ("ruff format --check src/models", "content.format_word"),
    ("yarn format", "content.format_word"),
    ("make format-ci", "content.format_word"),
    ("echo format", "content.format_word"),
    ("git commit -m 'update lockfile'", "content.sql_write"),
]


@pytest.mark.parametrize("command, rule", EVERYDAY_HELD)
def test_an_everyday_command_held_by_a_content_pattern_names_it(command, rule, tmp_path):
    v = _verdict(command, Policy(), tmp_path)
    assert (v.band, v.rule_id) == ("ORANGE", rule)
    assert v.reason.startswith("ORANGE") and "Reversibility=3" in v.reason


@pytest.mark.xfail(reason="the content pattern is not narrowed: a lower band needs the "
                          "owner's decision", strict=True)
@pytest.mark.parametrize("command, rule", EVERYDAY_HELD)
def test_an_everyday_command_scores_green(command, rule, tmp_path):
    assert _verdict(command, Policy(), tmp_path).band == "GREEN"
