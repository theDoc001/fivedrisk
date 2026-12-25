"""Decision events, `input_findings: level` and `held_calls: run` in the decision core."""

import json
import os
import random
import sqlite3
import subprocess
import sys
import warnings
from dataclasses import replace
from pathlib import Path

import pytest

from fivedrisk import hooks
from fivedrisk import decision_tail
from fivedrisk.adapters import to_verdict
from fivedrisk.claude_code import pretooluse_hook
from fivedrisk.core import ADAPTER, APPROVE, BLOCK, EXECUTE, decide
from fivedrisk.errors import BandBlockError, IdentityRequiredError
from fivedrisk.logger import DecisionLog
from fivedrisk.mcp_server import check_call
from fivedrisk.policy import Policy, load_policy

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def log(tmp_path):
    return DecisionLog(tmp_path / "d.db")


@pytest.fixture
def events(tmp_path, monkeypatch):
    """FIVEDRISK_EVENT_PATH set, then read by configure()."""
    path = tmp_path / "events.ndjson"
    monkeypatch.setenv("FIVEDRISK_EVENT_PATH", str(path))
    hooks.configure(log_path=str(tmp_path / "gate.db"))
    yield path
    monkeypatch.delenv("FIVEDRISK_EVENT_PATH")
    hooks.configure()


def _events(path):
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def _rows(db):
    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM decisions ORDER BY id")]


def _matches(path, db):
    """Exactly one event per row, with the row's id and hash."""
    evs, rows = _events(path), _rows(db)
    assert [e["log_id"] for e in evs] == [r["id"] for r in rows]
    assert [e["record_hash"] for e in evs] == [r["record_hash"] for r in rows]
    assert [e["source"] for e in evs] == [r["source"] for r in rows]
    for e in evs:
        assert not {"tool_input", "command", "rationale"} & set(e)
    return evs


# --- events ------------------------------------------------------------------------

def test_gate_scored_call_and_pre_core_block_each_emit_one_event(events, tmp_path):
    @hooks.gate(tool_name="Read")
    def read(file_path):
        return file_path

    read("a.txt")
    with pytest.raises(BandBlockError):
        hooks.gate(tool_name="Bash")(lambda command: None)("rm -rf /")
    evs = _matches(events, tmp_path / "gate.db")
    assert [e["band"] for e in evs] == ["GREEN", "RED"]
    assert evs[0]["sentinel"] == EXECUTE and evs[0]["stage"] == "score"
    assert "data_sensitivity" in evs[0] and evs[0]["rule_id"]


def test_gate_input_error_row_emits_one_event(events, tmp_path):
    @hooks.gate(tool_name="w")
    def w(x):
        return x

    with pytest.raises(Exception):
        w(object())
    evs = _matches(events, tmp_path / "gate.db")
    assert len(evs) == 1 and evs[0]["band"] == "RED" and evs[0]["stage"] == "input"


def test_to_verdict_mcp_and_claude_hook_each_emit_one_event_per_row(events, log):
    to_verdict("Read", {"file_path": "a"}, log=log)
    to_verdict("Bash", {"command": "docker ps"}, log=log)
    to_verdict("Bash", "bad", log=log)
    check_call("Read", {"file_path": "b"}, log=log)
    pretooluse_hook({"tool_name": "Bash", "tool_input": {"command": "docker ps"},
                     "session_id": "s"}, Policy(), log)
    evs = _matches(events, log.path)
    assert len(evs) == 5
    assert evs[1]["approval_id"] and "approval_id" not in evs[4]  # claude-code: native ask


def test_cli_score_and_hook_emit_one_event_per_row(tmp_path):
    db, path = tmp_path / "cli.db", tmp_path / "cli.ndjson"
    env = {**os.environ, "FIVEDRISK_EVENT_PATH": str(path), "PYTHONPATH": str(ROOT),
           "LITELLM_LOCAL_MODEL_COST_MAP": "True"}
    call = json.dumps({"tool_name": "Read", "tool_input": {"file_path": "a"}})
    hook = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "s"})
    for argv, stdin in ((["score", call], None), (["claude-hook"], hook)):
        subprocess.run([sys.executable, "-m", "fivedrisk", "--log-path", str(db), *argv],
                       input=stdin, text=True, env=env, check=False, capture_output=True,
                       timeout=60)
    assert len(_matches(path, db)) == 2


def test_cli_score_dry_run_emits_no_event(tmp_path):
    path = tmp_path / "dry.ndjson"
    env = {**os.environ, "FIVEDRISK_EVENT_PATH": str(path), "PYTHONPATH": str(ROOT),
           "LITELLM_LOCAL_MODEL_COST_MAP": "True"}
    for command in ("ls", "rm -rf /"):
        call = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        subprocess.run([sys.executable, "-m", "fivedrisk", "--log-path", str(tmp_path / "x.db"),
                        "score", "--dry-run", call], text=True, env=env, check=False,
                       capture_output=True, timeout=60)
    assert not path.exists() or path.read_text() == ""


def test_budget_and_identity_rows_emit_no_risk_decision(events, tmp_path):
    policy = Policy(identity_required=True)

    @hooks.gate(tool_name="Read", policy=policy)
    def read(file_path):
        return file_path

    with pytest.raises(IdentityRequiredError):
        read("a")
    assert [e["event_type"] for e in _events(events)] == ["identity_required_denial"]


def test_a_directory_event_path_warns_once_and_keeps_the_band(tmp_path, log):
    hooks.configure(log_path=str(log.path), event_path=str(tmp_path))
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            v = to_verdict("Bash", {"command": "rm -rf /"}, log=log)
        assert v.band == "RED" and v.sentinel == BLOCK
        assert [w.category for w in caught] == [RuntimeWarning]
    finally:
        hooks.configure()


def test_an_event_error_never_changes_the_decision(events, log, monkeypatch):
    def broken(self, **kw):
        raise OSError("disk full")
    monkeypatch.setattr(type(hooks._event_channel), "emit_decision", broken)
    with pytest.warns(RuntimeWarning, match="decision event"):
        v = to_verdict("Bash", {"command": "rm -rf /"}, log=log)
    assert v.sentinel == BLOCK
    with pytest.warns(RuntimeWarning):
        g = to_verdict("Read", {"file_path": "a"}, log=log)
    assert g.sentinel == EXECUTE


def test_no_event_path_writes_nothing(tmp_path, log, monkeypatch):
    monkeypatch.delenv("FIVEDRISK_EVENT_PATH", raising=False)
    hooks.configure(log_path=str(log.path))
    try:
        to_verdict("Read", {"file_path": "a"}, log=log)
        assert hooks._event_channel is None
        assert list(tmp_path.glob("*.ndjson")) == []
    finally:
        hooks.configure()


# --- input_findings: level ---------------------------------------------------------

LEVEL = Policy(input_findings="level")
RECORD = Policy(input_findings="record")
YELLOW_ON = Policy(input_findings="level", enable_yellow_band=True)


def _band(command, policy=LEVEL, tool="Bash", key="command"):
    return to_verdict(tool, {key: command}, policy, log=DecisionLog(_DB))


_DB = None


@pytest.fixture(autouse=True)
def _db(tmp_path):
    global _DB
    _DB = tmp_path / "level.db"


@pytest.mark.parametrize("command,level,band,rule", [
    ("ls", 0, "GREEN", None),
    ('echo "a b"', 1, "GREEN", None),
    ('l"s"', 2, "YELLOW", "normalizer.level2"),
    ("X=echo; $X hi", 2, "YELLOW", "normalizer.level2"),
    ('r"m" -rf build', 2, "RED", None),          # RED already; a level never lowers
    ("X=rm; $X -rf build", 2, "RED", None),
    ("e\u200bcho hi", 3, "ORANGE", "normalizer.level3"),
    ("r\u200bm -rf build", 3, "RED", None),
    ("r\u043c -rf x", 3, "ORANGE", "normalizer.level3"),
    ("echo " + "a" * 100_001, 4, "ORANGE", "normalizer.bound"),
])
def test_level_table(command, level, band, rule):
    from fivedrisk.normalize import normalize_call
    assert normalize_call("Bash", {"command": command}).level == level
    v, base = _band(command), _band(command, RECORD)
    assert v.band == band
    order = ["GREEN", "YELLOW", "ORANGE", "RED"]
    assert order.index(v.band) >= order.index(base.band)
    assert v.band != "RED" or base.band == "RED"
    if rule is not None:
        assert v.rule_id == rule


def test_level2_from_green_shows_yellow_and_runs_with_the_yellow_band_off():
    v = _band('l"s"')
    assert v.band == "YELLOW" and v.sentinel == EXECUTE
    assert v.rule_id == "normalizer.level2" and "level 2" in v.reason
    assert _band('l"s"', RECORD).band == "GREEN"
    assert _band('l"s"', YELLOW_ON).band == "YELLOW"


def test_level2_raises_yellow_to_orange_and_never_past_it():
    s = decision_tail
    from fivedrisk.normalize import Normalized
    from fivedrisk.schema import Action, Band, ScoredAction
    for start, end in ((Band.GREEN, Band.YELLOW), (Band.YELLOW, Band.ORANGE),
                       (Band.ORANGE, Band.ORANGE), (Band.RED, Band.RED)):
        scored = ScoredAction(action=Action(tool_name="Bash"), band=start, composite_score=0,
                              max_dimension=0, rationale="r",
                              policy_version="t")
        s.level_step(scored, Normalized(level=2), LEVEL)
        assert scored.band == end
        s.level_step(scored, Normalized(level=3), LEVEL)
        assert scored.band != Band.RED or start == Band.RED


def test_level_never_counts_in_non_command_text():
    body = "Hello, the rмs report and x​y are attached"
    v = to_verdict("send_email", {"to": "a@example.com", "body": body}, LEVEL,
                   log=DecisionLog(_DB))
    base = to_verdict("send_email", {"to": "a@example.com", "body": body}, RECORD,
                      log=DecisionLog(_DB))
    assert v.band == base.band
    assert not any(r.startswith("normalizer.level") for r in v.matched_rules)


def _random_call(rng):
    words = ["ls", "rm", "r\"m\"", "X=rm; $X", "git", "docker", "curl", "rм", "e​cho",
             "$'rm'", "cat", "-rf", "/", "build", "~/.ssh/id_rsa", "|", "sh", "x y"]
    command = " ".join(rng.choice(words) for _ in range(rng.randint(1, 6)))
    if rng.random() < 0.3:
        return "send_email", {"body": command}
    return "Bash", {"command": command}


def test_property_red_under_level_implies_red_under_record():
    rng = random.Random(1)
    for _ in range(400):
        tool, value = _random_call(rng)
        lv = to_verdict(tool, value, LEVEL, log=DecisionLog(_DB))
        rec = to_verdict(tool, value, RECORD, log=DecisionLog(_DB))
        if lv.band == "RED":
            assert rec.band == "RED", (tool, value)
        if tool != "Bash":
            assert not any(r.startswith("normalizer.level") for r in lv.matched_rules)


def test_an_error_in_the_level_step_blocks(monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("level step down")
    monkeypatch.setattr(decision_tail, "level_step", broken)
    v = _band('r"m" -rf build')
    assert v.sentinel == BLOCK and v.error_type == "RuntimeError"


def test_default_input_findings_is_level(tmp_path):
    assert Policy().input_findings == "level"
    empty = tmp_path / "p.yaml"
    empty.write_text("version: '0.2.0'\n")
    assert load_policy(str(empty)).input_findings == "level"


# --- held_calls: run ---------------------------------------------------------------

RUN = Policy(held_calls="run")


def test_held_calls_run_executes_orange_and_keeps_the_band(log):
    d = decide("Bash", {"command": "docker ps"}, RUN, log, ADAPTER)
    assert d.sentinel == EXECUTE and d.band.name == "ORANGE" and d.approval_id is None
    row = _rows(log.path)[-1]
    assert row["band"] == "ORANGE" and row["outcome"] == "ran_unheld"
    assert json.loads(row["outcome_history"]) == ["ran_unheld"]
    from fivedrisk import approvals
    assert approvals.pending(log) == []
    assert log.verify_chain()["ok"]
    v = to_verdict("Bash", {"command": "docker ps"}, RUN, log=log)
    assert v.band == "ORANGE" and v.sentinel == EXECUTE


def test_held_calls_run_still_blocks_red_and_errors(log):
    assert decide("Bash", {"command": "rm -rf /"}, RUN, log, ADAPTER).sentinel == BLOCK

    def classify_error(**kw):
        raise RuntimeError("classify failed")
    d = decide("Bash", {"command": "docker ps"}, RUN, log, ADAPTER, classify=classify_error)
    assert d.sentinel == BLOCK and d.stage == "error"


def test_held_calls_run_on_gate_runs_the_function(tmp_path):
    ran = []

    @hooks.gate(tool_name="Bash", policy=RUN, log=DecisionLog(tmp_path / "g.db"))
    def run(command):
        ran.append(command)

    run("docker ps")
    assert ran == ["docker ps"]


def test_an_outcome_write_error_under_held_calls_run_blocks(log, monkeypatch):
    def broken(self, row_id, outcome):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(DecisionLog, "update_outcome", broken)
    d = decide("Bash", {"command": "docker ps"}, RUN, log, ADAPTER)
    assert d.sentinel == BLOCK


def test_self_approval_command_is_red(log):
    v = to_verdict("Bash", {"command": "fivedrisk approvals approve abc --by me"}, log=log)
    assert v.band == "RED" and v.sentinel == BLOCK
