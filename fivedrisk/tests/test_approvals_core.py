"""The approval step in the decision core and on @gate.

An ORANGE call on a surface with approvals gets a one-shot record. After approval the same
call runs once, with one chained row, and any change to the call blocks.
"""

import sqlite3
import threading
from dataclasses import replace

import pytest

from fivedrisk import approvals, gate_approval, hooks
from fivedrisk.core import ADAPTER, Admission, APPROVE, BLOCK, CLI, EXECUTE, GATE, SDK, decide
from fivedrisk.errors import ApprovalRequired, BandBlockError, BudgetExceededError, FivedriskDenial
from fivedrisk.schema import ActingIdentity, PrincipalType
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy

HELD = {"command": "docker ps"}
RED = {"command": "rm -rf /"}


@pytest.fixture
def log(tmp_path):
    return DecisionLog(tmp_path / "d.db")


@pytest.fixture(autouse=True)
def _reset_hooks():
    yield
    hooks._on_pending = None
    hooks._event_channel = hooks._channel_from(None)
    gate_approval.clear()


def _decide(log, tool_input=HELD, policy=None, surface=ADAPTER, **kw):
    return decide("Bash", tool_input, policy or Policy(), log, surface, **kw)


def _rows(log):
    with sqlite3.connect(log.path) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM decisions ORDER BY id")]


def _approve(log, d):
    approvals.approve(log, d.approval_id, by="tester")


def test_orange_gets_an_approval_id_and_red_gets_none(log):
    d = _decide(log)
    assert d.sentinel == APPROVE and d.band.name == "ORANGE"
    assert d.approval_id and len(d.approval_id) == 32
    rec = approvals.get(log, d.approval_id)
    assert rec.status == "pending" and rec.log_id == d.log_id and rec.tool_name == "Bash"
    red = _decide(log, RED)
    assert red.sentinel == BLOCK and red.approval_id is None
    assert len(approvals.pending(log)) == 1


def test_approved_call_runs_once_with_one_chained_row(log):
    d = _decide(log)
    _approve(log, d)
    before = len(_rows(log))
    used = _decide(log, approval_id=d.approval_id)
    rows = _rows(log)
    assert used.sentinel == EXECUTE and used.stage == "approval"
    assert used.approval_id == d.approval_id and used.rule_id == "approval"
    assert len(rows) == before + 1
    row = rows[-1]
    assert row["source"] == "approval-used" and row["rule_id"] == "approval"
    assert row["id"] == used.log_id and d.approval_id in row["rationale"]
    assert log.verify_chain()["ok"]
    assert approvals.get(log, d.approval_id).status == "used"


@pytest.mark.parametrize("change", ["second_use", "one_byte", "expired", "refused",
                                    "other_policy", "other_session", "pending", "unknown"])
def test_every_mismatch_blocks(log, change):
    session = "s1"
    d = _decide(log, session_id=session)
    call = dict(tool_input=HELD, policy=Policy(), session_id=session)
    if change == "refused":
        approvals.refuse(log, d.approval_id, by="tester")
    elif change != "pending":
        _approve(log, d)
    if change == "second_use":
        assert _decide(log, approval_id=d.approval_id, **call).sentinel == EXECUTE
    elif change == "one_byte":
        call["tool_input"] = {"command": "docker pS"}
    elif change == "expired":
        with sqlite3.connect(log.path) as conn:
            conn.execute("UPDATE approvals SET expires_at = '2000-01-01T00:00:00.000000+00:00'")
    elif change == "other_policy":
        call["policy"] = Policy(approval_ttl_seconds=901)
    elif change == "other_session":
        call["session_id"] = "s2"
    approval_id = "0" * 32 if change == "unknown" else d.approval_id
    blocked = _decide(log, approval_id=approval_id, **call)
    assert blocked.sentinel == BLOCK and blocked.band.name == "RED"
    assert blocked.stage == "approval" and blocked.rule_id.startswith("approval.")
    assert _rows(log)[-1]["outcome"] == "blocked"


def test_invalid_input_is_checked_before_the_approval(log):
    d = _decide(log)
    _approve(log, d)
    bad = decide("Bash", "not a dict", Policy(), log, ADAPTER, approval_id=d.approval_id)
    assert bad.stage == "input" and bad.sentinel == BLOCK
    assert approvals.get(log, d.approval_id).status == "approved"  # not consumed


def test_a_non_string_approval_id_blocks(log):
    d = _decide(log, approval_id=12345)
    assert d.sentinel == BLOCK and d.stage == "input"


def test_twenty_threads_one_execute(log):
    d = _decide(log)
    _approve(log, d)
    results, barrier = [], threading.Barrier(20)

    def worker():
        barrier.wait()
        results.append(_decide(DecisionLog(log.path), approval_id=d.approval_id).sentinel)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(EXECUTE) == 1 and results.count(BLOCK) == 19
    assert log.verify_chain()["ok"]


def test_native_ask_surfaces_create_no_record(log):
    for surface in (replace(ADAPTER, name="claude-code"), SDK, CLI):
        d = _decide(log, surface=surface)
        assert d.sentinel == APPROVE and d.approval_id is None
    assert approvals.pending(log) == []


def test_input_that_is_not_plain_json_stays_held_without_a_record(log):
    d = decide("Bash", {"command": "docker ps", "n": float("nan")}, Policy(), log, ADAPTER)
    assert d.sentinel == APPROVE and d.approval_id is None
    assert "not plain JSON" in (d.approval_error or "")


def test_a_store_error_on_create_keeps_the_hold(log, monkeypatch):
    def broken(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(approvals, "create", broken)
    d = _decide(log)
    assert d.sentinel == APPROVE and d.approval_id is None


def test_a_store_error_on_consume_blocks(log, monkeypatch):
    d = _decide(log)
    _approve(log, d)

    def broken(*a, **k):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(approvals, "consume", broken)
    blocked = _decide(log, approval_id=d.approval_id)
    assert blocked.sentinel == BLOCK and blocked.stage == "approval"


def test_on_pending_is_called_once_per_record_and_its_error_warns(log):
    seen = []
    hooks._on_pending = seen.append
    d = _decide(log)
    assert [r.approval_id for r in seen] == [d.approval_id]

    def boom(_rec):
        raise RuntimeError("callback down")
    hooks._on_pending = boom
    with pytest.warns(RuntimeWarning, match="on_pending"):
        d2 = _decide(log)
    assert d2.sentinel == APPROVE and d2.approval_id


def test_ttl_comes_from_the_policy(log):
    d = _decide(log, policy=Policy(approval_ttl_seconds=60))
    rec = approvals.get(log, d.approval_id)
    from datetime import datetime
    span = datetime.fromisoformat(rec.expires_at) - datetime.fromisoformat(rec.created_at)
    assert span.total_seconds() == 60


# --- @gate -------------------------------------------------------------------------

def _gate(log, calls):
    @hooks.gate(tool_name="Bash", log=log, policy=Policy())
    def run(command):
        calls.append(command)
        return f"ran {command}"
    return run


def test_gate_orange_raises_approval_required_with_the_same_message(log):
    calls = []
    run = _gate(log, calls)
    with pytest.raises(ApprovalRequired) as info:
        run("docker ps")
    err = info.value
    assert isinstance(err, BandBlockError) and err.approval_id
    assert str(err).startswith("5D ORANGE — Bash: ")
    assert str(err).count("ORANGE") == 2  # the band once, plus the threshold it crossed
    assert calls == []


def test_gate_resume_runs_once_with_the_snapshot(log):
    calls = []
    run = _gate(log, calls)
    with pytest.raises(ApprovalRequired) as info:
        run("docker ps")
    approval_id = info.value.approval_id
    approvals.approve(log, approval_id, by="tester")
    assert gate_approval.resume(approval_id) == "ran docker ps"
    assert calls == ["docker ps"]
    with pytest.raises(BandBlockError):
        gate_approval.resume(approval_id)
    assert calls == ["docker ps"]


def test_gate_argument_mutated_after_the_hold_does_not_reach_the_function(log):
    seen = []

    @hooks.gate(tool_name="send", log=log, policy=Policy(tool_defaults={
        "send": {"tool_privilege": 3}}))
    def send(payload):
        seen.append(dict(payload))

    payload = {"to": "a"}
    with pytest.raises(ApprovalRequired) as info:
        send(payload)
    payload["to"] = "evil"
    approvals.approve(log, info.value.approval_id, by="tester")
    gate_approval.resume(info.value.approval_id)
    assert seen == [{"to": "a"}]


def test_gate_resume_before_approval_blocks_and_keeps_the_snapshot(log):
    calls = []
    run = _gate(log, calls)
    with pytest.raises(ApprovalRequired) as info:
        run("docker ps")
    with pytest.raises(BandBlockError):
        gate_approval.resume(info.value.approval_id)
    assert calls == []


def test_gate_resume_unknown_id_blocks():
    with pytest.raises(BandBlockError):
        gate_approval.resume("f" * 32)


def test_gate_snapshot_store_is_bounded():
    for i in range(gate_approval.MAX_SNAPSHOTS + 5):
        gate_approval.hold(f"{i:032x}", object())
    assert len(gate_approval._snapshots) == gate_approval.MAX_SNAPSHOTS
    assert f"{0:032x}" not in gate_approval._snapshots


def test_gate_red_raises_plain_band_block(log):
    calls = []
    run = _gate(log, calls)
    with pytest.raises(BandBlockError) as info:
        run("rm -rf /")
    assert not isinstance(info.value, ApprovalRequired)


def test_configure_on_pending(tmp_path):
    seen = []
    hooks.configure(log_path=str(tmp_path / "c.db"), on_pending=seen.append)
    try:
        d = decide("Bash", HELD, Policy(), hooks._effective_log(), GATE,
                   admission=Admission(None, None, 1000))
        assert [r.approval_id for r in seen] == [d.approval_id]
    finally:
        hooks.configure()


def _budget_gate(log, calls, policy):
    @hooks.gate("Bash", policy=policy, log=log)
    def sh(command, session_id=None):
        calls.append(command)
        return "ran"
    return sh


def test_gate_resume_is_refused_when_the_session_budget_is_spent(tmp_path):
    log, calls = DecisionLog(tmp_path / "b.db"), []
    sh = _budget_gate(log, calls, Policy(max_session_budget_tokens=12000))
    with pytest.raises(ApprovalRequired) as info:
        sh("docker ps", session_id="spent")
    for i in range(40):  # spend the budget with GREEN calls
        try:
            sh(f"ls {i}", session_id="spent")
        except FivedriskDenial:
            pass
    ran = len(calls)
    approvals.approve(log, info.value.approval_id, by="tester")
    with pytest.raises(BudgetExceededError):
        gate_approval.resume(info.value.approval_id)
    assert len(calls) == ran


def test_gate_resume_charges_the_session_budget(tmp_path):
    log, calls = DecisionLog(tmp_path / "b.db"), []
    sh = _budget_gate(log, calls, Policy(max_session_budget_tokens=10_000_000))
    with pytest.raises(ApprovalRequired) as info:
        sh("docker ps", session_id="charged")
    before = hooks._budget_accumulators["charged"].snapshot()
    approvals.approve(log, info.value.approval_id, by="tester")
    assert gate_approval.resume(info.value.approval_id) == "ran"
    after = hooks._budget_accumulators["charged"].snapshot()
    assert after["cumulative_token_spend"] > before["cumulative_token_spend"]
    assert after["pending_reservations"] == 0


def test_gate_resume_runs_the_identity_check_of_the_held_call(log):
    calls = []

    @hooks.gate("Bash", policy=Policy(identity_required=True), log=log,
                acting_identity=ActingIdentity(principal_id="svc-a",
                                               principal_type=PrincipalType.SERVICE))
    def sh(command):
        calls.append(command)

    with pytest.raises(ApprovalRequired) as info:
        sh("docker ps")
    approvals.approve(log, info.value.approval_id, by="tester")
    gate_approval.resume(info.value.approval_id)
    assert calls == ["docker ps"]
