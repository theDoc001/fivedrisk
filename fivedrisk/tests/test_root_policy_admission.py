"""The root policy.yaml must not make every non-@gate call an admission refusal."""

from pathlib import Path

from fivedrisk import DecisionLog, load_policy
from fivedrisk.adapters import to_verdict

ROOT_POLICY = Path(__file__).resolve().parents[2] / "policy.yaml"


def test_root_policy_declares_no_control_that_only_gate_enforces():
    policy = load_policy(str(ROOT_POLICY))
    assert policy.retry_budget is None
    assert policy.max_session_budget_tokens is None
    assert policy.max_tool_call_budget_tokens is None
    assert policy.identity_required is False


def test_read_with_root_policy_is_not_refused(tmp_path):
    policy = load_policy(str(ROOT_POLICY))
    log = DecisionLog(str(tmp_path / "log.db"))
    verdict = to_verdict("Read", {"file_path": "README.md"}, policy, log=log)
    assert verdict.error is None
    assert verdict.allowed
