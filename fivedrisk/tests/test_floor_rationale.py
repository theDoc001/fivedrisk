"""A band set by a floor rule names the rule in its rationale, not a score it did not reach."""

from __future__ import annotations

from pathlib import Path

from fivedrisk.classifier import classify_tool_call
from fivedrisk.policy import load_policy
from fivedrisk.scorer import score

POLICY = Path(__file__).resolve().parents[2] / "examples" / "payment_policy" / "policy.yaml"


def _scored(tool, args):
    policy = load_policy(str(POLICY))
    return score(classify_tool_call(tool, args, policy=policy), policy)


def test_floor_raised_orange_names_the_rule_and_its_reason():
    s = _scored("send_payment", {"to": "v", "amount": 48000})
    assert str(s.band) == "ORANGE" and s.fired_rule_id == "five-figure-payment"
    assert s.rationale == ("ORANGE — send_payment: set by rule floor:five-figure-payment "
                           "[a five-figure payment needs a second person]")


def test_floor_raised_red_names_the_rule_and_its_reason():
    s = _scored("delete_backups", {"env": "prod"})
    assert str(s.band) == "RED"
    assert s.rationale == ("RED — delete_backups: set by rule floor:no-backup-deletion "
                           "[an agent never deletes backups]")


def test_unraised_call_keeps_the_score_text():
    s = _scored("read_balance", {"account": "a"})
    assert str(s.band) == "GREEN" and s.fired_rule_id is None
    assert s.rationale.startswith("GREEN — read_balance: normalized score ")
