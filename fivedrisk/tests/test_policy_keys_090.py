"""Policy keys added in 0.9.0: unlisted_tool, preset, held_calls, approval_ttl_seconds and
input_findings: level. All are enforced."""

from __future__ import annotations

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy, load_policy
from fivedrisk.policy_lint import _unknown_key_warnings, _validate_policy_config

PAYMENT = ("send_payment", {"to": "x", "amount": 48000})


def _write(tmp_path, text: str) -> str:
    path = tmp_path / "p.yaml"
    path.write_text(text)
    return str(path)


# ── unlisted_tool ────────────────────────────────────────────────────────────────────────

def test_the_default_keeps_an_unlisted_tool_green_and_names_it(tmp_path):
    v = to_verdict(*PAYMENT, Policy(), log=DecisionLog(tmp_path / "d.db"))
    assert v.band == "GREEN"
    assert "unlisted_tool" in v.matched_rules


def test_hold_holds_an_unlisted_tool_at_orange(tmp_path):
    policy = load_policy(_write(tmp_path, "unlisted_tool: hold\n"))
    v = to_verdict(*PAYMENT, policy, log=DecisionLog(tmp_path / "d.db"))
    assert (v.band, v.sentinel, v.rule_id) == ("ORANGE", "approve", "unlisted_tool")
    assert "unlisted_tool=hold" in v.reason


def test_hold_leaves_a_listed_tool_at_its_band(tmp_path):
    log = DecisionLog(tmp_path / "d.db")
    held = load_policy(_write(tmp_path, "unlisted_tool: hold\n"))
    for tool, tool_input in [("Read", {"file_path": "a.txt"}), ("Bash", {"command": "ls"}),
                             ("Bash", {"command": "rm -rf /"})]:
        assert (to_verdict(tool, tool_input, held, log=log).band
                == to_verdict(tool, tool_input, Policy(), log=log).band)


def test_a_floor_still_raises_an_unlisted_tool_to_red(tmp_path):
    policy = load_policy(_write(tmp_path, "unlisted_tool: hold\nfloor:\n  - id: pay\n"
                                          "    tool_name: send_payment\n    band: RED\n"))
    v = to_verdict(*PAYMENT, policy, log=DecisionLog(tmp_path / "d.db"))
    assert (v.band, v.rule_id) == ("RED", "floor:pay")


def test_a_tool_listed_in_tool_defaults_is_not_held(tmp_path):
    policy = load_policy(_write(tmp_path, "unlisted_tool: hold\ntool_defaults:\n"
                                          "  lookup_order: {tool_privilege: 0}\n"))
    v = to_verdict("lookup_order", {"id": "1"}, policy, log=DecisionLog(tmp_path / "d.db"))
    assert v.band == "GREEN" and v.matched_rules == ("tool_default:lookup_order",)


# ── Values are checked ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, message", [
    ("unlisted_tool: block\n", "unlisted_tool must be one of score, hold"),
    ("held_calls: maybe\n", "held_calls must be one of hold, run"),
    ("held_calls: true\n", "held_calls must be one of hold, run"),
    ("approval_ttl_seconds: 0\n", "approval_ttl_seconds must be an integer of 1 or more"),
    ("approval_ttl_seconds: '60'\n", "approval_ttl_seconds must be an integer of 1 or more"),
    ("approval_ttl_seconds: true\n", "approval_ttl_seconds must be an integer of 1 or more"),
    ("approval_ttl_seconds: 86401\n", "approval_ttl_seconds must be 86400 or less"),
    ("approval_ttl_seconds: 99999999999999999999\n",
     "approval_ttl_seconds must be 86400 or less"),
    ("input_findings: hold\n", "input_findings must be one of record, ask, level"),
    ("preset: nothing_by_this_name\n", "preset must name a packaged preset"),
    ("preset: [read_only]\n", "preset must name a packaged preset"),
])
def test_a_bad_value_is_refused(tmp_path, text, message):
    with pytest.raises(ValueError, match=message):
        load_policy(_write(tmp_path, text))


def test_the_new_keys_load_with_their_defaults_and_their_values(tmp_path):
    p = Policy()
    assert (p.unlisted_tool, p.held_calls, p.approval_ttl_seconds) == ("score", "hold", 900)
    p = load_policy(_write(tmp_path, "unlisted_tool: hold\nheld_calls: run\n"
                                     "approval_ttl_seconds: 60\ninput_findings: level\n"))
    assert (p.unlisted_tool, p.held_calls, p.approval_ttl_seconds, p.input_findings) == (
        "hold", "run", 60, "level")


def test_level_holds_a_level_3_command_that_record_lets_run(tmp_path):
    log = DecisionLog(tmp_path / "d.db")
    call = ("Bash", {"command": "r​m notes.txt"})
    level = load_policy(_write(tmp_path, "input_findings: level\n"))
    record = load_policy(_write(tmp_path, "input_findings: record\n"))
    assert to_verdict(*call, record, log=log).band == "GREEN"
    assert to_verdict(*call, level, log=log).band == "ORANGE"
    assert to_verdict(*call, Policy(), log=log).band == "ORANGE"  # level is the default


def test_a_new_key_at_its_default_leaves_the_hash_unchanged(tmp_path):
    plain = load_policy(_write(tmp_path, "version: '0.2.0'\n")).content_hash()
    same = load_policy(_write(tmp_path, "unlisted_tool: score\nheld_calls: hold\n"
                                        "approval_ttl_seconds: 900\ninput_findings: level\n")
                       ).content_hash()
    assert plain == same == Policy().content_hash()
    for text in ("unlisted_tool: hold\n", "held_calls: run\n", "approval_ttl_seconds: 60\n",
                 "input_findings: record\n"):
        assert load_policy(_write(tmp_path, text)).content_hash() != plain, text


def test_validate_knows_the_keys_and_warns_on_none_of_them(tmp_path):
    path = _write(tmp_path, "preset: read_only\nunlisted_tool: hold\n")
    assert _validate_policy_config(path) == [] and _unknown_key_warnings(path) == []
    path = _write(tmp_path, "held_calls: run\napproval_ttl_seconds: 60\ninput_findings: level\n")
    assert _unknown_key_warnings(path) == []


# ── preset ───────────────────────────────────────────────────────────────────────────────

def test_a_preset_key_loads_the_preset_and_records_its_name(tmp_path):
    merged = load_policy(_write(tmp_path, "preset: read_only\n"))
    direct = load_policy("read_only")
    assert merged.preset_name == "read_only"
    assert merged.content_hash() == direct.content_hash()


def test_the_file_keys_merge_over_the_preset(tmp_path):
    p = load_policy(_write(tmp_path, "preset: read_only\nbands:\n  orange_score: 1.5\n"
                                     "tool_defaults:\n  lookup_order: {tool_privilege: 0}\n"
                                     "bash_overrides:\n  docker: {}\n"))
    base = load_policy("read_only")
    assert p.orange_score == 1.5 and p.red_score == base.red_score
    assert p.yellow_score == base.yellow_score
    assert p.tool_defaults["lookup_order"] == {"tool_privilege": 0}
    assert p.tool_defaults["Write"] == base.tool_defaults["Write"]
    assert p.bash_overrides["docker"] == {}
    assert p.preset_name == "read_only" and p.content_hash() != base.content_hash()


def test_the_floors_of_the_file_add_to_the_floors_of_the_preset(tmp_path):
    base = load_policy("customer_data")
    p = load_policy(_write(tmp_path, "preset: customer_data\nfloor:\n  - id: extra\n"
                                     "    tool_name: Bash\n    command_contains: prod\n"
                                     "    band: RED\n"))
    assert len(p.floor) == len(base.floor) + 1
    assert [r.id for r in p.floor[:len(base.floor)]] == [r.id for r in base.floor]


def test_a_file_without_a_preset_key_loads_as_before(tmp_path):
    p = load_policy(_write(tmp_path, "bands:\n  orange_score: 1.5\n"))
    assert p.preset_name is None and p.orange_score == 1.5
