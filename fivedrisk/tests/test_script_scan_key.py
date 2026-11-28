"""The `script_scan` policy key: how the text of a script under `code` or `script` scores.

score  today's behaviour: a command written in the script scores as it does in Bash.
ask    the script text alone can raise the call to ORANGE, never to RED.
off    the script text is not read by the command scan; the generic content scan still runs.
"""

from __future__ import annotations

import pytest

from fivedrisk.adapters import to_verdict
from fivedrisk.classifier import classify_tool_call
from fivedrisk.logger import DecisionLog
from fivedrisk.policy import Policy, load_policy
from fivedrisk.schema import Band
from fivedrisk.scorer import score
from fivedrisk.tests.test_code_carrying_tools import BENIGN, CMD, KNOWN_LIMITS, LITERAL


def _policy(tmp_path, mode=None, extra="") -> Policy:
    path = tmp_path / f"p-{mode}.yaml"
    path.write_text((f'script_scan: "{mode}"\n' if mode else "") + extra or "version: '0.2.0'\n")
    return load_policy(str(path))


def _band(tool, tool_input, policy) -> Band:
    return score(classify_tool_call(tool, tool_input, policy), policy).band


MENTION = "# we never run rm -rf here\nprint(1)"


@pytest.mark.parametrize("field", ["code", "script"])
@pytest.mark.parametrize("name", sorted(LITERAL))
@pytest.mark.parametrize(("mode", "expected"), [
    (None, Band.RED), ("score", Band.RED), ("ask", Band.ORANGE), ("off", Band.GREEN)])
def test_the_three_modes_on_the_literal_cases(tmp_path, name, field, mode, expected):
    assert _band("REPL", {field: LITERAL[name]}, _policy(tmp_path, mode)) == expected


@pytest.mark.parametrize("text", sorted({*LITERAL.values(), *KNOWN_LIMITS.values(),
                                         *BENIGN.values(), MENTION}))
def test_ask_never_yields_green_where_score_yields_red(tmp_path, text):
    scored = _band("REPL", {"code": text}, _policy(tmp_path, "score"))
    asked = _band("REPL", {"code": text}, _policy(tmp_path, "ask"))
    if scored == Band.RED:
        assert asked == Band.ORANGE
    else:
        assert asked == scored


def test_a_harmless_mention(tmp_path):
    bands = [_band("REPL", {"code": MENTION}, _policy(tmp_path, m)) for m in ("score", "ask", "off")]
    assert bands == [Band.RED, Band.ORANGE, Band.GREEN]


@pytest.mark.parametrize("mode", ["score", "ask", "off"])
def test_ask_and_off_never_lower_a_baseline(tmp_path, mode):
    baseline = "tool_defaults:\n  REPL: {tool_privilege: 4, reversibility: 4, external_impact: 4}\n"
    assert _band("REPL", {"code": "git push --force"}, _policy(tmp_path, mode, baseline)) == Band.RED


@pytest.mark.parametrize("mode", ["score", "ask", "off"])
def test_ask_and_off_never_lower_a_floor(tmp_path, mode):
    floor = "floor:\n  - tool_name: REPL\n    band: RED\n    reason: code tool locked\n"
    assert _band("REPL", {"code": BENIGN["python_sum"]}, _policy(tmp_path, mode, floor)) == Band.RED


@pytest.mark.parametrize("mode", ["score", "ask", "off"])
def test_the_content_scan_still_counts_under_ask_and_off(tmp_path, mode):
    """Step 3 reads the whole input: under every mode the script's own words still score."""
    plain = classify_tool_call("REPL", {"body": LITERAL["python_os_system"]})
    in_code = classify_tool_call("REPL", {"code": LITERAL["python_os_system"]},
                                 _policy(tmp_path, mode))
    assert in_code.dimensions >= plain.dimensions


@pytest.mark.parametrize("mode", ["score", "ask", "off"])
def test_a_bash_command_is_unaffected(tmp_path, mode):
    policy = _policy(tmp_path, mode)
    assert _band("Bash", {"command": CMD}, policy) == Band.RED
    assert _band("Bash", {"command": "ls"}, policy) == Band.GREEN


def test_the_key_is_not_tied_to_a_tool_name(tmp_path):
    policy = _policy(tmp_path, "ask")
    for tool in ("REPL", "run_python", "mcp__sandbox__exec"):
        assert _band(tool, {"code": LITERAL["python_os_system"]}, policy) == Band.ORANGE


@pytest.mark.parametrize("value", ["block", "ASK", "", 1, "true", "null", "off", "no"])
def test_an_invalid_value_fails_policy_load(tmp_path, value):
    path = tmp_path / "p.yaml"
    # "off" and "no" are written bare here: YAML reads them as booleans, which must not load.
    bare = isinstance(value, str) and value in ("off", "no", "true", "null")
    path.write_text(f"script_scan: {value}\n" if bare or not isinstance(value, str)
                    else f"script_scan: {value!r}\n")
    with pytest.raises(ValueError, match="script_scan"):
        load_policy(str(path))


def test_validate_reports_an_invalid_value(tmp_path):
    from fivedrisk.cli import _validate_policy_config
    path = tmp_path / "p.yaml"
    path.write_text("script_scan: maybe\n")
    assert any("script_scan" in e for e in _validate_policy_config(str(path)))


@pytest.mark.parametrize(("mode", "marker"), [("ask", "script_scan=ask"), ("off", "script_scan=off")])
def test_the_audit_row_names_the_mode_when_it_changed_the_outcome(tmp_path, mode, marker):
    log = DecisionLog(tmp_path / "v.db")
    v = to_verdict("REPL", {"code": LITERAL["python_os_system"]}, _policy(tmp_path, mode), log=log)
    assert marker in v.reason
    assert marker in log.query_recent(1)[0]["rationale"]


@pytest.mark.parametrize("mode", ["ask", "off"])
def test_no_mode_note_when_the_mode_changed_nothing(tmp_path, mode):
    v = to_verdict("REPL", {"code": BENIGN["python_sum"]}, _policy(tmp_path, mode),
                   log=DecisionLog(tmp_path / "v.db"))
    assert "script_scan" not in v.reason


def test_the_key_at_its_default_leaves_the_policy_hash_unchanged(tmp_path):
    assert _policy(tmp_path, "score").content_hash() == Policy().content_hash()
    assert _policy(tmp_path, "ask").content_hash() != Policy().content_hash()
