"""emit_decision: one risk_decision line per call, no input text."""

import json
import threading
import warnings

import pytest

from fivedrisk.events import NDJSONEventChannel, resolve_event_path

FIELDS = dict(
    log_id=7, record_hash="ab" * 32, source="gate", stage="scored",
    sentinel="EXECUTE", band="GREEN", config_hash="cc" * 8,
    policy_preset="default", tool_name="Read", session_id="s1", call_id="c1",
)


def _lines(path):
    return [json.loads(x) for x in path.read_text().splitlines()]


def test_emit_decision_writes_one_line_with_fields(tmp_path):
    p = tmp_path / "e.ndjson"
    NDJSONEventChannel(path=p).emit_decision(**FIELDS)
    (ev,) = _lines(p)
    assert ev["event_type"] == "risk_decision"
    for k, v in FIELDS.items():
        assert ev[k] == v
    assert "trace_id" in ev and "timestamp" in ev
    assert "rule_id" not in ev and "approval_id" not in ev


def test_optional_fields_written_when_given(tmp_path):
    p = tmp_path / "e.ndjson"
    NDJSONEventChannel(path=p).emit_decision(
        **FIELDS, rule_id="r1", matched_rules=["r1", "r2"], approval_id="a" * 32,
        data_sensitivity=2, composite_score=1.5,
    )
    (ev,) = _lines(p)
    assert ev["rule_id"] == "r1" and ev["matched_rules"] == ["r1", "r2"]
    assert ev["approval_id"] == "a" * 32 and ev["data_sensitivity"] == 2


def test_no_input_text_field(tmp_path):
    p = tmp_path / "e.ndjson"
    NDJSONEventChannel(path=p).emit_decision(**FIELDS)
    (ev,) = _lines(p)
    assert not {"tool_input", "input", "command", "text"} & set(ev)


def test_directory_path_warns_once_and_returns(tmp_path):
    ch = NDJSONEventChannel(path=tmp_path)
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        ch.emit_decision(**FIELDS)
    assert [x.category for x in w] == [RuntimeWarning]


def test_resolver_explicit_then_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FIVEDRISK_EVENT_PATH", str(tmp_path / "env.ndjson"))
    assert resolve_event_path(tmp_path / "x") == tmp_path / "x"
    assert resolve_event_path(None) == tmp_path / "env.ndjson"
    monkeypatch.delenv("FIVEDRISK_EVENT_PATH")
    assert resolve_event_path(None) is None


def test_env_path_used_when_channel_has_none(tmp_path, monkeypatch):
    p = tmp_path / "env.ndjson"
    monkeypatch.setenv("FIVEDRISK_EVENT_PATH", str(p))
    NDJSONEventChannel().emit_decision(**FIELDS)
    assert len(_lines(p)) == 1


def test_two_threads_1000_valid_lines(tmp_path):
    p = tmp_path / "e.ndjson"
    ch = NDJSONEventChannel(path=p)

    def run():
        for _ in range(500):
            ch.emit_decision(**FIELDS)

    ts = [threading.Thread(target=run) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(_lines(p)) == 1000
