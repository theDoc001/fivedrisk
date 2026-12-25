"""`fivedrisk replay`: scores recorded calls, runs nothing, writes nothing under HOME."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

import pytest

DEV_DIR = Path(__file__).resolve().parents[2]
SAMPLE = DEV_DIR / "examples" / "replay_calls.sample.jsonl"
PAYMENT = DEV_DIR / "examples" / "payment_policy" / "policy.yaml"


def _cli(args, home, cwd=DEV_DIR):
    env = dict(os.environ, HOME=str(home), PYTHONPATH=str(DEV_DIR))
    return subprocess.run([sys.executable, "-m", "fivedrisk", "replay", *map(str, args)],
                          cwd=cwd, env=env, capture_output=True, text=True, timeout=180)


def _snapshot(root: Path):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def test_sample_with_a_preset_prints_every_section_and_writes_nothing_under_home(tmp_path):
    done = _cli([SAMPLE, "--policy", "coding_agent"], tmp_path)
    assert done.returncode == 0, done.stderr
    for heading in ("Calls per band:", "Every call:", "Calls no rule covered:", "Malformed lines (1)"):
        assert heading in done.stdout
    assert "  line 2: send_payment " in done.stdout
    assert "tool_defaults:" in done.stdout
    assert _snapshot(tmp_path) == []


def test_policy_file_and_default_policy_both_work(tmp_path):
    assert _cli([SAMPLE, "--policy", PAYMENT], tmp_path).returncode == 0
    assert _cli([SAMPLE], tmp_path).returncode == 0


def test_json_has_the_content_of_the_text_report(tmp_path):
    args = [SAMPLE, "--policy", PAYMENT]
    text = _cli(args, tmp_path).stdout
    data = json.loads(_cli(args + ["--json"], tmp_path).stdout)
    assert f"Total calls scored: {data['total_calls']}" in text
    assert "Calls per band: " + ", ".join(f"{b} {n}" for b, n in data["bands"].items()) in text
    for call in data["calls"]:
        assert f"  line {call['line']}: {call['tool']} {call['band']} {call['sentinel']} {call['rule_id']}" in text
    for tool in data["no_rule_covered"]:
        assert tool in text
    assert data["tool_defaults_snippet"] in text
    assert [m["line"] for m in data["malformed"]] == [8]
    assert data["tools_executed"] == 0


def test_a_malformed_line_has_its_line_number_and_does_not_stop_the_run(tmp_path):
    calls = tmp_path / "c.jsonl"
    calls.write_text('{"tool_name": "Read", "tool_input": {}}\nnot json\n[1]\n'
                     '{"tool_name": "Read", "tool_input": {}}\n', encoding="utf-8")
    done = _cli([calls], tmp_path)
    assert done.returncode == 0, done.stderr
    assert "Total calls scored: 2" in done.stdout
    assert "  line 2: not valid JSON" in done.stdout and "  line 3: not a JSON object" in done.stdout


def test_against_counts_higher_and_lower_and_fail_on_lower_exits_1(tmp_path):
    lower = tmp_path / "lower.yaml"
    lower.write_text('version: "0.2.0"\nfloor: []\ntool_defaults:\n  send_payment: {tool_privilege: 0}\n',
                     encoding="utf-8")
    strict = tmp_path / "strict.yaml"
    strict.write_text('preset: read_only\n', encoding="utf-8")
    args = [SAMPLE, "--policy", PAYMENT, "--against", lower]
    done = _cli(args, tmp_path)
    assert done.returncode == 0, done.stderr
    data = json.loads(_cli(args + ["--json"], tmp_path).stdout)
    assert data["changes"]["lower"] >= 1 and data["changes"]["lower_calls"]
    assert "Lower under" in done.stdout
    assert _cli(args + ["--fail-on-lower"], tmp_path).returncode == 1
    same = _cli([SAMPLE, "--policy", PAYMENT, "--against", PAYMENT, "--fail-on-lower"], tmp_path)
    assert same.returncode == 0


def test_exit_2_for_missing_file_bad_policy_and_fail_on_lower_without_against(tmp_path):
    assert _cli([tmp_path / "none.jsonl"], tmp_path).returncode == 2
    assert _cli([SAMPLE, "--policy", "no_such_policy"], tmp_path).returncode == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("thresholds: [1\n", encoding="utf-8")
    assert _cli([SAMPLE, "--policy", bad], tmp_path).returncode == 2
    assert _cli([SAMPLE, "--fail-on-lower"], tmp_path).returncode == 2


def test_10000_calls_do_not_hold_every_row_in_memory(tmp_path):
    from fivedrisk import replay as module

    calls = tmp_path / "big.jsonl"
    with open(calls, "w", encoding="utf-8") as handle:
        for i in range(10000):
            handle.write(json.dumps({"tool_name": "Read", "tool_input": {"file_path": f"/a/{i}.txt"}}) + "\n")
    sink = tmp_path / "out.txt"
    tracemalloc.start()
    start = time.process_time()
    with open(sink, "w", encoding="utf-8") as out:
        code = module.run_files(str(calls), None, None, False, False, out)
    cpu = time.process_time() - start
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert code == 0
    assert sink.read_text(encoding="utf-8").count("\n  line ") == 10000
    print(f"peak {peak / 1e6:.1f} MB, cpu {cpu:.1f} s")
    assert peak < 40_000_000


def test_options_after_the_calls_file_and_before_the_command_both_apply(tmp_path):
    after = _cli([SAMPLE, "--policy", "customer_operations"], tmp_path).stdout
    env = dict(os.environ, HOME=str(tmp_path), PYTHONPATH=str(DEV_DIR))
    before = subprocess.run(
        [sys.executable, "-m", "fivedrisk", "--policy", "customer_operations", "replay", str(SAMPLE)],
        cwd=DEV_DIR, env=env, capture_output=True, text=True, timeout=180).stdout
    assert "against customer_operations" in after
    assert before == after


def test_the_word_default_names_the_library_default(tmp_path):
    done = _cli([SAMPLE, "--policy", "default", "--against", "default", "--fail-on-lower"], tmp_path)
    assert done.returncode == 0, done.stderr
    assert "higher 0, lower 0" in done.stdout
    plain = _cli([SAMPLE], tmp_path).stdout
    assert plain.splitlines()[1] == done.stdout.splitlines()[1]


def test_a_call_that_does_not_run_shows_its_reason_after_the_rule_id(tmp_path):
    data = json.loads(_cli([SAMPLE, "--policy", "customer_operations", "--json"], tmp_path).stdout)
    text = _cli([SAMPLE, "--policy", "customer_operations"], tmp_path).stdout
    held = [c for c in data["calls"] if c["band"] != "GREEN"]
    assert held
    for call in held:
        assert call["reason"]
        assert (f"  line {call['line']}: {call['tool']} {call['band']} {call['sentinel']} "
                f"{call['rule_id']}: {call['reason']}") in text


def test_a_tool_with_a_tool_defaults_entry_is_not_listed_as_uncovered(tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text('version: "0.2.0"\ntool_defaults:\n  issue_refund: {tool_privilege: 3}\n'
                      '  read_order: {tool_privilege: 0}\n', encoding="utf-8")
    calls = tmp_path / "c.jsonl"
    calls.write_text("".join(json.dumps({"tool_name": t, "tool_input": {"id": 1}}) + "\n"
                             for t in ("issue_refund", "read_order", "export_all")), encoding="utf-8")
    data = json.loads(_cli([calls, "--policy", policy, "--json"], tmp_path).stdout)
    assert sorted(data["no_rule_covered"]) == ["export_all"]
    assert "issue_refund" not in data["tool_defaults_snippet"]
    assert "read_order" not in data["tool_defaults_snippet"]
