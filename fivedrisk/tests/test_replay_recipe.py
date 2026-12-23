"""The replay recipe in examples/replay_calls.py: scores recorded calls, runs nothing."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

DEV_DIR = Path(__file__).resolve().parents[2]
SCRIPT = DEV_DIR / "examples" / "replay_calls.py"
POLICY = DEV_DIR / "examples" / "payment_policy" / "policy.yaml"
SAMPLE = DEV_DIR / "examples" / "replay_calls.sample.jsonl"
DOC = DEV_DIR / "docs" / "replay.md"


def _load():
    spec = importlib.util.spec_from_file_location("replay_calls_recipe", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(args, cwd):
    code = (f"import sys, runpy\nsys.path.insert(0, {str(DEV_DIR)!r})\n"
            f"sys.argv = ['replay_calls.py'] + {list(args)!r}\n"
            f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')\n")
    return subprocess.run([sys.executable, "-I", "-c", code], cwd=cwd,
                          capture_output=True, text=True, timeout=120)


def test_three_calls_give_the_three_expected_bands():
    lines = [
        json.dumps({"tool_name": "read_balance", "tool_input": {"account": "a"}}),
        json.dumps({"tool_name": "send_payment", "tool_input": {"to": "v", "amount": 48000}}),
        json.dumps({"tool_name": "delete_backups", "tool_input": {"env": "prod"}}),
    ]
    report = _load().replay(str(POLICY), lines)
    assert [report["bands"][b] for b in ("GREEN", "ORANGE", "RED")] == [1, 1, 1]
    assert [c["band"] for c in report["not_green"]] == ["ORANGE", "RED"]


def test_no_log_is_touched_or_created(tmp_path):
    existing = tmp_path / "decisions.db"
    existing.write_bytes(b"sentinel")
    calls = tmp_path / "calls.jsonl"
    calls.write_text(SAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    done = _run(["--policy", str(POLICY), str(calls)], tmp_path)
    assert done.returncode == 0, done.stderr
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def _doc_block() -> str:
    blocks = re.findall(r"```\n(Replay of recorded calls.*?)```", DOC.read_text(encoding="utf-8"), re.S)
    assert len(blocks) == 1
    return blocks[0]


def test_sample_output_equals_the_block_in_the_doc():
    done = _run(["--policy", "examples/payment_policy/policy.yaml",
                 "examples/replay_calls.sample.jsonl"], DEV_DIR)
    assert done.returncode == 0, done.stderr
    assert done.stdout == _doc_block()


def test_malformed_line_is_reported_and_exit_is_zero(tmp_path):
    calls = tmp_path / "c.jsonl"
    calls.write_text('{"tool_name": "read_balance", "tool_input": {}}\nnot json\n'
                     '{"tool_input": {}}\n[1]\n', encoding="utf-8")
    done = _run(["--policy", str(POLICY), str(calls)], tmp_path)
    assert done.returncode == 0, done.stderr
    assert "Total calls scored: 1" in done.stdout
    for number in (2, 3, 4):
        assert f"  line {number}: " in done.stdout


def test_json_output_counts_equal_the_text_report():
    args = ["--policy", "examples/payment_policy/policy.yaml", "examples/replay_calls.sample.jsonl"]
    text = _run(args, DEV_DIR).stdout
    done = _run(args + ["--json"], DEV_DIR)
    assert done.returncode == 0, done.stderr
    data = json.loads(done.stdout)
    assert f"Total calls scored: {data['total_calls']}" in text
    assert "Calls per band: " + ", ".join(f"{b} {n}" for b, n in data["bands"].items()) in text
    assert data["policy_hash"] in text
    assert len(data["malformed"]) == 1 and data["tools_executed"] == 0
