"""Score recorded tool calls against a policy and print a report. Nothing runs.

Usage, from the root of a source checkout:

    "$PYTHON_BIN" examples/replay_calls.py --policy POLICY.yaml CALLS.jsonl [--json]

Each line of CALLS.jsonl is one JSON object:
{"tool_name": "...", "tool_input": {...}, "session_id": "optional"}.
A malformed line is counted and reported with its line number. The run goes on.

The recipe calls the public `to_verdict` function, the path the adapters use. It
gives that function a decision log inside a temporary directory, which is deleted at
exit. It never opens a log you already have and writes nothing next to the input.

Limits.
- Each call is scored on its own, with one exception. The calls share one throwaway
  log, so calls that carry the same `session_id` build session drift in file order,
  if the policy uses it. Calls without a `session_id` build none.
- Admission controls that exist only on `@gate` (acting identity, budget
  reservations, and similar) are not exercised.
- The recipe is not a shadow mode for live traffic. It reads a file once.
- The verdict does not say reliably which rule fired, so the report has no section
  for calls that no rule named. The reason text of each verdict is printed instead.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from fivedrisk import load_policy
from fivedrisk.adapters import to_verdict
from fivedrisk.logger import DecisionLog

BANDS = ("GREEN", "YELLOW", "ORANGE", "RED")


def parse_line(text: str) -> Dict[str, Any]:
    """Return the call in one JSON line, or raise ValueError with a short reason."""
    try:
        call = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not valid JSON ({exc.msg})") from None
    if not isinstance(call, dict):
        raise ValueError("not a JSON object")
    if not isinstance(call.get("tool_name"), str) or not call["tool_name"]:
        raise ValueError("tool_name is missing or not a string")
    if not isinstance(call.get("tool_input", {}), dict):
        raise ValueError("tool_input is not an object")
    if not isinstance(call.get("session_id"), (str, type(None))):
        raise ValueError("session_id is not a string")
    return call


def replay(policy_path: str, lines: Iterable[str]) -> Dict[str, Any]:
    """Score each line against the policy and return the report as a dict."""
    policy = load_policy(policy_path)
    bands = {band: 0 for band in BANDS}
    held: List[Dict[str, Any]] = []
    malformed: List[Dict[str, Any]] = []
    total = 0
    with tempfile.TemporaryDirectory(prefix="fivedrisk-replay-") as scratch:
        log = DecisionLog(Path(scratch) / "replay.db")
        for number, text in enumerate(lines, start=1):
            if not text.strip():
                continue
            try:
                call = parse_line(text)
            except ValueError as exc:
                malformed.append({"line": number, "error": str(exc)})
                continue
            verdict = to_verdict(call["tool_name"], call.get("tool_input", {}), policy,
                                 session_id=call.get("session_id"), log=log, source="replay")
            total += 1
            bands[verdict.band] = bands.get(verdict.band, 0) + 1
            if verdict.band != "GREEN":
                held.append({"line": number, "tool": call["tool_name"],
                             "band": verdict.band, "reason": verdict.reason})
    return {"policy": str(policy_path), "policy_hash": policy.content_hash(),
            "total_calls": total, "bands": bands, "not_green": held,
            "malformed": malformed, "tools_executed": 0, "existing_logs_written": 0}


def _plain(reason: str) -> str:
    """Swap the verdict's long dash for a hyphen so the report is plain ASCII punctuation."""
    return reason.replace(" \u2014 ", " - ")


def render_text(report: Dict[str, Any]) -> str:
    out = [f"Replay of recorded calls against {report['policy']}",
           f"Policy content hash: {report['policy_hash']}",
           f"Total calls scored: {report['total_calls']}",
           "Calls per band: " + ", ".join(f"{b} {n}" for b, n in report["bands"].items()),
           ""]
    if report["not_green"]:
        out.append("Calls that are not GREEN:")
        out += [f"  line {c['line']}: {c['tool']} {c['band']}: {_plain(c['reason'])}"
                for c in report["not_green"]]
        out.append("")
    if report["malformed"]:
        out.append(f"Malformed lines ({len(report['malformed'])}), not scored:")
        out += [f"  line {m['line']}: {m['error']}" for m in report["malformed"]]
        out.append("")
    out.append("No tool ran and no row was written to any existing log.")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Score recorded tool calls. Nothing runs.")
    parser.add_argument("--policy", required=True, help="policy YAML file")
    parser.add_argument("calls", help="JSON-lines file of recorded calls")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args(argv)
    try:
        with open(args.calls, encoding="utf-8") as handle:
            report = replay(args.policy, handle.read().splitlines())
    except (OSError, ValueError) as exc:
        print(f"replay failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else render_text(report), end="")
    if args.json:
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
