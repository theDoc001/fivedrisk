"""Score recorded tool calls against a policy and print a report. Nothing runs.

    fivedrisk replay CALLS.jsonl [--policy P] [--against Q] [--json] [--fail-on-lower]

Options go before or after the calls file. `default` names the library default policy.

Each line of CALLS.jsonl is one JSON object:
{"tool_name": "...", "tool_input": {...}, "session_id": "optional"}.
A malformed line is counted and reported with its line number. The run goes on.

The module calls the public `to_verdict` function, the path the adapters use. It
gives that function a decision log inside a temporary directory, deleted at exit.
It never opens a log you already have and writes nothing under your home.

Memory: the calls file is read one line at a time. Each scored call goes to a spool
file in the temporary directory, and the report is written from that file. Memory
holds the counts, one entry per distinct tool, and the malformed and lower calls.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, TextIO

from .adapters import to_verdict
from .logger import DecisionLog
from .policy import load_policy

BANDS = ("GREEN", "YELLOW", "ORANGE", "RED")
_UNCOVERED = ("tool_default:", "unlisted_tool")
_BRACKETED = re.compile(r"\[([^\[\]]+)\]")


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


def _covered(matched: Iterable[str], tool: str, policy: Any) -> bool:
    """A call is covered when its tool has a `tool_defaults` entry, or when a matched rule is
    not a baseline or unlisted-tool id. A listed tool is never offered a placeholder entry, so
    the snippet cannot replace an entry the policy has."""
    return tool in policy.tool_defaults or any(
        not (m.startswith(_UNCOVERED[0]) or m == _UNCOVERED[1]) for m in matched)


def reason_text(rationale: Optional[str]) -> str:
    """Return the reasons in a rationale: its bracketed parts, else the text after the score prefix."""
    text = " ".join(str(rationale or "").split())
    parts = _BRACKETED.findall(text)
    if parts:
        return "; ".join(parts)
    return text.split(": ", 1)[1] if ": " in text else text


def snippet_for(tools: Iterable[str]) -> str:
    """Return a `tool_defaults` block with a placeholder entry for each tool."""
    out = ["tool_defaults:"]
    for tool in sorted(tools):
        out.append(f"  {json.dumps(tool)}:")
        out += [f"    {dim}: 0  # set 0 to 4" for dim in ("tool_privilege", "reversibility", "external_impact")]
    return "\n".join(out)


class Scan:
    """The result of one pass over a calls file. Per-call rows live in a spool file."""

    def __init__(self, policy_label: str, policy_hash: str, against_label: Optional[str],
                 against_hash: Optional[str], spool: Path) -> None:
        self.policy, self.policy_hash = policy_label, policy_hash
        self.against, self.against_hash = against_label, against_hash
        self.spool = spool
        self.total = 0
        self.bands = {band: 0 for band in BANDS}
        self.uncovered: Dict[str, Dict[str, int]] = {}
        self.malformed: List[Dict[str, Any]] = []
        self.changes = {"higher": 0, "lower": 0, "same": 0}
        self.lower_calls: List[Dict[str, Any]] = []

    def rows(self) -> Iterator[Dict[str, Any]]:
        with open(self.spool, encoding="utf-8") as handle:
            for text in handle:
                yield json.loads(text)


DEFAULT_WORD = "default"


def _load_policy(spec: Optional[str]) -> Any:
    """Load a policy. Any failure, such as bad YAML, becomes a ValueError.

    The word `default` loads the library default, as no `--policy` does.
    """
    if spec == DEFAULT_WORD:
        spec = None
    try:
        return load_policy(spec)
    except (OSError, ValueError):
        raise
    except Exception as exc:
        raise ValueError(f"policy {spec!r} cannot be loaded: {type(exc).__name__}: {exc}") from None


def _score(call: Dict[str, Any], policy: Any, log: DecisionLog) -> Any:
    return to_verdict(call["tool_name"], call.get("tool_input", {}), policy,
                      session_id=call.get("session_id"), log=log, source="replay")


def scan(lines: Iterable[str], policy_spec: Optional[str], against_spec: Optional[str],
         scratch: Path) -> Scan:
    """Score each line. `policy_spec` and `against_spec` are a file path or a preset name."""
    policy = _load_policy(policy_spec)
    other = _load_policy(against_spec) if against_spec else None
    result = Scan(str(policy_spec or "default"), policy.content_hash(),
                  str(against_spec) if against_spec else None,
                  other.content_hash() if other else None, scratch / "rows.jsonl")
    log = DecisionLog(scratch / "replay.db")
    other_log = DecisionLog(scratch / "against.db") if other else None
    order = {band: i for i, band in enumerate(BANDS)}
    with open(result.spool, "w", encoding="utf-8") as spool:
        for number, text in enumerate(lines, start=1):
            if not text.strip():
                continue
            try:
                call = parse_line(text)
            except ValueError as exc:
                result.malformed.append({"line": number, "error": str(exc)})
                continue
            verdict = _score(call, policy, log)
            row = {"line": number, "tool": call["tool_name"], "band": verdict.band,
                   "sentinel": verdict.sentinel, "rule_id": verdict.rule_id,
                   "matched_rules": list(verdict.matched_rules),
                   "reason": reason_text(verdict.reason)}
            result.total += 1
            result.bands[verdict.band] = result.bands.get(verdict.band, 0) + 1
            if not _covered(verdict.matched_rules, call["tool_name"], policy):
                entry = result.uncovered.setdefault(call["tool_name"], {"calls": 0, "first_line": number})
                entry["calls"] += 1
            if other is not None:
                new = _score(call, other, other_log).band
                row["against_band"] = new
                change = ("higher" if order[new] > order[verdict.band]
                          else "lower" if order[new] < order[verdict.band] else "same")
                result.changes[change] += 1
                if change == "lower":
                    result.lower_calls.append({"line": number, "tool": call["tool_name"],
                                               "band": verdict.band, "against_band": new})
            spool.write(json.dumps(row) + "\n")
    return result


def render_text(result: Scan, out: TextIO) -> None:
    w = out.write
    w(f"Replay of recorded calls against {result.policy}\n")
    w(f"Policy content hash: {result.policy_hash}\n")
    w(f"Total calls scored: {result.total}\n")
    w("Calls per band: " + ", ".join(f"{b} {n}" for b, n in result.bands.items()) + "\n\n")
    w("Every call:\n")
    for r in result.rows():
        why = f": {r['reason']}" if r["band"] != "GREEN" and r.get("reason") else ""
        w(f"  line {r['line']}: {r['tool']} {r['band']} {r['sentinel']} {r['rule_id'] or 'none'}{why}\n")
    w("\nCalls no rule covered:\n")
    if result.uncovered:
        for tool in sorted(result.uncovered):
            e = result.uncovered[tool]
            w(f"  {tool}: {e['calls']} call(s), first at line {e['first_line']}\n")
        w("Add an entry for each tool, then set the numbers:\n")
        w(snippet_for(result.uncovered) + "\n")
    else:
        w("  none\n")
    if result.against is not None:
        c = result.changes
        w(f"\nBand changes under {result.against} (hash {result.against_hash}): "
          f"higher {c['higher']}, lower {c['lower']}, same {c['same']}\n")
        if result.lower_calls:
            w("Lower under the second policy:\n")
            for r in result.lower_calls:
                w(f"  line {r['line']}: {r['tool']} {r['band']} -> {r['against_band']}\n")
    if result.malformed:
        w(f"\nMalformed lines ({len(result.malformed)}), not scored:\n")
        for m in result.malformed:
            w(f"  line {m['line']}: {m['error']}\n")
    w("\nNo tool ran and no row was written to any existing log.\n")


def render_json(result: Scan, out: TextIO) -> None:
    head = {"policy": result.policy, "policy_hash": result.policy_hash,
            "total_calls": result.total, "bands": result.bands}
    out.write(json.dumps(head)[:-1] + ', "calls": [')
    for i, r in enumerate(result.rows()):
        out.write(("," if i else "") + "\n" + json.dumps(r))
    tail: Dict[str, Any] = {
        "no_rule_covered": result.uncovered,
        "tool_defaults_snippet": snippet_for(result.uncovered) if result.uncovered else "",
        "malformed": result.malformed, "tools_executed": 0, "existing_logs_written": 0}
    if result.against is not None:
        tail["against"] = result.against
        tail["against_hash"] = result.against_hash
        tail["changes"] = {**result.changes, "lower_calls": result.lower_calls}
    out.write("\n], " + json.dumps(tail)[1:] + "\n")


def run_files(calls: str, policy: Optional[str], against: Optional[str], as_json: bool,
              fail_on_lower: bool, out: TextIO) -> int:
    """Run one replay and return the exit code: 0 report, 1 lower band, 2 unreadable input."""
    if fail_on_lower and not against:
        print("replay failed: --fail-on-lower needs --against", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory(prefix="fivedrisk-replay-") as scratch:
            with open(calls, encoding="utf-8") as handle:
                result = scan(handle, policy, against, Path(scratch))
            (render_json if as_json else render_text)(result, out)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f"replay failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 1 if fail_on_lower and result.changes["lower"] else 0


def add_parser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p = sub.add_parser("replay", help="Score recorded tool calls against a policy. Nothing runs.")
    p.add_argument("calls", help="JSON-lines file of recorded calls")
    # SUPPRESS keeps a --policy given before the command name (`fivedrisk --policy P replay`).
    p.add_argument("--policy", default=argparse.SUPPRESS,
                   help="policy file, packaged preset name, or default")
    p.add_argument("--against", default=None,
                   help="second policy file, preset name or default, to compare bands")
    p.add_argument("--json", action="store_true", help="print one JSON object")
    p.add_argument("--fail-on-lower", action="store_true",
                   help="exit 1 if any call gets a lower band under --against")
    p.set_defaults(func=run)
    return p


def run(args: argparse.Namespace) -> None:
    sys.exit(run_files(args.calls, getattr(args, "policy", None), args.against, args.json,
                       args.fail_on_lower, sys.stdout))
