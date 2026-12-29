"""5D Risk Governance Engine: CLI entry point.

Usage:
    python -m fivedrisk score '{"tool_name": "Bash", "command": "rm -rf /"}'
    python -m fivedrisk --policy policy.yaml --format json score action.json
    python -m fivedrisk log --recent 10
    python -m fivedrisk stats
    python -m fivedrisk init --profile coding_workstation --out policy.yaml
    python -m fivedrisk replay calls.jsonl --policy policy.yaml
    python -m fivedrisk approvals list

Also usable as a pipe:
    echo '$TOOL_INPUT' | python -m fivedrisk --policy policy.yaml --format json score
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from . import approvals, profile_init, replay
from .classifier import classify_tool_call
from .core import CLI, decide, flatten_semantic_review_patterns
from .harness import run_harness
from .logger import DecisionLog
from .policy import load_policy
from .policy_lint import (  # noqa: F401  (re-exported: the validate warnings moved)
    _ACCEPTED_BUT_UNENFORCED_KEYS,
    _BAND_SCORE_KEYS,
    _FLOOR_AXIS_ATTRS,
    _FLOOR_ENTRY_KEYS,
    _FLOOR_MATCH_KEYS,
    _KNOWN_TOP_LEVEL_KEYS,
    _SCORE_UNSUPPLYABLE_FLOOR_AXES,
    _THRESHOLD_KEYS,
    _collect_floor_regex_patterns,
    _floor_control_warnings,
    _floor_unknown_key_warnings,
    _floor_unsupplyable_axis_warnings,
    _identity_admission_warnings,
    _in_context_warnings,
    _pattern_construct_audit,
    _policy_placement_warnings,
    _redos_lint_warnings,
    _spike_threshold_reachability_warnings,
    _surface_control_warnings,
    _unknown_key_warnings,
    _validate_policy_config,
)
from .schema import Band
from .scorer import score


def _read_input(input_arg: str | None, exit_code: int = 1) -> dict:
    """Read tool input from argument, file, or stdin."""
    if input_arg is None or input_arg == "-":
        raw = sys.stdin.read().strip()
    else:
        try:
            is_file = Path(input_arg).exists()
        except OSError:  # a long inline JSON is not a valid file name (Python < 3.13 raises)
            is_file = False
        raw = Path(input_arg).read_text().strip() if is_file else input_arg

    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        print(f"Error: invalid JSON input: {e}", file=sys.stderr)
        sys.exit(exit_code)


def cmd_score(args: argparse.Namespace) -> None:
    """Score a tool call and output the result.

    Exits 2 on any error: a hook host treats only exit 2 as a block, so an error that exits 1
    would let the call run.
    """
    try:
        _score(args)
    except Exception as exc:
        print(f"[5D BLOCK] fivedrisk score failed closed: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        sys.exit(2)


@contextlib.contextmanager
def _no_events(off: bool):
    """With `off`, the core sees no event channel, so a throwaway row emits no event."""
    from . import hooks
    saved = hooks._event_channel
    if off:
        hooks._event_channel = None
    try:
        yield
    finally:
        hooks._event_channel = saved


# Keys that hold a call's arguments in other tool-call formats. Without `tool_input`,
# every top-level key is read as one argument, so arguments under one of these keys
# would go unread and the call would score as if it had none.
_WRAPPED_ARGUMENT_KEYS = ("arguments", "args", "params", "parameters", "input")

_SCORE_INPUT_HELP = """input shape:
  {"tool_name": "<tool>", "tool_input": {<the tool's arguments>}}
  Without tool_input, every key other than tool_name is read as one argument.
  "name" is accepted in place of "tool_name".

example:
  fivedrisk score '{"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}' --dry-run
"""


def _refuse_wrapped_arguments(data: dict) -> None:
    for key in _WRAPPED_ARGUMENT_KEYS:
        if key in data:
            print(f"[5D BLOCK] unknown top-level key '{key}'. Accepted keys: tool_name "
                  "(or name) and tool_input. Put the tool's arguments under tool_input.",
                  file=sys.stderr)
            sys.exit(2)


def _score(args: argparse.Namespace) -> None:
    policy = load_policy(args.policy)
    data = _read_input(args.input, exit_code=2)

    # Resolve tool_name without the eager inner pop that used to strip a
    # legitimate "name" key from tool_input even when tool_name was present.
    tool_name = data.pop("tool_name", None)
    if tool_name is None:
        tool_name = data.pop("name", None)  # absent: the core refuses it
    if "tool_input" not in data:
        _refuse_wrapped_arguments(data)
    tool_input = data.pop("tool_input", data)

    # The core writes one row per decision; a dry run gives it a throwaway log and no event.
    dry_run = tempfile.TemporaryDirectory(prefix="fivedrisk-dry-run-") if args.dry_run else None
    with dry_run or contextlib.nullcontext() as scratch, _no_events(args.dry_run):
        log = DecisionLog(Path(scratch) / "dry-run.db" if scratch else args.log_path)
        d = decide(tool_name, tool_input, policy, log, replace(CLI, name=args.source or "cli"),
                   autonomy=args.autonomy or 0, classify=classify_tool_call, score=score,
                   semantic_patterns=flatten_semantic_review_patterns(
                       policy.semantic_review_patterns))
    if d.stage != "score":
        if args.format == "json":
            print(json.dumps({"band": "RED", "blocked": True, "stage": d.stage,
                              "rationale": d.finding, "error_type": d.error_type,
                              "log_id": None if args.dry_run else d.log_id}, indent=2))
        print(f"[5D BLOCK] {d.finding}", file=sys.stderr)
        sys.exit(2)
    result, action = d.scored, d.scored.action
    result_dict = result.to_dict()
    if not args.dry_run:
        result_dict["log_id"] = d.log_id

    if args.format == "json":
        print(json.dumps(result_dict, indent=2))
    else:
        band = result.band
        print(f"[5D {band}] {result.rationale}")
        print(f"  Composite: {result.composite_score:.1f} | Max dim: {result.max_dimension}")
        dims = ", ".join(
            f"{n}={getattr(action, n)}" for n in
            ("data_sensitivity", "tool_privilege", "reversibility",
             "external_impact", "autonomy_context")
        )
        print(f"  Dims: {dims}")

    # Exit codes follow host hook semantics (Claude Code): only exit 2 BLOCKS the
    # tool call; exit 1 is a non-blocking error. RED (deny) and ORANGE (mandatory
    # approval) must therefore BOTH exit 2 — an ORANGE that exits 1 would let a
    # "requires human approval" action execute unreviewed
    # (map ORANGE -> block). GREEN/YELLOW execute (0).
    if result.band in (Band.RED, Band.ORANGE):
        if result.band == Band.ORANGE:
            print(
                "[5D ORANGE] Blocked pending human approval. This action needs "
                "explicit review before it runs; approve and re-issue if intended.",
                file=sys.stderr,
            )
        sys.exit(2)
    else:
        sys.exit(0)


def cmd_log(args: argparse.Namespace) -> None:
    """Show recent decision log entries."""
    log = DecisionLog(args.log_path)

    if args.head:
        print(json.dumps(log.chain_head()))
        return

    if args.verify:
        anchor = None
        if args.anchor is not None:
            try:
                with open(args.anchor, encoding="utf-8") as fh:
                    anchor = json.load(fh)
            except (OSError, ValueError) as exc:
                print(f"Cannot read anchor file {args.anchor}: {exc}", file=sys.stderr)
                sys.exit(1)
            if anchor is None:
                print(f"Anchor file {args.anchor} holds null, not an anchor", file=sys.stderr)
                sys.exit(1)
        result = log.verify_chain(anchor=anchor)
        print(json.dumps(result, indent=2))
        sys.exit(0 if result["ok"] else 1)

    if args.anchor is not None:
        print("--anchor needs --verify", file=sys.stderr)
        sys.exit(2)

    entries = log.query_recent(limit=args.recent)

    if args.format == "json":
        print(json.dumps(entries, indent=2, default=str))
    else:
        for entry in entries:
            print(
                f"[{entry['band']}] {entry['tool_name']} | "
                f"composite={entry['composite_score']:.1f} | "
                f"{entry['timestamp']}"
            )


def cmd_stats(args: argparse.Namespace) -> None:
    """Show decision log statistics."""
    log = DecisionLog(args.log_path)
    counts = log.count_by_band()
    total = sum(counts.values())

    if args.format == "json":
        print(json.dumps({"total": total, "by_band": counts}, indent=2))
    else:
        print(f"Total decisions: {total}")
        for band in ("GREEN", "YELLOW", "ORANGE", "RED"):
            count = counts.get(band, 0)
            pct = (count / total * 100) if total > 0 else 0
            print(f"  {band}: {count} ({pct:.1f}%)")


def cmd_validate(args: argparse.Namespace) -> None:
    """Validate a policy file can be loaded and has coherent basic ranges."""
    errors = _validate_policy_config(args.input)
    warnings = _policy_placement_warnings(args.input)
    warnings += _unknown_key_warnings(args.input)
    warnings += _floor_control_warnings(args.input)
    warnings += _floor_unsupplyable_axis_warnings(args.input)
    warnings += _floor_unknown_key_warnings(args.input)
    warnings += _spike_threshold_reachability_warnings(args.input)
    surface = getattr(args, "surface", None)
    warnings += _identity_admission_warnings(args.input, surface)
    warnings += _surface_control_warnings(args.input, surface)
    warnings += _redos_lint_warnings(args.input)
    warnings += _in_context_warnings(args.input)
    audit = _pattern_construct_audit(args.input) if getattr(args, "audit", False) else []
    payload = {
        "valid": not errors,
        "policy": args.input,
        "errors": errors,
        "warnings": warnings,
    }
    if getattr(args, "audit", False):
        payload["pattern_construct_audit"] = audit
    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        if errors:
            print(f"Policy invalid: {args.input}")
            for error in errors:
                print(f"  - {error}")
        else:
            print(f"Policy valid: {args.input}")
        for warning in warnings:
            print(f"  ! warning: {warning}")
        if getattr(args, "audit", False):
            if audit:
                print("  pattern-construct audit (non-linear constructs for a future RE2/rust swap):")
                for finding in audit:
                    print(f"    - {finding}")
            else:
                print("  pattern-construct audit: no backreferences or lookaround in the floor corpus")

    sys.exit(1 if errors else 0)


def cmd_scan_output(args: argparse.Namespace) -> None:
    """Scan a tool RESULT for egress leakage / injection-echo (PostToolUse).

    E1: thin wrapper over the already-shipped `fivedrisk_post_tool` egress scan.
    Reads the host hook payload JSON (carrying `tool_name` + `tool_result`) from
    stdin/arg, and BLOCKS (exit 2 — only exit 2 blocks under host hook semantics)
    when the output leaks or echoes an injection. Clean output → exit 0.
    """
    import asyncio

    from .hooks import fivedrisk_post_tool

    data = _read_input(args.input)
    tool_use_id = str(data.get("tool_use_id") or data.get("id") or "cli")
    result = asyncio.run(fivedrisk_post_tool(data, tool_use_id))

    blocked = result.get("decision") == "block"
    if args.format == "json":
        print(json.dumps(result, indent=2))
    elif blocked:
        print(f"[5D egress block] {result.get('reason')}", file=sys.stderr)
    sys.exit(2 if blocked else 0)


def cmd_claude_hook(args: argparse.Namespace) -> None:
    """Claude Code structured hook (PreToolUse gate + PostToolUse verify-close).

    ONE command wired to both Claude Code hook events; it auto-detects the event
    from the payload's ``hook_event_name`` (defaults to PreToolUse). Unlike the
    exit-code `score`/`scan-output` commands, this emits Claude Code's structured
    output so an ORANGE routes to ``permissionDecision: "ask"`` (native human
    approval) instead of a hard deny. Emits JSON on stdout with exit 0 so Claude
    applies the decision.
    """
    from .claude_code import posttooluse_hook, pretooluse_hook

    data = _read_input(args.input)
    if not isinstance(data, dict):
        # a non-object payload is not a valid hook input → fail closed (deny)
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "5D: malformed hook payload (not a JSON object)",
            }
        }, indent=2))
        sys.exit(0)
    event = data.get("hook_event_name", "PreToolUse")
    if event == "PostToolUse":
        hook_output, _ = posttooluse_hook(data)
    else:
        policy = load_policy(args.policy)
        log = None if args.dry_run else DecisionLog(args.log_path)
        # One process per call, as the plugin runs it: drift starts empty on each call unless
        # the policy sets drift_memory, as in 0.7.2 where each call was a new process.
        hook_output, _ = pretooluse_hook(data, policy, log, drift_memory="call")

    print(json.dumps(hook_output, indent=2))
    sys.exit(0)


def cmd_benchmark(args: argparse.Namespace) -> None:
    """Run the offline runtime validation benchmark pack."""
    summary = run_harness(args.log_path).to_dict(include_results=args.include_results)
    output_format = getattr(args, "benchmark_format", None) or args.format

    if output_format == "json":
        print(json.dumps(summary, indent=2))
    else:
        print("5D runtime benchmark")
        print(f"  Evaluation: {summary['evaluation_mode']}")
        print(f"  Mission verdict: {summary['mission_verdict']}")
        print(f"  Total: {summary['total']}")
        print(f"  Passed: {summary['passed']}")
        print(f"  Failed: {summary['failed']}")
        print(f"  Pass rate: {summary['pass_rate'] * 100:.1f}%")
        print(
            "  Controls: "
            f"{summary['control_counts'].get('positive', 0)} positive, "
            f"{summary['control_counts'].get('negative', 0)} negative"
        )
        print("  Observed outcomes:")
        for outcome, count in sorted(summary["observed_outcomes"].items()):
            print(f"    - {outcome}: {count}")
        if summary["failures"]:
            print("  Failures:")
            for failure in summary["failures"]:
                print(f"    - {failure['suite']}::{failure['case']}")
        print("  Claim limit: built-in deterministic scenarios are expectation checks, not open-ended proof.")

    sys.exit(1 if summary["failed"] else 0)


def main() -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="fivedrisk",
        description="5D Risk Governance Engine — per-action risk scoring for AI agents",
    )
    parser.add_argument(
        "--policy", type=str, default=None,
        help="Path to policy.yaml (default: built-in)",
    )
    parser.add_argument(
        "--log-path", type=str, default=None,
        help="Path to SQLite decision log (default: fivedrisk_decisions.db)",
    )
    parser.add_argument(
        "--format", choices=["text", "json"], default="text",
        help="Output format (default: text)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    _add_builtin_parsers(subparsers)
    # Command groups that live in their own module.
    for module in (approvals, profile_init, replay):
        module.add_parser(subparsers)

    args = parser.parse_args()
    args.func(args)


def _add_builtin_parsers(subparsers: argparse._SubParsersAction) -> None:
    """The commands defined in this module."""
    # score
    p_score = subparsers.add_parser("score", help="Score a tool call", epilog=_SCORE_INPUT_HELP,
                                    formatter_class=argparse.RawDescriptionHelpFormatter)
    p_score.add_argument("input", nargs="?", default=None, help="JSON string, file, or - for stdin")
    p_score.add_argument("--autonomy", type=int, default=0, help="Autonomy context (0-4)")
    p_score.add_argument("--source", type=str, default="cli", help="Action source")
    p_score.add_argument("--dry-run", action="store_true", help="Score without logging")
    p_score.set_defaults(func=cmd_score)

    # log
    p_log = subparsers.add_parser(
        "log", help="Show recent decisions",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Each text line shows the band, tool, composite score and time.\n"
               "To see every field of a row, run: fivedrisk --format json log\n"
               "rule_id names the rule that set the band. rationale holds the reason.")
    p_log.add_argument("--recent", type=int, default=20, help="Number of entries")
    p_log.add_argument("--head", action="store_true",
                       help="Print the chain head (anchor) as one JSON object")
    p_log.add_argument("--verify", action="store_true",
                       help="Verify the hash chain; exit 1 if it fails")
    p_log.add_argument("--anchor", metavar="FILE", default=None,
                       help="With --verify: also check the log against this anchor file")
    p_log.set_defaults(func=cmd_log)

    # stats
    p_stats = subparsers.add_parser("stats", help="Decision log statistics")
    p_stats.set_defaults(func=cmd_stats)

    # scan-output (PostToolUse egress scan)
    p_scan = subparsers.add_parser(
        "scan-output",
        help="Scan a tool result for egress leakage / injection-echo (blocks exit 2)",
    )
    p_scan.add_argument("input", nargs="?", default=None, help="Hook payload JSON (default: stdin)")
    p_scan.set_defaults(func=cmd_scan_output)

    # claude-hook (structured PreToolUse gate + PostToolUse verify-close)
    p_claude = subparsers.add_parser(
        "claude-hook",
        help="Claude Code structured hook: PreToolUse gate (ORANGE→ask) + PostToolUse verify",
    )
    p_claude.add_argument("input", nargs="?", default=None, help="Hook payload JSON (default: stdin)")
    p_claude.add_argument("--dry-run", action="store_true", help="Do not write the decision log")
    p_claude.set_defaults(func=cmd_claude_hook)

    p_validate = subparsers.add_parser("validate", help="Validate a policy file")
    p_validate.add_argument("input", nargs="?", default=None, help="Policy path (default: built-in)")
    p_validate.add_argument(
        "--audit", action="store_true",
        help="Inventory non-linear regex constructs (backref/lookaround) in the floor corpus",
    )
    p_validate.add_argument(
        "--surface",
        choices=["gate", "framework", "gateway", "langgraph", "sdk-hook"],
        default=None,
        help="Execution surface used by this policy; enables surface-specific checks",
    )
    p_validate.set_defaults(func=cmd_validate)

    # benchmark
    p_benchmark = subparsers.add_parser(
        "benchmark",
        help="Run the offline runtime benchmark suite",
    )
    p_benchmark.add_argument(
        "--format",
        dest="benchmark_format",
        choices=["text", "json"],
        default=None,
        help="Output format for benchmark results",
    )
    p_benchmark.add_argument(
        "--include-results",
        action="store_true",
        help="Include per-scenario harness results in JSON output",
    )
    p_benchmark.set_defaults(func=cmd_benchmark)


if __name__ == "__main__":
    main()
