"""5D Risk Governance Engine: IPC gateway for plugin integrations.

Persistent stdio + one-shot subprocess modes that let non-Python plugins
(OpenClaw, Node, Go, Rust) call the scoring engine over JSON-lines.

The gateway classifies, scores, bands, logs, and reuses the shared input scans.
Markov session drift is applied when a request supplies `session_id`. Identity,
retry, and token-budget admission are outside protocol 1, so policies enabling
them fail closed. Destination allow/deny configured through `hooks.configure()`
is also outside this subprocess surface.

Spec: openclaw-integration-spec.md §6 L-1, L-5, L-6 and §13.

Three subcommands:

    python -m fivedrisk.gateway stdio --policy <path>
        Long-lived process. Reads one JSON request per stdin line, writes
        one JSON decision per stdout line. Exits on stdin EOF or SIGTERM.

    python -m fivedrisk.gateway score --policy <path>
        One-shot. Reads one JSON request from stdin, writes one decision
        to stdout, exits.

    python -m fivedrisk.gateway resolve --decision-id <id> --resolution <res>
        Updates the audit log row with an OpenClaw onResolution outcome.
        Idempotent.

Request shape (JSON object, one per line in stdio mode):

    {
      "tool_name": "Bash",
      "params": {"command": "rm -rf /"},
      "agent_id": "agent-1",          (optional)
      "session_id": "sess-1",         (optional)
      "run_id": "run-1",              (optional)
      "trace_id": "trace-abc",        (optional)
      "span_id": "span-1",            (optional)
      "parent_span_id": "span-0",     (optional)
      "autonomy": 0,                  (optional, 0-4)
      "approval_id": "..."            (optional, the id of an approved held call)
    }

Decision shape (JSON object):

    {
      "decision_id": "dec-42",
      "band": "RED",
      "scores": {
        "data_sensitivity": 0, "tool_privilege": 4, "reversibility": 4,
        "external_impact": 0, "autonomy_context": 0
      },
      "rationale": "RED: Bash: Tool Privilege=4 ...",
      "routing": {"model_floor": "M4", "selected_model": "M4", ...},
      "audit_log_id": 42,
      "trace_id": "trace-abc",
      "span_id": "span-1",
      "approval_id": "..."            (ORANGE call with a record, or an approved call that may run)
    }

A held call (band ORANGE) carries ``approval_id`` when the store made a record, else
``approval_error``. A call that runs on approval returns band ORANGE, the same
``approval_id`` and ``"approved": true``. Only that field means the call may run.

Trace propagation uses the existing ``Action.metadata`` dict (no schema
migration). The audit log already persists ``metadata`` as JSON; the
SIEM correlation fields ride through that surface.

In stdio mode the first line is a handshake containing ``ready``, ``engine``,
``engine_version``, and ``protocol_version``. Clients must validate all four
before treating the gateway as compatible.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .adapters import emit_row_event, to_verdict
from .core import CallContext, call_fields_error, context_error
from .logger import DEFAULT_LOG_PATH, DecisionLog
from .policy import Policy, load_policy


# Bumped when the wire protocol changes in a client-visible way. The
# handshake advertises it so a client can refuse a mismatched gateway.
PROTOCOL_VERSION = 1

# Trace / correlation fields lifted from the request into Action.metadata.
# Order matters only for readability of the resulting dict.
_TRACE_FIELDS = (
    "agent_id",
    "session_id",
    "run_id",
    "trace_id",
    "span_id",
    "parent_span_id",
)

# OpenClaw onResolution outcomes accepted by ``resolve``. Validation is
# permissive: anything else is rejected to keep the audit log enum-clean.
_VALID_RESOLUTIONS = frozenset({
    "allow-once",
    "allow-always",
    "deny",
    "timeout",
    "cancelled",
})


def _parse_context(raw: Any) -> tuple[Optional[CallContext], Optional[str]]:
    """Build a CallContext from the optional JSON `context` object, or name what is wrong."""
    if raw is None:
        return None, None
    if not isinstance(raw, dict) or set(raw) - {"request", "outputs"}:
        return None, "context must be an object with only request and outputs"
    outputs = raw.get("outputs", {})
    if not isinstance(outputs, dict):
        return None, "context.outputs must map a tool name to a list of strings"
    context = CallContext(request=raw.get("request"), outputs={
        name: tuple(texts) if type(texts) is list else texts for name, texts in outputs.items()})
    problem = context_error(context)
    return (None, problem) if problem else (context, None)


def _invalid_request(log: Optional[DecisionLog], policy: Policy, reason: str,
                     name: Any) -> Dict[str, Any]:
    """Write one audit row for a request the gateway refused, and return its error frame."""
    effective_log = log or DecisionLog()
    logged_name = name if isinstance(name, str) and name.strip() else "Unknown"
    row_id = effective_log.log_egress_block(
        logged_name,
        reason,
        None,
        source="gateway-error",
        config_hash=policy.content_hash(),
        policy_preset=policy.preset_name,
    )
    emit_row_event(effective_log, row_id, policy)
    return {"error": reason, "error_type": "InvalidRequest"}


def score_action_dict(
    request: Dict[str, Any],
    policy: Policy,
    log: Optional[DecisionLog] = None,
) -> Dict[str, Any]:
    """Score a JSON-shaped request and return a serialisable decision dict.

    Pure-ish: side effect is one append to the audit log (via ``log``).
    No stdin/stdout I/O happens here; ``serve_stdio`` and ``score_oneshot``
    are the I/O wrappers.

    Args:
        request: Decoded JSON request. Must include ``tool_name``. ``params``
            is the tool input (``tool_input`` accepted as a synonym).
        policy: Loaded ``Policy`` instance.
        log: Optional pre-opened ``DecisionLog``. When None a default is opened.

    Returns:
        Decision dict ready for ``json.dumps``. On invalid input shape an
        ``{"error": "...", "error_type": "..."}`` dict is returned; the
        function never raises for caller-supplied bad input.
    """
    def invalid(reason: str, name: Any = "Unknown") -> Dict[str, Any]:
        return _invalid_request(log, policy, reason, name)

    if not isinstance(request, dict):
        return invalid("request must be a JSON object")

    tool_name = (
        request.get("tool_name")
        if "tool_name" in request
        else request.get("name")
    )
    tool_input = request.get("params" if "params" in request else "tool_input", {})
    if not isinstance(tool_input, dict):
        return invalid("params/tool_input must be a JSON object", tool_name)
    autonomy = request.get("autonomy")
    session_id = request.get("session_id")
    for field in _TRACE_FIELDS:
        value = request.get(field)
        if value is not None and type(value) is not str:
            return invalid(f"{field} must be a string or null", tool_name)
    if "source" in request and type(request["source"]) is not str:
        return invalid("source must be a string", tool_name)
    approval_id = request.get("approval_id")
    if approval_id is not None and (type(approval_id) is not str or not approval_id.strip()):
        return invalid("approval_id must be a non-empty string or null", tool_name)
    call_id, call_origin = request.get("call_id"), request.get("call_origin")
    call_problem = call_fields_error(call_id, call_origin)
    if call_problem:
        return invalid(call_problem, tool_name)
    context, context_problem = _parse_context(request.get("context"))
    if context_problem:
        return invalid(context_problem, tool_name)
    trace = {f: request.get(f) for f in _TRACE_FIELDS if request.get(f) is not None}

    # Reuse the shared adapter-kit path: ONE verdict socket for the gateway,
    # the framework adapters, and the MCP. Behavior-preserving: this serializes the
    # Verdict back into the gateway's flat JSON decision shape (including the input
    # layers and Markov drift, which now live in to_verdict()).
    verdict = to_verdict(
        tool_name,
        tool_input,
        policy,
        session_id=session_id,
        log=log,
        autonomy=autonomy,
        source=request.get("source", "gateway"),
        trace=trace,
        call_id=call_id,
        call_origin=call_origin,
        context=context,
        approval_id=approval_id,
    )

    return _response(verdict, request)


def _response(verdict: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    """The gateway's flat JSON decision for one verdict."""
    if verdict.error is not None:
        return {"error": verdict.error, "error_type": verdict.error_type}

    if verdict.pre_score_block:
        decision: Dict[str, Any] = {
            "decision_id": verdict.decision_id,
            "band": "RED",
            "blocked": True,
            "block_reason": verdict.block_reason,
            "rationale": f"5D gateway input block: {verdict.block_reason}",
            "audit_log_id": verdict.audit_log_id,
        }
        if verdict.approval_id:
            decision["approval_id"] = verdict.approval_id
        for field in _TRACE_FIELDS:
            val = request.get(field)
            if val is not None:
                decision[field] = val
        return decision

    decision = {
        "decision_id": verdict.decision_id,
        "band": verdict.band,
        "scores": verdict.scores,
        "composite_score": verdict.composite_score,
        "max_dimension": verdict.max_dimension,
        "rationale": verdict.reason,
        "routing": verdict.routing,
        "audit_log_id": verdict.audit_log_id,
        "policy_version": verdict.policy_version,
    }
    if verdict.approval_id:
        decision["approval_id"] = verdict.approval_id
    if verdict.allowed and verdict.approval_id:
        decision["approved"] = True
    if verdict.approval_error:
        decision["approval_error"] = verdict.approval_error
    # Echo trace fields back so the plugin can correlate without re-emitting.
    for field in _TRACE_FIELDS:
        if field in verdict.trace:
            decision[field] = verdict.trace[field]
    return decision


def serve_stdio(policy_path: Optional[str] = None, log_path: Optional[str] = None) -> None:
    """Long-lived JSON-lines server on stdin/stdout.

    Loads the policy once at startup. Reads one JSON object per line from
    stdin, writes one JSON object per line to stdout, flushes after each
    line. Exits cleanly when stdin reaches EOF.

    C1: on startup, BEFORE reading any request, emits a single handshake line
    ``{"ready": true, "protocol_version": N, "engine": "fivedrisk",
    "engine_version": "X.Y.Z"}``. Clients
    wait for this (with a startup timeout) instead of hanging forever for the
    first response. When a request carries an ``id``, it is echoed back on the
    response so a client can correlate concurrent calls.

    Malformed input (bad JSON, missing fields) produces an error JSON line;
    the loop continues. The only exit paths are stdin EOF and KeyboardInterrupt.
    """
    policy = load_policy(policy_path)
    log = DecisionLog(log_path) if log_path else DecisionLog()

    # Startup handshake so the client can detect readiness with a timeout.
    sys.stdout.write(
        json.dumps(
            {
                "ready": True,
                "protocol_version": PROTOCOL_VERSION,
                "engine": "fivedrisk",
                "engine_version": __version__,
            }
        )
        + "\n"
    )
    sys.stdout.flush()

    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        request_id: Any = None
        try:
            request = json.loads(stripped)
        except json.JSONDecodeError as exc:
            response: Dict[str, Any] = {
                "error": f"invalid JSON: {exc}",
                "error_type": "JSONDecodeError",
            }
        else:
            if isinstance(request, dict):
                request_id = request.get("id")
            try:
                response = score_action_dict(request, policy, log=log)
            except Exception as exc:
                response = {
                    "error": f"request processing failed: {exc}",
                    "error_type": type(exc).__name__,
                }

        # Echo request id for concurrent-call correlation.
        if request_id is not None:
            response["id"] = request_id

        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


def score_oneshot(policy_path: Optional[str] = None, log_path: Optional[str] = None) -> None:
    """One-shot scoring: read one JSON from stdin, write one to stdout, exit."""
    policy = load_policy(policy_path)
    log = DecisionLog(log_path) if log_path else DecisionLog()

    raw = sys.stdin.read().strip()
    if not raw:
        response: Dict[str, Any] = {
            "error": "no input on stdin",
            "error_type": "InvalidRequest",
        }
    else:
        try:
            request = json.loads(raw)
        except json.JSONDecodeError as exc:
            response = {
                "error": f"invalid JSON: {exc}",
                "error_type": "JSONDecodeError",
            }
        else:
            response = score_action_dict(request, policy, log=log)

    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()


def resolve(
    decision_id: str,
    resolution: str,
    audit_log_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Update the audit log row with an OpenClaw onResolution outcome.

    Idempotent: calling twice with the same arguments leaves the row in
    the same state. Calling twice with different resolutions overwrites
    (last write wins). This matches the existing ``DecisionLog.update_outcome``
    contract.

    Args:
        decision_id: The gateway-issued id (``dec-<row_id>``) or a bare integer.
        resolution: One of ``allow-once``, ``allow-always``, ``deny``,
            ``timeout``, ``cancelled``.
        audit_log_path: Path to the SQLite log. Defaults to the library default.

    Returns:
        A dict with the updated row's id, resolution, and tool metadata.
        On failure (bad id, bad resolution, row not found) returns
        ``{"error": ..., "error_type": ...}``.
    """
    if resolution not in _VALID_RESOLUTIONS:
        return {
            "error": (
                f"resolution must be one of {sorted(_VALID_RESOLUTIONS)}, "
                f"got {resolution!r}"
            ),
            "error_type": "InvalidResolution",
        }

    row_id = _parse_decision_id(decision_id)
    if row_id is None:
        return {
            "error": f"could not parse decision_id {decision_id!r}",
            "error_type": "InvalidDecisionId",
        }

    log_path = Path(audit_log_path) if audit_log_path else DEFAULT_LOG_PATH

    try:
        with sqlite3.connect(log_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT id, tool_name, band, outcome FROM decisions WHERE id = ?",
                (row_id,),
            ).fetchone()
            if row is None:
                return {
                    "error": f"decision {decision_id} not found",
                    "error_type": "NotFound",
                }
            conn.execute(
                "UPDATE decisions SET outcome = ? WHERE id = ?",
                (resolution, row_id),
            )
            updated = conn.execute(
                "SELECT id, tool_name, band, outcome FROM decisions WHERE id = ?",
                (row_id,),
            ).fetchone()
    except sqlite3.OperationalError as exc:
        return {"error": str(exc), "error_type": "OperationalError"}

    return {
        "decision_id": f"dec-{updated['id']}",
        "audit_log_id": updated["id"],
        "tool_name": updated["tool_name"],
        "band": updated["band"],
        "resolution": updated["outcome"],
    }


def _parse_decision_id(decision_id: str) -> Optional[int]:
    """Accept ``dec-42`` or ``42``. Return the integer row id, or None."""
    if not isinstance(decision_id, str):
        return None
    s = decision_id.strip()
    if s.startswith("dec-"):
        s = s[len("dec-") :]
    try:
        return int(s)
    except ValueError:
        return None


def main(args: Optional[List[str]] = None) -> int:
    """CLI dispatch for ``python -m fivedrisk.gateway``.

    Returns:
        Process exit code (0 on success, non-zero on failure).
    """
    parser = argparse.ArgumentParser(
        prog="fivedrisk.gateway",
        description="JSON-lines IPC gateway for plugin integrations.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_stdio = subparsers.add_parser(
        "stdio",
        help="Long-lived stdio JSON-lines server",
    )
    p_stdio.add_argument("--policy", type=str, default=None, help="Path to policy.yaml")
    p_stdio.add_argument("--log-path", type=str, default=None, help="Audit log path")

    p_score = subparsers.add_parser(
        "score",
        help="One-shot scoring: stdin JSON in, stdout JSON out",
    )
    p_score.add_argument("--policy", type=str, default=None, help="Path to policy.yaml")
    p_score.add_argument("--log-path", type=str, default=None, help="Audit log path")

    p_resolve = subparsers.add_parser(
        "resolve",
        help="Update an audit log row with an onResolution outcome",
    )
    p_resolve.add_argument("--decision-id", required=True, help="dec-<n> or <n>")
    p_resolve.add_argument(
        "--resolution",
        required=True,
        help="allow-once | allow-always | deny | timeout | cancelled",
    )
    p_resolve.add_argument("--log-path", type=str, default=None, help="Audit log path")

    parsed = parser.parse_args(args)

    if parsed.command == "stdio":
        serve_stdio(policy_path=parsed.policy, log_path=parsed.log_path)
        return 0
    if parsed.command == "score":
        score_oneshot(policy_path=parsed.policy, log_path=parsed.log_path)
        return 0
    if parsed.command == "resolve":
        result = resolve(
            decision_id=parsed.decision_id,
            resolution=parsed.resolution,
            audit_log_path=parsed.log_path,
        )
        sys.stdout.write(json.dumps(result) + "\n")
        sys.stdout.flush()
        return 0 if "error" not in result else 1

    return 2  # unreachable: argparse enforces required=True


if __name__ == "__main__":
    sys.exit(main())
