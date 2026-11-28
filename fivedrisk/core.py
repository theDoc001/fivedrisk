"""One decision core. Every runtime surface turns a tool call into a decision through `decide()`.

Layer order on every surface: validate, session required, admission, input scan, destination
lists, classify and score, retry count, drift, log. A surface skips the layers its `Surface`
switches off. Every return writes exactly one audit row before it returns.

`decide`, `Decision`, `Surface` and `Admission` are internal. The public socket is
`fivedrisk.adapters.to_verdict`.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional

from .classifier import classify_tool_call as _default_classify
from .logger import DecisionLog
from .policy import Policy
from .schema import ActingIdentity, Band, ScoredAction
from .scorer import score as _default_score

# ─── Canonical sentinel vocabulary (what an adapter should DO with a banded action)
EXECUTE = "execute"   # run the tool  (GREEN, YELLOW)
APPROVE = "approve"   # hold for human approval before running  (ORANGE)
BLOCK = "block"       # deny  (RED, any pre-score input block, any error)

# Canonical band → sentinel. INVARIANT (QA-1, guardrail-integrity spine):
#   * RED  never maps to anything but BLOCK.
#   * ORANGE never maps to EXECUTE (it is APPROVE: a hold, not a pass).
#   * an unknown / unparseable band FAILS CLOSED to BLOCK.
_BAND_SENTINEL: Dict[str, str] = {
    "GREEN": EXECUTE,
    "YELLOW": EXECUTE,
    "ORANGE": APPROVE,
    "RED": BLOCK,
}


def band_to_sentinel(band: Any) -> str:
    """Map a `Band` (or its str name) to the canonical sentinel. Never demotes.

    Accepts a `Band` enum, a bare band name (``"RED"``, any case, surrounding
    whitespace tolerated), or its enum-repr form (``"Band.RED"``, exactly one
    leading ``BAND.`` prefix). WHOLE-TOKEN match only: a string that merely
    *ends* in a band name (``"evil.red.green"``, ``"x.green"``) is NOT a band:
    it fails closed to BLOCK. This is the anti-demotion spine (QA-1): a garbage
    or attacker-influenced label can never be normalized into a GO.
    """
    if isinstance(band, Band):
        name = band.name
    else:
        name = str(band).strip().upper()
        if name.startswith("BAND."):  # tolerate one enum-repr prefix, nothing more
            name = name[len("BAND."):]
    return _BAND_SENTINEL.get(name, BLOCK)  # unknown → fail closed to BLOCK


def flatten_semantic_review_patterns(
    patterns: Optional[dict[str, list[str]]],
) -> tuple[tuple[str, str], ...]:
    """Normalize profile semantic-review patterns into `(pattern, label)` pairs."""
    if not patterns:
        return ()
    return tuple((pattern, label) for label, label_patterns in patterns.items()
                 for pattern in label_patterns)


@dataclass(frozen=True)
class Admission:
    """Per-call admission inputs. Only @gate passes one: only @gate runs the tool and can
    commit or cancel a reservation."""

    acting_identity: Optional[ActingIdentity]
    model_class: Optional[str]
    estimated_input_tokens: int


@dataclass(frozen=True)
class Surface:
    """How one renderer's path differs today. Labels keep audit rows byte-identical.

    `name` is the classifier `source`; `{name}` in a source label expands to it. The
    switches `validate`, `scan`, `destinations`, `require_session`, `classify_errors` and
    the `ignore` admission mode hold differences between today's paths.
    """

    name: str
    sources: Mapping[str, str]
    admission: str                      # refuse | enforce | ignore
    validate: tuple[str, ...] = ()      # tool_name, tool_input, autonomy, session_id
    scan: bool = True
    destinations: bool = False
    require_session: bool = False
    drift_always: bool = False          # B9: the SDK hook drifts even with no session id
    classify_errors: tuple[type, ...] = (Exception,)
    tool_input_label: str = "tool_input"
    scan_prefix: str = ""
    admission_prefix: str = ""

    def source(self, stage: str) -> str:
        return self.sources[stage].format(name=self.name)


ADAPTER = Surface(
    name="adapter",
    sources={"input": "{name}-error", "admission": "{name}-error", "error": "{name}-error",
             "scan": "{name}-input-block"},
    admission="refuse",
    validate=("tool_name", "tool_input", "autonomy", "session_id"),
    classify_errors=(ValueError, TypeError),
    tool_input_label="params/tool_input",
    admission_prefix="shared verdict surface",
)
SDK = Surface(
    name="agent-sdk",
    sources={"input": "pre-tool-input-error", "session": "pre-tool-session-block",
             "admission": "pre-tool-policy-block", "scan": "pre-tool-input-block",
             "destination": "pre-tool-input-block", "error": "pre-tool-error"},
    admission="refuse",
    validate=("tool_name", "tool_input"),
    destinations=True,
    require_session=True,
    drift_always=True,
    scan_prefix="5D ",
    admission_prefix="5D SDK-hook surface",
)
GATE = Surface(
    name="gate-decorator",
    sources={"session": "gate-session-block", "identity": "gate-identity-block",
             "budget": "gate-budget-block", "scan": "gate-input-block",
             "destination": "gate-input-block", "error": "gate-error"},
    admission="enforce",
    destinations=True,
    require_session=True,
    scan_prefix="5D input block: ",
)
CLI = Surface(name="cli", sources={"error": "{name}-error"}, admission="ignore", scan=False)


@dataclass
class Decision:
    """One decision. `log_id` names the one row written before return."""

    sentinel: str
    band: Band
    stage: str      # input | session | admission | identity | budget | scan | destination | score | retry | error
    finding: str    # raw reason; the renderer adds today's prefix
    log_id: int
    scored: Optional[ScoredAction] = None
    error: Optional[str] = None
    error_type: Optional[str] = None
    destinations: tuple[str, ...] = ()
    semantic_review: bool = False
    reservation_id: Optional[str] = None   # @gate commits it after the tool runs
    reserved_tokens: int = 0
    exc: Optional[BaseException] = None    # original exception on stage "error"
    trace: Dict[str, Any] = field(default_factory=dict)


def _unsupported_controls(policy: Policy) -> list[str]:
    names = []
    if policy.identity_required:
        names.append("identity_required")
    if policy.retry_budget is not None:
        names.append("retry_budget")
    if policy.max_session_budget_tokens is not None:
        names.append("max_session_budget_tokens")
    if policy.max_tool_call_budget_tokens is not None:
        names.append("max_tool_call_budget_tokens")
    return names


def _input_error(surface: Surface, tool_name: Any, tool_input: Any, autonomy: Any,
                 session_id: Any) -> Optional[str]:
    checks = surface.validate
    if "tool_name" in checks and (type(tool_name) is not str or not tool_name.strip()):
        return "tool_name must be a non-empty string"
    if "tool_input" in checks and not isinstance(tool_input, dict):
        return f"{surface.tool_input_label} must be a JSON object"
    if "autonomy" in checks and autonomy is not None and (
            type(autonomy) is not int or not 0 <= autonomy <= 4):
        return "autonomy must be an integer in [0, 4]"
    if "session_id" in checks and session_id is not None and type(session_id) is not str:
        return "session_id must be a string or null"
    return None


def decide(
    tool_name: Any,
    tool_input: Any,
    policy: Policy,
    log: DecisionLog,
    surface: Surface,
    *,
    session_id: Any = None,
    autonomy: Any = None,
    trace: Optional[Dict[str, Any]] = None,
    semantic_patterns: tuple[tuple[str, str], ...] = (),
    admission: Optional[Admission] = None,
    classify: Callable[..., Any] = _default_classify,
    score: Callable[..., ScoredAction] = _default_score,
) -> Decision:
    """Turn one tool call into one Decision and one audit row.

    `classify` and `score` let a renderer pass its own module's names, so a caller that
    patches `adapters.score` or `hooks.classify_tool_call` still reaches this core.
    """
    from . import hooks  # read at call time: configure() and tests rebind these globals

    trace = trace if trace is not None else {}
    config = {"config_hash": policy.content_hash(), "policy_preset": policy.preset_name}
    reservation: Dict[str, Any] = {}

    def cancel() -> None:
        tool_id = reservation.get("id")
        if tool_id and session_id in hooks._budget_accumulators:
            hooks._budget_accumulators[session_id].cancel_reservation(tool_id)

    def block(stage: str, finding: str, row_reason: Optional[str] = None, **extra) -> Decision:
        if stage != "error":  # S4: today an exception leaves the reservation pending
            cancel()
        # A surface that validates a field logs it only when it is valid, as today.
        logged_name, logged_session = tool_name, session_id
        if "tool_name" in surface.validate and (type(tool_name) is not str or not tool_name.strip()):
            logged_name = "Unknown"
        if "session_id" in surface.validate and type(session_id) is not str:
            logged_session = None
        row_id = log.log_egress_block(logged_name, row_reason or finding, logged_session,
                                      source=surface.source(stage), **config)
        return Decision(BLOCK, Band.RED, stage, finding, row_id, trace=trace, **extra)

    def failed(exc: BaseException) -> Decision:
        return block("error", str(exc), error=str(exc), error_type=type(exc).__name__, exc=exc)

    problem = _input_error(surface, tool_name, tool_input, autonomy, session_id)
    if problem:
        return block("input", problem, error=problem, error_type="InvalidRequest")
    if session_id is not None and "session_id" in surface.validate:
        trace.setdefault("session_id", session_id)

    if surface.require_session and hooks._require_session_id and session_id is None:
        return block("session", hooks._session_required_message())

    if surface.admission == "refuse":
        unsupported = _unsupported_controls(policy)
        if unsupported:
            reason = (f"{surface.admission_prefix} cannot enforce configured admission "
                      f"controls: " + ", ".join(unsupported))
            return block("admission", reason, error=reason,
                         error_type="UnsupportedPolicyControls")
    elif surface.admission == "enforce":
        identity = admission.acting_identity
        if not hooks._perform_identity_admission(tool_name, session_id, policy, identity):
            return block("identity", f"5D IDENTITY_REQUIRED_NOT_SUPPLIED ({tool_name}): "
                                     f"policy requires identity, none supplied")
        tool_id = uuid.uuid4().hex[:12]
        result = hooks._perform_budget_admission(
            tool_id=tool_id, tool_name=tool_name, session_id=session_id, policy=policy,
            estimated_input_tokens=admission.estimated_input_tokens,
            model_class=admission.model_class, acting_identity=identity,
        )
        if not result.approved:
            return block("budget", f"5D {result.reason_code} ({tool_name}): "
                                   f"projected spend would exceed max_session_budget_tokens")
        reservation.update(id=tool_id, tokens=result.reserved_tokens)

    if surface.scan:
        finding = hooks._scan_tool_input(tool_name, tool_input, semantic_patterns)
        if finding:
            return block("scan", finding[1], surface.scan_prefix + finding[1],
                         semantic_review=finding[0] == "semantic_review")

    if surface.destinations:
        check = hooks.check_destination_policy(tool_name, tool_input)
        if check and check.decision == "block":
            return block("destination", check.reason, destinations=check.destinations)

    try:
        action = classify(tool_name=tool_name, tool_input=tool_input, policy=policy,
                          autonomy_context=autonomy, source=surface.name)
    except surface.classify_errors as exc:
        return failed(exc)
    for key, value in trace.items():
        if value is not None:
            action.metadata[key] = value
    if admission is not None and admission.acting_identity is not None:
        action.acting_identity = admission.acting_identity
    try:
        scored = score(action, policy)
    except Exception as exc:
        return failed(exc)

    def done(stage: str, sentinel: str, finding: str) -> Decision:
        row_id = log.log(scored, **config)
        return Decision(sentinel, scored.band, stage, finding, row_id, scored=scored,
                        reservation_id=reservation.get("id"),
                        reserved_tokens=reservation.get("tokens", 0), trace=trace)

    if surface.admission == "enforce":
        # Counted after scoring so the fingerprint is the one the log records.
        attempts = hooks._record_attempt(session_id, scored.action.tool_name,
                                         scored.action.tool_input_hash)
        scored.retry_count = attempts
        budget = policy.retry_budget
        if budget is not None and attempts > budget:
            cancel()
            return done("retry", BLOCK, f"5D retry budget: attempt {attempts} at this action in "
                                        f"this session exceeds retry_budget={budget}")

    if session_id is not None or surface.drift_always:
        hooks._apply_drift(scored, session_id, policy)
    sentinel = band_to_sentinel(scored.band)
    if sentinel != EXECUTE:
        cancel()  # the action does not execute
    return done("score", sentinel, scored.rationale)
