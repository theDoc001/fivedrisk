"""One decision core. Every runtime surface turns a tool call into a decision through `decide()`.

Layer order on every surface: validate, session required, admission, input scan, destination
lists, classify and score, retry count, drift, log. Every return writes exactly one audit row
before it returns.

`decide`, `Decision`, `Surface` and `Admission` are internal. The public socket is
`fivedrisk.adapters.to_verdict`.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional

from .classifier import classify_tool_call as _default_classify
from .logger import DecisionLog
from .policy import Policy
from .schema import ActingIdentity, Band, ScoredAction
from .scorer import _score as _score_with_context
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
class CallContext:
    """What a call may be bound to: the user's request, and earlier outputs of tools.

    `outputs` maps a tool name to the texts that tool returned, in order. A rule reads only the
    parts it names, so naming a tool in a rule is how a deployer declares that tool trusted.
    The audit row stores `digest()`, never the text.
    """

    request: Optional[str] = None
    outputs: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def digest(self) -> str:
        """sha256 over canonical JSON of the request and the outputs."""
        blob = json.dumps({"request": self.request,
                           "outputs": {k: list(v) for k, v in self.outputs.items()}},
                          sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def context_error(context: Any) -> Optional[str]:
    """Why a context is malformed, or None. A wrong type at any level is refused, never ignored."""
    if context is None:
        return None
    if type(context) is not CallContext:
        return "context must be a CallContext or null"
    if context.request is not None and type(context.request) is not str:
        return "context.request must be a string or null"
    if not isinstance(context.outputs, Mapping):
        return "context.outputs must map a tool name to a list of strings"
    for name, texts in context.outputs.items():
        if type(name) is not str or type(texts) not in (tuple, list) or any(
                type(t) is not str for t in texts):
            return "context.outputs must map a tool name to a list of strings"
    return None


@dataclass(frozen=True)
class Admission:
    """Per-call admission inputs. Only @gate passes one: only @gate runs the tool and can
    commit or cancel a reservation."""

    acting_identity: Optional[ActingIdentity]
    model_class: Optional[str]
    estimated_input_tokens: int


@dataclass(frozen=True)
class Surface:
    """What differs between renderers: audit labels, reason prefixes, admission and drift.

    `name` is the classifier `source`; `{name}` in a source label expands to it. Every
    surface runs every layer; only @gate enforces admission controls, the others refuse them.
    """

    name: str
    sources: Mapping[str, str]
    admission: str                      # refuse | enforce (only @gate can commit a reservation)
    drift_always: bool = False          # B9: the SDK hook drifts even with no session id
    tool_input_label: str = "tool_input"
    scan_prefix: str = ""
    admission_prefix: str = ""

    def source(self, stage: str) -> str:
        return self.sources[stage].format(name=self.name)


ADAPTER = Surface(
    name="adapter",
    sources={"input": "{name}-error", "admission": "{name}-error", "error": "{name}-error",
             "scan": "{name}-input-block", "destination": "{name}-input-block",
             "session": "{name}-session-block"},
    admission="refuse",
    tool_input_label="params/tool_input",
    admission_prefix="shared verdict surface",
)
SDK = Surface(
    name="agent-sdk",
    sources={"input": "pre-tool-input-error", "session": "pre-tool-session-block",
             "admission": "pre-tool-policy-block", "scan": "pre-tool-input-block",
             "destination": "pre-tool-input-block", "error": "pre-tool-error"},
    admission="refuse",
    drift_always=True,
    scan_prefix="5D ",
    admission_prefix="5D SDK-hook surface",
)
GATE = Surface(
    name="gate-decorator",
    sources={"input": "gate-input-error", "session": "gate-session-block",
             "identity": "gate-identity-block",
             "budget": "gate-budget-block", "scan": "gate-input-block",
             "destination": "gate-input-block", "error": "gate-error"},
    admission="enforce",
    scan_prefix="5D input block: ",
)
CLI = Surface(
    name="cli",
    sources={"input": "{name}-error", "admission": "{name}-error", "error": "{name}-error",
             "scan": "{name}-input-block", "destination": "{name}-input-block",
             "session": "{name}-session-block"},
    admission="refuse",
    admission_prefix="5D score command",
)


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
    context_hash: Optional[str] = None     # as logged: NULL when no context or a malformed one
    call_id: Optional[str] = None          # as logged: NULL when absent or invalid
    call_origin: Optional[str] = None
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
    """One input rule for every surface."""
    if type(tool_name) is not str or not tool_name.strip():
        return "tool_name must be a non-empty string"
    if not isinstance(tool_input, dict):
        return f"{surface.tool_input_label} must be a JSON object"
    if autonomy is not None and (type(autonomy) is not int or not 0 <= autonomy <= 4):
        return "autonomy must be an integer in [0, 4]"
    if session_id is not None and type(session_id) is not str:
        return "session_id must be a string or null"
    return None


CALL_ORIGINS = ("direct", "nested")


def call_fields_error(call_id: Any, call_origin: Any) -> Optional[str]:
    """The host's call fields, checked on every surface that passes them."""
    if call_id is not None and type(call_id) is not str:
        return "call_id must be a string or null"
    if call_origin is not None and call_origin not in CALL_ORIGINS:
        return "call_origin must be 'direct', 'nested' or null"
    return None


class _Call:
    """One decide() call: where its row goes, and the reservation a block must cancel."""

    def __init__(self, hooks: Any, tool_name: Any, session_id: Any, policy: Policy,
                 log: DecisionLog, surface: Surface, trace: Optional[Dict[str, Any]],
                 call_id: Any = None, call_origin: Any = None, context: Any = None) -> None:
        self.hooks, self.tool_name, self.session_id = hooks, tool_name, session_id
        self.policy, self.log, self.surface = policy, log, surface
        self.traced, self.trace = trace is not None, trace if trace is not None else {}
        valid = call_fields_error(call_id, call_origin) is None
        self.call = {"call_id": call_id if valid else None,
                     "call_origin": call_origin if valid else None,
                     "context_hash": (context.digest() if context is not None
                                      and context_error(context) is None else None)}
        self.config = {"config_hash": policy.content_hash(), "policy_preset": policy.preset_name,
                       **self.call}
        self.call_args = (call_id, call_origin)
        self.context = context
        self.reservation_id: Optional[str] = None
        self.reserved_tokens = 0

    def cancel(self) -> None:
        accumulators = self.hooks._budget_accumulators
        if self.reservation_id and self.session_id in accumulators:
            accumulators[self.session_id].cancel_reservation(self.reservation_id)

    def block(self, stage: str, finding: str, row_reason: Optional[str] = None,
              **extra: Any) -> Decision:
        if stage != "error":  # S4: today an exception leaves the reservation pending
            self.cancel()
        # A field that failed the input rule is not logged as if it were valid.
        name, session = self.tool_name, self.session_id
        if type(name) is not str or not name.strip():
            name = "Unknown"
        if type(session) is not str:
            session = None
        row_id = self.log.log_egress_block(name, row_reason or finding, session,
                                           source=self.surface.source(stage), **self.config)
        return Decision(BLOCK, Band.RED, stage, finding, row_id, trace=self.trace, **self.call,
                        **extra)

    def failed(self, exc: BaseException) -> Decision:
        return self.block("error", str(exc), error=str(exc), error_type=type(exc).__name__,
                          exc=exc)

    def scored(self, stage: str, sentinel: str, scored: ScoredAction, finding: str) -> Decision:
        row_id = self.log.log(scored, **self.config)
        return Decision(sentinel, scored.band, stage, finding, row_id, scored=scored,
                        reservation_id=self.reservation_id,
                        reserved_tokens=self.reserved_tokens, trace=self.trace, **self.call)


def _admit(call: _Call, admission: Optional[Admission]) -> Optional[Decision]:
    """Admission controls: refused where the surface cannot enforce them, else enforced."""
    surface, policy, hooks, tool_name = call.surface, call.policy, call.hooks, call.tool_name
    if surface.admission == "refuse":
        unsupported = _unsupported_controls(policy)
        if unsupported:
            reason = (f"{surface.admission_prefix} cannot enforce configured admission "
                      f"controls: " + ", ".join(unsupported))
            return call.block("admission", reason, error=reason,
                              error_type="UnsupportedPolicyControls")
    elif surface.admission == "enforce":
        identity = admission.acting_identity
        if not hooks._perform_identity_admission(tool_name, call.session_id, policy, identity):
            return call.block("identity", f"5D IDENTITY_REQUIRED_NOT_SUPPLIED ({tool_name}): "
                                          f"policy requires identity, none supplied")
        tool_id = uuid.uuid4().hex[:12]
        result = hooks._perform_budget_admission(
            tool_id=tool_id, tool_name=tool_name, session_id=call.session_id, policy=policy,
            estimated_input_tokens=admission.estimated_input_tokens,
            model_class=admission.model_class, acting_identity=identity,
        )
        if not result.approved:
            return call.block("budget", f"5D {result.reason_code} ({tool_name}): "
                                        f"projected spend would exceed max_session_budget_tokens")
        call.reservation_id, call.reserved_tokens = tool_id, result.reserved_tokens
    return None


def _pre_score(call: _Call, tool_input: Any, autonomy: Any,
               semantic_patterns: tuple[tuple[str, str], ...],
               admission: Optional[Admission]) -> Optional[Decision]:
    """The layers before classification, in order. Returns a block, or None to go on."""
    surface, hooks, tool_name, session_id = call.surface, call.hooks, call.tool_name, call.session_id
    problem = (_input_error(surface, tool_name, tool_input, autonomy, session_id)
               or call_fields_error(*call.call_args) or context_error(call.context))
    if problem:
        return call.block("input", problem, error=problem, error_type="InvalidRequest")
    if session_id is not None and call.traced:
        call.trace.setdefault("session_id", session_id)
    if hooks._require_session_id and session_id is None:
        return call.block("session", hooks._session_required_message())
    blocked = _admit(call, admission)
    if blocked:
        return blocked
    finding = hooks._scan_tool_input(tool_name, tool_input, semantic_patterns)
    if finding:
        return call.block("scan", finding[1], surface.scan_prefix + finding[1],
                          semantic_review=finding[0] == "semantic_review")
    check = hooks.check_destination_policy(tool_name, tool_input)
    if check and check.decision == "block":
        return call.block("destination", check.reason, destinations=check.destinations)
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
    call_id: Any = None,
    call_origin: Any = None,
    context: Optional[CallContext] = None,
) -> Decision:
    """Turn one tool call into one Decision and one audit row.

    `classify` and `score` let a renderer pass its own module's names, so a caller that
    patches `adapters.score` or `hooks.classify_tool_call` still reaches this core.
    `context` is read only by `in_context` floor rules; with no context those rules fire.
    """
    from . import hooks  # read at call time: configure() and tests rebind these globals

    call = _Call(hooks, tool_name, session_id, policy, log, surface, trace, call_id,
                 call_origin, context)
    blocked = _pre_score(call, tool_input, autonomy, semantic_patterns, admission)
    if blocked:
        return blocked
    try:
        action = classify(tool_name=tool_name, tool_input=tool_input, policy=policy,
                          autonomy_context=autonomy, source=surface.name)
    except Exception as exc:
        return call.failed(exc)
    for key, value in call.trace.items():
        if value is not None:
            action.metadata[key] = value
    if admission is not None and admission.acting_identity is not None:
        action.acting_identity = admission.acting_identity
    try:
        # No context keeps the renderer's own `score`; a context needs the private path.
        scored = (score(action, policy) if context is None
                  else _score_with_context(action, policy, context))
    except Exception as exc:
        return call.failed(exc)

    if surface.admission == "enforce":
        # Counted after scoring so the fingerprint is the one the log records.
        attempts = hooks._record_attempt(session_id, scored.action.tool_name,
                                         scored.action.tool_input_hash)
        scored.retry_count = attempts
        budget = policy.retry_budget
        if budget is not None and attempts > budget:
            call.cancel()
            return call.scored("retry", BLOCK, scored, f"5D retry budget: attempt {attempts} at "
                               f"this action in this session exceeds retry_budget={budget}")
    if session_id is not None or surface.drift_always:
        hooks._apply_drift(scored, session_id, policy)
    sentinel = band_to_sentinel(scored.band)
    if sentinel != EXECUTE:
        call.cancel()  # the action does not execute
    return call.scored("score", sentinel, scored, scored.rationale)
