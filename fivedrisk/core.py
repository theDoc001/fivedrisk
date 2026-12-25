"""One decision core. Every runtime surface turns a tool call into a decision through `decide()`.

Layer order on every surface: validate, session required, admission, normalize, input scan,
destination lists, classify and score, normalizer holds, retry count, drift, log. Every return
writes exactly one audit row before it returns.

The scans, the destination lists and the score read the raw input and each normalized view; a
view can only raise. What the tool receives, the input hash and the call context stay raw.

`decide`, `Decision`, `Surface` and `Admission` are internal. The public socket is
`fivedrisk.adapters.to_verdict`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional

from . import approvals
from . import decision_tail as _tail
from .classifier import classify_tool_call as _default_classify
from .command_rules import without_build_output_deletes
from .logger import DecisionLog
from .normalize import Normalized, normalize_call
from . import session_state
from .policy import Policy
from .schema import ActingIdentity, Action, Band, ScoredAction
from .scorer import _BAND_ORDER
from .session_state import hold as _hold
from .scorer import _score as _score_with_context
from .scorer import score as _default_score

# ─── Canonical sentinel vocabulary (what an adapter should DO with a banded action)
EXECUTE = "execute"   # run the tool  (GREEN, YELLOW)
APPROVE = "approve"   # hold for human approval before running  (ORANGE)
BLOCK = "block"       # deny  (RED, any pre-score input block, any error)

# Canonical band → sentinel. INVARIANT:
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


def _log_is_busy(exc: BaseException) -> bool:
    """True when SQLite reports the log busy or locked. Works on Python 3.10, which has
    neither the named constants nor ``sqlite_errorcode`` on the exception."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    if sys.version_info >= (3, 11):
        return getattr(exc, "sqlite_errorcode", 0) & 0xFF in (5, 6)  # SQLITE_BUSY, SQLITE_LOCKED
    return "locked" in str(exc)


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
    drift_memory: str = "session"       # used when the policy does not set drift_memory
    tool_input_label: str = "tool_input"
    scan_prefix: str = ""
    admission_prefix: str = ""
    approvals: bool = False             # an ORANGE call gets a one-shot approval record

    def source(self, stage: str) -> str:
        return self.sources[stage].format(name=self.name)


ADAPTER = Surface(
    name="adapter",
    sources={"input": "{name}-error", "admission": "{name}-error", "error": "{name}-error",
             "scan": "{name}-input-block", "destination": "{name}-input-block",
             "session": "{name}-session-block", "approval": "{name}-approval-block"},
    admission="refuse",
    tool_input_label="params/tool_input",
    admission_prefix="shared verdict surface",
    approvals=True,
)
SDK = Surface(
    name="agent-sdk",
    sources={"input": "pre-tool-input-error", "session": "pre-tool-session-block",
             "admission": "pre-tool-policy-block", "scan": "pre-tool-input-block",
             "destination": "pre-tool-input-block", "error": "pre-tool-error",
             "approval": "pre-tool-approval-block"},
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
             "destination": "gate-input-block", "error": "gate-error",
             "approval": "gate-approval-block"},
    admission="enforce",
    scan_prefix="5D input block: ",
    approvals=True,
)
CLI = Surface(
    name="cli",
    sources={"input": "{name}-error", "admission": "{name}-error", "error": "{name}-error",
             "scan": "{name}-input-block", "destination": "{name}-input-block",
             "session": "{name}-session-block", "approval": "{name}-approval-block"},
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
    rule_id: Optional[str] = None          # as logged; see docs/rule-ids.md
    matched_rules: tuple[str, ...] = ()
    approval_id: Optional[str] = None      # the record of a held call, or the one used
    approval_error: Optional[str] = None   # why a held call has no record
    outcome: Optional[str] = None          # `ran_unheld` when held_calls: run ran an ORANGE


#: The rule id of a block before scoring, by stage. `scan`, `admission` and `error` add a part.
_BLOCK_RULE_IDS = {"input": "input.invalid", "session": "session.required",
                   "identity": "admission.identity_required",
                   "budget": "admission.max_session_budget_tokens",
                   "destination": "destination.deny"}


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
                 call_id: Any = None, call_origin: Any = None, context: Any = None,
                 tool_input: Any = None) -> None:
        self.hooks, self.tool_name, self.session_id = hooks, tool_name, session_id
        self.tool_input = tool_input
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
        self.norm: Optional[Normalized] = None
        self.allowed = _build_output_allowed(tool_name, tool_input, policy)
        # The session state key: the session id, or one shared key for an SDK call with none.
        self.state_key = session_id if type(session_id) is str else (
            session_state.NO_SESSION_KEY if session_id is None and surface.drift_always
            else None)
        self.feed: Optional[Callable[[], Optional[ScoredAction]]] = None
        self.identity: Optional[ActingIdentity] = None  # @gate only

    def principal(self) -> Optional[str]:
        """The caller whose refusals count across sessions: only with `refusal_hold` scope
        `principal`, only on @gate with a session id, never an anonymous caller."""
        spec, who = session_state.hold_spec(self.policy), self.identity
        if spec is None or spec[1] != "principal" or who is None or not who.principal_id \
                or str(who.principal_type) == "ANONYMOUS" or self.state_key is None:
            return None
        return who.principal_id

    def drift_memory(self) -> str:
        return self.policy.drift_memory or self.surface.drift_memory

    def last_calls(self) -> int:
        spec = session_state.hold_spec(self.policy)
        return spec[2] if spec else 50

    def inputs(self, tool_input: Dict[str, Any]):
        """(view name, input): the raw input first, then each normalized view. With an allowed
        delete of build output, the input is the raw command with those segments removed."""
        yield None, self.allowed if self.allowed is not None else tool_input
        if self.norm is not None:
            yield from self.norm.views

    def raised(self, view: Optional[str]) -> None:
        """Record on the row which view, if any, raised the band."""
        if self.norm is not None:
            self.config["input_normalization"] = self.norm.record(view)

    def cancel(self) -> None:
        accumulators = self.hooks._budget_accumulators
        if self.reservation_id and self.session_id in accumulators:
            accumulators[self.session_id].cancel_reservation(self.reservation_id)

    def block(self, stage: str, finding: str, row_reason: Optional[str] = None,
              rule_id: Optional[str] = None, **extra: Any) -> Decision:
        if stage != "error":  # an exception leaves the reservation pending
            self.cancel()
        rule_id = rule_id or _BLOCK_RULE_IDS.get(stage) or f"{stage}.block"
        # A field that failed the input rule is not logged as if it were valid.
        name = self.tool_name
        if type(name) is not str or not name.strip():
            name = "Unknown"
        op, principal = None, None
        if stage in ("scan", "destination") and self.state_key and self.feed is not None:
            principal = self.principal()
            op = session_state.refused_op(self.matrix(), self.feed(), principal,
                                          self.last_calls(), self.drift_memory())
        row_id = self.log.log_egress_block(
            name, row_reason or finding, self.state_key, source=self.surface.source(stage),
            session_op=op, acting_principal_id=principal,
            acting_principal_type=str(self.identity.principal_type) if principal else None,
            rule_id=rule_id, **self.config)
        return self.emit(Decision(BLOCK, Band.RED, stage, finding, row_id, trace=self.trace,
                                  **self.call, rule_id=rule_id, matched_rules=(rule_id,),
                                  **extra))

    def emit(self, decision: Decision) -> Decision:
        _tail.emit(getattr(self.hooks, "_event_channel", None), self.log, decision, self.config)
        return decision

    def failed(self, exc: BaseException) -> Decision:
        if _log_is_busy(exc):
            raise exc  # the log itself is busy: a second write would wait out the timeout again
        return self.block("error", str(exc), rule_id=f"error.{type(exc).__name__}",
                          error=str(exc), error_type=type(exc).__name__, exc=exc)

    def matrix(self) -> list:
        return self.hooks._drift_transition_matrix

    def scored(self, stage: str, sentinel: Optional[str], scored: ScoredAction,
               finding: Optional[str], op: Optional[Callable[..., dict]] = None) -> Decision:
        """Write the scored row. With no sentinel, it follows the band the row was written with,
        after the session step raised it."""
        if self.state_key is not None:
            scored.session_id = self.state_key
        row_id = self.log.log(scored, session_op=op, **self.config)
        outcome, approval_id, approval_error = None, None, None
        if sentinel is None:
            sentinel = band_to_sentinel(scored.band)
            if _tail.held_runs(self.policy, scored.band):
                self.log.update_outcome(row_id, _tail.RAN_UNHELD)  # an error here blocks
                sentinel, outcome = EXECUTE, _tail.RAN_UNHELD
            elif sentinel == APPROVE and _tail.offers_approval(self.surface):
                approval_id, approval_error = _tail.offer_approval(self, self.tool_input, row_id)
            if sentinel != EXECUTE:
                self.cancel()  # the action does not execute
        return self.emit(Decision(
            sentinel, scored.band, stage, scored.rationale if finding is None else finding,
            row_id, scored=scored, reservation_id=self.reservation_id,
            reserved_tokens=self.reserved_tokens, trace=self.trace, **self.call,
            rule_id=scored.rule_id or None, matched_rules=tuple(scored.matched_rules),
            approval_id=approval_id, approval_error=approval_error, outcome=outcome))


def _admit(call: _Call, admission: Optional[Admission]) -> Optional[Decision]:
    """Admission controls: refused where the surface cannot enforce them, else enforced."""
    surface, policy, hooks, tool_name = call.surface, call.policy, call.hooks, call.tool_name
    if surface.admission == "refuse":
        unsupported = _unsupported_controls(policy)
        if unsupported:
            reason = (f"{surface.admission_prefix} cannot enforce configured admission "
                      f"controls: " + ", ".join(unsupported))
            return call.block("admission", reason, rule_id=f"admission.{unsupported[0]}",
                              error=reason, error_type="UnsupportedPolicyControls")
    elif surface.admission == "enforce":
        identity = admission.acting_identity
        if not hooks._perform_identity_admission(tool_name, call.session_id, policy, identity):
            return call.block("identity", f"5D IDENTITY_REQUIRED_NOT_SUPPLIED ({tool_name}): "
                                          f"policy requires identity, none supplied")
        if policy.max_session_budget_tokens is not None and call.session_id is None:
            return call.block("session", hooks._budget_session_required_message(tool_name))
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
               admission: Optional[Admission], approval_id: Any = None) -> Optional[Decision]:
    """The layers before classification, in order. Returns a final decision, or None to go
    on. With an approval id the call is decided by the approval alone, after validation and
    admission, so a call run on an approval passes the same session, identity and budget checks."""
    surface, hooks, tool_name, session_id = call.surface, call.hooks, call.tool_name, call.session_id
    problem = (_input_error(surface, tool_name, tool_input, autonomy, session_id)
               or call_fields_error(*call.call_args) or context_error(call.context)
               or _approval_id_error(approval_id))
    if problem:
        return call.block("input", problem, error=problem, error_type="InvalidRequest")
    if session_id is not None and call.traced:
        call.trace.setdefault("session_id", session_id)
    if hooks._require_session_id and session_id is None:
        return call.block("session", hooks._session_required_message())
    blocked = _admit(call, admission)
    if blocked:
        return blocked
    if approval_id is not None:
        return _use_approval(call, tool_input, approval_id)
    if call.policy.normalize_input:
        try:
            call.norm = normalize_call(tool_name, call.allowed or tool_input)
        except Exception as exc:  # fail closed: a normaliser error is an audited block
            return call.failed(exc)
        call.raised(None)
    for view, value in call.inputs(tool_input):
        try:
            finding = hooks._scan_tool_input(tool_name, value, semantic_patterns)
            check = None if finding else hooks.check_destination_policy(tool_name, value)
        except Exception as exc:  # fail closed on the raw input and on every view
            return call.failed(exc)
        if finding:
            call.raised(view)
            return call.block("scan", finding[1], surface.scan_prefix + finding[1],
                              rule_id=f"scan.{finding[0]}",
                              semantic_review=finding[0] == "semantic_review")
        if check and check.decision == "block":
            call.raised(view)
            return call.block("destination", check.reason, destinations=check.destinations)
    return None


def _approval_id_error(approval_id: Any) -> Optional[str]:
    if approval_id is not None and (type(approval_id) is not str or not approval_id.strip()):
        return "approval_id must be a non-empty string or null"
    return None


def _use_approval(call: _Call, tool_input: Dict[str, Any], approval_id: str) -> Decision:
    """Run an approved held call once, without scoring it again. Any mismatch blocks: an
    unknown, pending, refused, used or expired record, other input, session or policy."""
    try:
        result = approvals.consume(call.log, approval_id, call.tool_name, tool_input,
                                   call.session_id, call.config["config_hash"])
        record = approvals.get(call.log, approval_id) if result.ok else None
    except Exception as exc:  # fail closed: the store failed, so nothing runs
        return call.block("approval", f"5D approval {approval_id}: store error: {exc}",
                          rule_id="approval.error", approval_id=approval_id,
                          error=str(exc), error_type=type(exc).__name__)
    if not result.ok:
        return call.block("approval", f"5D approval {approval_id} cannot be used: "
                                      f"{result.reason}",
                          rule_id=_tail.refused_rule_id(result.reason), approval_id=approval_id)
    by = record.decided_by if record is not None else None
    held = record.log_id if record is not None else None
    reason = f"approval {approval_id} used: approved by {by}; held at row {held}"
    try:
        row_id = call.log.log_approval_used(
            call.tool_name, Action(tool_name=call.tool_name, tool_input=tool_input).tool_input_hash,
            reason, call.state_key,
            **{k: v for k, v in call.config.items() if k != "input_normalization"})
    except Exception as exc:  # the approval is spent; the call still does not run
        return call.failed(exc)
    return call.emit(Decision(EXECUTE, Band.ORANGE, "approval", reason, row_id,
                              reservation_id=call.reservation_id,
                              reserved_tokens=call.reserved_tokens, trace=call.trace,
                              **call.call, rule_id="approval",
                              matched_rules=("approval",), approval_id=approval_id))


BUILD_OUTPUT_RULE_ID = "shell.rm_build_output"


def _build_output_allowed(tool_name: Any, tool_input: Any,
                          policy: Policy) -> Optional[Dict[str, Any]]:
    """The input to score when `build_output_deletes: run` lets a delete of build output run:
    the raw Bash command with those segments removed. None when nothing is allowed."""
    if policy.build_output_deletes != "run" or tool_name != "Bash" or type(tool_input) is not dict:
        return None
    rest = without_build_output_deletes(tool_input.get("command"))
    return None if rest is None else {**tool_input, "command": rest}


def _score_input(call: _Call, tool_input: Dict[str, Any], autonomy: Any,
                 admission: Optional[Admission], classify: Callable[..., Any],
                 score: Callable[..., ScoredAction]) -> ScoredAction:
    action = classify(tool_name=call.tool_name, tool_input=tool_input, policy=call.policy,
                      autonomy_context=autonomy, source=call.surface.name)
    for key, value in call.trace.items():
        if value is not None:
            action.metadata[key] = value
    if admission is not None and admission.acting_identity is not None:
        action.acting_identity = admission.acting_identity
    # No context keeps the renderer's own `score`; a context needs the private path.
    return (score(action, call.policy) if call.context is None
            else _score_with_context(action, call.policy, call.context))


def _score_views(call: _Call, tool_input: Dict[str, Any], autonomy: Any,
                 admission: Optional[Admission], classify: Callable[..., Any],
                 score: Callable[..., ScoredAction]) -> ScoredAction:
    """Score the raw input and each view; the highest band wins and a tie goes to raw."""
    best_view, best = None, None
    for view, value in call.inputs(tool_input):
        scored = _score_input(call, value, autonomy, admission, classify, score)
        if best is None or _BAND_ORDER.index(scored.band) > _BAND_ORDER.index(best.band):
            best_view, best = view, scored
    norm = call.norm
    if call.allowed is not None:
        best.action.tool_input = tool_input
        best.matched_rules = (*best.matched_rules, BUILD_OUTPUT_RULE_ID)
        best.rationale += " [build_output_deletes=run: a delete of build output ran unscored]"
    if best_view is not None and norm is not None:
        best.action.tool_input = tool_input  # the row and the retry count read the raw input
        best.rationale += (f" [normalized view: {best_view}; findings: "
                           f"{', '.join(norm.findings) or 'none'}]")
        call.raised(best_view)
    policy = call.policy
    if (policy.unlisted_tool == "hold" and best.floor_band is None
            and best.action.tool_name not in policy.tool_defaults):
        _hold(best, policy, "unlisted_tool=hold: no tool_defaults entry for this tool",
              "unlisted_tool")
    if norm is not None and norm.bound:
        _hold(best, policy, "normalizer_bound: the input is past a normalizer limit "
                            "(1,000,000 characters, nesting 32, or a Bash command over "
                            "100,000 characters or past its expansion limits)",
              "normalizer.bound")
    elif norm is not None and norm.findings and policy.input_findings == "ask":
        _hold(best, policy, f"input_findings=ask: {', '.join(norm.findings)}",
              "input_findings.ask")
    elif norm is not None and policy.input_findings == "level":
        _tail.level_step(best, norm, policy)
    return best


def _feed_score(call: _Call, tool_input: Dict[str, Any], autonomy: Any,
                admission: Optional[Admission], classify: Callable[..., Any],
                score: Callable[..., ScoredAction]) -> Optional[ScoredAction]:
    """The own score of a call refused at the scan or a destination list, for session drift.

    Drift state then does not depend on whether the scan fired. The row keeps the scan's
    record. If scoring fails, the block stands and drift records nothing.
    """
    config = dict(call.config)
    try:
        return _score_views(call, tool_input, autonomy, admission, classify, score)
    except Exception:  # the audited block stands; drift records nothing
        return None
    finally:
        call.config = config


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
    approval_id: Any = None,
) -> Decision:
    """Turn one tool call into one Decision and one audit row.

    The entry point for every surface. An ORANGE call on a surface with `approvals` returns
    `Decision.approval_id`. To run it once approved, call `decide` again with the same tool
    name, input, session id and policy and `approval_id=`: the result is EXECUTE or BLOCK.

    `classify` and `score` let a renderer pass its own module's names, so a caller that
    patches `adapters.score` or `hooks.classify_tool_call` still reaches this core.
    `context` is read only by `in_context` floor rules; with no context those rules fire.
    """
    from . import hooks  # read at call time: configure() and tests rebind these globals

    call = _Call(hooks, tool_name, session_id, policy, log, surface, trace, call_id,
                 call_origin, context, tool_input)
    call.feed = lambda: _feed_score(call, tool_input, autonomy, admission, classify, score)
    call.identity = admission.acting_identity if admission is not None else None
    blocked = _pre_score(call, tool_input, autonomy, semantic_patterns, admission, approval_id)
    if blocked:
        return blocked
    try:
        return _finish(call, _score_views(call, tool_input, autonomy, admission, classify, score))
    except Exception as exc:  # fail closed: score, retry count, drift or row, one audited block
        return call.failed(exc)


def _finish(call: _Call, scored: ScoredAction) -> Decision:
    """Retry count, then the row; the session step inside the row's write applies drift."""
    hooks, policy, session_id = call.hooks, call.policy, call.session_id
    if call.surface.admission == "enforce":
        # Counted after scoring so the fingerprint is the one the log records.
        attempts = hooks._record_attempt(session_id, scored.action.tool_name,
                                         scored.action.tool_input_hash)
        scored.retry_count = attempts
        budget = policy.retry_budget
        if budget is not None and attempts > budget:
            call.cancel()
            scored.take_rule("retry_budget")
            return call.scored("retry", BLOCK, scored, f"5D retry budget: attempt {attempts} at "
                               f"this action in this session exceeds retry_budget={budget}",
                               session_state.refused_op(call.matrix(), None, call.principal(),
                                                        call.last_calls()))
    return call.scored("score", None, scored, None,
                       session_state.scored_op(policy, call.matrix(), call.principal(),
                                               call.drift_memory()))
