"""5D Risk Governance Engine — Claude Agent SDK hooks + runtime gates.

Drop-in PreToolUse/PostToolUse hooks for the Claude Agent SDK.
Also provides:
  - scan_input_for_injection(): call before any LLM prompt
  - scan_output_for_leakage(): call on any LLM output
  - @gate decorator: wrap any Python function with 5D scoring
  - configure(): set policy, log path, autonomy context

Usage with Agent SDK:
    from fivedrisk.hooks import fivedrisk_pre_tool, fivedrisk_post_tool

    async for msg in query(
        prompt="...",
        options=ClaudeAgentOptions(
            hooks={
                "PreToolUse": [HookMatcher(matcher=".*", hooks=[fivedrisk_pre_tool])],
                "PostToolUse": [HookMatcher(matcher=".*", hooks=[fivedrisk_post_tool])],
            }
        ),
    ):
        print(msg)

Usage for arbitrary functions:
    from fivedrisk.hooks import scan_input_for_injection, scan_output_for_leakage, gate

    # Scan LLM input
    injection = scan_input_for_injection(user_goal)
    if injection:
        raise ValueError(f"Injection pattern detected: {injection}")

    # Scan LLM output
    leak = scan_output_for_leakage(llm_response)
    if leak:
        raise ValueError(f"Sensitive data in output: {leak}")

    # Gate any Python function
    @gate(tool_name="write_vault_file", autonomy_context=1)
    def write_to_vault(path, content):
        ...
"""

from __future__ import annotations

import functools
import inspect
import math
import re
import sqlite3
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Optional

from .budget_accumulator import BudgetAccumulator, ReservationResult
from .classifier import classify_tool_call
from .core import GATE, SDK, Admission, EXECUTE, decide
from .core import flatten_semantic_review_patterns as _flatten_semantic_review_patterns
from .detectors import (
    DETECTOR_CORPUS_VERSION,
    EGRESS_PATTERNS,
    INJECTION_PATTERNS,
    RETRIEVAL_TOOLS,
)
from . import decision_tail, gate_approval
from .events import (
    NDJSONEventChannel,
    REASON_BUDGET_CAP_EXCEEDED,
    resolve_event_path,
)
from .logger import DecisionLog
from .markov import make_default_transition_matrix
from .normalize import text_view
from .policy import Policy, load_policy
from .schema import ActingIdentity, Band, PrincipalType
from .scorer import score
from .token_costs import resolve_model_class, worst_case_tokens_for_call
from .errors import (
    ApprovalRequired,
    BandBlockError,
    BudgetExceededError,
    DestinationBlockError,
    FivedriskDenial,
    GateInputError,
    IdentityRequiredError,
    RetryBudgetExceededError,
    SessionRequiredError,
)
from .destinations import (
    DestinationPolicyResult,
    _normalize_destination,
    extract_external_destinations,
)
from .gate_input import (
    _build_gate_tool_input,
    _snapshot_gate_call,
    _snapshot_gate_value,
    _validate_gate_tool_contract,
)
from .sdk_hooks import (
    _context_get,
    _extract_tool_info,
    _resolve_session_id,
    fivedrisk_post_tool,
    fivedrisk_pre_tool,
)

# ─── Module-level defaults — override via configure() ──────────

_policy: Policy = Policy()
_log: Optional[DecisionLog] = None
# Lazily-created shared default log for the unconfigured path, so a runtime
# that never calls configure() does not reconstruct DecisionLog (and rerun the
# schema DDL) on every single tool call.
_default_log: Optional[DecisionLog] = None
_autonomy_context: int = 0
_drift_transition_matrix: list[list[float]] = make_default_transition_matrix()
# Session drift state lives in the audit log (`session_state.py`), not in this process.
# Cap tracked sessions so a long-lived process cannot grow _budget_accumulators
# without bound. Oldest-inserted session evicted (FIFO).
MAX_TRACKED_SESSIONS: int = 10_000
# Minimal locking: serialize the check-then-act that lazily creates and
# evicts per-session state, so concurrent threads cannot double-create or race
# eviction. Per-BudgetAccumulator reserve/commit is separately locked internally.
_state_lock = threading.Lock()
_require_session_id: bool = False
_destination_allowlist: Optional[frozenset[str]] = None
_destination_denylist: frozenset[str] = frozenset()
_semantic_review_patterns: tuple[tuple[str, str], ...] = ()

SESSION_ID_KEYS = ("session_id", "thread_id", "conversation_id", "run_id")

# ─── Retry-budget state ─────────────────────────────────────────
# `policy.retry_budget` shipped for several releases parsed onto the Policy object and read by
# NOTHING. A key an operator can set, a reviewer can approve and a change record can capture,
# which does nothing, is worse than no key at all: everyone in the approval chain believes the
# control exists. It is enforced here rather than deleted, because the NAME is the control.
#
# Counted per (session, action) where the action is (tool_name, tool_input_hash) — the hash the
# decision log already records, reused rather than reinvented. Same FIFO session bound as the
# drift trackers and budget accumulators above.
_retry_counts: Dict[str, Dict[str, int]] = {}

# ─── Cost-management state ──────────────────────────────────────
_budget_accumulators: Dict[str, BudgetAccumulator] = {}


def _channel_from(event_path: Optional[str]) -> Optional[NDJSONEventChannel]:
    """The event channel for `event_path`, else for FIVEDRISK_EVENT_PATH, else None."""
    path = resolve_event_path(event_path)
    if path is None:
        return None
    try:
        return NDJSONEventChannel(path=path)
    except OSError as exc:  # events are best effort; a bad path never stops a decision
        import warnings
        warnings.warn(f"fivedrisk event path {path} is not usable: {exc}", RuntimeWarning,
                      stacklevel=2)
        return None


# Read at import and at configure().
_event_channel: Optional[NDJSONEventChannel] = _channel_from(None)
# Called once per new approval record with its PendingApproval; an error only warns.
_on_pending: Optional[Callable[[Any], Any]] = None
_default_model_class: Optional[str] = None
_default_estimated_input_tokens: int = 1000



def configure(
    policy_path: Optional[str] = None,
    log_path: Optional[str] = None,
    autonomy_context: int = 0,
    drift_transition_matrix: Optional[list[list[float]]] = None,
    require_session_id: bool = False,
    destination_allowlist: Optional[Iterable[str]] = None,
    destination_denylist: Optional[Iterable[str]] = None,
    semantic_review_patterns: Optional[dict[str, list[str]]] = None,
    event_path: Optional[str] = None,
    default_model_class: Optional[str] = None,
    default_estimated_input_tokens: int = 1000,
    on_pending: Optional[Callable[[Any], Any]] = None,
) -> None:
    """Configure the hooks module.

    Call once at agent startup to set policy, log location, and
    autonomy context.

    New in OSS-COST-MVP-001:
      - `event_path`: optional path to an NDJSON event log file. Emits
        risk_decision, budget_intervention, and identity_required_denial
        events with shared trace_id/session_id for correlation.
      - `default_model_class`: model class label used for budget
        reservation when the caller does not pass one explicitly. See
        token_costs.MODEL_COSTS for valid identifiers.
      - `default_estimated_input_tokens`: conservative default for
        per-call input token count when caller does not supply one.
      - `on_pending`: called once with each new approval record (a held
        ORANGE call); an error in it only warns.
    With no `event_path`, the FIVEDRISK_EVENT_PATH environment variable is
    read here. Every decision row then writes one risk_decision event.
    """
    global _policy, _log, _autonomy_context
    global _drift_transition_matrix
    global _require_session_id, _destination_allowlist
    global _destination_denylist
    global _semantic_review_patterns
    global _budget_accumulators, _event_channel, _retry_counts
    global _default_model_class, _default_estimated_input_tokens, _on_pending
    _policy = load_policy(policy_path)
    _log = DecisionLog(log_path) if log_path else DecisionLog()
    _autonomy_context = autonomy_context
    _drift_transition_matrix = (
        drift_transition_matrix
        if drift_transition_matrix is not None
        else make_default_transition_matrix()
    )
    _require_session_id = require_session_id
    _destination_allowlist = (
        frozenset(_normalize_destination(value) for value in destination_allowlist)
        if destination_allowlist is not None
        else None
    )
    _destination_denylist = frozenset(
        _normalize_destination(value) for value in (destination_denylist or [])
    )
    _semantic_review_patterns = _flatten_semantic_review_patterns(
        semantic_review_patterns
        if semantic_review_patterns is not None
        else _policy.semantic_review_patterns
    )
    _budget_accumulators = {}
    _retry_counts = {}
    _event_channel = _channel_from(event_path)
    _on_pending = on_pending
    _default_model_class = default_model_class
    _default_estimated_input_tokens = default_estimated_input_tokens


# ─── Budget admission helpers (OSS-COST-MVP-001) ────────────────


def _get_or_create_budget_accumulator(
    session_id: str, policy: Policy
) -> BudgetAccumulator:
    """Lazy-create a per-session budget accumulator from the policy cap."""
    with _state_lock:
        if session_id not in _budget_accumulators:
            _budget_accumulators[session_id] = BudgetAccumulator(
                session_id=session_id,
                max_session_budget_tokens=policy.max_session_budget_tokens,
            )
            _evict_oldest_if_over_cap(_budget_accumulators)
        return _budget_accumulators[session_id]


def _perform_budget_admission(
    tool_id: str,
    tool_name: str,
    session_id: Optional[str],
    policy: Policy,
    estimated_input_tokens: int,
    model_class: Optional[str],
    acting_identity: Optional[ActingIdentity] = None,
) -> ReservationResult:
    """Reserve worst-case tokens for this tool call.

    Returns the ReservationResult. Caller checks `.approved`. On
    rejection, emits a budget_intervention NDJSON event and the caller
    raises BudgetExceededError.
    """
    if session_id is None or policy.max_session_budget_tokens is None:
        # No session or no cap; admit without reservation tracking.
        return ReservationResult(
            approved=True,
            cumulative_token_spend=0,
            max_session_budget_tokens=policy.max_session_budget_tokens,
            pressure_ratio=0.0,
            reserved_tokens=0,
        )

    acc = _get_or_create_budget_accumulator(session_id, policy)
    effective_model_class = model_class or _default_model_class
    if effective_model_class is None:
        # No model class configured. Use input_tokens + default output cap.
        worst_case = estimated_input_tokens + (policy.max_tool_call_budget_tokens or 4096)
    else:
        # A concrete model id ("claude-sonnet-4-6") is NOT a cost-class key, so
        # passing it straight to worst_case_tokens_for_call silently falls to the
        # generic input+cap fallback and under-sizes the reservation (fail-open on
        # cost). Resolve id -> tuned class first. Genuinely-unknown ids resolve to
        # None and still fall to the generic fallback inside worst_case_tokens_for_call.
        resolved_class = resolve_model_class(effective_model_class) or effective_model_class
        worst_case = worst_case_tokens_for_call(
            resolved_class,
            estimated_input_tokens,
            policy.max_tool_call_budget_tokens,
        )

    result = acc.reserve_for_tool_call(tool_id=tool_id, worst_case_tokens=worst_case)

    if not result.approved and _event_channel is not None:
        _event_channel.emit_budget_intervention(
            session_id=session_id,
            reason_code=result.reason_code or REASON_BUDGET_CAP_EXCEEDED,
            cumulative_token_spend=result.cumulative_token_spend,
            max_session_budget_tokens=result.max_session_budget_tokens,
            pressure_ratio=result.pressure_ratio,
            tool_id=tool_id,
            tool_name=tool_name,
            reserved_tokens=result.reserved_tokens,
            acting_identity=acting_identity,
        )

    return result


def _perform_identity_admission(
    tool_name: str,
    session_id: Optional[str],
    policy: Policy,
    acting_identity: Optional[ActingIdentity],
) -> bool:
    """Check identity_required policy. Returns True if admitted.

    On rejection, emits an identity_required_denial NDJSON event.
    """
    if not policy.identity_required:
        return True
    if acting_identity is None or acting_identity.principal_type == PrincipalType.ANONYMOUS:
        if _event_channel is not None:
            _event_channel.emit_identity_required_denial(
                session_id=session_id,
                tool_name=tool_name,
                attempted_identity=acting_identity,
            )
        return False
    return True


# The rate_limit_check + hitl_queue_increment/decrement "DoS defense layer" was
# exported but never invoked by any runtime path (fivedrisk_pre_tool / @gate /
# gateway). It was deleted.


def session_id_conventions() -> dict[str, Any]:
    """Return the supported session identity conventions for integrations."""
    return {
        "accepted_keys": list(SESSION_ID_KEYS),
        "detector_corpus_version": DETECTOR_CORPUS_VERSION,
        "require_session_id": _require_session_id,
    }



def _record_attempt(session_id, tool_name: str, tool_input_hash: str) -> int:
    """Count this attempt at one action in one session and return the running total.

    Returns 0 when there is no session to count within: an uncorrelated call cannot be told
    apart from a first attempt, and inventing a shared bucket for them would collapse every
    unidentifiable action together — which would deny the wrong things and look like a control.
    """
    if not session_id:
        return 0
    key = f"{tool_name}::{tool_input_hash}"
    with _state_lock:
        seen = _retry_counts.setdefault(session_id, {})
        n = seen.get(key, 0) + 1
        seen[key] = n
        while len(_retry_counts) > MAX_TRACKED_SESSIONS:
            _retry_counts.pop(next(iter(_retry_counts)))
    return n


def check_destination_policy(
    tool_name: str,
    tool_input: Dict[str, Any],
) -> Optional[DestinationPolicyResult]:
    """Check extracted destinations against configured allow/deny lists."""
    destinations = extract_external_destinations(tool_name, tool_input)
    if not destinations:
        return None

    blocked = [value for value in destinations if value in _destination_denylist]
    if blocked:
        return DestinationPolicyResult(
            decision="block",
            reason=f"5D destination denylist: {', '.join(blocked)}",
            destinations=tuple(destinations),
        )

    if _destination_allowlist is not None:
        unknown = [value for value in destinations if value not in _destination_allowlist]
        if unknown:
            # A declared allowlist is an enforcement decision. There is no setting that
            # downgrades a miss to a warning: a configuration that lets a non-allowlisted
            # destination proceed is a fail-open, and fail-open is not a setting.
            return DestinationPolicyResult(
                decision="block",
                reason=f"5D destination not in allowlist: {', '.join(unknown)}",
                destinations=tuple(destinations),
            )

    return None


def _first_hit(patterns: Iterable[tuple[str, str]], text: str, normalize: bool) -> Optional[str]:
    """The first pattern that matches the text, or else its normalized copy."""
    texts = [text]
    if normalize:
        view = text_view(text)[0]
        if view != text:
            texts.append(view)
    for candidate in texts:
        for pattern, label in patterns:
            if re.search(pattern, candidate):
                return f"[{label}] Matched: {pattern[:50]}..."
    return None


def scan_input_for_injection(text: str, source: str = "unknown", *,
                             normalize: bool = True) -> Optional[str]:
    """Scan raw input text for prompt injection patterns.

    Call BEFORE passing any text to an LLM.
    Returns None if clean, or a string describing the match if suspicious.

    Sources to always scan:
    - User messages from untrusted channels (chat, email, web forms)
    - Content retrieved from web pages (WebFetch results)
    - Content read from external files
    - Any text that came from outside the trusted data boundary

    Sources that are generally safe (but can still be scanned):
    - Operator-authored content in a trusted local store
    - Versioned system prompts loaded from trusted configuration

    With `normalize` (the default) a normalized copy of the text is scanned too: invisible
    characters removed, Unicode compatibility form, spaces folded. A copy only adds a match.
    """
    return _first_hit(INJECTION_PATTERNS, text, normalize)


def scan_output_for_leakage(text: str, *, normalize: bool = True) -> Optional[str]:
    """Scan LLM output or tool result for sensitive data or injection echoes.

    Call AFTER receiving any LLM response, BEFORE acting on it or returning
    it to the user.

    Returns None if clean, or a string describing the match if suspicious.
    `normalize` as in `scan_input_for_injection`.
    """
    return _first_hit(EGRESS_PATTERNS, text, normalize)


def scan_retrieved_content(text: str, source: str = "retrieved", *,
                           normalize: bool = True) -> Optional[str]:
    """Scan fetched/read content for indirect prompt-injection instructions."""
    injection = scan_input_for_injection(text, source=source, normalize=normalize)
    if injection:
        return f"retrieved-content {injection}"
    return None


def scan_semantic_review(
    text: str,
    patterns: Optional[Iterable[tuple[str, str]]] = None,
    *,
    normalize: bool = True,
) -> Optional[str]:
    """Return a profile semantic-review hit, if configured.

    This is deliberately not a broad semantic classifier. It is a
    deployment-profile cue that says: this agent's mission treats this content
    class as requiring observer/HITL review. `normalize` as in `scan_input_for_injection`.
    """
    active_patterns = tuple(patterns) if patterns is not None else _semantic_review_patterns
    return _first_hit(active_patterns, text, normalize)


def _scan_tool_input(
    tool_name: str,
    tool_input: Dict[str, Any],
    semantic_patterns: Iterable[tuple[str, str]] = (),
) -> Optional[tuple[str, str]]:
    """Return a pure pre-score input finding shared by every runtime surface.

    The core calls this once per view of the input, so it reads the text it is given."""
    input_text = str(tool_input)
    injection = scan_input_for_injection(input_text, source=f"tool:{tool_name}",
                                         normalize=False)
    if injection:
        return "injection", f"injection detected in tool input: {injection}"
    semantic = scan_semantic_review(input_text, patterns=semantic_patterns, normalize=False)
    if semantic:
        return "semantic_review", f"semantic review required: {semantic}"
    return None


def _log_unscored_block(
    log: DecisionLog,
    tool_name: str,
    reason: str,
    session_id: Optional[str],
    source: str,
    policy: Policy,
) -> int:
    """Write one policy-bound audit row for a terminal pre-score denial, and its event."""
    config = {"config_hash": policy.content_hash(), "policy_preset": policy.preset_name}
    row_id = log.log_egress_block(tool_name, reason, session_id, source=source, **config)
    decision_tail.emit(_event_channel, log, decision_tail.UnscoredRow(row_id), config)
    return row_id


# ─── @gate decorator ───────────────────────────────────────────

@dataclass
class _GateBlock:
    """A refused @gate call: on_block receives `reason`, else `error` is raised."""

    reason: str
    error: BaseException


@dataclass
class _GateRun:
    """An admitted @gate call: run fn on the detached arguments, then commit the budget."""

    args: tuple[Any, ...]
    kwargs: Dict[str, Any]
    session_id: Optional[str]
    tool_call_id: str
    reserved_tokens: int

    def commit(self) -> None:
        # Commit at worst case: the actual token count is unknown to @gate.
        if self.session_id and self.session_id in _budget_accumulators:
            _budget_accumulators[self.session_id].commit_reservation(
                self.tool_call_id, actual_tokens=self.reserved_tokens
            )


_GATE_ERRORS = {
    "input": GateInputError, "session": SessionRequiredError, "identity": IdentityRequiredError,
    "budget": BudgetExceededError, "destination": DestinationBlockError,
    "retry": RetryBudgetExceededError,
}


def _gate_admit(fn, args, kwargs, tool_name, autonomy_context, policy, log, *,
                acting_identity, model_class, input_tokens, context=None):
    """Decide one @gate call. Shared by the sync and the async wrapper."""
    # Resolve policy/log at call time (see gate() note).
    _use_policy = policy or _policy
    _use_log = log or _effective_log()
    try:
        snapshot_args, snapshot_kwargs = _snapshot_gate_call(fn, args, kwargs)
        _validate_gate_tool_contract(fn, snapshot_args, snapshot_kwargs, tool_name)
        tool_input = _build_gate_tool_input(fn, snapshot_args, snapshot_kwargs)
    except GateInputError as exc:
        _log_unscored_block(_use_log, tool_name, str(exc), None, "gate-input-error", _use_policy)
        return _GateBlock(str(exc), exc)
    except Exception as exc:  # one audited block, then the original exception
        _log_unscored_block(_use_log, tool_name, str(exc), None, "gate-error", _use_policy)
        raise

    session_id = _resolve_gate_session_id(fn, snapshot_args, snapshot_kwargs)
    d = decide(
        tool_name, tool_input, _use_policy,
        _use_log, GATE, session_id=session_id, autonomy=autonomy_context,
        semantic_patterns=(_semantic_review_patterns if policy is None
                           else _flatten_semantic_review_patterns(
                               _use_policy.semantic_review_patterns)),
        admission=Admission(acting_identity, model_class, input_tokens),
        classify=classify_tool_call, score=score, context=context,
    )
    if d.stage == "error":
        raise d.exc
    if d.stage == "scan":
        reason = f"5D input block: {d.finding}"
        return _GateBlock(reason, BandBlockError(reason))
    if d.stage in _GATE_ERRORS:
        return _GateBlock(d.finding, _GATE_ERRORS[d.stage](d.finding))
    if d.sentinel != EXECUTE:
        rationale = d.scored.rationale
        # The rationale opens with its band; say the band once. A held call's rationale
        # can open with the band it scored before the hold, so then name both.
        reason = (f"5D {rationale}" if rationale.startswith(f"{d.band} — ")
                  else f"5D {d.band}: {rationale}")
        if d.approval_id is None:
            return _GateBlock(reason, BandBlockError(reason))
        gate_approval.hold(d.approval_id, gate_approval.Snapshot(
            fn, snapshot_args, snapshot_kwargs, tool_name, tool_input, _use_policy, _use_log,
            session_id, Admission(acting_identity, model_class, input_tokens)))
        return _GateBlock(reason, ApprovalRequired(reason, d.approval_id))
    return _GateRun(snapshot_args, snapshot_kwargs, session_id, d.reservation_id or "",
                    d.reserved_tokens)


def gate(
    tool_name: str,
    autonomy_context: int = 0,
    policy: Optional[Policy] = None,
    log: Optional[DecisionLog] = None,
    on_block: Optional[Callable[[str], Any]] = None,
    acting_identity: Optional[ActingIdentity] = None,
    model_class: Optional[str] = None,
    estimated_input_tokens: Optional[int] = None,
):
    """Decorator: wrap any Python function with 5D scoring.

    The decorated function is gated through the 5D engine before execution.
    If the action scores ASK or STOP, the function is NOT called and
    on_block() is invoked instead (or a FivedriskDenial subclass is raised if
    on_block is None).

    Args:
        tool_name: The logical name for this action in the policy/log.
        autonomy_context: 0 (interactive) to 4 (fully unattended).
        policy: Override module-level policy.
        log: Override module-level log.
        Per call, `_fivedrisk_context=CallContext(...)` supplies the context that an
        `in_context` floor rule reads; it never reaches the wrapped function.
        on_block: Callable(reason: str) → Any. Called instead of the
                  decorated function if action is blocked. If None, raises the
                  matching FivedriskDenial subclass (BandBlockError,
                  BudgetExceededError, IdentityRequiredError,
                  SessionRequiredError, or DestinationBlockError).

    Example:
        @gate(tool_name="write_vault_file", autonomy_context=1)
        def write_to_vault(path: str, content: str) -> None:
            Path(path).write_text(content)

        @gate(tool_name="send_message", autonomy_context=0,
              on_block=lambda r: logger.warning("blocked", reason=r))
        def send_message(channel_id, text):
            ...
    """
    # Policy/log are resolved at CALL time inside each wrapper, not here.
    # Binding _policy/_log at decoration time silently pinned the default policy
    # even when configure() ran later in main() — the common decorate-at-import,
    # configure-in-main pattern.
    _decorator_acting_identity = acting_identity
    _decorator_model_class = model_class
    _decorator_input_tokens = estimated_input_tokens

    def decorator(fn: Callable) -> Callable:
        def admit(args: tuple[Any, ...], kwargs: Dict[str, Any]):
            return _gate_admit(
                fn, args, kwargs, tool_name, autonomy_context, policy, log,
                acting_identity=kwargs.pop("_fivedrisk_acting_identity", _decorator_acting_identity),
                model_class=kwargs.pop("_fivedrisk_model_class", _decorator_model_class),
                context=kwargs.pop("_fivedrisk_context", None),
                input_tokens=kwargs.pop(
                    "_fivedrisk_input_tokens",
                    _decorator_input_tokens
                    if _decorator_input_tokens is not None
                    else _default_estimated_input_tokens,
                ),
            )

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            step = admit(args, kwargs)
            if isinstance(step, _GateBlock):
                if on_block:
                    return on_block(step.reason)
                raise step.error
            try:
                return fn(*step.args, **step.kwargs)
            finally:
                step.commit()

        @functools.wraps(fn)
        async def async_wrapper(*args, **kwargs):
            step = admit(args, kwargs)
            if isinstance(step, _GateBlock):
                if on_block:
                    if inspect.iscoroutinefunction(on_block):
                        return await on_block(step.reason)
                    return on_block(step.reason)
                raise step.error
            try:
                return await fn(*step.args, **step.kwargs)
            finally:
                step.commit()

        return async_wrapper if inspect.iscoroutinefunction(fn) else wrapper

    return decorator



def _resolve_gate_session_id(
    fn: Callable,
    args: tuple[Any, ...],
    kwargs: Dict[str, Any],
) -> Optional[str]:
    """Resolve a session identifier only from detached bound action data."""
    try:
        bound = inspect.signature(fn).bind_partial(*args, **kwargs)
    except (TypeError, ValueError):
        bound = None
    if bound is not None:
        session_id = bound.arguments.get("session_id")
        if type(session_id) is str and session_id:
            return session_id
    return None


def _evict_oldest_if_over_cap(store: Dict[str, Any], cap: int = MAX_TRACKED_SESSIONS) -> None:
    """M2: bound a per-session store by evicting oldest-inserted keys (FIFO)."""
    while len(store) > cap:
        del store[next(iter(store))]


def _effective_log() -> DecisionLog:
    """Return the configured log, or a lazily-created shared default (M4).

    Avoids reconstructing DecisionLog (and re-running the schema DDL) on every
    call when configure() was never invoked.
    """
    global _default_log
    if _log is not None:
        return _log
    if _default_log is None:
        _default_log = DecisionLog()
    return _default_log


def _budget_session_required_message(tool_name: str) -> str:
    """Message for a call refused because a session budget cap cannot be tracked without a session id."""
    return (
        f"5D session id required ({tool_name}): policy sets max_session_budget_tokens, "
        f"and a call without a session id cannot be counted against it. Give the decorated "
        f"function a parameter named session_id and pass a non-empty string for it"
    )


def _session_required_message() -> str:
    """Return a consistent message for strict session-id enforcement."""
    return (
        "5D session id required: provide one of "
        f"{', '.join(SESSION_ID_KEYS)} to enable runtime drift tracking"
    )
