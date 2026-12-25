"""Framework adapter kit — the one canonical verdict socket every integration builds on.

Extracted from ``gateway.score_action_dict`` so every adapter (CrewAI, OpenAI, ADK,
Pydantic AI, the config MCP, TS-over-gateway, the setup skill) shares ONE scoring path
and ONE band→sentinel map instead of re-deriving the flow. Reuse-first: this calls the
already-shipped scan / classify / score / drift layers. It constructs no new score.

Adapter authors need two things:
  * ``to_verdict(tool_name, tool_input, ...) -> Verdict`` — the shared decision.
  * ``band_to_sentinel(band) -> str`` — the canonical, never-demote mapping.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Dict, Optional

from .classifier import classify_tool_call
# The sentinel vocabulary and band map live in core; re-exported here as the public names.
from .core import ADAPTER, APPROVE, BLOCK, EXECUTE, band_to_sentinel, decide  # noqa: F401
from .core import CallContext, flatten_semantic_review_patterns
from .logger import DecisionLog
from .policy import Policy
from .scorer import score


def sentinel_blocks(sentinel: str, *, has_approval_channel: bool = False) -> bool:
    """Whether an adapter should STOP the tool call for this sentinel.

    EXECUTE never stops; BLOCK and APPROVE always stop. The deprecated
    ``has_approval_channel`` keyword is accepted for source compatibility but
    ignored: this helper cannot consume a human approval for the pending call.
    """
    if sentinel == EXECUTE:
        return False
    return True  # BLOCK, or anything unrecognized → stop


_TRACE_FIELDS = (
    "agent_id",
    "session_id",
    "run_id",
    "trace_id",
    "span_id",
    "parent_span_id",
)


@dataclass
class Verdict:
    """One 5D decision, framework-agnostic. ``sentinel`` is the canonical action."""

    band: str                       # "GREEN" | "YELLOW" | "ORANGE" | "RED"
    sentinel: str                   # EXECUTE | APPROVE | BLOCK
    blocked: bool                   # True unless the tool should EXECUTE
    reason: str                     # human rationale
    decision_id: Optional[str] = None
    audit_log_id: Optional[int] = None
    scores: Optional[Dict[str, int]] = None      # per-dimension (None on a pre-score block)
    composite_score: Optional[float] = None
    max_dimension: Optional[int] = None
    routing: Optional[Dict[str, Any]] = None
    policy_version: Optional[str] = None
    error: Optional[str] = None                  # set on invalid input (fail-closed)
    error_type: Optional[str] = None
    pre_score_block: bool = False                # blocked by injection/semantic BEFORE scoring
    block_reason: Optional[str] = None           # raw scan reason on a pre-score block
    scored_action: Optional[Any] = None          # the ScoredAction, for adapters wanting richness
    trace: Dict[str, Any] = field(default_factory=dict)
    context_hash: Optional[str] = None           # CallContext.digest() when a context was passed
    call_id: Optional[str] = None                # the host's id for this call, if any
    call_origin: Optional[str] = None            # "direct" | "nested" | None (unknown)
    rule_id: Optional[str] = None                # the rule that set the band (docs/rule-ids.md)
    matched_rules: tuple = ()                    # every rule that raised a dimension or the band
    approval_id: Optional[str] = None            # the record of a held call, or the one this call used
    approval_error: Optional[str] = None         # why a held call has no record

    @property
    def allowed(self) -> bool:
        """True only when the tool call should proceed (EXECUTE)."""
        return self.sentinel == EXECUTE


def to_verdict(
    tool_name: Optional[str],
    tool_input: Optional[Dict[str, Any]],
    policy: Optional[Policy] = None,
    *,
    session_id: Optional[str] = None,
    log: Optional[DecisionLog] = None,
    autonomy: Optional[int] = None,
    source: str = "adapter",
    trace: Optional[Dict[str, Any]] = None,
    call_id: Optional[str] = None,
    call_origin: Optional[str] = None,
    context: Optional[CallContext] = None,
    drift_memory: str = "session",
    approval_id: Optional[str] = None,
) -> Verdict:
    """Score one tool call and return a framework-agnostic :class:`Verdict`.

    The single shared path: validate → session requirement → admission controls (refused
    here) → normalize → injection/semantic scan (block) → destination lists (block) →
    classify and score the raw input and each normalized view → normalizer holds → Markov
    drift (if ``session_id``) → audit-log. **Fails CLOSED (BLOCK)** on any invalid input or
    an error in any layer: an adapter must never EXECUTE on an error.
    ``drift_memory`` applies when the policy does not set that key.

    An ORANGE call returns ``approval_id`` when the store made a record, else
    ``approval_error`` says why not. After the record is approved, call again with the same
    tool name, input, session id and policy plus ``approval_id=``: the verdict is EXECUTE
    (band ORANGE, one row) or BLOCK. The id works once.
    """
    policy = policy or Policy()
    trace = dict(trace or {})
    d = decide(
        tool_name, {} if tool_input is None else tool_input, policy, log or DecisionLog(),
        replace(ADAPTER, name=source, drift_memory=drift_memory), session_id=session_id, autonomy=autonomy, trace=trace,
        semantic_patterns=flatten_semantic_review_patterns(policy.semantic_review_patterns),
        classify=classify_tool_call, score=score, call_id=call_id, call_origin=call_origin,
        context=context, approval_id=approval_id,
    )
    ids = {"decision_id": f"dec-{d.log_id}", "audit_log_id": d.log_id,
           "call_id": d.call_id, "call_origin": d.call_origin, "context_hash": d.context_hash,
           "rule_id": d.rule_id, "matched_rules": tuple(d.matched_rules),
           "approval_id": d.approval_id, "approval_error": d.approval_error}
    if d.stage == "approval":
        blocked = d.sentinel != EXECUTE
        return Verdict(band=str(d.band), sentinel=d.sentinel, blocked=blocked, reason=d.finding,
                       error=d.error, error_type=d.error_type, pre_score_block=blocked,
                       block_reason=d.finding if blocked else None, trace=trace, **ids)
    if d.stage in ("scan", "destination", "session"):
        reason = f"5D input block: {d.finding}" if d.stage == "scan" else d.finding
        return Verdict(band="RED", sentinel=BLOCK, blocked=True, reason=reason,
                       pre_score_block=True, block_reason=d.finding, trace=trace, **ids)
    if d.stage != "score":
        return Verdict(band="RED", sentinel=BLOCK, blocked=True, reason=d.finding,
                       error=d.error, error_type=d.error_type, trace=trace, **ids)
    scored, action = d.scored, d.scored.action
    return Verdict(
        band=str(scored.band),
        sentinel=d.sentinel,
        blocked=(d.sentinel != EXECUTE),
        reason=scored.rationale,
        scores={
            "data_sensitivity": action.data_sensitivity,
            "tool_privilege": action.tool_privilege,
            "reversibility": action.reversibility,
            "external_impact": action.external_impact,
            "autonomy_context": action.autonomy_context,
        },
        composite_score=round(scored.composite_score, 3),
        max_dimension=scored.max_dimension,
        routing=scored.routing.to_dict() if scored.routing is not None else None,
        policy_version=scored.policy_version,
        scored_action=scored,
        trace={k: action.metadata[k] for k in _TRACE_FIELDS if k in action.metadata},
        **ids,
    )


def emit_row_event(log: DecisionLog, row_id: int, policy: Policy) -> None:
    """Write the decision event of a block row that an adapter wrote outside the core.

    The core emits for its own rows. Use this for a row written with ``log_egress_block``
    so that every row has exactly one event. It never raises."""
    from . import decision_tail, hooks

    config = {"config_hash": policy.content_hash(), "policy_preset": policy.preset_name}
    decision_tail.emit(hooks._event_channel, log, decision_tail.UnscoredRow(row_id), config)
