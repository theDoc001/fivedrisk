"""The steps of one decision after scoring and after its row is written.

- `level_step`: `input_findings: level` raises the band by the normalizer level.
- `held_runs`: `held_calls: run` lets an ORANGE call run; the row keeps ORANGE.
- `offer_approval`: an ORANGE call on a surface with approvals gets a one-shot record.
- `emit`: one `risk_decision` event per decision row, when an event path is set.

None of these can turn a block into a run: an error in a step that would run a call blocks it,
and an error in a step that only records (the record, the callback, the event) keeps the hold.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass
from typing import Any, Optional

from . import approvals
from .normalize import Normalized
from .policy import Policy
from .schema import Band, ScoredAction
from .scorer import _BAND_ORDER, _route_model
from .session_state import hold as _hold

#: The outcome of an ORANGE row that ran under `held_calls: run`.
RAN_UNHELD = "ran_unheld"
#: Surfaces with their own ask step: they create no approval record.
NATIVE_ASK_SOURCES = frozenset({"claude-code"})
#: Rows of these stages have their own event types and emit no `risk_decision`.
_OWN_EVENT_STAGES = ("identity", "budget")
#: Rule id of a refused approval, by the reason `approvals.consume` gives.
_REFUSED_IDS = {"unknown approval id": "approval.unknown", "not approved": "approval.not_approved",
                "refused": "approval.refused", "used": "approval.used",
                "expired": "approval.expired", "different call": "approval.different_call"}


def refused_rule_id(reason: str) -> str:
    if reason.startswith("input is not plain JSON"):
        return "approval.not_plain_json"
    return _REFUSED_IDS.get(reason, "approval.refused")


def level_step(scored: ScoredAction, norm: Normalized, policy: Policy) -> None:
    """Level 3 holds at ORANGE. Level 2 raises one band, capped at ORANGE: GREEN becomes
    YELLOW even when the YELLOW band is off, so the call runs and the raise is on the row.
    A level never gives RED. Level 4 is the normalizer bound, held by the caller."""
    found = ", ".join(norm.findings) or "changed views"
    if norm.level == 3:
        _hold(scored, policy, f"input_findings=level: level 3 ({found})", "normalizer.level3")
    elif norm.level == 2 and scored.band in (Band.GREEN, Band.YELLOW):
        scored.band = _BAND_ORDER[_BAND_ORDER.index(scored.band) + 1]
        scored.routing = _route_model(scored.band, scored.action.data_class, policy=policy)
        scored.take_rule("normalizer.level2")
        scored.rationale += (f" [input_findings=level: level 2 ({found}); raised one band "
                             f"to {scored.band.name}]")


def held_runs(policy: Policy, band: Band) -> bool:
    """True when the policy lets this held band run. Only ORANGE; RED always blocks."""
    return band == Band.ORANGE and policy.held_calls == "run"


def offers_approval(surface: Any) -> bool:
    return bool(surface.approvals) and surface.name not in NATIVE_ASK_SOURCES


def offer_approval(call: Any, tool_input: Any, log_id: int) -> tuple[Optional[str], Optional[str]]:
    """Create the record for one held call: (approval id, None) or (None, why not).

    A failure leaves the call held with no record. `on_pending` is called once per record;
    its error only warns."""
    try:
        rec = approvals.create(call.log, log_id, call.tool_name, tool_input,
                               call.session_id, call.config["config_hash"],
                               ttl_seconds=call.policy.approval_ttl_seconds)
    except approvals.ApprovalError as exc:
        return None, str(exc)
    except Exception as exc:  # the store failed: the call stays held, with no record
        warnings.warn(f"fivedrisk could not store an approval record: {exc}", RuntimeWarning,
                      stacklevel=2)
        return None, f"approval store error: {exc}"
    callback = getattr(call.hooks, "_on_pending", None)
    if callback is not None:
        try:
            callback(rec)
        except Exception as exc:
            warnings.warn(f"fivedrisk on_pending callback failed: {exc}", RuntimeWarning,
                          stacklevel=2)
    return rec.approval_id, None


@dataclass(frozen=True)
class UnscoredRow:
    """The event fields of a block row that @gate writes before the core runs."""

    log_id: int
    stage: str = "input"
    sentinel: str = "block"
    band: Band = Band.RED
    call_id: Optional[str] = None
    rule_id: Optional[str] = None
    matched_rules: tuple = ()
    approval_id: Optional[str] = None
    scored: Any = None


def _scores(scored: Optional[ScoredAction]) -> dict:
    if scored is None:
        return {}
    action = scored.action
    return {"data_sensitivity": action.data_sensitivity,
            "tool_privilege": action.tool_privilege,
            "reversibility": action.reversibility,
            "external_impact": action.external_impact,
            "autonomy_context": action.autonomy_context,
            "composite_score": round(scored.composite_score, 3),
            "max_dimension": scored.max_dimension}


def emit(channel: Any, log: Any, decision: Any, config: dict) -> None:
    """Write one `risk_decision` event for the decision's row. Never raises: a failed write
    warns and the decision stands. The event carries the row's own id and hash."""
    if channel is None or channel.path is None or decision.stage in _OWN_EVENT_STAGES:
        return
    try:
        with log._connect() as conn:
            row = conn.execute("SELECT record_hash, source, tool_name, session_id FROM "
                               "decisions WHERE id = ?", (decision.log_id,)).fetchone()
        record_hash, source, tool_name, session_id = row
        channel.emit_decision(
            log_id=decision.log_id, record_hash=record_hash, source=source,
            stage=decision.stage, sentinel=decision.sentinel, band=decision.band.name,
            config_hash=config.get("config_hash"), policy_preset=config.get("policy_preset"),
            tool_name=tool_name, session_id=session_id, call_id=decision.call_id,
            rule_id=decision.rule_id, matched_rules=list(decision.matched_rules),
            approval_id=decision.approval_id, **_scores(decision.scored))
    except Exception as exc:  # best effort: an event never changes a decision
        warnings.warn(f"fivedrisk could not write a decision event: {exc}", RuntimeWarning,
                      stacklevel=2)
