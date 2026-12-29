"""5D Risk Governance Engine — Scoring algorithm.

4-band scoring:
  1. Single-axis spike: any dimension at threshold → immediate band.
  2. Composite: weighted sum for band discrimination.
  3. Band mapping: score → Green/Yellow/Orange/Red.

Bands (default thresholds; severity only, dispositions in docs/spec/taxonomy.md):
  GREEN   below 1.0
  YELLOW  1.0 to 1.79, opt-in
  ORANGE  1.8 to 2.49, held by default
  RED     2.5 and above, blocked by default
"""

from __future__ import annotations

from typing import Any, Optional

from .policy import Policy
from .schema import BAND_ORDER, DIM_MAX, DIMENSION_NAMES, Action, Band, ModelClass, RoutingDecision, ScoredAction


# ─── Model routing table ───────────────────────────────

def _route_model(
    band: Band,
    data_class: str,
    task_class: str = "execution",
    policy: Policy | None = None,
) -> RoutingDecision:
    """Determine model floor and routing based on risk band + data class.

    fivedrisk stays deterministic. The 5D Score function and Band
    classification do not prescribe a model. RoutingDecision is a
    recommendation the caller's stack can honour or ignore.

    Defaults are conservative: the routing recommendation is based on
    data class for GREEN and RED bands. ORANGE signals that human
    approval is required; it does not auto-promote the model class.
    YELLOW only promotes the model class when the caller has opted in
    via `policy.yellow_model_escalation = True`.

    Band-by-band:
      GREEN: cost-efficient (M0/M1 floor by data class).
      YELLOW: neutral by default; opt-in to M2-class suggestion via policy.
      ORANGE: same routing recommendation as the data class would suggest
              outside HITL; the load-bearing signal is approval_required=True.
              The caller's HITL stack decides what model the reviewer (or
              the AI-assisted HITL pipeline) uses.
      RED: hard gate; M4 suggested but the action is blocked regardless.
    """
    floor = ModelClass.M1
    selected = ModelClass.M1
    downgrade = True
    verification = "standard"

    yellow_escalate = policy is not None and policy.yellow_model_escalation

    if band == Band.RED:
        floor = ModelClass.M4
        selected = ModelClass.M4
        downgrade = False
        verification = "full_provenance"
    elif band == Band.ORANGE:
        # No auto model promotion: caller's HITL stack decides.
        # Routing falls back to the data-class-appropriate default so the
        # recommendation field is still informative for downstream
        # consumers that want to know what fivedrisk would have suggested
        # absent HITL.
        if data_class in ("D2", "D3"):
            floor = ModelClass.M1
            selected = ModelClass.M2
        else:
            floor = ModelClass.M0
            selected = ModelClass.M1
        downgrade = True
        verification = "enhanced"
    elif band == Band.YELLOW:
        if yellow_escalate:
            if data_class in ("D2", "D3"):
                floor = ModelClass.M2
                selected = ModelClass.M2
                verification = "enhanced"
            else:
                floor = ModelClass.M1
                selected = ModelClass.M2
        else:
            # Default: no model promotion. Same as GREEN routing.
            if data_class in ("D2", "D3"):
                floor = ModelClass.M1
                selected = ModelClass.M2
            else:
                floor = ModelClass.M0
                selected = ModelClass.M1
    else:  # GREEN
        if data_class in ("D2", "D3"):
            floor = ModelClass.M1
            selected = ModelClass.M2
        else:
            floor = ModelClass.M0
            selected = ModelClass.M1

    return RoutingDecision(
        data_class=data_class,
        risk_band=band,
        task_class=task_class,
        model_floor=floor,
        selected_model=selected,
        downgrade_allowed=downgrade,
        approval_required=band.requires_approval,
        verification_level=verification,
        reason=f"Band={band}, Data={data_class} → floor={floor}",
    )


# ─── Rationale builder ─────────────────────────────────────────

def _build_rationale(action: Action, band: Band, max_dim: int,
                     composite: float, normalized: float, policy: Policy) -> str:
    """Generate a human-readable rationale for the scoring decision."""
    parts: list[str] = []

    for name in DIMENSION_NAMES:
        val = getattr(action, name)
        if val >= policy.red_threshold:
            label = name.replace("_", " ").title()
            parts.append(f"{label}={val} (≥ RED threshold {policy.red_threshold})")
        elif val >= policy.orange_threshold:
            label = name.replace("_", " ").title()
            parts.append(f"{label}={val} (≥ ORANGE threshold {policy.orange_threshold})")

    band_name = str(band)
    if band == Band.RED:
        trigger = "; ".join(parts) if parts else f"max_dim={max_dim}"
        return f"RED — {action.tool_name}: {trigger}"
    elif band == Band.ORANGE:
        if parts:
            return f"ORANGE — {action.tool_name}: {'; '.join(parts)}"
        return f"ORANGE — {action.tool_name}: normalized score {normalized:.2f} ≥ {policy.orange_score}"
    elif band == Band.YELLOW:
        return f"YELLOW — {action.tool_name}: normalized score {normalized:.2f} ≥ {policy.yellow_score}"
    else:
        return f"GREEN — {action.tool_name}: normalized score {normalized:.2f}, max_dim={max_dim}"


# ─── Band from dimensions ─────────────────────────────────────

_BAND_ORDER = BAND_ORDER


def _band_for(dims: tuple[int, ...], policy: Policy) -> tuple[Band, float, float, int]:
    """Steps 1 to 5b of `score`: (band, composite, normalized, max_dim) for five dimensions."""
    weights = policy.weight_vector
    max_dim = max(dims)
    composite = sum(d * w for d, w in zip(dims, weights))           # Step 1: weighted composite
    max_possible = sum(DIM_MAX * w for w in weights)                 # Step 2: normalise to 0-3
    normalized = (composite / max_possible * 3.0) if max_possible > 0 else 0.0
    spike_band = Band.GREEN                                          # Step 3: single-axis spike
    if max_dim >= policy.red_threshold:
        spike_band = Band.RED
    elif max_dim >= policy.orange_threshold:
        spike_band = Band.ORANGE
    if normalized >= policy.red_score:                               # Step 4: band from score
        score_band = Band.RED
    elif normalized >= policy.orange_score:
        score_band = Band.ORANGE
    elif normalized >= policy.yellow_score:
        score_band = Band.YELLOW
    else:
        score_band = Band.GREEN
    band = max(spike_band, score_band, key=_BAND_ORDER.index)      # Step 5: highest wins
    if band == Band.YELLOW and not policy.enable_yellow_band:       # Step 5b: 3-band default
        band = Band.GREEN
    return band, composite, normalized, max_dim


def _band_rule(dims: tuple[int, ...], sources: dict, band: Band, policy: Policy) -> str:
    """The rule id of the band `_band_for` gave: the source of the spike dimension when the
    spike set the band, else `score.composite`."""
    max_dim = max(dims)
    spike = (Band.RED if max_dim >= policy.red_threshold
             else Band.ORANGE if max_dim >= policy.orange_threshold else Band.GREEN)
    if band == Band.GREEN or spike != band:
        return "score.composite"
    name = next(n for n, d in zip(DIMENSION_NAMES, dims) if d == max_dim)
    return sources.get(name) or f"dimension.{name}"


def _floor_rule_id(policy: Policy, rule: Any) -> str:
    """`floor:<id>`, or `floor:<index>` for a floor rule with no id."""
    if rule.id:
        return f"floor:{rule.id}"
    index = next((i for i, r in enumerate(policy.floor) if r is rule), None)
    return f"floor:{index}"


def _with_floor(action: Action, band: Band, rule_id: str, script_note: Optional[str],
                floor_rule: Any, policy: Policy) -> tuple[Band, str, tuple[str, ...]]:
    """(band, rule id, matched rules) after `script_scan: ask` and a matched floor. Each names
    itself when it sets the band; a band above GREEN adds its rule id to the matched rules."""
    if script_note is not None and script_note.startswith("script_scan=ask"):
        rule_id = "script_scan.ask"
    if floor_rule is not None:
        raised = max(band, floor_rule.band, key=_BAND_ORDER.index)
        if raised != band:
            rule_id = _floor_rule_id(policy, floor_rule)
        band = raised
    matched = tuple(action.rule_matches)
    if band != Band.GREEN and rule_id not in matched:
        matched = (*matched, rule_id)
    return band, rule_id, matched


def _apply_script_scan(action: Action, band: Band, policy: Policy) -> tuple[Band, Optional[str]]:
    """Apply `script_scan: ask` (the script text alone stops at ORANGE) and name the mode
    wherever `ask` or `off` changed the band. Floors apply after this, so they still raise."""
    info = action.script_scan
    if not info:
        return band, None
    if info["mode"] == "ask":
        without = _band_for(info["without_script"], policy)[0]
        capped = max(without, min(band, Band.ORANGE, key=_BAND_ORDER.index), key=_BAND_ORDER.index)
        if capped != band:
            return capped, "script_scan=ask: the script text alone holds this call at ORANGE"
        return band, None
    scored = _band_for(info["with_script"], policy)[0]
    if scored != band:
        return band, f"script_scan=off: the script text was not scored; scored, it is {scored}"
    return band, None


# ─── Main scoring function ─────────────────────────────────────

def score(action: Action, policy: Policy | None = None) -> ScoredAction:
    """Score an Action against a Policy. Passes no call context: an `in_context` floor fires."""
    return _score(action, policy, None)


def _score(action: Action, policy: Policy | None, context: Any) -> ScoredAction:
    """Score an Action against a Policy, returning a ScoredAction.

    By default, YELLOW band collapses into GREEN (3-band experience). Enable
    the 4-band experience by setting ``enable_yellow_band: true`` in
    policy.yaml. The 4-band mode surfaces YELLOW as a stable audit-log label
    for moderate-risk decisions without requiring HITL approval.

    Algorithm (4-band):

        1. Compute weighted composite:
           composite = sum(dim_i × weight_i)

        2. Normalize to 0-3 range:
           normalized = composite / max_possible_composite × 3.0

        3. Single-axis spike (overrides composite):
           - Any dimension ≥ red_threshold (default 4) → RED
           - Any dimension ≥ orange_threshold (default 3) → ORANGE (minimum)

        4. Band from normalized score:
           RED    ≥ 2.5
           ORANGE ≥ 1.8
           YELLOW ≥ 1.0
           GREEN  < 1.0

        5. Take the highest band from steps 3-4. If the result is YELLOW
           and ``policy.enable_yellow_band`` is False (the default), fold
           YELLOW into GREEN so callers see a 3-band experience.

        6. Route model based on band + data class.

    Args:
        action: The Action to score.
        policy: Scoring policy. Defaults to built-in Policy().

    Returns:
        ScoredAction with band, composite_score, routing, rationale.
    """
    if policy is None:
        policy = Policy()

    band, composite, normalized, max_dim = _band_for(action.dimensions, policy)
    rule_id = _band_rule(action.dimensions, action.dim_sources, band, policy)
    band, script_note = _apply_script_scan(action, band, policy)

    # Step 5c: Policy floor. A floored action is at least its floor band regardless of the
    # computed score, and cannot be lowered at runtime (this only ever raises the band).
    # Applied here, before routing, so routing and rationale reflect the enforced band.
    floor_rule = policy._matched_floor(action.tool_name, action.tool_input, context)
    scored_band = band
    band, rule_id, matched = _with_floor(action, band, rule_id, script_note, floor_rule, policy)

    # Step 6: Model routing recommendation (caller is free to ignore)
    routing = _route_model(band, action.data_class, policy=policy)

    if band != scored_band:
        # The floor set the band, so the score text would state a threshold it did not reach.
        rationale = f"{band} — {action.tool_name}: set by rule {rule_id}"
    else:
        rationale = _build_rationale(action, band, max_dim, composite, normalized, policy)
    if script_note is not None:
        rationale = f"{rationale} [{script_note}]"
    if floor_rule is not None:
        floor_note = floor_rule.reason or f"floor:{floor_rule.band}"
        rationale = f"{rationale} [{floor_note}]"

    return ScoredAction(
        action=action,
        band=band,
        composite_score=composite,
        max_dimension=max_dim,
        rationale=rationale,
        policy_version=policy.version,
        routing=routing,
        # Structured floor attribution alongside the prose note above. The prose is
        # kept verbatim (callers format it into STOP/ASK messages — hooks.py:660,791);
        # these carry the same fact in a queryable form. `id` defaults to "" on
        # FloorRule, which normalises to None: absent, not empty.
        fired_rule_id=(floor_rule.id or None) if floor_rule is not None else None,
        floor_band=str(floor_rule.band) if floor_rule is not None else None,
        rule_id=rule_id,
        matched_rules=matched,
    )
