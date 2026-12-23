"""The red-line matcher: match_red_line and first_red_line_hit.
Moved out of policy.py; policy.py re-exports every name."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import replace
from typing import Any, Dict, Optional

from .checksums import _CHECKSUM_VALIDATORS
from .floor_rules import (
    AxisPredicate,
    FieldValuePredicate,
    FloorRule,
    _FLOOR_BAND_ORDER,
    _IN_CONTEXT_DEFAULT_NORMALIZE,
    _IN_CONTEXT_NORMALIZE,
    _IN_CONTEXT_PART_PREFIX,
    _RED_LINE_AXES,
)
from .regex_safety import (
    _MAX_HAYSTACK_CHARS,
    _compiled,
    _literal_contains,
    _regex_search,
    _unsafe_direct_hard_floor_regex,
)
from .schema import Band



# ─── The ONE canonical red-line matcher (reuses shipped regex + destination machinery) ───
# ANY-of / ALL-of pattern matching reuses classifier._scan_content (the collect-all aggregator)
# and the first-hit re.search scanners; destination normalization reuses hooks. No parallel engine.



def _haystack(tool_input: Dict[str, Any]) -> str:
    if isinstance(tool_input, dict):
        return " ".join(str(v) for v in tool_input.values())
    return str(tool_input)


def _haystack_parts(tool_input: Dict[str, Any]) -> "list[str]":
    """The per-FIELD text units of an action, for axes that must not read across a field boundary.

    ``_haystack`` joins every value with a space, which is correct for the free-text axes
    (``command_contains`` / ``patterns``) but wrong for the check-digit axis: the joiner is also a
    legal intra-identifier separator, so one field's digits silently merge with the next. Used by
    the ``checksum`` axis only."""
    if isinstance(tool_input, dict):
        return [str(v) for v in tool_input.values()]
    return [str(tool_input)]


def _axis_hit(pred: AxisPredicate, candidates: list[str],
              normalize: "Optional[Any]" = None) -> bool:
    """Membership axis truth honouring allow/block mode.

    block: TRUE when any candidate ∈ values.  allow: TRUE when any candidate ∉ values
    (off-allowlist) OR there is no candidate at all (unknown = deny)."""
    vals = {normalize(v) if normalize else v for v in pred.values}
    cands = [normalize(c) if normalize else c for c in candidates]
    if pred.mode == "allow":
        return (len(cands) == 0) or any(c not in vals for c in cands)
    return any(c in vals for c in cands)


def _destination_candidates(tool_name: str, tool_input: Dict[str, Any]) -> list[str]:
    """Reuse the shipped destination extraction + normalization (hooks)."""
    from .hooks import _normalize_destination, extract_external_destinations
    cands = list(extract_external_destinations(tool_name, tool_input))
    if isinstance(tool_input, dict):
        for k in ("destination", "url", "recipient", "to", "host", "domain"):
            v = tool_input.get(k)
            if isinstance(v, str) and v:
                cands.append(_normalize_destination(v))
    return cands


def _patterns_matched_with_negation(pred: AxisPredicate, text: str) -> set[str]:
    """Indices (as ``str(i)``, matching ``_scan_content`` keys) of patterns that hit AND are NOT
    suppressed by a nearby negation cue. A pattern's hit is suppressed when a cue token is within
    ``negate_within`` intervening whitespace tokens of the match span (forward+backward, over the
    already-matched span — NOT lookbehind). If a pattern has an unsuppressed occurrence anywhere,
    it counts as matched (a cue near one occurrence never hides a far, un-cued occurrence)."""
    # Tokenize by whitespace, recording each token's char span + lowered surface.
    tokens = [(m.start(), m.end(), m.group(0).lower()) for m in re.finditer(r"\S+", text)]
    cues = {c.strip().lower() for c in pred.negate_cues}
    cue_token_idxs = [i for i, (_, _, tok) in enumerate(tokens) if tok in cues]
    matched: set[str] = set()
    for i, pat in enumerate(pred.values):
        rx = _compiled(pat)
        if rx is None:                       # uncompilable → literal fallback (defense-in-depth)
            if pat in text:
                matched.add(str(i))
            continue
        for mm in rx.finditer(text):
            span_toks = [ti for ti, (s, e, _) in enumerate(tokens) if s < mm.end() and e > mm.start()]
            if not span_toks:                # match landed off any token (e.g. empty match) → keep
                matched.add(str(i))
                break
            # Suppress when a cue is within negate_within INTERVENING tokens of the span (a cue
            # exactly ADJACENT to the span is 0 intervening tokens; abs(diff) - 1 == intervening).
            suppressed = any(
                (abs(cti - sti) - 1) <= pred.negate_within
                for sti in span_toks for cti in cue_token_idxs
            )
            if not suppressed:
                matched.add(str(i))
                break
    return matched


def _patterns_hit(pred: AxisPredicate, text: str) -> bool:
    """Reuse classifier._scan_content (collect-all, no short-circuit) for BOTH match modes:
    any = ≥1 label matched; all = the required labels ⊆ the matched set.

    When ``negate_within > 0`` with cues, a span-aware token-window negator (``_patterns_matched_
    with_negation``) replaces the aggregator so a cue-suppressed hit does NOT count toward any/all.
    Negation is off (byte-identical to the shipped matcher) for every existing rule (default 0)."""
    if len(text) > _MAX_HAYSTACK_CHARS:
        # ReDoS hygiene: never run the regex on an oversize haystack. Fail CLOSED —
        # an input too large to verify is treated as a HIT in BOTH modes (block:
        # assume the dangerous pattern is present; allow: assume the required-safe
        # token is absent). Truncate-and-scan would be a fail-OPEN — a dangerous
        # token past the cap would silently escape this hard floor.
        return True
    if pred.negate_within > 0 and pred.negate_cues:
        nmatched = len(_patterns_matched_with_negation(pred, text))
    else:
        from .classifier import _scan_content
        pairs = [(p, str(i)) for i, p in enumerate(pred.values)]
        nmatched = len(_scan_content(text, pairs))
    if pred.match_mode == "all":
        hit = nmatched == len(pred.values) and len(pred.values) > 0
    else:
        hit = nmatched >= 1
    return hit if pred.mode == "block" else (not hit)


def _value_match_hit(pred: "FieldValuePredicate", tool_input: Dict[str, Any],
                     context: Any = None) -> bool:
    """Scope a predicate to a NAMED field's VALUE only, reusing the shipped predicate helpers.

    Resolve ``field`` case-insensitively on the tool_input KEY; run the predicate on THAT value
    alone. An ABSENT field is unknown = deny (block-mode: no match / does not fire; allow-mode:
    fires) — the fail-safe direction, mirroring the shipped :func:`_axis_hit` allow-semantics."""
    if pred.kind == "in_context":
        return _in_context_fires(pred, tool_input, context)
    target = str(pred.field).strip().lower()
    vals: list[str] = []
    if isinstance(tool_input, dict):
        # Collect EVERY value whose key matches case-insensitively — NOT just the
        # first. Stopping at the first key lets an attacker plant a benign
        # case-variant key ("Amount":"0") ahead of the dangerous one
        # ("amount":"9999999") to shadow it — a fail-open on this hard floor.
        vals = [str(v) for k, v in tool_input.items() if str(k).strip().lower() == target]
    if not vals:                             # absent field = unknown
        return pred.mode == "allow"          # allow → deny (fires); block → no match (no fire)
    shim = AxisPredicate(values=pred.values, mode=pred.mode, match_mode=pred.match_mode)

    def _one(val: str) -> bool:
        if pred.kind == "checksum":
            return _checksum_hit(shim, val)
        if pred.kind == "literal":
            hit = any(_literal_contains(v, val) for v in pred.values)
            return hit if pred.mode == "block" else (not hit)
        return _patterns_hit(shim, val)      # kind == "regex" (default)

    # Fire if ANY same-named field would independently fire the axis (block: any
    # dangerous value; allow: any value missing the required-safe token).
    return any(_one(v) for v in vals)


#: Under `compact`, a value shorter than this after compaction never binds: short runs of
#: letters and digits occur by chance in long text. Stated in docs/request-binding.md.
_IN_CONTEXT_COMPACT_MIN_CHARS = 6
_COMPACT_REMOVES = re.compile(r"[\s\-_./]+")


def _normalize_bound_text(text: str, normalize: tuple[str, ...]) -> str:
    """NFKC always; `case` folds case; `space` collapses each whitespace run to one space;
    `compact` removes whitespace and the separators - _ . / altogether."""
    text = unicodedata.normalize("NFKC", text)
    if "case" in normalize:
        text = text.casefold()
    if "compact" in normalize:
        return _COMPACT_REMOVES.sub("", text)
    if "space" in normalize:
        text = " ".join(text.split())
    return text


def _in_context_fires(pred: "FieldValuePredicate", tool_input: Dict[str, Any],
                      context: Any) -> bool:
    """True when a value of the named field does not appear in a context part the rule names.

    Fires when there is no context, when the field is absent, and for a value that cannot bind:
    empty after normalisation, a dict, a nested list, an empty list or None. A list of scalars
    binds only when every element binds. Outputs of tools the rule does not name are never read.
    """
    target = str(pred.field).strip().lower()
    values = ([v for k, v in tool_input.items() if str(k).strip().lower() == target]
              if isinstance(tool_input, dict) else [])
    if not values or context is None:
        return True
    parts: list[str] = []
    for name in pred.values:
        if name == "request":
            parts.append(context.request if isinstance(context.request, str) else "")
        else:
            parts.extend(context.outputs.get(name[len(_IN_CONTEXT_PART_PREFIX):], ()))
    haystacks = [_normalize_bound_text(part, pred.normalize) for part in parts]

    def binds(item: Any) -> bool:
        if item is None or isinstance(item, (dict, list, tuple)):
            return False
        text = _normalize_bound_text(str(item), pred.normalize)
        if "compact" in pred.normalize and len(text) < _IN_CONTEXT_COMPACT_MIN_CHARS:
            return False
        return bool(text) and any(text in hay for hay in haystacks)

    for value in values:
        items = value if isinstance(value, list) else [value]
        if not items or not all(binds(item) for item in items):
            return True
    return False


def _checksum_hit(pred: AxisPredicate, text: "str | list[str]") -> bool:
    """A checksum axis is TRUE (block-mode) when the action carries a token that PASSES one of the
    named check-digit validators (``iban_mod97`` / ``luhn``). Pure boolean validation — no LLM,
    no score. Unknown validator names contribute nothing (fail-safe: they are
    rejected at config-load, so this is only reached for a known set).

    ``text`` is a LIST of per-field values, each scanned on its own. A single joined haystack let
    one field's digits run into the next and produced errors in BOTH directions — a real PAN
    absorbed into an oversized candidate stopped firing, and two unrelated ids concatenated into a
    spurious valid one started firing. A bare string is still accepted (the ``value_match``
    checksum kind scopes to one field's value already).

    THE DECLARED BOUND. A field value above ``_MAX_HAYSTACK_CHARS`` fails CLOSED — the axis is
    treated as a HIT (block-mode: assume the identifier is present) rather than scanned. This
    mirrors the shipped :func:`_patterns_hit` ReDoS guard exactly. It replaces the previous
    256-candidate TRUNCATION inside the generator, which was a silent fail-OPEN: a real PAN past
    the cut was never generated and the tier-1 floor did not fire, with no adversary needed."""
    units = [text] if isinstance(text, str) else list(text)
    if any(len(u) > _MAX_HAYSTACK_CHARS for u in units):
        return pred.mode == "block"
    hit = False
    for name in pred.values:
        spec = _CHECKSUM_VALIDATORS.get(name)
        if spec is None:
            continue
        candidates, validator = spec
        if any(validator(c) for unit in units for c in candidates(unit)):
            hit = True
            break
    return hit if pred.mode == "block" else (not hit)


def match_red_line(
    rule: FloorRule,
    *,
    tool_name: str,
    tool_input: Dict[str, Any],
    data_classes: "tuple[str, ...] | list[str]" = (),
    list_lookup: "Optional[Dict[str, Any]]" = None,
) -> bool:
    """Return True iff this rule fires (AND-within: every SPECIFIED axis is TRUE).

    A rule with no specified axis never fires. Reuses shipped machinery for every axis.
    Passes no call context, so an `in_context` rule fires here."""
    return _match_red_line(rule, tool_name=tool_name, tool_input=tool_input,
                           data_classes=data_classes, list_lookup=list_lookup, context=None)


def _match_red_line(
    rule: FloorRule,
    *,
    tool_name: str,
    tool_input: Dict[str, Any],
    data_classes: "tuple[str, ...] | list[str]" = (),
    list_lookup: "Optional[Dict[str, Any]]" = None,
    context: Any = None,
) -> bool:
    """`match_red_line` with a call context for `in_context` rules."""
    specified = False

    if rule.tools is not None:
        specified = True
        if not _axis_hit(rule.tools, [tool_name]):
            return False
    elif rule.tool_name is not None:
        specified = True
        if tool_name != rule.tool_name:
            return False

    if rule.command_contains is not None:
        specified = True
        if not _literal_contains(rule.command_contains, _haystack(tool_input)):
            return False

    if rule.command_regex is not None:
        specified = True
        _hay = _haystack(tool_input)
        if _unsafe_direct_hard_floor_regex(rule, "command_regex"):
            # A caller bypassed load/validation with direct dataclass construction. Treat the
            # unsafe hard-floor predicate as matched without invoking Python's regex engine.
            pass
        # ReDoS hygiene: never run the regex on an oversize haystack. Fail CLOSED —
        # an oversize input is treated as a MATCH (we do NOT `return False`), so a
        # dangerous command past the cap cannot silently escape this floor. Within
        # the cap, behaviour is byte-identical to the uncapped scan.
        elif len(_hay) <= _MAX_HAYSTACK_CHARS and not _regex_search(rule.command_regex, _hay):
            return False

    if rule.destinations is not None:
        specified = True
        from .hooks import _normalize_destination
        if not _axis_hit(rule.destinations, _destination_candidates(tool_name, tool_input),
                         normalize=_normalize_destination):
            return False

    if rule.patterns is not None:
        specified = True
        patterns = rule.patterns
        if _unsafe_direct_hard_floor_regex(rule, "patterns"):
            # Same fail-closed bypass handling as command_regex: no search is attempted.
            pass
        elif (
            rule.band in (Band.ORANGE, Band.RED)
            and patterns.mode == "block"
            and patterns.negate_within > 0
        ):
            # Direct constructors skip the loader's prohibition. Hard floors evaluate the
            # underlying match unsuppressed; token-window negation remains available only to
            # softer GREEN/YELLOW classification floors.
            patterns = replace(patterns, negate_within=0, negate_cues=())
            if not _patterns_hit(patterns, _haystack(tool_input)):
                return False
        elif not _patterns_hit(patterns, _haystack(tool_input)):
            return False

    if rule.data_classes is not None:
        specified = True
        if not _axis_hit(rule.data_classes, list(data_classes)):
            return False

    if rule.checksum is not None:
        specified = True
        if not _checksum_hit(rule.checksum, _haystack_parts(tool_input)):
            return False

    if rule.fields is not None:
        specified = True
        # Field-NAME scope: keyed on the tool_input KEY names (case-insensitive), NOT on the
        # word appearing in a value (the F-C fix — the prior rule matched the literal word
        # "memo"/"note" in the joined VALUES via a patterns axis, so a PAN in a field literally
        # NAMED `note` was missed and a `body` value carrying the word "memo" false-fired).
        # block-mode: fires when the action touches one of the listed field names (e.g. a
        # free-text memo/note/description that must never hold CHD). This is the deterministic
        # stand-in for the fuller future form (data-class asserted-label scoping).
        keys = list(tool_input.keys()) if isinstance(tool_input, dict) else []
        if not _axis_hit(rule.fields, keys, normalize=lambda s: str(s).strip().lower()):
            return False

    if rule.value_match is not None:
        specified = True
        # Scope a predicate to a NAMED field's VALUE (case-insensitive KEY resolve), the one
        # composition the joined-haystack axes cannot express. AND-within: this suppresses only
        # itself — a co-firing block-mode axis above already `return`ed on its own miss.
        if _unsafe_direct_hard_floor_regex(rule, "value_match"):
            # Fail closed before resolving or scanning the field value.
            pass
        elif not _value_match_hit(rule.value_match, tool_input, context):
            return False

    if rule.list_ref is not None:
        specified = True
        entries: set[str] = set()
        for lid in rule.list_ref.values:
            entries |= {str(e).strip().lower() for e in (list_lookup or {}).get(lid, ())}
        tokens = [str(v).strip().lower() for v in tool_input.values()] if isinstance(tool_input, dict) else []
        present = any(t in entries for t in tokens)
        if rule.list_ref.mode == "allow":
            if present:
                return False
        elif not present:
            return False

    return specified


def _is_block_dominant(rule: FloorRule) -> bool:
    """A rule with any block-mode axis (or a bare tool/command floor) is evaluated FIRST, so a
    sanctions/blocklist hit BEATS an allowlist permit (architect's hard ordering rule)."""
    axes = [getattr(rule, a) for a in _RED_LINE_AXES if getattr(rule, a) is not None]
    if not axes:
        return True
    return any(a.mode == "block" for a in axes)


def first_red_line_hit(
    rules: "list[FloorRule]",
    *,
    tool_name: str,
    tool_input: Dict[str, Any],
    data_classes: "tuple[str, ...] | list[str]" = (),
    list_lookup: "Optional[Dict[str, Any]]" = None,
) -> Optional[FloorRule]:
    """Return the STRICTEST firing rule — highest band first, block-dominant first within a band.

    A reduction over a rule set must never let authoring order decide the verdict. Ordering on
    block-dominance alone (the pre-fix behaviour) meant a soft floor listed earlier swallowed a hard
    red line firing on the same action, so ``first_red_line_hit`` could report YELLOW — or GREEN —
    where :meth:`Policy.matched_floor` over the identical rules floored the action at RED. Two
    reductions over one rule set with opposite answers is a fail-open by list position.

    Band is therefore the primary key and ``_is_block_dominant`` the tiebreak WITHIN a band, which is
    where the sealed-blocklist attribution rule was always meant to apply (a sanctions hit is reported
    ahead of an allowlist violation of the same severity). Sorting descending by band keeps the
    short-circuit: the first rule that matches is already the strictest one that can.

    Behaviour is unchanged for any rule set whose floors share one band, and for any action matched by
    a single rule. Where it differs it can only return a rule of band >= the pre-fix answer — the
    invariant asserted in ``tests/test_red_line_reduction_strictest.py``.
    """
    ordered = sorted(
        rules,
        key=lambda r: (-_FLOOR_BAND_ORDER.index(r.band), 0 if _is_block_dominant(r) else 1),
    )
    for rule in ordered:
        if match_red_line(rule, tool_name=tool_name, tool_input=tool_input,
                          data_classes=data_classes, list_lookup=list_lookup):
            return rule
    return None
