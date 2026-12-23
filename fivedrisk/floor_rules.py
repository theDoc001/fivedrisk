"""Floor rule types and their parsers: AxisPredicate, FieldValuePredicate, FloorRule.
Moved out of policy.py; policy.py re-exports every name."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from .regex_safety import _validate_hard_floor_authoring
from .schema import Band



# Low→high band ordering, used to compare floor bands against computed bands.
_FLOOR_BAND_ORDER = (Band.GREEN, Band.YELLOW, Band.ORANGE, Band.RED)

@dataclass(frozen=True)
class AxisPredicate:
    """One predicate axis of a floor / red-line rule: a value set + a match mode.

    ``mode="block"`` — the axis is TRUE (contributes to a match) when the action's value
        IS IN ``values`` (block THESE: sanctions, prohibited tools).
    ``mode="allow"`` — the axis is TRUE when the action's value is NOT in the permitted
        ``values`` (an off-allowlist value is the red-line hit), or when the action carries
        no value at all (unknown = deny, the fail-safe direction for asserted-label axes).
    ``match_mode`` applies to the ``patterns`` axis only: ``"any"`` fires on the first hit;
        ``"all"`` fires only when EVERY listed pattern co-occurs (the structurally-unambiguous
        multi-signal red line — e.g. a mod-97-valid IBAN AND a sanctioned prefix).
    ``negate_within`` / ``negate_cues`` add a TOKEN-WINDOW negator to a softer GREEN/YELLOW
        ``patterns`` axis
        (0 = off, the default → byte-identical to the pre-negation matcher). When ``negate_within
        > 0`` and cues are given, a pattern hit is SUPPRESSED if any cue token separates from the
        match span by at most ``negate_within`` intervening whitespace tokens. This is NOT lookbehind
        (both RE2 and the Rust ``regex`` crate drop lookbehind) — a forward+backward token-window
        scan over the already-matched span, so it is deterministic and backtracking-free. Negation
        only ever SUPPRESSES this axis's own ``patterns`` hit; it never touches a co-firing block-mode
        axis (AND-within — a multi-axis rule that also matches on tools/checksum/… still fires).
        RED/ORANGE block floors reject this heuristic because a cue in another clause or sentence
        must not suppress a hard-floor match.
    """

    values: tuple[str, ...] = ()
    mode: str = "block"          # "block" | "allow"
    match_mode: str = "any"      # patterns axis: "any" | "all"
    negate_within: int = 0       # patterns axis: token-window negator radius (0 = off)
    negate_cues: tuple[str, ...] = ()  # cue tokens that suppress a nearby pattern hit


#: Fields added after 0.7.2, left out of `Policy.content_hash` while they hold their default, so
#: a policy that does not use them keeps the digest it had. Keyed by (class name, field name).
_HASH_NEUTRAL_DEFAULTS: Dict[tuple[str, str], Any] = {
    ("FieldValuePredicate", "normalize"): ("case", "space"),
    ("Policy", "script_scan"): "score",
    ("Policy", "normalize_input"): True,
    ("Policy", "input_findings"): "record",
    ("Policy", "refusal_hold"): None,
    ("Policy", "drift_memory"): None,
}

SCRIPT_SCAN_MODES = ("score", "ask", "off")
INPUT_FINDINGS_MODES = ("record", "ask")


def _hash_neutral(obj: Any, name: str) -> bool:
    key = (type(obj).__name__, name)
    return key in _HASH_NEUTRAL_DEFAULTS and getattr(obj, name) == _HASH_NEUTRAL_DEFAULTS[key]


@dataclass(frozen=True)
class FieldValuePredicate:
    """Bind a predicate to a NAMED field's VALUE (not its key-name, not the joined haystack).

    The one missing composition: ``fields`` scopes KEY names, ``patterns``/``checksum`` scan the
    WHOLE joined haystack — neither can say "the VALUE of field ``amount`` matches this pattern".
    ``value_match`` resolves ``field`` case-insensitively on the tool_input KEY, then runs the
    predicate scoped to THAT field's value ONLY, reusing the shipped predicate helpers
    (``_patterns_hit`` for ``kind="regex"``, ``_literal_contains`` for ``"literal"``,
    ``_checksum_hit`` for ``"checksum"``). Pure boolean, no score.

    ``mode`` mirrors :class:`AxisPredicate`: ``"block"`` fires when the value IS in/matches
    ``values``; ``"allow"`` fires when it is NOT (off-allowlist), OR when the field is ABSENT
    (unknown = deny, the fail-safe direction).
    """

    field: str                          # tool_input KEY name (case-insensitive)
    values: tuple[str, ...] = ()
    mode: str = "block"                 # block | allow  (AxisPredicate semantics)
    kind: str = "regex"                 # regex | literal | checksum | in_context
    match_mode: str = "any"             # regex/kind: any | all
    normalize: tuple[str, ...] = ("case", "space")  # in_context only; NFKC always applies


@dataclass(frozen=True)
class FloorRule:
    """A policy floor / red-line rule: a hard minimum band for a matching action.

    A floored action is ALWAYS scored at least ``band`` regardless of its
    computed 5D score, and the floor cannot be lowered at runtime (drift and
    routing only escalate; nothing in the engine demotes below a floor). Use it
    for controls that must never depend on tuning — e.g. "any Bash command
    containing DROP TABLE is RED".

    Two authoring forms, ONE canonical matcher (``match_red_line`` / ``first_red_line_hit``):

    * Legacy single-tool floor — ``tool_name`` (+ optional ``command_contains`` / ``command_regex``).
      A rule matches when ``tool_name`` equals the action's tool and, if set, the command predicate
      is found in the action's input. ``command_contains`` is a plain LITERAL substring (byte-compatible
      with the pre-upgrade gate — a metachar-bearing literal like ``"rm -rf $HOME"`` or ``"cmd(x)"``
      still fires; F1). To close the documented casing/whitespace evasions an operator OPTS IN to real
      regex via the separate ``command_regex`` field (e.g. ``command_regex: '(?i)drop\\s+table'``);
      an uncompilable ``command_regex`` is rejected by ``fivedrisk validate`` before deploy.
    * Multi-axis red line — any of ``tools`` / ``destinations`` / ``patterns`` /
      ``data_classes`` / ``list_ref`` / ``checksum`` / ``fields`` (each an :class:`AxisPredicate`
      with its own ``mode``; ``fields`` scopes on the tool_input KEY names, case-insensitive).
      A rule matches when ALL of its specified axes are TRUE (AND-within); any
      matching rule in a set fires (OR-across). This is the ONE primitive over the shipped
      regex + destination machinery — no parallel matcher.

    ``fivedrisk validate`` warns when a RED/ORANGE floor is gated on ``command_contains``.
    """

    tool_name: Optional[str] = None
    band: Band = Band.RED
    command_contains: Optional[str] = None   # LITERAL substring (byte-compat, evadable — see validate)
    command_regex: Optional[str] = None      # OPT-IN real regex (closes casing/whitespace evasion)
    reason: str = ""
    # ── Multi-axis red-line predicates (additive; each honours its own allow/block mode) ──
    id: str = ""
    tools: Optional[AxisPredicate] = None
    destinations: Optional[AxisPredicate] = None
    patterns: Optional[AxisPredicate] = None
    data_classes: Optional[AxisPredicate] = None
    list_ref: Optional[AxisPredicate] = None
    checksum: Optional[AxisPredicate] = None   # check-digit-validated identifier (iban_mod97|luhn)
    fields: Optional[AxisPredicate] = None     # tool_input KEY-name scope (case-insensitive)
    value_match: Optional["FieldValuePredicate"] = None  # scope a predicate to a NAMED field's VALUE


def parse_axis_predicate(spec: Any) -> Optional[AxisPredicate]:
    """Compile one axis spec ``{mode, values, match_mode[, negate_within, negate_cues]}`` into an
    :class:`AxisPredicate`, or ``None`` when ``spec`` is ``None``.

    Public since 0.7.0. :func:`load_policy` compiles the ``floor:`` block for you when your policy
    lives in a YAML file. If it lives anywhere else — a database, a service config, an API payload,
    a different YAML shape — this is the supported way to build the same predicate from the same
    spec, and it applies the same validation:

    * ``values`` must be present and non-empty;
    * ``negate_within`` must be an integer ``>= 0``;
    * a non-zero ``negate_within`` must come with at least one ``negate_cues`` entry.

    :class:`AxisPredicate` is a plain dataclass, so it has always been possible to construct one
    directly — but doing so **skips every check above**, and a hand-built predicate can therefore
    match differently from the identical spec loaded through ``load_policy``. Two paths that
    compile the same spec and disagree is the failure this export exists to remove.

    Raises ``ValueError`` on a malformed spec so ``validate`` reports it rather than a rule
    silently matching more, or less, than it was written to.
    """
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError(f"floor axis must be a mapping, got {spec!r}")
    values = spec.get("values")
    if not values:
        raise ValueError(f"floor axis needs non-empty 'values': {spec!r}")
    try:
        negate_within = int(spec.get("negate_within", 0))
    except (TypeError, ValueError):
        raise ValueError(f"floor axis 'negate_within' must be an integer: {spec!r}")
    if negate_within < 0:
        raise ValueError(f"floor axis 'negate_within' must be >= 0: {spec!r}")
    negate_cues = tuple(str(c) for c in (spec.get("negate_cues") or ()))
    if negate_within > 0 and not negate_cues:
        raise ValueError(f"floor axis sets 'negate_within' but no 'negate_cues': {spec!r}")
    return AxisPredicate(
        values=tuple(str(v) for v in values),
        mode=str(spec.get("mode", "block")),
        match_mode=str(spec.get("match_mode", "any")),
        negate_within=negate_within,
        negate_cues=negate_cues,
    )


#: Pre-0.7.0 internal name. Kept so existing callers keep working; prefer the public name.
_parse_axis_pred = parse_axis_predicate


def parse_value_match(spec: Any) -> Optional[FieldValuePredicate]:
    """Compile a ``value_match`` spec ``{field, values, mode, kind, match_mode}`` into a
    :class:`FieldValuePredicate`, or ``None`` when ``spec`` is ``None``.

    Public since 0.7.0, for the same reason as :func:`parse_axis_predicate`: it is the supported
    way to compile the field-scoped half of a floor rule when your policy does not come from a
    YAML file. Fail-closed on a missing ``field``, an empty ``values``, or an unknown ``kind`` —
    never silently dropped, because a ``value_match`` that quietly disappears turns a rule scoped
    to one named field into a rule scoped to none.
    """
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError(f"value_match must be a mapping, got {spec!r}")
    field_name = spec.get("field")
    if not field_name:
        raise ValueError(f"value_match needs a 'field': {spec!r}")
    values = spec.get("values")
    if not values:
        raise ValueError(f"value_match needs non-empty 'values': {spec!r}")
    kind = str(spec.get("kind", "regex"))
    if kind not in ("regex", "literal", "checksum", "in_context"):
        raise ValueError(f"value_match has unknown kind {kind!r} "
                         f"(regex|literal|checksum|in_context): {spec!r}")
    if kind == "in_context":
        return _parse_in_context(spec, str(field_name), values)
    return FieldValuePredicate(
        field=str(field_name),
        values=tuple(str(v) for v in values),
        mode=str(spec.get("mode", "block")),
        kind=kind,
        match_mode=str(spec.get("match_mode", "any")),
    )


def _parse_in_context(spec: dict, field_name: str, values: Any) -> FieldValuePredicate:
    """An `in_context` rule binds one argument to named context parts; it is allow-only."""
    parts = tuple(str(v) for v in values) if isinstance(values, (list, tuple)) else ()
    if not parts or any(p != "request" and not (p.startswith(_IN_CONTEXT_PART_PREFIX)
                                                 and len(p) > len(_IN_CONTEXT_PART_PREFIX))
                        for p in parts):
        raise ValueError(f"in_context values must name 'request' or 'tool:<name>': {spec!r}")
    if str(spec.get("mode", "allow")) != "allow":
        raise ValueError(f"in_context is allow-only; mode must be 'allow': {spec!r}")
    if str(spec.get("match_mode", "any")) != "any":
        raise ValueError(f"in_context takes no match_mode: {spec!r}")
    normalize = spec.get("normalize", list(_IN_CONTEXT_DEFAULT_NORMALIZE))
    if not isinstance(normalize, (list, tuple)) or any(
            n not in _IN_CONTEXT_NORMALIZE for n in normalize):
        raise ValueError(f"in_context normalize must be a list from {_IN_CONTEXT_NORMALIZE}: "
                         f"{spec!r}")
    return FieldValuePredicate(field=field_name, values=parts, mode="allow", kind="in_context",
                               normalize=tuple(str(n) for n in normalize))


#: Pre-0.7.0 internal name. Kept so existing callers keep working; prefer the public name.
_parse_value_match = parse_value_match


def _parse_floor_rules(raw_floor: Any) -> list[FloorRule]:
    """Parse the ``floor:`` block into FloorRule objects — legacy AND multi-axis forms.

    Two authoring shapes, ONE canonical matcher:
      * legacy — ``tool_name`` (+ optional ``command_contains`` / ``command_regex`` / ``band``);
      * multi-axis red line — any of ``tools`` / ``destinations`` / ``patterns`` /
        ``data_classes`` / ``list_ref`` / ``checksum`` (each ``{mode, values[, match_mode]}``),
        given top-level or nested under a ``match:`` key. A multi-axis floor defaults to band RED
        (a hard block by construction) so it enforces via ``score()`` instead of being silently
        dropped (the pre-fix fail-open: ``_parse_floor_rules`` required ``tool_name`` and could not
        author these axes at all).

    Raises ValueError on a malformed block so `fivedrisk validate` (and startup configure()) fail
    closed rather than silently dropping a control.
    """
    if not raw_floor:
        return []
    if not isinstance(raw_floor, list):
        raise ValueError("policy 'floor' must be a list of floor rules")
    rules: list[FloorRule] = []
    for entry in raw_floor:
        if not isinstance(entry, dict):
            raise ValueError(f"floor rule must be a mapping, got {entry!r}")
        axis_src = entry.get("match") if isinstance(entry.get("match"), dict) else entry
        axes = {a: _parse_axis_pred(axis_src.get(a)) for a in _RED_LINE_AXES if axis_src.get(a)}
        value_match = _parse_value_match(axis_src.get("value_match"))
        tool_name = entry.get("tool_name")
        command_contains = entry.get("command_contains")
        command_regex = entry.get("command_regex")
        if not tool_name and not axes and not command_contains and not command_regex and not value_match:
            raise ValueError(
                f"floor rule matches nothing (needs 'tool_name' or a red-line axis): {entry!r}")
        band_raw = entry.get("band")
        if tool_name and not band_raw:
            # A legacy tool-keyed floor must declare its band (unchanged, fail-closed).
            raise ValueError(f"floor rule missing 'band': {entry!r}")
        if band_raw:
            try:
                band = Band(str(band_raw).upper())
            except ValueError:
                raise ValueError(
                    f"floor rule has invalid band {band_raw!r}; "
                    "must be one of GREEN/YELLOW/ORANGE/RED"
                )
        else:
            band = Band.RED   # a multi-axis red line is a hard block by construction
        rule = FloorRule(
            id=str(entry.get("id", "")),
            tool_name=str(tool_name) if tool_name else None,
            band=band,
            command_contains=str(command_contains) if command_contains else None,
            command_regex=str(command_regex) if command_regex else None,
            reason=str(entry.get("reason", "")),
            value_match=value_match,
            **axes,
        )
        _validate_hard_floor_authoring(rule)
        rules.append(rule)
    return rules


_RED_LINE_AXES = ("tools", "destinations", "patterns", "data_classes", "list_ref", "checksum", "fields")

#: The context parts an `in_context` rule may name, and its normalisation options.
_IN_CONTEXT_PART_PREFIX = "tool:"
_IN_CONTEXT_NORMALIZE = ("case", "space", "compact")
_IN_CONTEXT_DEFAULT_NORMALIZE = ("case", "space")
