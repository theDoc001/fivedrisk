"""Warning checks behind `fivedrisk validate`, moved out of cli.py."""

from __future__ import annotations

import re
from pathlib import Path

from .policy import _RED_LINE_AXES, load_policy
from .schema import DIM_MAX, Band


def _validate_policy_config(policy_path: str | None) -> list[str]:
    """Return validation errors for a policy file."""
    errors: list[str] = []
    try:
        policy = load_policy(policy_path)
    except Exception as exc:
        return [str(exc)]

    if not (policy.yellow_score <= policy.orange_score <= policy.red_score):
        errors.append("band thresholds must satisfy yellow_score <= orange_score <= red_score")
    if policy.orange_threshold > policy.red_threshold:
        errors.append("orange_threshold must be <= red_threshold")
    for name, weight in policy.weights.items():
        if weight < 0:
            errors.append(f"weight {name} must be non-negative")
    for tool_name, dims in policy.tool_defaults.items():
        for dim_name, value in dims.items():
            if value < 0 or value > 4:
                errors.append(f"tool_defaults.{tool_name}.{dim_name} must be between 0 and 4")
    for pattern, dims in policy.bash_overrides.items():
        # Compile the override regex key so a malformed pattern is caught at
        # `validate` time, not as a skipped override (or a crash) at runtime.
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"bash_overrides invalid regex {pattern!r}: {exc}")
        for dim_name, value in dims.items():
            if value < 0 or value > 4:
                errors.append(f"bash_overrides.{pattern}.{dim_name} must be between 0 and 4")
    for label, patterns in policy.semantic_review_patterns.items():
        if not isinstance(patterns, list):
            errors.append(f"semantic_review_patterns.{label} must be a list")
            continue
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                errors.append(f"semantic_review_patterns.{label} invalid regex {pattern!r}: {exc}")
    # An opt-in `command_regex` floor is a real regex: compile it at validate time so a
    # malformed pattern is REJECTED before deploy, never a runtime `re.error`. (`command_contains`
    # is a literal substring and needs no compile check.)
    for rule in policy.floor:
        if rule.command_regex:
            try:
                re.compile(rule.command_regex)
            except re.error as exc:
                errors.append(
                    f"floor rule for tool '{rule.tool_name}' has invalid command_regex "
                    f"{rule.command_regex!r}: {exc}"
                )
    return errors


# Band-score keys are read only from the `bands:` block; spike-threshold keys
# only from `thresholds:`. A key placed under the wrong block is silently
# ignored (the default is used), so `validate` surfaces it as a warning.
# `green_score` is intentionally NOT here: it is the "everything below yellow"
# floor (always 0.0) and load_policy never reads it from `bands:`, so warning to
# move it there would be misleading — it is inert wherever it is placed.
_BAND_SCORE_KEYS = frozenset({"yellow_score", "orange_score", "red_score"})
_THRESHOLD_KEYS = frozenset({"red_threshold", "orange_threshold"})


def _policy_placement_warnings(policy_path: str | None) -> list[str]:
    """Warn when band/threshold keys sit under the wrong YAML block.

    Catches the silent misconfiguration where an operator puts band scores
    under `thresholds:` (or spike thresholds under `bands:`): the loader
    ignores them and uses defaults, yet `validate` otherwise passes.
    """
    if policy_path is None:
        return []
    import yaml

    try:
        raw = yaml.safe_load(Path(policy_path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []  # load errors are reported by _validate_policy_config
    if not isinstance(raw, dict):
        return []

    warnings: list[str] = []
    thresholds = raw.get("thresholds") or {}
    bands = raw.get("bands") or {}
    if isinstance(thresholds, dict):
        for key in sorted(_BAND_SCORE_KEYS & set(thresholds)):
            warnings.append(
                f"'{key}' is under 'thresholds:' but band scores are read only from "
                f"'bands:' — it is being IGNORED and the default is used. "
                f"Move it under a 'bands:' block."
            )
    if isinstance(bands, dict):
        for key in sorted(_THRESHOLD_KEYS & set(bands)):
            warnings.append(
                f"'{key}' is under 'bands:' but spike thresholds are read only from "
                f"'thresholds:' — it is being IGNORED and the default is used. "
                f"Move it under a 'thresholds:' block."
            )
    return warnings


# Every top-level key `load_policy` reads. A key outside this set is accepted
# silently by the loader and has NO effect, which is how a one-letter typo of a
# real control (`max_sesion_budget_tokens`) passes `validate` while the control
# it was meant to set stays at its default. Keep in sync with `load_policy`.
_KNOWN_TOP_LEVEL_KEYS = frozenset({
    "version",
    "bands",
    "thresholds",
    "weights",
    "tool_defaults",
    "bash_overrides",
    "semantic_review_patterns",
    "floor",
    "identity_required",
    "enable_yellow_band",
    "yellow_model_escalation",
    "max_session_budget_tokens",
    "max_tool_call_budget_tokens",
    "retry_budget",
    "script_scan",
    "normalize_input",
    "input_findings",
    "refusal_hold",
    "drift_memory",
    "preset",
    "unlisted_tool",
    "held_calls",
    "approval_ttl_seconds",
})

# Keys the loader still accepts but which no code path enforces. Declaring one
# looks like configuring a control and configures nothing, so `validate` says so
# rather than passing in silence.
# Emptied 2026-08-24: `retry_budget` is now ENFORCED (`core.decide` on `@gate`), so the
# one entry here was removed rather than reworded. This dict stays because the CLASS of defect
# recurs — a key the loader accepts and nothing enforces — and the next one should be declared
# here on the day it is found rather than after someone trips over it.
_ACCEPTED_BUT_UNENFORCED_KEYS: dict[str, str] = {
    "held_calls": "this release reads the value but every ORANGE call is still held",
    "approval_ttl_seconds": "this release reads the value but has no approval step yet",
}


def _unknown_key_warnings(policy_path: str | None) -> list[str]:
    """Warn on top-level keys the loader does not read, and on inert ones.

    A policy key that is silently ignored is worse than a rejected one: an
    operator sets it, a reviewer approves it, a change record captures it, and
    the control it names does not exist. Near-misses of real keys are called out
    by name because that is the case which costs the most to discover in
    production.
    """
    if policy_path is None:
        return []
    import difflib
    import yaml

    try:
        raw = yaml.safe_load(Path(policy_path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []  # load errors are reported by _validate_policy_config
    if not isinstance(raw, dict):
        return []

    warnings: list[str] = []
    for key in sorted(set(raw) - _KNOWN_TOP_LEVEL_KEYS):
        close = difflib.get_close_matches(key, sorted(_KNOWN_TOP_LEVEL_KEYS), n=1, cutoff=0.8)
        if close:
            warnings.append(
                f"'{key}' is not a policy key and is being IGNORED. "
                f"Did you mean '{close[0]}'?"
            )
        else:
            warnings.append(f"'{key}' is not a policy key and is being IGNORED.")
    for key, why in sorted(_ACCEPTED_BUT_UNENFORCED_KEYS.items()):
        if key in raw:
            warnings.append(f"'{key}' is accepted but NOT ENFORCED: {why}.")
    if raw.get("input_findings") == "level":
        warnings.append("'input_findings: level' is accepted but NOT ENFORCED: this release "
                        "treats it as 'record'.")
    return warnings


def _floor_control_warnings(policy_path: str | None) -> list[str]:
    """Warn when a hard-control floor is gated on an evadable command_contains.

    ``command_contains`` is a best-effort, case-sensitive substring match (see
    FloorRule): an attacker can bypass it with casing, whitespace, comment
    splicing, or encoding. A floor that must ALWAYS fire — a RED/ORANGE hard or
    regulated control — should key on ``tool_name`` alone (unconditional). This
    surfaces the gap so an operator does not mistake an evadable substring floor
    for a hard control.
    """
    if policy_path is None:
        return []
    try:
        policy = load_policy(policy_path)
    except Exception:
        return []  # load errors are reported by _validate_policy_config
    warnings: list[str] = []
    for rule in policy.floor:
        if rule.command_contains and rule.band in (Band.RED, Band.ORANGE):
            warnings.append(
                f"floor rule for tool '{rule.tool_name}' enforces {rule.band.value} only "
                f"when command_contains {rule.command_contains!r} matches — that is a "
                f"best-effort, case-sensitive substring and is EVADABLE "
                f"(casing/whitespace/encoding). For an unconditional hard control, use a "
                f"tool_name-only floor (drop command_contains)."
            )
    return warnings


# Axes the raw OSS API (`Policy.matched_floor` / `score()`) cannot supply — asserted
# `data_classes` labels and `list_ref` lookups arrive only from a caller that supplies
# full context. A floor rule keyed ONLY on these no-ops silently GREEN on the raw API (F-D).
_SCORE_UNSUPPLYABLE_FLOOR_AXES = ("data_classes", "list_ref")
_FLOOR_AXIS_ATTRS = {
    "data_classes": "data_classes",
    "list_ref": "list_ref",
    "tools": "tools",
    "patterns": "patterns",
    "checksum": "checksum",
    "destinations": "destinations",
    "fields": "fields",
}


def _floor_unsupplyable_axis_warnings(policy_path: str | None) -> list[str]:
    """Warn when a floor rule is keyed ONLY on axes the raw `score()` path cannot supply.

    ``data_classes`` and ``list_ref`` need context (asserted labels, list lookups) that only a
    full-context caller supplies; on the raw OSS API they are absent, so a rule with NO other axis silently
    scores GREEN — an inert hard control the deployer believes is enforcing (F-D). Surfaced as a
    warning (not a hard error) because the identical rule DOES enforce on the full-context gate."""
    if policy_path is None:
        return []
    try:
        policy = load_policy(policy_path)
    except Exception:
        return []  # load errors are reported by _validate_policy_config
    warnings: list[str] = []
    for rule in policy.floor:
        specified = [a for a, attr in _FLOOR_AXIS_ATTRS.items() if getattr(rule, attr) is not None]
        if rule.tool_name or rule.command_contains or rule.command_regex:
            continue  # has a score()-supplyable legacy axis
        if specified and all(a in _SCORE_UNSUPPLYABLE_FLOOR_AXES for a in specified):
            rid = rule.id or rule.tool_name or "<floor>"
            warnings.append(
                f"floor rule '{rid}' is keyed only on {sorted(specified)} — the raw score()/API "
                f"cannot supply those axes, so this floor is INERT (silently GREEN) outside the "
                f"full-context gate. Add a score()-supplyable axis (tools/patterns/checksum/fields) "
                f"or enforce it on the gate path."
            )
    return warnings


# Keys `_parse_floor_rules` actually reads on a floor entry. Anything else in the mapping is
# dropped on the floor, which is the failure this list exists to make visible.
_FLOOR_ENTRY_KEYS = frozenset({
    "id", "tool_name", "band", "command_contains", "command_regex", "reason", "match",
    "value_match", *_RED_LINE_AXES,
})
#: Axis keys, plus `value_match`, are also legal nested under `match:`.
_FLOOR_MATCH_KEYS = frozenset({"value_match", *_RED_LINE_AXES})


def _floor_unknown_key_warnings(policy_path: str | None) -> list[str]:
    """Warn when a floor rule carries a key the parser does not read.

    A floor rule that also carries a recognised axis PARSES FINE with the unrecognised key simply
    dropped. Nothing raises, `validate` says valid, and the control that deploys is not the control
    the operator wrote. The commonest shape is a near-miss on an axis name — `tool_names` for
    `tools`, `pattern` for `patterns`, `data_class` for `data_classes` — and the result is a rule
    that is WIDER than intended, because the axis meant to narrow it was never compiled.

    The direction is fail-safe (a dropped axis can only widen a floor, never disable it) which is
    exactly why this is a warning and not an error, and also why it is worth surfacing: a
    fail-safe silent difference is the kind nobody discovers, because nothing ever breaks.

    Read from the RAW YAML, necessarily -- by the time the rule is a FloorRule the unknown key is
    already gone, so a check over the parsed object could never see it.
    """
    if policy_path is None:
        return []
    import yaml

    try:
        raw = yaml.safe_load(Path(policy_path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []  # load errors are reported by _validate_policy_config
    if not isinstance(raw, dict):
        return []
    entries = raw.get("floor")
    if not isinstance(entries, list):
        return []

    warnings: list[str] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        label = str(entry.get("id") or entry.get("tool_name") or f"#{index}")
        for key in sorted(set(entry) - _FLOOR_ENTRY_KEYS):
            warnings.append(
                f"floor rule '{label}' has unrecognised key {key!r} — it is IGNORED, not applied. "
                f"The deployed rule is whatever remains, which is wider than what you wrote. "
                f"Recognised keys: {', '.join(sorted(_FLOOR_ENTRY_KEYS))}."
            )
        match = entry.get("match")
        if isinstance(match, dict):
            for key in sorted(set(match) - _FLOOR_MATCH_KEYS):
                warnings.append(
                    f"floor rule '{label}' has unrecognised key {key!r} under 'match:' — it is "
                    f"IGNORED, not applied. Recognised axes: "
                    f"{', '.join(sorted(_FLOOR_MATCH_KEYS))}."
                )
    return warnings


def _spike_threshold_reachability_warnings(policy_path: str | None) -> list[str]:
    """Warn when a spike threshold is set above the highest score a dimension can hold.

    Dimensions are integers clamped to [0, DIM_MAX], and the band spike rule is `any dim >=
    threshold`. So `red_threshold: 5` is not a strict policy — it is an UNREACHABLE one, and it
    silently removes the single-axis RED guarantee that a maximally dangerous dimension always
    floors the action at RED. The action then scores on the weighted total alone.

    `_validate_policy_config` already checks `orange_threshold <= red_threshold`, so the pair is
    checked for ORDER and neither is checked for REACH. An operator hardening a policy by raising a
    threshold gets the opposite of what they intended and no signal at all.

    A warning rather than an error: the config is coherent and loadable, and refusing to start on it
    would be a breaking change to any deployment already carrying one.
    """
    if policy_path is None:
        return []
    try:
        policy = load_policy(policy_path)
    except Exception:
        return []  # load errors are reported by _validate_policy_config
    warnings: list[str] = []
    for name, value, band in (("red_threshold", policy.red_threshold, "RED"),
                              ("orange_threshold", policy.orange_threshold, "ORANGE")):
        if value > DIM_MAX:
            warnings.append(
                f"{name}: {value} is above the maximum a dimension can score ({DIM_MAX}), so no "
                f"single dimension can EVER reach it. The single-axis {band} guarantee is removed "
                f"and these actions band on the weighted total alone. Use a value in "
                f"[0, {DIM_MAX}]."
            )
    return warnings


def _collect_floor_regex_patterns(policy) -> "list[tuple[str, str]]":
    """(source-label, pattern) for every regex a floor rule scans — the ReDoS-lint/audit corpus.

    Covers the ``patterns`` axis values, an opt-in ``command_regex``, and a ``value_match`` whose
    kind is ``regex``. Literal / checksum / membership axes are not regexes and are skipped."""
    corpus: list[tuple[str, str]] = []
    for rule in policy.floor:
        rid = rule.id or rule.tool_name or "<floor>"
        if rule.command_regex:
            corpus.append((f"{rid}.command_regex", rule.command_regex))
        if rule.patterns is not None:
            for p in rule.patterns.values:
                corpus.append((f"{rid}.patterns", p))
        vm = rule.value_match
        if vm is not None and vm.kind == "regex":
            for p in vm.values:
                corpus.append((f"{rid}.value_match[{vm.field}]", p))
    return corpus


def _redos_lint_warnings(policy_path: str | None) -> list[str]:
    """Warn on risky soft-floor regexes; hard floors are rejected while loading the policy."""
    if policy_path is None:
        return []
    try:
        policy = load_policy(policy_path)
    except Exception:
        return []  # load errors are reported by _validate_policy_config
    from .policy import lint_redos_pattern
    warnings: list[str] = []
    for label, pat in _collect_floor_regex_patterns(policy):
        for msg in lint_redos_pattern(pat):
            warnings.append(f"ReDoS lint — floor '{label}' pattern {pat!r}: {msg}")
    return warnings


def _pattern_construct_audit(policy_path: str | None) -> list[str]:
    """Inventory of non-linear constructs (backref/lookaround) in the floor regex corpus —
    the pre-work a deferred RE2 / Rust `regex` swap would have to rewrite. Reported by --audit."""
    if policy_path is None:
        return []
    try:
        policy = load_policy(policy_path)
    except Exception:
        return []
    from .policy import audit_pattern_construct
    findings: list[str] = []
    for label, pat in _collect_floor_regex_patterns(policy):
        constructs = audit_pattern_construct(pat)
        if constructs:
            findings.append(f"floor '{label}' pattern {pat!r} uses: {', '.join(constructs)}")
    return findings


def _identity_admission_warnings(
    policy_path: str | None, surface: str | None = None
) -> list[str]:
    """Warn that ``identity_required`` is unavailable off the ``@gate`` path.

    O2: ``identity_required: true`` denies ANONYMOUS callers only on the ``@gate``
    admission path (``_perform_identity_admission``). Limited shared-verdict surfaces
    reject such a policy fail closed rather than silently approximating admission.
    Warn only when the flag is true; silent when false or absent.
    """
    if policy_path is None:
        return []
    import yaml

    try:
        raw = yaml.safe_load(Path(policy_path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []  # load errors are reported by _validate_policy_config
    if not isinstance(raw, dict) or not bool(raw.get("identity_required", False)):
        return []
    if surface == "gate":
        return []
    return [
        "identity_required: true is enforced on the @gate admission path. The selected "
        "SDK-hook, framework, gateway, or langgraph surface cannot perform identity "
        "admission and rejects this policy fail closed. Enforce identity upstream or "
        "route calls through @gate."
    ]


def _surface_control_warnings(
    policy_path: str | None, surface: str | None = None
) -> list[str]:
    """Report controls that the selected execution surface cannot enforce."""
    if policy_path is None:
        return []
    try:
        policy = load_policy(policy_path)
    except Exception:
        return []
    capped = []
    if policy.max_session_budget_tokens is not None and surface in (None, "gate"):
        capped = [
            "max_session_budget_tokens is set: from 0.9.0 an @gate call without a session id "
            "is refused, because it cannot be counted against the cap. Give the "
            "decorated function a parameter named session_id and pass a non-empty string for it "
            "on every call. Other names are not read, and a **kwargs wrapper does not count."
        ]
    if surface == "gate":
        return capped
    unsupported = []
    if policy.retry_budget is not None:
        unsupported.append("retry_budget")
    if policy.max_session_budget_tokens is not None:
        unsupported.append("max_session_budget_tokens")
    if policy.max_tool_call_budget_tokens is not None:
        unsupported.append("max_tool_call_budget_tokens")
    if not unsupported:
        return capped
    label = surface or "unspecified surface"
    return capped + [
        f"{label} cannot enforce configured admission controls: {', '.join(unsupported)}. "
        "Use --surface gate or remove those controls; limited surfaces fail closed at runtime."
    ]


def _in_context_warnings(policy_path: str | None) -> list[str]:
    """Warn on each request-binding rule: it fires wherever the host passes no context."""
    try:
        policy = load_policy(policy_path) if policy_path else None
    except Exception:
        return []  # load errors are reported by _validate_policy_config
    return [
        f"floor rule '{rule.id or rule.tool_name or '<floor>'}' uses value_match kind in_context: "
        "it fires on every matching call where the host passes no context. The Claude Code "
        "plugin and the Agent SDK hook pass none. See docs/request-binding.md."
        for rule in (policy.floor if policy else [])
        if rule.value_match is not None and rule.value_match.kind == "in_context"
    ]
