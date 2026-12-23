"""Compiled-pattern cache, ReDoS lint, hard-floor authoring check and regex search.
Moved out of policy.py; policy.py re-exports every name."""

from __future__ import annotations

import re
from functools import lru_cache

from .schema import Band



# A per-scan input-length cap limits memory and ordinary linear work. It is NOT a regex execution-
# time bound: catastrophic backtracking can occur on a few dozen characters. Hard RED/ORANGE floors
# therefore also reject known unsafe regex constructs at authoring time and fail closed before search
# when callers bypass the compiler with direct dataclass construction. The cap remains defense in
# depth for oversize inputs and for softer authoring surfaces.
_MAX_HAYSTACK_CHARS = 100_000


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> "re.Pattern[str] | None":
    """Compile-cache a pattern; None if it does not compile (fail-safe, caught at validate)."""
    try:
        return re.compile(pattern)
    except re.error:
        return None


# ReDoS pattern screen (OSS-REDOS-HYGIENE-001). It flags classic catastrophic shapes. Softer
# GREEN/YELLOW surfaces report warnings; RED/ORANGE floors reject them during load/validation.
_REDOS_LINTS: "tuple[tuple[re.Pattern[str], str], ...]" = (
    (re.compile(r"\([^)]*[+*][^)]*\)\s*[+*]"),
     "nested quantifier: a quantified group under another quantifier — exponential backtracking risk"),
    (re.compile(r"\.\*.*\.\*"),
     "multiple unbounded '.*' runs — polynomial backtracking on a crafted input"),
    (re.compile(r"\([^)]*\|[^)]*\)\s*[+*]"),
     "quantified alternation group — overlapping alternatives with a quantified tail can blow up"),
)

# Constructs a linear-time engine (RE2 / Rust `regex`) does NOT support — the corpus-audit inventory.
_NONLINEAR_CONSTRUCTS: "tuple[tuple[re.Pattern[str], str], ...]" = (
    (re.compile(r"\\[1-9]"), "backreference"),
    (re.compile(r"\(\?="), "lookahead"),
    (re.compile(r"\(\?!"), "negative lookahead"),
    (re.compile(r"\(\?<"), "lookbehind"),
)


def lint_redos_pattern(pattern: str) -> list[str]:
    """Return mechanically detected catastrophic-backtracking risks for one regex pattern."""
    return [msg for rx, msg in _REDOS_LINTS if rx.search(pattern)]


def audit_pattern_construct(pattern: str) -> list[str]:
    """Return the non-linear constructs (backref/lookaround) a linear-time engine could not run.

    The pre-work inventory for a deferred RE2/Rust swap — reported by ``fivedrisk validate --audit``.
    """
    return [name for rx, name in _NONLINEAR_CONSTRUCTS if rx.search(pattern)]


def _unsafe_hard_floor_regex_reasons(pattern: str) -> list[str]:
    """Reasons a regex is outside the closed safe subset allowed on a hard floor.

    This is deliberately conservative. Python's backtracking engine has no portable timeout, so
    RED/ORANGE floors reject classic catastrophic shapes plus backreferences/lookarounds rather
    than accepting an unbounded expression on the live gate path.
    """
    try:
        re.compile(pattern)
    except re.error as exc:
        return [f"invalid regex: {exc}"]
    return lint_redos_pattern(pattern) + [
        f"non-linear construct: {name}" for name in audit_pattern_construct(pattern)
    ]


def _hard_floor_regex_corpus(rule: "FloorRule") -> list[tuple[str, str]]:
    """Regex-bearing fields whose evaluation can affect one RED/ORANGE floor."""
    corpus: list[tuple[str, str]] = []
    if rule.command_regex:
        corpus.append(("command_regex", rule.command_regex))
    if rule.patterns is not None:
        corpus.extend(("patterns", pattern) for pattern in rule.patterns.values)
    if rule.value_match is not None and rule.value_match.kind == "regex":
        corpus.extend(("value_match", pattern) for pattern in rule.value_match.values)
    return corpus


def _unsafe_direct_hard_floor_regex(rule: "FloorRule", label: str) -> bool:
    """Whether a directly constructed hard floor must fail closed before regex evaluation."""
    if rule.band not in (Band.ORANGE, Band.RED):
        return False
    return any(
        source == label and bool(_unsafe_hard_floor_regex_reasons(pattern))
        for source, pattern in _hard_floor_regex_corpus(rule)
    )


def _validate_hard_floor_authoring(rule: "FloorRule") -> None:
    """Reject hard-floor controls that cannot be executed with a bounded safe posture."""
    if rule.band not in (Band.ORANGE, Band.RED):
        return
    if (
        rule.patterns is not None
        and rule.patterns.mode == "block"
        and rule.patterns.negate_within > 0
    ):
        raise ValueError(
            f"floor rule {rule.id or rule.tool_name or '<floor>'!r} uses token-window negation "
            f"on a {rule.band.value} block floor; hard floors cannot suppress a pattern hit"
        )
    for source, pattern in _hard_floor_regex_corpus(rule):
        reasons = _unsafe_hard_floor_regex_reasons(pattern)
        if reasons:
            raise ValueError(
                f"floor rule {rule.id or rule.tool_name or '<floor>'!r} has unsafe regex in "
                f"{source}: {pattern!r} ({'; '.join(reasons)})"
            )


def _regex_search(pattern: str, haystack: str) -> bool:
    """Compiled-regex membership for the OPT-IN ``command_regex`` axis. Falls back to a literal
    substring test only when the pattern does not compile (defense-in-depth; `validate` rejects an
    uncompilable ``command_regex`` before deploy). NOTE: ``command_contains`` does NOT route here —
    it is a plain LITERAL match (see ``_literal_contains``) so a metachar-bearing literal such as
    ``"rm -rf $HOME"`` fires exactly like the pre-upgrade substring gate rather than silently
    under-matching because ``$``/``(`` acquire regex meaning (F1)."""
    rx = _compiled(pattern)
    if rx is None:
        return pattern in haystack
    return rx.search(haystack) is not None


def _literal_contains(needle: str, haystack: str) -> bool:
    """Plain substring membership — byte-compatible with the pre-upgrade ``command_contains`` gate.
    No regex meaning is given to metacharacters, so a floor keyed on ``"rm -rf $HOME"`` or ``"cmd(x)"``
    still fires (the F1 fix: substring→regex on ``command_contains`` had silently WEAKENED such
    literals). For real-regex semantics operators opt in via the separate ``command_regex`` field."""
    return needle in haystack
