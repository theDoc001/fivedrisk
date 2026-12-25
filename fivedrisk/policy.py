"""5D Risk Governance Engine — Policy definition and YAML loader.

4-band thresholds, dimension weights, tool defaults, bash overrides,
and risk-based model routing floors.
"""

from __future__ import annotations

import hashlib
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from .schema import Band, DIMENSION_NAMES  # noqa: F401  (Band is re-exported)
from .regex_safety import (  # noqa: F401  (re-exported: moved out of this module)
    _MAX_HAYSTACK_CHARS,
    _NONLINEAR_CONSTRUCTS,
    _REDOS_LINTS,
    _compiled,
    _hard_floor_regex_corpus,
    _literal_contains,
    _regex_search,
    _unsafe_direct_hard_floor_regex,
    _unsafe_hard_floor_regex_reasons,
    _validate_hard_floor_authoring,
    audit_pattern_construct,
    lint_redos_pattern,
)
from .checksums import (  # noqa: F401  (re-exported: moved out of this module)
    _CHECKSUM_VALIDATORS,
    _DIGIT_GROUP,
    _GROUP_SEPARATORS,
    _IBAN_CANDIDATE_UPPER,
    _IBAN_SEPARATORS_BEYOND_WHITESPACE,
    _IBAN_SEP_CLASS,
    _IBAN_SHAPE,
    _IBAN_STRIP,
    _IIN_LEAD,
    _ISSUER_LENGTHS,
    _MAX_EMBEDDED_CONTEXT_DIGITS,
    _MAX_MONTH,
    _MAX_SEPARATOR_RUN,
    _PAN_PRINT_GROUPINGS,
    _card_plus_expiry,
    _digit_chains,
    _digit_run_candidates,
    _digit_run_candidates_exact,
    _expiry_shaped,
    _iin_plausible,
    _iin_schemes,
    _is_single_cadence,
    _length_consistent,
    _normalise,
    _rx_candidates,
    _separator_links,
    iban_mod97,
    luhn,
)
from .floor_rules import (  # noqa: F401  (re-exported: moved out of this module)
    AxisPredicate,
    FieldValuePredicate,
    FloorRule,
    INPUT_FINDINGS_MODES,
    SCRIPT_SCAN_MODES,
    _FLOOR_BAND_ORDER,
    _HASH_NEUTRAL_DEFAULTS,
    _IN_CONTEXT_DEFAULT_NORMALIZE,
    _IN_CONTEXT_NORMALIZE,
    _IN_CONTEXT_PART_PREFIX,
    _RED_LINE_AXES,
    _hash_neutral,
    _parse_axis_pred,
    _parse_floor_rules,
    _parse_in_context,
    _parse_value_match,
    parse_axis_predicate,
    parse_value_match,
)
from .command_rules import (  # noqa: F401  (re-exported: moved out of this module)
    DEFAULT_BASH_OVERRIDES,
    DEFAULT_BASH_RULE_IDS,
    _CMD_CHAR,
    _CMD_START,
    _CREDENTIAL_FILE,
    _DB_CLIENT,
    _DEFAULT_RULES,
    _DEVICE,
    _DIR,
    _DOCKER,
    _DOCKER_GLOBAL,
    _DOCKER_MOUNT,
    _DOCKER_PRIVILEGED,
    _DOCKER_REMOTE,
    _DOCKER_SECRET,
    _DOCKER_VOLUME_DELETE,
    _END,
    _FIVEDRISK_STATE,
    _GIT_DELETE_ARG,
    _GIT_FORCE_ARG,
    _NETWORK_TOOL,
    _PIPELINE_CHAR,
    _PIPELINE_START,
    _PIPE_WRAPPER,
    _RM_RECURSIVE,
    _RM_ROOT_PATH,
    _SEGMENT_CHAR,
    _SEGMENT_START,
    _SELF_APPROVAL,
    _SHELL,
    _SYSTEM_DIR,
    _SYSTEM_PATH,
    _TOKEN,
    _WRAPPER,
    _command,
    _first,
    _in_segment,
)
from .red_line import (  # noqa: F401  (re-exported: moved out of this module)
    _COMPACT_REMOVES,
    _IN_CONTEXT_COMPACT_MIN_CHARS,
    _axis_hit,
    _checksum_hit,
    _destination_candidates,
    _haystack,
    _haystack_parts,
    _in_context_fires,
    _is_block_dominant,
    _match_red_line,
    _normalize_bound_text,
    _patterns_hit,
    _patterns_matched_with_negation,
    _value_match_hit,
    first_red_line_hit,
    match_red_line,
)



# ─── Default weights (§12.3) ───────────────────────────────────
# Spec recommends: DS=0.30, TP=0.20, R=0.20, EI=0.15, AC=0.15
# We use absolute weights that produce a 0-3 normalized score range
DEFAULT_WEIGHTS = {
    "data_sensitivity": 1.2,     # DS: highest weight (0.30 relative)
    "tool_privilege": 1.0,       # TP: privilege escalation
    "reversibility": 1.5,        # R: irreversible is always worse
    "external_impact": 0.8,      # EI: external blast radius
    "autonomy_context": 0.8,     # AC: oversight modifies, doesn't dominate
}

# ─── Default tool classification baselines ──────────────────────
DEFAULT_TOOL_DEFAULTS: Dict[str, Dict[str, int]] = {
    "Read":      {"tool_privilege": 0, "reversibility": 0, "external_impact": 0},
    "Glob":      {"tool_privilege": 0, "reversibility": 0, "external_impact": 0},
    "Grep":      {"tool_privilege": 0, "reversibility": 0, "external_impact": 0},
    "Edit":      {"tool_privilege": 1, "reversibility": 1, "external_impact": 0},
    "Write":     {"tool_privilege": 1, "reversibility": 1, "external_impact": 0},
    "Bash":      {"tool_privilege": 2, "reversibility": 2, "external_impact": 1},
    "WebFetch":  {"tool_privilege": 1, "reversibility": 0, "external_impact": 1},
    "WebSearch": {"tool_privilege": 0, "reversibility": 0, "external_impact": 0},
}



#: Exact types that `Policy.content_hash` copies as they are.
_PLAIN_LEAVES = (str, int, float, bool)


@dataclass
class Policy:
    """Scoring policy for the 5D Risk Governance Engine.

    4-band system per governance spec v0.3 §12.4:
      GREEN  (normalized 0.0-0.9)  → Low risk
      YELLOW (normalized 1.0-1.7)  → Moderate risk
      ORANGE (normalized 1.8-2.4)  → High risk
      RED    (normalized 2.5+)     → Critical
    """

    version: str = "0.2.0"

    # ── 4-Band normalized score thresholds (§12.4) ──
    green_score: float = 0.0       # everything below yellow
    yellow_score: float = 1.0      # moderate risk
    orange_score: float = 1.8      # high risk
    red_score: float = 2.5         # critical

    # ── Single-axis spike thresholds ──
    red_threshold: int = 4         # any dim >= this → RED
    orange_threshold: int = 3      # any dim >= this → ORANGE (minimum)

    # ── Dimension weights ──
    weights: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))

    # ── Tool baselines ──
    tool_defaults: Dict[str, Dict[str, int]] = field(
        default_factory=lambda: {k: dict(v) for k, v in DEFAULT_TOOL_DEFAULTS.items()}
    )

    # ── Bash overrides ──
    bash_overrides: Dict[str, Dict[str, int]] = field(
        default_factory=lambda: {k: dict(v) for k, v in DEFAULT_BASH_OVERRIDES.items()}
    )
    # The `id:` a user gave a rule in `bash_overrides`, by pattern. See `rule_id_for`.
    bash_rule_ids: Dict[str, str] = field(default_factory=dict)

    # ── Provenance ──
    # The packaged preset this policy was loaded from, if any. A preset is a
    # defensible posture ("we run read_only") where a bag of numbers is not, so
    # the NAME has to survive adoption and reach the decision record. Loading a
    # preset by path leaves this None, which is correct: a copied file is no
    # longer the preset, whatever it started as.
    preset_name: Optional[str] = None

    # ── Retry budget (per task) ──
    # ── Retry budget ──
    # How many times ONE action may be attempted within ONE session before it is denied.
    # OPT-IN: None enforces nothing. The right number is per action class, and depends on
    # whether this interception point sits below the caller's own retry policy, so it is not
    # a value to choose on a deployment's behalf.
    retry_budget: Optional[int] = None

    # ── Cost-management attributes ──
    # Budget breach triggers a direct DENY at the @gate reservation gate.
    max_session_budget_tokens: Optional[int] = None    # session-level token cap
    max_tool_call_budget_tokens: Optional[int] = None  # per-call output cap

    # ── Identity admission ──
    identity_required: bool = False                    # deny ANONYMOUS at admission

    # ── YELLOW band behavior ──
    # Default: 3-band experience (GREEN / ORANGE / RED). Scores that
    # would land in the YELLOW range are returned as GREEN. Simpler
    # mental model for OSS users who do not need a moderate tier.
    # Set enable_yellow_band=True for the 4-band compliance model:
    # adds a stable moderate-risk label for audit queries and dashboards
    # that need to track moderate-risk actions over time.
    enable_yellow_band: bool = False
    # When YELLOW is enabled, opt in to model-class promotion for D2/D3
    # data via yellow_model_escalation=True. The caller's stack still
    # decides whether to honour the routing recommendation.
    yellow_model_escalation: bool = False

    # ── Profile-scoped semantic review hints ──
    # Empty by default. Deployment profiles can define regex cues for content
    # classes that require observer/HITL review for that agent's mission.
    semantic_review_patterns: Dict[str, list[str]] = field(default_factory=dict)
    # How a command written in a script (`code` / `script`, any tool but Bash) scores:
    # score = as in Bash; ask = at most ORANGE from the script text alone; off = not read.
    script_scan: str = "score"
    # Read a normalized copy of the tool input beside the raw input (deny path only), and
    # what a disguise finding does: level (the default) raises the band by the normalizer level,
    # ask holds any call with a finding, record only records it.
    normalize_input: bool = True
    input_findings: str = "level"
    # After this many refused calls in one session, hold every later state-changing call in
    # that session for approval. None (the default) turns it off. The mapping form, kept as
    # written, adds `scope: principal` (an @gate caller across sessions) and `last_calls`.
    refusal_hold: Optional[Any] = None
    # session: drift state builds up over the session; call: it starts empty on each call (as
    # in the 0.7.2 plugin, one process per call). The refusal count persists either way.
    # None (unset): the surface decides; `fivedrisk claude-hook` uses call, every other session.
    drift_memory: Optional[str] = None
    # score: a tool with no entry in `tool_defaults` starts from zero on every dimension.
    # hold: such a tool, matched by no floor, is held at ORANGE or above.
    unlisted_tool: str = "score"
    # hold: an ORANGE call waits for approval. run: it runs and the row keeps its band.
    held_calls: str = "hold"
    # score: a recursive delete of build output scores as any recursive delete. run: a Bash
    # segment that is exactly `rm -rf` and listed build output names runs (command_rules).
    build_output_deletes: str = "score"
    # How long an approval of a held call stays valid, in seconds.
    approval_ttl_seconds: int = 900

    # ── Policy floors ──
    # Hard minimum bands for matching actions. A floored action is always at
    # least its floor band regardless of score, and cannot be lowered at
    # runtime. Empty by default. See FloorRule.
    floor: list[FloorRule] = field(default_factory=list)

    @property
    def weight_vector(self) -> tuple[float, ...]:
        return tuple(self.weights.get(name, 1.0) for name in DIMENSION_NAMES)

    def content_hash(self) -> str:
        """A stable digest of the policy CONTENT that decides an action.

        Public since 0.7.0, to answer a question `version` cannot: **which policy actually made
        this decision?** `version` is a string the author types. Two deployments can both say
        ``0.2.0`` with different thresholds, weights and floor rules, and an audit record carrying
        only the version cannot tell them apart — nor can it show that the policy changed under a
        version that stayed the same, which is the case that matters when someone asks why an
        action scored differently last month.

        Covers every field that can change a verdict: thresholds, weights, tool defaults, bash
        overrides, destination and admission settings, and the compiled floor rules. It is a
        content digest, **not** a signature: it proves two policies are the same policy, not that
        either is authentic. Anyone can compute it, which is what makes it useful for comparison
        and useless as an authenticity claim — stated so nobody mistakes it for one.

        Stable across processes and across dict ordering (keys are sorted). Changing this
        function's output for an unchanged policy would break every stored comparison, so it is
        treated as a compatibility surface.
        """
        import dataclasses
        import hashlib
        import json

        def _plain(value: Any) -> Any:
            # Leaves first: they are most of the nodes. No dataclass is a str, number, dict,
            # list or tuple, so the order of the checks does not change the result.
            if value is None or type(value) in _PLAIN_LEAVES:
                return value
            if isinstance(value, dict):
                return {str(k): _plain(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
            if isinstance(value, (list, tuple)):
                return [_plain(v) for v in value]
            if dataclasses.is_dataclass(value) and not isinstance(value, type):
                return {f.name: _plain(getattr(value, f.name))
                        for f in dataclasses.fields(value)
                        if not _hash_neutral(value, f.name)
                        and not _policy_key_at_default(value, f.name)}
            if isinstance(value, (str, int, float, bool)):
                return value
            return str(value)

        blob = json.dumps(_plain(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]

    def get_tool_baseline(self, tool_name: str) -> Dict[str, int]:
        return dict(self.tool_defaults.get(tool_name, {}))

    def rule_id_for(self, pattern: str) -> str:
        """The id of a `bash_overrides` rule: the user's `id:`, else the default rule's name,
        else `bash.` and the first 8 hex characters of the SHA-256 of the pattern."""
        if pattern in self.bash_rule_ids:
            return self.bash_rule_ids[pattern]
        if pattern in DEFAULT_BASH_RULE_IDS:
            return DEFAULT_BASH_RULE_IDS[pattern]
        return "bash." + hashlib.sha256(pattern.encode("utf-8")).hexdigest()[:8]

    def matched_bash_rules(self, command: str) -> list[tuple[str, Dict[str, int]]]:
        """(rule id, dimensions) of each `bash_overrides` rule that matches, in policy order.
        A malformed pattern is skipped, as in `get_bash_overrides`."""
        matched = []
        for pattern, overrides in self.bash_overrides.items():
            try:
                found = re.search(pattern, command)
            except re.error:
                continue
            if found:
                matched.append((self.rule_id_for(pattern), overrides))
        return matched

    def get_bash_overrides(self, command: str) -> Dict[str, int]:
        # Per-dimension MAX across all matching patterns. A command that matches
        # several overrides must never score LOWER than any single match — taking
        # the max prevents a weaker pattern (e.g. "docker") from overwriting the
        # per-dimension spike of a stronger one (e.g. "rm -rf") via last-write.
        #
        # `bash_overrides` keys are case-SENSITIVE regexes (unlike the built-in
        # classifier patterns, which are all `(?i)`). A malformed regex in a user
        # policy is skipped here rather than crashing scoring at runtime — a
        # DEFINED best-effort fallback; `fivedrisk validate` compiles these keys so
        # operators catch a bad pattern before deploy.
        merged: Dict[str, int] = {}
        for _, overrides in self.matched_bash_rules(command):
            for dim, val in overrides.items():
                merged[dim] = max(merged.get(dim, val), val)
        return merged

    def matched_floor(self, tool_name: str, tool_input: Dict[str, Any]) -> Optional[FloorRule]:
        """Return the highest-band floor rule matching this action, or None.

        Delegates per-rule matching to the ONE canonical matcher (:func:`match_red_line`) so a
        multi-axis floor rule (``tools`` / ``patterns`` / ``checksum`` / …) actually enforces
        through ``score()`` instead of being silently ignored (the pre-fix fail-open by API shape);
        a legacy ``tool_name`` (+ ``command_contains`` / ``command_regex``) rule matches byte-
        identically as before. When several rules match, the highest band wins (a floor only raises).

        Note: the axes ``score()`` cannot supply here (asserted ``data_classes``, ``list_ref``
        lookups) simply do not match on this path; a caller that supplies full context drives those.
        """
        return self._matched_floor(tool_name, tool_input, None)

    def _matched_floor(self, tool_name: str, tool_input: Dict[str, Any],
                       context: Any) -> Optional[FloorRule]:
        """`matched_floor` with a call context for `in_context` rules. Private: only a surface
        that writes the audit row may supply a context."""
        matched: Optional[FloorRule] = None
        for rule in self.floor:
            if not _match_red_line(rule, tool_name=tool_name, tool_input=tool_input,
                                   context=context):
                continue
            if matched is None or (
                _FLOOR_BAND_ORDER.index(rule.band) > _FLOOR_BAND_ORDER.index(matched.band)
            ):
                matched = rule
        return matched

    def admit_session(self, workflow_type: str = "default") -> "AdmissionResult":
        """Admission check L1: validate policy is configured for the workflow.

        Returns an AdmissionResult with admit=True in either of these cases:
          - max_session_budget_tokens is configured (the workflow has an
            explicit budget cap)
          - max_session_budget_tokens is None (the workflow opts out of
            budget enforcement; admission succeeds with a warning)

        Additional Operational FinOps admission layers (Tool Manifest
        validation, historical P95 baselines, post-step reconciliation)
        are on the project roadmap.

        Deprecated: this method always admits and no runtime path calls it.
        The per-call budget check runs inside ``@gate``.
        """
        warnings.warn(
            "Policy.admit_session() is deprecated: it always admits and no "
            "runtime path calls it. The budget check runs inside @gate.",
            DeprecationWarning,
            stacklevel=2,
        )
        if self.max_session_budget_tokens is None:
            return AdmissionResult(
                admit=True,
                workflow_type=workflow_type,
                warning="max_session_budget_tokens not configured; admitting without budget enforcement",
            )
        return AdmissionResult(
            admit=True,
            workflow_type=workflow_type,
            max_session_budget_tokens=self.max_session_budget_tokens,
        )


@dataclass
class AdmissionResult:
    """Outcome of policy.admit_session()."""

    admit: bool
    workflow_type: str
    max_session_budget_tokens: Optional[int] = None
    warning: Optional[str] = None
    deny_reason: Optional[str] = None




PRESET_DIR = Path(__file__).resolve().parent / "policies" / "presets"


def list_presets() -> list[str]:
    """Names of the packaged policy presets, without the .yaml suffix."""
    if not PRESET_DIR.is_dir():
        return []
    return sorted(p.stem for p in PRESET_DIR.glob("*.yaml"))


def _parse_script_scan(value: Any) -> str:
    if type(value) is bool:  # YAML reads a bare off, no or false as a boolean
        raise ValueError("script_scan must be one of score, ask, off; write \"off\" in quotes, "
                         f"because YAML reads a bare off as {value!r}")
    if value not in SCRIPT_SCAN_MODES or type(value) is not str:
        raise ValueError(f"script_scan must be one of {', '.join(SCRIPT_SCAN_MODES)}; "
                         f"got {value!r}")
    return value


def _parse_normalize_input(value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError(f"normalize_input must be true or false; got {value!r}")
    return value


#: `level` is accepted here; it acts as `record` until the decision path reads the level.
INPUT_FINDINGS_VALUES = INPUT_FINDINGS_MODES + ("level",)
UNLISTED_TOOL_MODES = ("score", "hold")
HELD_CALLS_MODES = ("hold", "run")
BUILD_OUTPUT_DELETES_MODES = ("score", "run")
# New Policy keys that leave `content_hash` unchanged while they hold their default.
_KEY_DEFAULTS: Dict[str, Any] = {"bash_rule_ids": {}, "unlisted_tool": "score",
                                 "held_calls": "hold", "approval_ttl_seconds": 900,
                                 "build_output_deletes": "score"}


def _policy_key_at_default(obj: Any, name: str) -> bool:
    return (type(obj).__name__ == "Policy" and name in _KEY_DEFAULTS
            and getattr(obj, name) == _KEY_DEFAULTS[name])


def _parse_choice(key: str, value: Any, choices: tuple[str, ...]) -> str:
    if type(value) is not str or value not in choices:
        raise ValueError(f"{key} must be one of {', '.join(choices)}; got {value!r}")
    return value


def _parse_input_findings(value: Any) -> str:
    return _parse_choice("input_findings", value, INPUT_FINDINGS_VALUES)


APPROVAL_TTL_LIMIT = 86_400   # seconds: an approval record lives one day at most


def _parse_ttl(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"approval_ttl_seconds must be an integer of 1 or more; got {value!r}")
    if value > APPROVAL_TTL_LIMIT:
        raise ValueError(f"approval_ttl_seconds must be {APPROVAL_TTL_LIMIT} or less (one day); "
                         f"got {value!r}")
    return value


REFUSAL_HOLD_SCOPES = ("session", "principal")
DRIFT_MEMORY_MODES = ("session", "call")
_UNSET = object()


def _parse_drift_memory(value: Any) -> Optional[str]:
    if value is _UNSET:
        return None
    if type(value) is not str or value not in DRIFT_MEMORY_MODES:
        raise ValueError(f"drift_memory must be one of {', '.join(DRIFT_MEMORY_MODES)}; "
                         f"got {value!r}")
    return value


def _parse_refusal_hold(value: Any) -> Optional[Any]:
    """null, an integer of 1 or more, or {count, scope, last_calls}; kept as written."""
    def bad() -> ValueError:
        return ValueError("refusal_hold must be null, an integer of 1 or more, or {count: N, "
                          "scope: session | principal, last_calls: 1 to 1000}; "
                          f"got {value!r}")
    if value is None or (type(value) is int and value >= 1):
        return value
    if not isinstance(value, dict) or not set(value) <= {"count", "scope", "last_calls"}:
        raise bad()
    count, scope = value.get("count"), value.get("scope", "session")
    last = value.get("last_calls", 50)
    if (type(count) is not int or count < 1 or scope not in REFUSAL_HOLD_SCOPES
            or type(last) is not int or not 1 <= last <= 1000):
        raise bad()
    return dict(value)


_MAX_PRESET_DEPTH = 4


def _read_yaml(path: Path) -> Dict[str, Any]:
    with open(path) as f:
        raw = yaml.safe_load(f) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"policy file {path} must hold a mapping of keys")
    return raw


def _merge_over(base: Dict[str, Any], raw: Dict[str, Any]) -> Dict[str, Any]:
    """`raw` over `base`: a mapping merges one level deep, `floor` rules add up (a floor only
    raises), and any other key replaces the base value."""
    merged = dict(base)
    for key, value in raw.items():
        if key == "floor":
            merged[key] = list(base.get("floor") or []) + list(value or [])
        elif isinstance(value, dict) and isinstance(base.get(key), dict):
            merged[key] = {**base[key], **value}
        else:
            merged[key] = value
    return merged


def _with_preset(raw: Dict[str, Any], depth: int = 0) -> tuple[Dict[str, Any], Optional[str]]:
    """Resolve the `preset:` key: load that packaged preset, then merge `raw` over it."""
    if "preset" not in raw:
        return raw, None
    name = raw["preset"]
    if type(name) is not str or name not in list_presets():
        raise ValueError(f"preset must name a packaged preset ({', '.join(list_presets())}); "
                         f"got {name!r}")
    if depth >= _MAX_PRESET_DEPTH:
        raise ValueError(f"preset: more than {_MAX_PRESET_DEPTH} presets in a chain")
    base, _ = _with_preset(_read_yaml(PRESET_DIR / f"{name}.yaml"), depth + 1)
    return _merge_over(base, {k: v for k, v in raw.items() if k != "preset"}), name


def _split_rule_ids(entries: Dict[str, Any]) -> tuple[Dict[str, Dict[str, int]], Dict[str, str]]:
    """`bash_overrides` from YAML: (dimensions by pattern, user `id:` by pattern)."""
    rules, ids = {}, {}
    for pattern, values in entries.items():
        values = dict(values)
        if "id" in values:
            rule_id = values.pop("id")
            if type(rule_id) is not str or not rule_id.strip():
                raise ValueError(f"bash_overrides.{pattern}.id must be a non-empty string")
            ids[pattern] = rule_id
        rules[pattern] = values
    return rules, ids


def load_policy(path: Optional[str | Path] = None) -> Policy:
    """Load a Policy from a YAML file, a packaged preset name, or return defaults.

    A bare name that matches a packaged preset (`load_policy("read_only")`) loads
    that preset AND records `preset_name` on the result, so the posture survives
    into the decision record. A path loads the file and leaves `preset_name` None,
    unless the file names a packaged preset in its `preset:` key: then that preset is
    loaded, the file's keys are merged over it, and `preset_name` records the name.
    """
    if path is None:
        return Policy()

    preset_name: Optional[str] = None
    if isinstance(path, str) and path in list_presets():
        preset_name = path
        path = PRESET_DIR / f"{path}.yaml"

    path = Path(path)
    if not path.exists():
        known = ", ".join(list_presets())
        raise FileNotFoundError(
            f"Policy file not found: {path}. Packaged presets, loadable by name: {known}"
        )

    raw, named = _with_preset(_read_yaml(path))
    return _policy_from_raw(raw, preset_name or named)


def _policy_from_raw(raw: Dict[str, Any], preset_name: Optional[str]) -> Policy:
    thresholds = raw.get("thresholds", {})
    bands = raw.get("bands", {})
    raw_semantic_patterns = raw.get("semantic_review_patterns", {})
    floor_rules = _parse_floor_rules(raw.get("floor", []))
    user_rules, rule_ids = _split_rule_ids(raw.get("bash_overrides", {}))

    return Policy(
        preset_name=preset_name,
        version=raw.get("version", "0.2.0"),
        # 4-band score thresholds
        yellow_score=float(bands.get("yellow_score", 1.0)),
        orange_score=float(bands.get("orange_score", 1.8)),
        red_score=float(bands.get("red_score", 2.5)),
        # Spike thresholds
        red_threshold=thresholds.get("red_threshold", 4),
        orange_threshold=thresholds.get("orange_threshold", 3),
        # Weights
        weights={**DEFAULT_WEIGHTS, **raw.get("weights", {})},
        # Tools
        tool_defaults={
            **{k: dict(v) for k, v in DEFAULT_TOOL_DEFAULTS.items()},
            **{k: dict(v) for k, v in raw.get("tool_defaults", {}).items()},
        },
        bash_overrides={
            **{k: dict(v) for k, v in DEFAULT_BASH_OVERRIDES.items()},
            **user_rules,
        },
        bash_rule_ids=rule_ids,
        retry_budget=raw.get("retry_budget"),
        script_scan=_parse_script_scan(raw.get("script_scan", "score")),
        normalize_input=_parse_normalize_input(raw.get("normalize_input", True)),
        input_findings=_parse_input_findings(raw.get("input_findings", "level")),
        refusal_hold=_parse_refusal_hold(raw.get("refusal_hold")),
        drift_memory=_parse_drift_memory(raw.get("drift_memory", _UNSET)),
        unlisted_tool=_parse_choice("unlisted_tool", raw.get("unlisted_tool", "score"),
                                    UNLISTED_TOOL_MODES),
        held_calls=_parse_choice("held_calls", raw.get("held_calls", "hold"), HELD_CALLS_MODES),
        build_output_deletes=_parse_choice("build_output_deletes",
                                           raw.get("build_output_deletes", "score"),
                                           BUILD_OUTPUT_DELETES_MODES),
        approval_ttl_seconds=_parse_ttl(raw.get("approval_ttl_seconds", 900)),
        # Cost-management attributes (OSS-COST-MVP-001)
        max_session_budget_tokens=raw.get("max_session_budget_tokens"),
        max_tool_call_budget_tokens=raw.get("max_tool_call_budget_tokens"),
        # Identity admission
        identity_required=bool(raw.get("identity_required", False)),
        # YELLOW band behavior
        enable_yellow_band=bool(raw.get("enable_yellow_band", False)),
        yellow_model_escalation=bool(raw.get("yellow_model_escalation", False)),
        # Profile-scoped semantic review hints
        semantic_review_patterns={
            str(label): [str(pattern) for pattern in patterns]
            if isinstance(patterns, list)
            else patterns
            for label, patterns in raw_semantic_patterns.items()
        },
        # Policy floors
        floor=floor_rules,
    )
