"""5D Risk Governance Engine — Tool-call classifier.

Maps a raw tool call (tool name + input dict) into a fully-scored
Action by combining policy baselines, bash overrides, content
heuristics across all five dimensions, and autonomy signals.

The classifier is intentionally conservative: when in doubt, it
bumps dimensions UP, never down.

Hybrid autonomy model (2026-05-10):
  - Callers can pass autonomy_context as an int directly (explicit override).
  - Callers can pass autonomy_signals (an AutonomySignals dataclass)
    and the classifier will derive autonomy_context from the signals.
  - When both are present, the explicit int wins.
  - When neither is present, defaults to 0 (interactive).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .policy import SCRIPT_SCAN_MODES, Policy
from .schema import DIMENSION_NAMES, Action, AutonomySignals


# ─── Content heuristics ────────────────────────────────────────

# D — data sensitivity
_SENSITIVE_PATTERNS: list[tuple[str, str, str]] = [
    (r"(?i)(password|secret|token|api[_-]?key|credential|auth[_-]?key)", "data_sensitivity", "content.secret_word"),
    (r"(?i)(ssn|social.?security|passport|credit.?card|tax[_-]?id|driver.?license)", "data_sensitivity", "content.personal_id_word"),
    (r"(?i)\.(env|pem|key|p12|pfx|keystore|jks)(\b|$)", "data_sensitivity", "content.key_file"),
    (r"(?i)(bearer\s+[a-z0-9_\-]{20,}|authorization:\s*bearer)", "data_sensitivity", "content.bearer_token"),
    (r"(?i)(/etc/(passwd|shadow|sudoers)|/\.ssh/|/\.aws/credentials)", "data_sensitivity", "content.system_credential_path"),
]

# T — tool privilege (content patterns; bash overrides are separate)
_PRIVILEGE_PATTERNS: list[tuple[str, str, str]] = [
    (r"(?i)(subprocess\.|os\.system|os\.popen|os\.exec)", "tool_privilege", "content.process_call"),
    (r"(?i)(os\.chmod|os\.chown|os\.setuid|pwd\.setuid)", "tool_privilege", "content.permission_call"),
    (r"(?i)(\bsudo\b|\bsu\s+-|sudoers)", "tool_privilege", "content.sudo_word"),
    (r"(?i)(iam\.(assume_role|attach_user_policy|create_user|create_access_key))", "tool_privilege", "content.iam_call"),
    (r"(?i)(setfacl|chgrp|chcon|setcap)", "tool_privilege", "content.acl_tool"),
    (r"(?i)(kubectl\s+(apply|delete|exec|edit|patch))", "tool_privilege", "content.kubectl_write"),
]

# E — external impact
_EXTERNAL_PATTERNS: list[tuple[str, str, str]] = [
    (r"(?i)(email|smtp|sendgrid|mailgun|ses\.send|postmark)", "external_impact", "content.mail_word"),
    (r"(?i)(publish|deploy|release|broadcast)", "external_impact", "content.publish_word"),
    (r"(?i)(slack|discord|teams|webhook|telegram|twilio)", "external_impact", "content.chat_word"),
    (r"(?i)(requests\.(post|put|delete|patch)|httpx\.(post|put|delete|patch)|aiohttp\.(post|put|delete|patch))", "external_impact", "content.http_write"),
    (r"(?i)(boto3\.|botocore\.|google\.cloud\.|azure\.|aws\s+s3\s+cp)", "external_impact", "content.cloud_sdk"),
    (r"(?i)(stripe|paypal|braintree|adyen|square)", "external_impact", "content.payment_provider"),
    (r"(?i)(twitter|x\.com|facebook|linkedin|instagram|tiktok)\.(post|tweet|share)", "external_impact", "content.social_post"),
]

# R — reversibility
_IRREVERSIBLE_PATTERNS: list[tuple[str, str, str]] = [
    (r"(?i)(delete|remove|drop|truncate|purge|destroy)", "reversibility", "content.delete_word"),
    (r"(?i)(push\s+--force|reset\s+--hard|force[_-]push)", "reversibility", "content.history_rewrite"),
    (r"(?i)(format|wipe|shred|fdisk)", "reversibility", "content.format_word"),
    (r"(?i)(shutil\.(rmtree|move)|os\.unlink|pathlib\..*\.unlink)", "reversibility", "content.file_remove_call"),
    (r"(?i)(\bopen\b\s*\([^)]*['\"]w['\"])", "reversibility", "content.open_for_write"),
    # Dropped the `(?!\s+where)` lookahead: it was defeated by `\w+`
    # backtracking (a WHERE-scoped statement still matched) and redundant with the
    # delete/drop pattern above. Broadening to also flag WHERE-scoped writes is the
    # safe direction for a reversibility signal (a scoped DELETE is still a write).
    (r"(?i)((update|insert|delete)\s+(?:from|into)?\s*\w+)", "reversibility", "content.sql_write"),
    (r"(?i)(transfer|wire|payment|charge|refund)", "reversibility", "content.money_word"),
]

# Bash command patterns
_NETWORK_BASH_PATTERNS = [
    r"(?i)(curl|wget|ssh|scp|rsync|nc\b|ncat|telnet)",
    r"(?i)(docker\s+push|git\s+push|npm\s+publish|gh\s+release)",
    r"(?i)(aws\s+(s3|ec2|iam|lambda)|gcloud\s|az\s)",
]


def _scan_content(text: str, patterns: list) -> Dict[str, int]:
    """Scan text for patterns, return dimension bumps (max 1 bump per dim)."""
    bumps: Dict[str, int] = {}
    for pattern, dim, *_ in patterns:
        if re.search(pattern, text):
            bumps[dim] = max(bumps.get(dim, 0), 1)
    return bumps


def _first_content_rule(text: str, patterns: list[tuple[str, str, str]]) -> Optional[str]:
    """The rule id of the first pattern in one list that matches, or None."""
    for pattern, _dim, rule_id in patterns:
        if re.search(pattern, text):
            return rule_id
    return None


# Input keys under which a tool carries a script (see Step 2).
_CODE_KEYS = ("code", "script")
NETWORK_RULE_ID = "shell.network_tool"


class _Dims:
    """Five dimension values, the rule id that set each value, and every rule id that raised one."""

    def __init__(self, values: Dict[str, int], sources: Dict[str, str], matched: list) -> None:
        self.values, self.sources, self.matched = values, sources, matched

    def copy(self) -> "_Dims":
        return _Dims(dict(self.values), dict(self.sources), list(self.matched))

    def note(self, rule_id: str) -> None:
        if rule_id not in self.matched:
            self.matched.append(rule_id)

    def set(self, dim: str, value: int, rule_id: str) -> None:
        """Raise `dim` to `value` and name `rule_id` as its source; never lowers."""
        if value > self.values[dim]:
            self.values[dim] = value
            self.sources[dim] = rule_id
            self.note(rule_id)


def _apply_commands(dims: _Dims, commands: list, policy: Policy) -> _Dims:
    """Step 2: shell-command overrides and network detection, on a copy of `dims`."""
    dims = dims.copy()
    for command in commands:
        for rule_id, overrides in policy.matched_bash_rules(command):
            for dim_name, val in overrides.items():
                if dim_name in dims.values:
                    dims.set(dim_name, val, rule_id)
        for pattern in _NETWORK_BASH_PATTERNS:
            if re.search(pattern, command):
                dims.set("external_impact", 2, NETWORK_RULE_ID)
                break
    return dims


def _content_and_autonomy(dims: _Dims, tool_input: Dict[str, Any],
                          autonomy_context: Optional[int],
                          autonomy_signals: Optional[AutonomySignals]) -> _Dims:
    """Steps 3 to 5 on a copy of `dims`: content heuristics, clamp, autonomy."""
    dims = dims.copy()
    values = dims.values
    input_text = str(tool_input)
    for patterns in [_SENSITIVE_PATTERNS, _PRIVILEGE_PATTERNS, _EXTERNAL_PATTERNS,
                     _IRREVERSIBLE_PATTERNS]:
        rule_id = _first_content_rule(input_text, patterns)
        if rule_id is not None:
            dim_name = patterns[0][1]
            dims.set(dim_name, min(4, values[dim_name] + 1), rule_id)
    for name in DIMENSION_NAMES:
        values[name] = max(0, min(4, values[name]))
    values["autonomy_context"] = 0
    dims.sources.pop("autonomy_context", None)
    if autonomy_context is not None:
        dims.set("autonomy_context", autonomy_context, "autonomy.caller")
    elif autonomy_signals is not None:
        dims.set("autonomy_context", autonomy_signals.derive_autonomy_context(),
                 "autonomy.signals")
    return dims


def _baseline(tool_name: str, policy: Policy) -> _Dims:
    """Step 1: the tool baseline. A listed tool is `tool_default:<tool>`, else `unlisted_tool`."""
    baseline = policy.get_tool_baseline(tool_name)
    listed = tool_name in policy.tool_defaults
    rule_id = f"tool_default:{tool_name}" if listed else "unlisted_tool"
    dims = _Dims({name: 0 for name in DIMENSION_NAMES}, {}, [rule_id])
    for name in DIMENSION_NAMES:
        if name in baseline:
            dims.values[name] = baseline[name]
            if baseline[name] > 0:
                dims.sources[name] = rule_id
    return dims


def classify_tool_call(
    tool_name: str,
    tool_input: Dict[str, Any],
    policy: Optional[Policy] = None,
    autonomy_context: Optional[int] = None,
    autonomy_signals: Optional[AutonomySignals] = None,
    source: str = "unknown",
) -> Action:
    """Classify a raw tool call into a scored 5D Action.

    Steps:
        1. Start from policy's tool baseline for this tool name.
        2. If Bash, apply bash_overrides + network detection to `command`.
           For any other tool, apply them to a string under `code` or `script`.
        3. Scan full tool_input text for content heuristics
           (D, T, R, E patterns).
        4. Clamp all dimensions to [0, 4].
        5. Determine A (autonomy_context):
            - If autonomy_context int is provided, use it (override).
            - Else if autonomy_signals is provided, derive from signals.
            - Else default to 0 (interactive).

    Args:
        tool_name: Name of the tool (e.g. "Bash", "Edit").
        tool_input: Raw tool input dictionary.
        policy: Policy with baselines and overrides. Defaults to Policy().
        autonomy_context: Explicit autonomy level (0=interactive, 4=unattended).
            When provided, overrides autonomy_signals derivation.
        autonomy_signals: Optional AutonomySignals dataclass. When the
            explicit int is not provided, the classifier derives
            autonomy_context from these signals.
        source: Who triggered this action.

    Returns:
        A fully-scored Action ready for scoring.
    """
    if type(tool_name) is not str or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")
    if type(tool_input) is not dict:
        raise TypeError("tool_input must be a dictionary")
    if autonomy_context is not None and (
        type(autonomy_context) is not int or not 0 <= autonomy_context <= 4
    ):
        raise ValueError("autonomy_context must be an integer in [0, 4]")
    if policy is None:
        policy = Policy()

    # Step 1: Start from tool baseline
    dims = _baseline(tool_name, policy)

    # Step 2: shell-command overrides and network detection.
    # Bash carries its command in `command`. A tool that carries a script (any tool
    # name) carries it in `code` or `script`: a command written out in that text scores
    # as it does in Bash. This reads the text only. A command that the script builds,
    # decodes or fetches while it runs is not visible here; gate each nested call where
    # the host executes it.
    # The policy key `script_scan` decides how the script text counts (see docs page).
    without_script = None
    if tool_name == "Bash":
        dims = _apply_commands(dims, [tool_input.get("command", "")], policy)
    else:
        scripts = [tool_input[key] for key in _CODE_KEYS if type(tool_input.get(key)) is str]
        mode = policy.script_scan if policy.script_scan in SCRIPT_SCAN_MODES else "score"
        with_script = _apply_commands(dims, scripts, policy)
        if mode != "score" and with_script.values != dims.values:
            without_script = dims
        dims = with_script

    dims = _content_and_autonomy(dims, tool_input, autonomy_context, autonomy_signals)
    script_scan = None
    if without_script is not None:
        without_script = _content_and_autonomy(without_script, tool_input, autonomy_context,
                                               autonomy_signals)
        if without_script.values != dims.values:
            script_scan = {"mode": mode, "without_sources": dict(without_script.sources),
                           **{f"{k}_script": tuple(v.values[n] for n in DIMENSION_NAMES)
                              for k, v in (("with", dims), ("without", without_script))}}
            if mode == "off":
                dims = without_script

    values = dims.values
    return Action(
        tool_name=tool_name,
        tool_input=tool_input,
        data_sensitivity=values["data_sensitivity"],
        tool_privilege=values["tool_privilege"],
        reversibility=values["reversibility"],
        external_impact=values["external_impact"],
        autonomy_context=values["autonomy_context"],
        source=source,
        script_scan=script_scan,
        dim_sources=dict(dims.sources),
        rule_matches=tuple(dims.matched),
    )
