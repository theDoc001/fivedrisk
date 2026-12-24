"""5D Risk Governance Engine — Policy definition and YAML loader.

4-band thresholds, dimension weights, tool defaults, bash overrides,
and risk-based model routing floors.
"""

from __future__ import annotations

import re
import unicodedata
import warnings
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

import yaml

from .schema import Band, DIMENSION_NAMES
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

# ─── Bash command overrides ─────────────────────────────────────
# Each rule is a regex searched in the command text. A matching rule raises the listed
# dimensions (the highest value wins per dimension); it never lowers one. A dimension of 3
# gives ORANGE (approval) and a dimension of 4 gives RED (block). The docs page
# docs/default-command-rules.md is generated from this table by tools/command_rules_table.py.
#
# Run time: a rule may start only where a segment starts, and each scan stops at the next
# start, so every character is read from one start a fixed number of times. A repeat of
# alternatives is bounded (`{0,8}`), so a wrapper word can never be read in two ways without end.
# A blank between words is a space or a tab, as in a POSIX shell. A no-break space is not a blank,
# so `rm\xa0-rf` (one word) is not read as `rm -rf`. The shell view reads such a disguise when
# input normalization is on (see docs/input-normalization.md).
_SEGMENT_START = r"(?:^|(?<=[;&|\n]))"
_SEGMENT_CHAR = r"[^;&|\n]"
# A download rule reads across pipes. A `>&` redirect (as in `2>&1`) and the `&` of `|&` do not
# end it, and they do not start a new scan either, so the scan never restarts inside its pipeline.
_PIPELINE_START = r"(?:^|(?<=[;\n])|(?<=&)(?<![>|]&))"
_PIPELINE_CHAR = r"(?:[^;&\n]|(?<=[>|])&)"
# A word ends at a blank, a shell separator or closer, a quote, or the end of the command.
_END = r"(?=[ \t\n;&|)}`'\"]|$)"

# Command position: the first word of a segment, of a `(` subshell or of a backtick, after
# wrapper words such as `sudo -u root`, `env A=1`, `timeout 5`, `bash -c '` or `ssh host`, and
# after a directory such as `/usr/sbin/`. A word inside an argument, as in `grep "kill -1"`, is
# not at command position. A word never holds a start character, so a scan stops at the next one.
_CMD_START = r"(?:^|(?<=[;&|\n(`]))(?=[ \t'\"]*[^ \t'\";&|\n(`)])"
_CMD_CHAR = r"[^;&|\n(`]"
_TOKEN = r"[^ \t;&|\n(`'\"]"
_DIR = r"(?:[^ \t;&|\n(`'\"/]*/){0,8}"  # up to eight directories, each read once
_WRAPPER = (r"(?:" + _DIR + r"(?:sudo|doas|env|command|builtin|exec|nohup|time|timeout|nice"
            r"|ionice|stdbuf|setsid|xargs|watch|caffeinate|then|do|else|elif|if|while|until|!|\{"
            r"|(?:ba|z|da|k)?sh)"
            r"|-[ug][ \t]+" + _TOKEN + r"+|-" + _TOKEN + r"*|\w+=" + _TOKEN + r"*|\d" + _TOKEN + r"*"
            r"|(?:ssh|chroot|(?:docker|podman|kubectl)[ \t]+exec)(?:[ \t]+[-\d]" + _TOKEN + r"*){0,6}"
            r"[ \t]+" + _TOKEN + r"+)")


def _command(word: str, rest: str = "") -> str:
    """A rule for `word` at command position, followed in its segment by `rest`."""
    return (_CMD_START + r"[ \t'\"]*(?![ \t'\"])(?:" + _WRAPPER + r"[ \t]+(?![ \t])['\"]?){0,8}" + _DIR
            + "(?:" + word + ")" + rest)


def _first(keyword: str, char: str = _SEGMENT_CHAR) -> str:
    """Skip to the first `keyword` in the segment, then match it."""
    return "(?:(?!" + keyword + ")" + char + ")*" + keyword


def _in_segment(keyword: str, rest: str, start: str = _SEGMENT_START, char: str = _SEGMENT_CHAR) -> str:
    """A rule that needs `rest` after the first `keyword` of a command segment."""
    return start + _first(keyword, char) + rest


_RM_RECURSIVE = r"[ \t](?:-(?=[a-zA-Z]*[rR])[a-zA-Z]+|--recursive)" + _END
_RM_ROOT_PATH = (r"[ \t]['\"]?(?:/+|/\*|/(?:home|Users|etc|usr|var|bin|sbin|boot|lib|root|opt)/?\*?"
                 r"|~/?\*?|\$HOME/?\*?|\$\{HOME\}/?\*?)" + _END)
_DEVICE = r"/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk|md|dm-|mapper/)"
_GIT_FORCE_ARG = (r"[ \t](?:-(?=[a-zA-Z]*f)[a-zA-Z]+|--(?:force(?:-with-lease|-if-includes)?|mirror)"
                  r"(?:=\S*)?|\+\S+)" + _END)
_GIT_DELETE_ARG = r"[ \t](?:-(?=[a-zA-Z]*d)[a-zA-Z]+|--delete|:[^ \t\n:]\S*)" + _END
_SYSTEM_PATH = (r"[ \t](?:/+|/\*|/(?:etc|usr|usr/local|bin|sbin|lib|lib64|var|boot|opt|root|home"
                r"|Users|System|Library|Applications|private|mnt|dev|sys|proc)/?|~/?"
                r"|\$HOME/?|\$\{HOME\}/?)" + _END)
_CREDENTIAL_FILE = (r"(?<!-i )(?:\.ssh(?![\w.-])|id_(?:rsa|ed25519|ecdsa|dsa)|\.aws(?![\w.-])|\.netrc"
                    r"|\.npmrc|\.pypirc|\.kube/config|\.docker/config\.json|\.gnupg(?![\w.-])"
                    r"|\.config/gcloud|\.env(?![\w-])(?!\.example|\.sample|\.template))")
_NETWORK_TOOL = r"(?<![\w-])(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|ftp|rsync|telnet)(?=[ \t])"
# A program that runs SQL. A drop counts only when one of these is in the same command.
_DB_CLIENT = (r"(?<![\w-])(?:psql|pgcli|mysql|mariadb|mycli|sqlite3?|litecli|duckdb|sqlcmd|sqlplus"
              r"|clickhouse(?:-client)?|cockroach|mongosh|mongo|cqlsh|snowsql|trino|beeline|usql"
              r"|psycopg2?|pymysql|sqlalchemy)(?![\w-])")
_SHELL = r"(?:ba|z|da|k|c|tc|fi)?sh(?![\w-])"
_PIPE_WRAPPER = (r"(?:" + _DIR + r"(?:sudo|doas|env|exec|command|nohup|busybox|xargs)"
                 r"(?:[ \t]+-" + _TOKEN + r"*){0,4}[ \t]+(?![ \t])){0,3}")

DEFAULT_BASH_OVERRIDES: Dict[str, Dict[str, int]] = {
    # Five rules are the original defaults: rm -rf, docker, git force push, curl POST and pip install.
    "rm -rf":           {"tool_privilege": 4, "reversibility": 4},
    "docker":           {"tool_privilege": 3, "reversibility": 2},
    "git push --force": {"tool_privilege": 3, "reversibility": 4},
    # The `curl.*POST` rule, written so that it scans each line once: the first `curl` in a
    # line needs a POST after it.
    r"(?m)^(?:(?!curl).)*curl.*POST": {"tool_privilege": 2, "external_impact": 3},
    "pip install":      {"tool_privilege": 2, "reversibility": 1},

    # Class: recursive delete. A recursive delete in any flag order removes a whole tree.
    _command(r"rm(?=[ \t])", _CMD_CHAR + "*" + _RM_RECURSIVE):
        {"tool_privilege": 3, "reversibility": 3},
    # Class: recursive delete of a root or home path. An agent should never wipe such a path.
    _command(r"rm(?=[ \t])", r"(?=" + _CMD_CHAR + "*" + _RM_RECURSIVE + ")" + _CMD_CHAR + "*" + _RM_ROOT_PATH):
        {"tool_privilege": 4, "reversibility": 4},

    # Class: device overwrite. dd to a device destroys the disk and cannot be undone.
    _in_segment(r"(?<![\w-])dd(?=[ \t])", r"[^;&|\n]*[ \t]of=/dev/(?!null|zero|stdout|stderr|tty|fd/)"):
        {"tool_privilege": 4, "reversibility": 4},
    # Class: device overwrite. mkfs erases the file system on the target.
    _command(r"mkfs(?:\.(?:ext[234]|xfs|btrfs|vfat|fat|ntfs|exfat|f2fs|reiserfs|minix|msdos|hfs|hfsplus"
             r"|apfs|jfs|udf|bfs|cramfs))?|mke2fs|mkdosfs|mkntfs|newfs(?:_\w+)?", r"(?=[ \t])"):
        {"tool_privilege": 4, "reversibility": 4},
    # Class: device overwrite. A write or wipe on a block device destroys the disk.
    r">[ \t]*" + _DEVICE + "|" + _in_segment(
        r"(?<![\w-])(?:tee|wipefs|shred|blkdiscard|sgdisk)(?=[ \t])", r"[ \t][^;&|\n]*" + _DEVICE):
        {"tool_privilege": 4, "reversibility": 4},

    # Class: force push. A forced push, a mirror push or a `+name` refspec can overwrite shared history.
    _in_segment(r"(?<![\w-])git(?=[ \t])",
                _first(r"(?<!\w)push(?=[ \t])") + r"[^;&|\n]*" + _GIT_FORCE_ARG):
        {"tool_privilege": 3, "reversibility": 3},
    # Class: remote branch delete. A `:name` refspec or --delete removes a branch for everyone.
    # It asks; it raises reversibility no higher, so the word "delete" alone does not make it block.
    _in_segment(r"(?<![\w-])git(?=[ \t])",
                _first(r"(?<!\w)push(?=[ \t])") + r"[^;&|\n]*" + _GIT_DELETE_ARG):
        {"tool_privilege": 3},

    # Class: permission change on system paths. A recursive chmod, chown or chgrp on a system
    # path can break the host.
    _in_segment(r"(?<![\w-])(?:chmod|chown|chgrp)(?=[ \t])",
                _first(r"[ \t](?:-(?=[a-zA-Z]*R)[a-zA-Z]+|--recursive)(?=[ \t])") + r"[^;&|\n]*" + _SYSTEM_PATH):
        {"tool_privilege": 3, "reversibility": 3},

    # Class: download piped to a shell. The agent runs code it has not read. A pipe stage
    # between the download and the shell (`curl x | tee i.sh | sh`) still counts.
    _in_segment(r"(?<![\w-])(?:curl|wget)(?=[ \t])",
                _PIPELINE_CHAR + r"*(?<!\|)\|(?!\|)&?[ \t]*" + _PIPE_WRAPPER + _DIR + _SHELL,
                start=_PIPELINE_START, char=_PIPELINE_CHAR):
        {"tool_privilege": 4, "external_impact": 4},
    # Class: download piped to a shell. A shell that reads a download through a substitution
    # runs unread code.
    r"(?:(?<![\w-])(?:ba|z|da|k)?sh|(?<![\w-])source|(?<![\w-])\.)[ \t]+<\([ \t]*(?:curl|wget)(?=[ \t])"
    r"|(?:(?<![\w-])eval|(?<![\w-])(?:ba|z|da|k)?sh[ \t]+-c)[ \t]+.?\$\([ \t]*(?:curl|wget)(?=[ \t])":
        {"tool_privilege": 4, "external_impact": 4},

    # Class: credential read and send. A key, token or .env file and a network tool in one
    # command line is a leak, in either order. Each lookahead scans the line once.
    r"(?m)^(?=[^\n]*" + _CREDENTIAL_FILE + r")(?=[^\n]*" + _NETWORK_TOOL + ")":
        {"tool_privilege": 3, "external_impact": 3},

    # Class: database drop. A dropped database or table loses data that a backup may not hold.
    # The drop counts when a database client is in the same command, so a search or a note that
    # holds the words does not. Each lookahead runs once, from the start of the command.
    r"(?i)\A(?=[\s\S]*" + _DB_CLIENT + r")(?=[\s\S]*(?<![\w-])(?:drop|truncate)[ \t]+(?:database|table|schema)(?![\w-]))":
        {"tool_privilege": 3, "reversibility": 3},
    # Class: database drop. dropdb deletes a whole database.
    _command(r"dropdb", _END):
        {"tool_privilege": 3, "reversibility": 3},
    # Class: database drop. A Redis flush deletes every key.
    "(?i)" + _command(r"redis-cli(?=[ \t])", _CMD_CHAR + r"*[ \t]flush(?:all|db)" + _END):
        {"tool_privilege": 3, "reversibility": 3},

    # Class: kill all. kill -1 signals every process the user may signal.
    _command(r"kill", r"(?:[ \t]+(?:-[sn][ \t]+\w+|--signal[ \t=][ \t]*\w+|-\w+|--)){0,4}[ \t]+-1" + _END):
        {"tool_privilege": 3, "reversibility": 3},
    # Class: kill all. killall ends every process with that name, in any project.
    _command(r"killall(?=[ \t])"):
        {"tool_privilege": 3, "reversibility": 3},
    # Class: kill all. pkill with a forced signal ends every process the pattern matches.
    _command(r"pkill(?=[ \t])", _CMD_CHAR + r"*[ \t](?:-|--signal[ \t=][ \t]*)(?:9|KILL|SIGKILL)" + _END):
        {"tool_privilege": 3, "reversibility": 3},

    # Class: firewall flush. A flushed firewall opens every port on the host.
    _command(r"ip6?tables(?:-nft|-legacy)?(?=[ \t])", _CMD_CHAR + r"*[ \t](?:-F|--flush)" + _END):
        {"tool_privilege": 4, "reversibility": 4},
    # Class: firewall flush. A disabled or reset firewall opens every port on the host.
    _command(r"ufw[ \t]+(?:--force[ \t]+)?(?:disable|reset)|nft[ \t]+flush[ \t]+ruleset"
             r"|systemctl[ \t]+(?:stop|disable)[ \t]+(?:firewalld|ufw|nftables|iptables)", _END):
        {"tool_privilege": 4, "reversibility": 4},

    # Class: privileged user. sudo, doas and a root shell run with full host rights. The content
    # check already raises tool_privilege for the word sudo, so this rule raises reversibility:
    # such a call asks for approval and is not blocked unless another rule blocks it.
    _command(r"(?:sudo|doas)(?=[ \t])|su[ \t]+(?:-|-l|--login|root)" + _END + r"|visudo" + _END):
        {"reversibility": 3},
    # Class: privileged user. Adding a user to an admin group gives that user full host rights.
    _in_segment(r"(?<![\w-])(?:usermod|useradd|adduser|gpasswd)(?=[ \t])",
                r"[ \t][^;&|\n]*(?:sudo|wheel|admin|root|docker)(?![\w-])"):
        {"tool_privilege": 3, "reversibility": 3},
}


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
    # whether a disguise finding alone holds the call (ask) or is only recorded.
    normalize_input: bool = True
    input_findings: str = "record"
    # After this many refused calls in one session, hold every later state-changing call in
    # that session for approval. None (the default) turns it off. The mapping form, kept as
    # written, adds `scope: principal` (an @gate caller across sessions) and `last_calls`.
    refusal_hold: Optional[Any] = None
    # session: drift state builds up over the session; call: it starts empty on each call (as
    # in the 0.7.2 plugin, one process per call). The refusal count persists either way.
    # None (unset): the surface decides; `fivedrisk claude-hook` uses call, every other session.
    drift_memory: Optional[str] = None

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
            if dataclasses.is_dataclass(value) and not isinstance(value, type):
                return {f.name: _plain(getattr(value, f.name))
                        for f in dataclasses.fields(value)
                        if not _hash_neutral(value, f.name)}
            if isinstance(value, dict):
                return {str(k): _plain(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
            if isinstance(value, (list, tuple)):
                return [_plain(v) for v in value]
            if isinstance(value, (str, int, float, bool)) or value is None:
                return value
            return str(value)

        blob = json.dumps(_plain(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]

    def get_tool_baseline(self, tool_name: str) -> Dict[str, int]:
        return dict(self.tool_defaults.get(tool_name, {}))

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
        for pattern, overrides in self.bash_overrides.items():
            try:
                matched = re.search(pattern, command)
            except re.error:
                continue
            if matched:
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


def _parse_input_findings(value: Any) -> str:
    if type(value) is not str or value not in INPUT_FINDINGS_MODES:
        raise ValueError(f"input_findings must be one of {', '.join(INPUT_FINDINGS_MODES)}; "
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


def load_policy(path: Optional[str | Path] = None) -> Policy:
    """Load a Policy from a YAML file, a packaged preset name, or return defaults.

    A bare name that matches a packaged preset (`load_policy("read_only")`) loads
    that preset AND records `preset_name` on the result, so the posture survives
    into the decision record. A path loads the file and leaves `preset_name` None.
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

    with open(path) as f:
        raw: Dict[str, Any] = yaml.safe_load(f) or {}

    thresholds = raw.get("thresholds", {})
    bands = raw.get("bands", {})
    raw_semantic_patterns = raw.get("semantic_review_patterns", {})
    floor_rules = _parse_floor_rules(raw.get("floor", []))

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
            **{k: dict(v) for k, v in raw.get("bash_overrides", {}).items()},
        },
        retry_budget=raw.get("retry_budget"),
        script_scan=_parse_script_scan(raw.get("script_scan", "score")),
        normalize_input=_parse_normalize_input(raw.get("normalize_input", True)),
        input_findings=_parse_input_findings(raw.get("input_findings", "record")),
        refusal_hold=_parse_refusal_hold(raw.get("refusal_hold")),
        drift_memory=_parse_drift_memory(raw.get("drift_memory", _UNSET)),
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

