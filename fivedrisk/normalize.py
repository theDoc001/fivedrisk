"""Normalized copies of a tool call's input, read beside the raw input on the deny path.

A view can only add a match. Checks that allow, exempt or bind read the raw input, and the
tool always receives the raw input. See docs/input-normalization.md.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Optional

from .shell_view import shell_view

NORMALIZER_VERSION = "3"
TEXT_LIMIT = 1_000_000   # characters across all string values of one call
DEPTH_LIMIT = 32         # nested containers, the tool_input dict included

# Invisible and format characters. Written out, not derived from unicodedata at import:
# the plugin imports this module once per call. Changing the set changes NORMALIZER_VERSION.
_REMOVE_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x2064), (0x2066, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE007F), (0xE0100, 0xE01EF),
)
_REMOVE = {cp: None for lo, hi in _REMOVE_RANGES for cp in range(lo, hi + 1)}
_REMOVE_RUN = re.compile("[" + "".join(f"\\U{lo:08x}-\\U{hi:08x}" for lo, hi in _REMOVE_RANGES)
                         + "]+")
# Horizontal white space: str.isspace() and not a line break as str.splitlines() reads one.
_HSPACE = " \t\x1f\u1680\u2000-\u200a\u202f\u205f\u3000\u00a0"
_FOLD = re.compile(f"[{_HSPACE}]{{2,}}|[\t\x1f\u1680\u2000-\u200a\u202f\u205f\u3000\u00a0]")
_COMPAT = re.compile("[\uff01-\uff5e\U0001d400-\U0001d7ff]")
_WORD = re.compile(r"[^\W_]+")
_TAG_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]+\U000e007f")
_TAG = re.compile("[\U000e0000-\U000e007f]")
_CONFUSABLE_SCRIPTS = frozenset({"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})
# Levels 2 and 3 read only command fields: `Bash.command` and these keys of any tool, the
# script keys of the classifier. A test keeps the two lists equal.
_CODE_KEYS = ("code", "script")
_LEVEL3 = frozenset({"invisible_in_word", "bidi_override", "tag_characters", "mixed_script"})


def _ascii_alnum(ch: str) -> bool:
    folded = unicodedata.normalize("NFKC", ch)
    return folded.isascii() and folded.isalnum()


@lru_cache(maxsize=4096)
def _script(ch: str) -> str:
    return unicodedata.name(ch, "").split(" ", 1)[0]


def _invisible_in_word(s: str) -> bool:
    for run in _REMOVE_RUN.finditer(s):
        if set(run.group()) <= {"\u00ad", "\u2060"}:
            continue  # a soft hyphen or word joiner is a line-break control
        start, end = run.span()
        if start and end < len(s) and _ascii_alnum(s[start - 1]) and _ascii_alnum(s[end]):
            return True
    return False


def _letter_script(ch: str) -> str:
    # Read before the compatibility fold, so the micro and ohm signs stay signs.
    return "LATIN" if _ascii_alnum(ch) else _script(ch)


def _mixed_words(removed: str) -> tuple[bool, bool]:
    """(compatibility_letters, mixed_script), each a mix inside one word of the raw text."""
    compat = mixed = False
    for word in _WORD.findall(removed):
        if word.isascii():
            continue
        if not compat and _COMPAT.search(word):
            folded = [_ascii_alnum(m.group()) for m in _COMPAT.finditer(word)]
            compat = any(folded) and any(ch.isascii() and ch.isalnum() for ch in word)
        if not mixed:
            scripts = {_letter_script(ch) for ch in word if ch.isalpha()}
            mixed = "LATIN" in scripts and bool(scripts & _CONFUSABLE_SCRIPTS)
        if compat and mixed:
            break
    return compat, mixed


def _findings(raw: str) -> frozenset[str]:
    found = set()
    if _invisible_in_word(raw):
        found.add("invisible_in_word")
    if "\u202d" in raw or "\u202e" in raw:
        found.add("bidi_override")
    if _TAG.search(_TAG_FLAG.sub("", raw)):
        found.add("tag_characters")
    compat, mixed = _mixed_words(raw.translate(_REMOVE))
    if compat:
        found.add("compatibility_letters")
    if mixed:
        found.add("mixed_script")
    return frozenset(found)


def _full_view(s: str) -> tuple[str, frozenset[str]]:
    # Removal first: an invisible between a base letter and its mark blocks composition.
    view = unicodedata.normalize("NFKC", s.translate(_REMOVE)).translate(_REMOVE)
    view = _FOLD.sub(" ", view)
    return view, _findings(s)


def text_view(s: str) -> tuple[str, frozenset[str], bool]:
    """(view, findings, bound). At the bound the view is the input and nothing is read."""
    if len(s) > TEXT_LIMIT:
        return s, frozenset(), True
    if s.isascii() and "  " not in s and "\t" not in s and "\x1f" not in s:
        return s, frozenset(), False
    view, findings = _full_view(s)
    return view, findings, False


@dataclass(frozen=True)
class Normalized:
    """The views of one call that differ from its raw input, and what was found on the way."""

    views: tuple[tuple[str, dict], ...] = ()
    findings: tuple[str, ...] = ()
    bound: bool = False
    level: int = 0   # 0 to 4, see docs/input-normalization.md

    def record(self, raised: Optional[str]) -> str:
        """Canonical JSON for the audit column `input_normalization`."""
        return json.dumps({"findings": list(self.findings), "level": self.level,
                           "raised": raised,
                           "unicode": unicodedata.unidata_version,
                           "version": NORMALIZER_VERSION},
                          sort_keys=True, separators=(",", ":"))


class _Bound(Exception):
    pass


def _size(value: Any, depth: int) -> int:
    """Characters across string values; raises _Bound past a limit."""
    if isinstance(value, str):
        return len(value)
    if isinstance(value, (dict, list, tuple)) and depth > DEPTH_LIMIT:
        raise _Bound
    if isinstance(value, dict):
        return sum(_size(v, depth + 1) for v in value.values())
    if isinstance(value, (list, tuple)):
        return sum(_size(v, depth + 1) for v in value)
    return 0


def _map_strings(value: Any, found: set) -> Any:
    if isinstance(value, str):
        view, findings, _ = text_view(value)
        found |= findings
        return view
    if isinstance(value, dict):
        return {k: _map_strings(v, found) for k, v in value.items()}
    if isinstance(value, list):
        return [_map_strings(v, found) for v in value]
    if isinstance(value, tuple):
        return tuple(_map_strings(v, found) for v in value)
    return value


_BOUND = ("normalizer_bound",)


def _level(views: list, command_found: set, command_text_changed: bool, bound: bool) -> int:
    """4 at a bound; 3 for a hidden or look-alike letter in a command field; 2 for a shell
    finding, a variable command word, or a command changed by both the shell and the text
    view; 1 for any other change; else 0."""
    if bound:
        return 4
    if command_found & _LEVEL3:
        return 3
    shell = any(name not in ("text", "shell_inner") for name, _ in views)
    if any(f.startswith("shell_") or f == "variable_command_word" for f in command_found) \
            or (shell and command_text_changed):
        return 2
    return 1 if any(name != "shell_inner" for name, _ in views) or command_found else 0


def _text(tool_name: str, tool_input: dict, found: set, command_found: set) -> tuple[dict, bool]:
    """The text view of the input, and whether a command field changed in it."""
    changed, text = False, {}
    for key, value in tool_input.items():
        if isinstance(value, str) and (key in _CODE_KEYS or (key, tool_name) == ("command",
                                                                                  "Bash")):
            text[key], findings, _ = text_view(value)
            found |= findings
            command_found |= findings
            changed = changed or text[key] != value
        else:
            text[key] = _map_strings(value, found)
    return text, changed


# Inner commands. A launcher runs the command that follows its options; `eval`, a shell's
# here-string, `find -exec` and a pipe from `echo` or `printf` into a shell run their text.
# The inner view starts a new line at each such command, so a rule reads it at command position.
_LAUNCHERS = frozenset("sudo doas env command builtin exec nohup time timeout nice ionice stdbuf"
                       " setsid xargs watch caffeinate strace ltrace pkexec fakeroot nsenter"
                       " runuser unbuffer taskset chrt script eval chroot then do else elif if"
                       " while until ! { sh bash zsh dash ksh at batch proot systemd-run parallel"
                       " firejail sg flock perf ssh".split())
# Launchers whose first word after the options is not the command: a directory, a group, a
# lock file, a subcommand or a host.
_POSITIONAL = {"chroot": 1, "sg": 1, "flock": 1, "perf": 1, "ssh": 1}
# The ssh options that take an argument, so that `ssh -i key host CMD` reads `host` as the host.
_SSH_ARGUMENT = frozenset("BbcDEeFIiJLlmOopQRSWw")
_SHELLS = frozenset("sh bash zsh dash ksh at batch".split())   # each runs the text it reads
_EXEC_FLAGS = frozenset("-exec -execdir -ok -okdir".split())
_PIECE = re.compile(r"[;&|\n()`]|\d*(?:<<<|<<-?|<>|>>|>&|<&|>\||<|>)|[^ \t;&|\n()`<>]+")
_REDIRECT = re.compile(r"\d*[<>]")
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")


def _inner_starts(text: str) -> list[tuple[int, int]]:
    """(position, kind) of each inner command. Kind 1 is a word after an option, which may be
    the option's argument; kind 2 is the word after it; kind 0 is certain. Each piece of the
    text is read once."""
    starts: list[tuple[int, int]] = []
    kind = 0
    state, after_option, shell, skip, piped = "cmd", False, False, False, None
    echo, echo_arg = False, None   # where the text of this segment's echo or printf starts
    assigned, positional, launcher = False, 0, ""
    for m in _PIECE.finditer(text):
        piece, at = m.group(), m.start()
        if piece in ";&|\n()`":
            piped = echo_arg if piece == "|" else None
            state, after_option, shell, skip, echo, echo_arg = "cmd", False, False, False, False, None
            assigned = False
            continue
        if _REDIRECT.match(piece):
            if piece.endswith("<<<") and shell:
                state = "next"
            else:
                skip = True   # the next word is a file or a here-document word
            continue
        if skip:
            skip = False
            continue
        word = piece.lstrip("'\"")
        if state == "maybe":   # the word after an option's possible argument
            if word == "--":
                state = "opts"
            elif word[:1] == "-":
                state = "args"
            elif not (word[:1].isdigit() or _ASSIGNMENT.match(word)):
                state, kind = "next", 2
        if state == "opts":
            if word == "--":
                state = "next"
                continue
            if word[:1] == "-" or word[:1].isdigit() or _ASSIGNMENT.match(word):
                after_option = word[:1] == "-" and "=" not in word
                if after_option and positional and launcher == "ssh":
                    after_option, skip = False, word[-1] in _SSH_ARGUMENT
                continue
            if positional and not after_option:
                positional -= 1
                continue
            state, kind = "next", int(after_option)
        if state == "next":
            starts.append((at, kind))
            state, kind = "cmd", 0
        if state == "cmd":
            if _ASSIGNMENT.match(word):
                assigned = True
                continue
            if assigned:   # a command after assignments, which a rule reads up to eight of
                starts.append((at, 0))
                assigned = False
            name = word.rsplit("/", 1)[-1]
            if piped is not None and name in _SHELLS:
                starts.append((piped, 0))
            piped = None
            if name in _LAUNCHERS:
                state, shell, after_option = "opts", name in _SHELLS, False
                positional, launcher = _POSITIONAL.get(name, 0), name
            elif after_option:
                state, after_option = "maybe", False   # the word may be an option's argument
            else:
                state, echo = "args", name in ("echo", "printf")
            continue
        if echo and echo_arg is None:
            echo_arg = at
        if word in _EXEC_FLAGS:
            state = "next"
    return starts


def _break_lines(command: str, starts: list[int]) -> str:
    parts, last = [], 0
    for at in sorted(set(starts)):
        parts += [command[last:at], "\n"]
        last = at
    return "".join(parts) + command[last:]


def inner_views(command: str) -> list[str]:
    """The command with a line break before each inner command, read once with each word after
    an option as a command and once with the word after that; the views that differ from it."""
    starts = _inner_starts(command)
    views: list[str] = []
    for skip in (2, 1):
        view = _break_lines(command, [at for at, kind in starts if kind != skip])
        if view != command and view not in views:
            views.append(view)
    return views


def normalize_call(tool_name: str, tool_input: dict) -> Normalized:
    """Build the shell and text views of one call. Keys stay raw; the input is not changed."""
    try:
        if _size(tool_input, 1) > TEXT_LIMIT:
            return Normalized(findings=_BOUND, bound=True, level=4)
    except _Bound:
        return Normalized(findings=_BOUND, bound=True, level=4)
    found: set = set()
    views = []
    bound = False
    command = tool_input.get("command")
    if tool_name == "Bash" and isinstance(command, str):
        shell, found, bound = shell_view(command)
        found = set(found)
        if shell != command:
            views.append(("shell", {**tool_input, "command": shell}))
        if not bound:
            views += [("shell_inner", {**tool_input, "command": v}) for v in inner_views(shell)]
        if not bound:
            expanded, var_found, bound = shell_view(command, variables=True)
            found |= var_found & {"variable_command_word"}
            if not bound and expanded not in (command, shell):
                views.append(("shell_variables", {**tool_input, "command": expanded}))
                # The variable view is combined with the text view: a non-breaking space or an
                # invisible character inside a variable-expanded word is removed or folded too.
                combined = text_view(expanded)[0]
                if combined != expanded:
                    views.append(("shell_variables", {**tool_input, "command": combined}))
    if bound:
        found.add("normalizer_bound")
    command_found = set(found)
    text, command_changed = _text(tool_name, tool_input, found, command_found)
    if text != tool_input:
        views.append(("text", text))
    level = _level(views, command_found, command_changed, bound)
    return Normalized(views=tuple(views), findings=tuple(sorted(found)), bound=bound,
                      level=level)
