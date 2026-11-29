"""Read one Bash command the way a POSIX shell reads it, without running anything.

Quote removal, `${IFS}` as a space, other expansions as empty, simple brace lists, one round
of escape decoding in `$'...'` and in `printf` and `echo` arguments, and `$(...)` or a
backquote pair whose whole body is a literal `printf` or `echo`. Out of scope: assignment,
arithmetic, `eval`, aliases, decoding pipelines, anything that needs execution.
"""

from __future__ import annotations

import itertools
import re
from typing import Optional

COMMAND_LIMIT = 100_000   # characters
BRACE_LISTS = 16
BRACE_ITEMS = 64
SUBSTITUTIONS = 32        # substitutions replaced by their output
NESTING = 32              # nested substitutions
GROWTH = 4                # view length at most 4 times the command

_TRIGGERS = ("'", '"', "\\", "$", "`", "{")
_SEPARATORS = frozenset(";|&\n()<>")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FLAGS = re.compile(r"-[neE]+")
_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
           "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}"
                     r"|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", re.S)


class _Bound(Exception):
    pass


def _alnum(ch: str) -> bool:
    return ch.isascii() and ch.isalnum()


class _State:
    def __init__(self, raw: str) -> None:
        self.found: set = set()
        self.substitutions = 0
        self.depth = 0
        self.budget = GROWTH * len(raw)
        self.no_brace: dict[str, int] = {}


# ─── Escapes ─────────────────────────────────────────────────────

def _decode(text: str, st: _State) -> str:
    if "\\" not in text:
        return text

    def one(m: "re.Match[str]") -> str:
        body = m.group(1)
        if len(body) == 1 and body in _SIMPLE:
            return _SIMPLE[body]
        if body[0] in "xuU" and len(body) > 1:
            cp = int(body[1:], 16)
        elif body[0] in "01234567":
            cp = int(body, 8)
        else:
            return m.group(0)
        if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            return m.group(0)
        if _alnum(chr(cp)):
            st.found.add("shell_escape_letters")
        return chr(cp)

    return _ESCAPE.sub(one, text)


# ─── Brace lists (before every other step, as the shell does) ───

def _skip_quoted(s: str, i: int) -> int:
    """Index after the quoted part that starts at s[i]; the end of s if it is not closed."""
    n = len(s)
    if s[i] == "'" and not (i and s[i - 1] == "$"):
        j = s.find("'", i + 1)
        return n if j < 0 else j + 1
    k = i + 1
    while k < n and s[k] != s[i]:
        k += 2 if s[k] == "\\" else 1
    return min(k + 1, n)


def _brace_pairs(word: str) -> dict[int, int]:
    """Matching unquoted braces of one word, in one pass: {open index: close index}."""
    pairs, stack, i, n = {}, [], 0, len(word)
    while i < n:
        c = word[i]
        if c in "'\"":
            i = _skip_quoted(word, i)
            continue
        if c == "\\":
            i += 2
            continue
        if c == "{":
            stack.append(i)
        elif c == "}" and stack:
            pairs[stack.pop()] = i
        i += 1
    return pairs


def _brace_lists(word: str) -> list[tuple[int, int]]:
    """(start, end) of each expandable `{a,b}` in one raw word."""
    if "{" not in word or "," not in word:
        return []
    pairs, spans, i, n = _brace_pairs(word), [], 0, len(word)
    while i < n:
        j = pairs.get(i)
        if j is None:
            i += 1
            continue
        body = word[i + 1:j]
        if i and word[i - 1] == "$":
            pass  # a parameter expansion, not a list
        elif "," in body and ".." not in body and not set(body) & set("{'\"\\"):
            spans.append((i, j))
        i = j + 1  # a nested list stays text, its inner lists too
    return spans


def _expand_word(word: str, spans: list[tuple[int, int]], st: _State) -> str:
    pieces, lists, last = [], [], 0
    for start, end in spans:
        pieces.append(word[last:start])
        lists.append(word[start + 1:end].split(","))
        last = end + 1
    pieces.append(word[last:])
    if any(len(items) > BRACE_ITEMS for items in lists):
        raise _Bound
    combos = 1
    for items in lists:
        combos *= len(items)
    fixed = sum(map(len, pieces))
    length = combos * fixed + combos - 1 + sum(
        sum(map(len, items)) * (combos // len(items)) for items in lists)
    if length > st.budget:
        raise _Bound
    words = []
    for choice in itertools.product(*lists):
        words.append(pieces[0] + "".join(c + p for c, p in zip(choice, pieces[1:])))
    return " ".join(words)


def _braces(s: str, st: _State) -> str:
    out, i, n, start, command_position, count = [], 0, len(s), 0, True, 0

    def word_end(end: int) -> None:
        nonlocal command_position, count
        word = s[start:end]
        spans = _brace_lists(word)
        if spans:
            count += len(spans)
            if count > BRACE_LISTS:
                raise _Bound
            if command_position:
                st.found.add("shell_brace_command")
            word = _expand_word(word, spans, st)
        out.append(word)
        command_position = False

    while i < n:
        c = s[i]
        if c in " \t" or c in _SEPARATORS or c == "`":
            if i > start:
                word_end(i)
            out.append(c)
            if c in ";|&\n(`":
                command_position = True
            i += 1
            start = i
        elif c in "'\"":
            i = _skip_quoted(s, i)
        elif c == "\\":
            i += 2
        else:
            i += 1
    if n > start:
        word_end(n)
    return "".join(out)


# ─── Scanner ─────────────────────────────────────────────────────

def _find_close(s: str, i: int) -> int:
    """Index of the `)` closing a substitution whose body starts at s[i]; len(s) if none."""
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c in "'\"":
            i = _skip_quoted(s, i)
            continue
        if c == "\\":
            i += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def _find_backquote(s: str, i: int) -> int:
    n = len(s)
    while i < n and s[i] != "`":
        i += 2 if s[i] == "\\" else 1
    return min(i, n)


class _Word:
    def __init__(self) -> None:
        self.chars: list[str] = []
        self.marks: list[tuple[str, int]] = []   # (finding, position) between two characters
        self.literal = True
        self.started = False

    def mark(self, finding: str) -> None:
        self.marks.append((finding, len(self.chars)))
        self.started = True


def _empty_pair(s: str, open_at: int, close_at: int, st: _State) -> None:
    if close_at == open_at + 1 or (s[open_at] == "$" and close_at == open_at + 2):
        before = s[open_at - 1] if open_at else ""
        after = s[close_at + 1] if close_at + 1 < len(s) else ""
        if (before and _alnum(before)) or (after and _alnum(after)):
            st.found.add("shell_quote_in_word")


def _dollar(s: str, i: int, w: _Word, st: _State) -> int:
    """Read the expansion at s[i] == '$' into the word; return the next index."""
    nxt = s[i + 1:i + 2]
    if s[i + 1:i + 3] == "((":
        w.chars.append("$((")
        return i + 3
    if nxt == "(":
        end = _find_close(s, i + 2)
        w.chars.append(_substitute(s[i + 2:end], "$(", ")" if end < len(s) else "", st))
        w.literal = False
        return end + 1
    if nxt == "{":
        end = s.find("}", i + 2) if i < st.no_brace.get(s, i + 1) else -1
        if end < 0:
            st.no_brace[s] = i  # no `}` after i: later `${` in s are unclosed too
            w.chars.append("${")
            return i + 2
        name, after = s[i + 2:end], end + 1
    elif nxt and nxt in "@*123456789":
        name, after = nxt, i + 2
    else:
        m = _NAME.match(s, i + 1)
        if not m:
            w.chars.append("$")
            return i + 1
        name, after = m.group(), m.end()
    w.literal = False
    if name.startswith("IFS") and (nxt == "{" or name == "IFS"):
        st.found.add("shell_ifs")
        w.chars.append(" ")
    else:
        w.mark("shell_expansion_in_word")
    return after


def _backquote(s: str, i: int, w: _Word, st: _State) -> int:
    end = _find_backquote(s, i + 1)
    w.chars.append(_substitute(s[i + 1:end], "`", "`" if end < len(s) else "", st))
    w.literal = False
    return end + 1


def _double(s: str, i: int, w: _Word, st: _State) -> int:
    """Read a double-quoted part that opens at s[i]; return the index after it."""
    w.mark("shell_quote_in_word")
    k, n = i + 1, len(s)
    while k < n and s[k] != '"':
        c = s[k]
        if c == "\\" and k + 1 < n and s[k + 1] in '$`"\\\n':
            if s[k + 1] != "\n":
                w.chars.append(s[k + 1])
            k += 2
        elif c == "$":
            k = _dollar(s, k, w, st)
        elif c == "`":
            k = _backquote(s, k, w, st)
        else:
            w.chars.append(c)
            k += 1
    _empty_pair(s, i, k, st)
    w.mark("shell_quote_in_word")
    return k + 1


def _scan(s: str, st: _State) -> list:
    """Segments of one command: ["word", text, literal], ["space", text] or ["sep", text]."""
    segments: list = []
    w = _Word()

    def flush() -> None:
        nonlocal w
        if w.started or w.chars:
            text = "".join(w.chars)
            for finding, pos in w.marks:
                if 0 < pos < len(text) and _alnum(text[pos - 1]) and _alnum(text[pos]):
                    st.found.add(finding)
            segments.append(["word", text, w.literal])
        w = _Word()

    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t":
            flush()
            segments.append(["space", c])
            i += 1
        elif c in _SEPARATORS:
            flush()
            segments.append(["sep", c])
            i += 1
        elif c == "'":
            end = s.find("'", i + 1)
            end = n if end < 0 else end
            _empty_pair(s, i, end, st)
            w.mark("shell_quote_in_word")
            w.chars.append(s[i + 1:end])
            w.mark("shell_quote_in_word")
            i = end + 1
        elif c == '"':
            i = _double(s, i, w, st)
        elif c == "$" and s[i + 1:i + 2] == "'":
            end = i + 2
            while end < n and s[end] != "'":
                end += 2 if s[end] == "\\" else 1
            end = min(end, n)
            _empty_pair(s, i, end, st)
            w.mark("shell_quote_in_word")
            w.chars.append(_decode(s[i + 2:end], st))
            w.mark("shell_quote_in_word")
            i = end + 1
        elif c == "$" and s[i + 1:i + 2] == '"':
            i = _double(s, i + 1, w, st)
        elif c == "$":
            i = _dollar(s, i, w, st)
        elif c == "`":
            i = _backquote(s, i, w, st)
        elif c == "\\":
            if s[i + 1:i + 2] != "\n":
                w.mark("shell_quote_in_word")
                w.chars.append(s[i + 1:i + 2] or "\\")
            i += 2
        else:
            w.chars.append(c)
            i += 1
    flush()
    return segments


# ─── printf, echo, and the view ─────────────────────────────────

def _printf(args: list[str], st: _State) -> Optional[str]:
    if not args:
        return None
    fmt, rest, out, size = _decode(args[0], st), list(args[1:]), [], 0
    while True:
        used, k = 0, 0
        while k < len(fmt):
            if fmt[k] != "%":
                out.append(fmt[k])
                k += 1
                continue
            conv = fmt[k + 1:k + 2]
            if conv == "%":
                out.append("%")
            elif conv in ("s", "b"):
                arg = rest.pop(0) if rest else ""
                used += 1
                out.append(_decode(arg, st) if conv == "b" else arg)
            else:
                return None
            k += 2
        size += len(fmt)
        if size > st.budget:
            raise _Bound
        if not rest or not used:
            return "".join(out)


def _echo(args: list[str], st: _State) -> str:
    k, newline = 0, True
    while k < len(args) and _FLAGS.fullmatch(args[k]):
        newline = newline and "n" not in args[k]
        k += 1
    return _decode(" ".join(args[k:]), st) + ("\n" if newline else "")


def _resolve(segments: list, st: _State) -> Optional[str]:
    words = [seg for seg in segments if seg[0] != "space"]
    if not words or any(seg[0] != "word" or not seg[2] for seg in words):
        return None
    name, args = words[0][1], [seg[1] for seg in words[1:]]
    if name == "printf":
        return _printf(args, st)
    if name == "echo":
        return _echo(args, st)
    return None


def _render(segments: list, st: _State) -> str:
    """Join the segments; decode the arguments of a `printf` or `echo` command once."""
    first, decoding, out = True, False, []
    for seg in segments:
        if seg[0] == "sep":
            first, decoding = True, False
        elif seg[0] == "word":
            if first:
                first, decoding = False, seg[1] in ("printf", "echo")
            elif decoding:
                seg = [seg[0], _decode(seg[1], st)]
        out.append(seg[1])
    return "".join(out)


def _substitute(body: str, opener: str, closer: str, st: _State) -> str:
    st.depth += 1
    if st.depth > NESTING:
        raise _Bound
    segments = _scan(body, st)
    output = _resolve(segments, st)
    st.depth -= 1
    if output is None:
        return opener + _render(segments, st) + closer
    st.substitutions += 1
    if st.substitutions > SUBSTITUTIONS:
        raise _Bound
    return output.rstrip("\n")


def shell_view(command: str) -> tuple[str, frozenset[str], bool]:
    """(view, findings, bound). At a bound the view is the command and nothing is read."""
    if len(command) > COMMAND_LIMIT:
        return command, frozenset(), True
    if not any(t in command for t in _TRIGGERS):
        return command, frozenset(), False
    st = _State(command)
    try:
        view = _render(_scan(_braces(command, st), st), st)
        if len(view) > st.budget:
            raise _Bound
    except _Bound:
        return command, frozenset(), True
    return view, frozenset(st.found), False
