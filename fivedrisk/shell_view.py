"""Read one Bash command the way a POSIX shell reads it, without running anything.

Out of scope: assignment, arithmetic, `eval`, aliases, decoding pipelines, and anything that
needs execution. See docs/input-normalization.md for what each step reads.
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
_CONVERSION = re.compile(r"(%.?)", re.S)
_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
           "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}"
                     r"|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", re.S)


class _Bound(Exception):
    """A bound was reached: no view, and the call is held."""


def _alnum(ch: str) -> bool:
    return ch.isascii() and ch.isalnum()


class _State:
    def __init__(self, raw: str) -> None:
        self.found, self.substitutions, self.depth, self.budget = set(), 0, 0, GROWTH * len(raw)
        self.lists = 0  # brace lists expanded in this command, nested ones included
        self.no_brace: dict[str, int] = {}


def _decode(text: str, st: _State) -> str:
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


def _quote_end(s: str, i: int, ansi: bool = False) -> int:
    """Index of the quote closing the one at s[i]; len(s) if it is not closed."""
    if s[i] == "'" and not ansi:
        j = s.find("'", i + 1)
        return len(s) if j < 0 else j
    k = i + 1
    while k < len(s) and s[k] != s[i]:
        k += 2 if s[k] == "\\" else 1
    return min(k, len(s))


def _skip_quoted(s: str, i: int) -> int:
    return _quote_end(s, i, i > 0 and s[i - 1] == "$") + 1


def _brace_pairs(word: str) -> tuple[dict[int, int], set[int]]:
    """Matching unquoted braces of one word, in one pass: {open index: close index}, and the
    opens whose own level holds an unquoted comma (a list, not a group)."""
    pairs, listed, stack, i, n = {}, set(), [], 0, len(word)
    while i < n:
        c = word[i]
        if c in "'\"\\":
            i = i + 2 if c == "\\" else _skip_quoted(word, i)
            continue
        if c == "{":
            stack.append(i)
        elif c == "}" and stack:
            pairs[stack.pop()] = i
        elif c == "," and stack:
            listed.add(stack[-1])
        i += 1
    return pairs, listed


def _split_items(body: str) -> list[str]:
    """The items of a brace list: split on unquoted commas outside nested braces."""
    items, depth, start, i, n = [], 0, 0, 0, len(body)
    while i < n:
        c = body[i]
        if c in "'\"\\":
            i = i + 2 if c == "\\" else _skip_quoted(body, i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == "," and depth == 0:
            items.append(body[start:i])
            start = i + 1
        i += 1
    return items + [body[start:]]


def _brace_lists(word: str) -> list[tuple[int, int]]:
    """(start, end) of each outermost expandable `{a,b}` in one raw word. Items may be quoted
    or hold nested lists; the quotes stay for the later quote removal."""
    if "{" not in word or "," not in word:
        return []
    (pairs, listed), spans, i, n = _brace_pairs(word), [], 0, len(word)
    while i < n:
        j = pairs.get(i)
        if j is None or i not in listed or (i and word[i - 1] == "$"):
            i += 1  # not a list here; a list may still sit inside
            continue
        spans.append((i, j))
        i = j + 1
    return spans


def _alternatives(word: str, st: _State) -> list[str]:
    """Every word a brace expansion of `word` gives, within the list, item and size bounds."""
    spans = _brace_lists(word)
    if not spans:
        return [word]
    st.lists += len(spans)
    if st.lists > BRACE_LISTS:
        raise _Bound
    pieces, lists, last = [], [], 0
    for start, end in spans:
        pieces.append(word[last:start])
        items = _split_items(word[start + 1:end])
        if len(items) > BRACE_ITEMS:
            raise _Bound
        lists.append([alt for item in items for alt in _alternatives(item, st)])
        last = end + 1
    pieces.append(word[last:])
    words, size = [], 0
    for choice in itertools.product(*lists):
        words.append(pieces[0] + "".join(c + p for c, p in zip(choice, pieces[1:])))
        size += len(words[-1]) + 1
        if size > st.budget:
            raise _Bound
    return words


def _braces(s: str, st: _State) -> str:
    out, i, n, start, command_position = [], 0, len(s), 0, True

    def word_end(end: int) -> None:
        nonlocal command_position
        word = s[start:end]
        if _brace_lists(word):
            if command_position:
                st.found.add("shell_brace_command")
            word = " ".join(_alternatives(word, st))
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
        else:
            i = i + 2 if c == "\\" else _skip_quoted(s, i) if c in "'\"" else i + 1
    if n > start:
        word_end(n)
    return "".join(out)


def _find_close(s: str, i: int) -> int:
    """Index of the `)` closing a substitution whose body starts at s[i]; len(s) if none."""
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c in "'\"\\":
            i = i + 2 if c == "\\" else _skip_quoted(s, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


class _Word:
    def __init__(self) -> None:
        # marks: (finding, position) of a quote, backslash or expansion between two characters
        self.chars, self.marks, self.literal, self.started, self.length = [], [], True, False, 0

    def add(self, text: str) -> None:
        self.chars.append(text)
        self.length += len(text)

    def mark(self, finding: str) -> None:
        self.marks.append((finding, self.length))
        self.started = True


def _empty_pair(s: str, open_at: int, close_at: int, st: _State) -> None:
    if close_at - open_at == 1 + (s[open_at] == "$"):
        if _alnum(s[open_at - 1:open_at] or " ") or _alnum(s[close_at + 1:close_at + 2] or " "):
            st.found.add("shell_quote_in_word")


def _dollar(s: str, i: int, w: _Word, st: _State) -> int:
    """Read the expansion at s[i] == '$' into the word; return the next index."""
    nxt = s[i + 1:i + 2]
    if nxt == "(" and s[i + 2:i + 3] == "(":   # arithmetic: out of scope, read as text
        w.add("$((")
        return i + 3
    if nxt == "(":
        end = _find_close(s, i + 2)
        w.add(_substitute(s[i + 2:end], "$(", ")" if end < len(s) else "", st))
        w.literal = False
        return end + 1
    if nxt == "{":
        end = s.find("}", i + 2) if i < st.no_brace.get(s, i + 1) else -1
        if end < 0:
            st.no_brace[s] = i  # no `}` after i: later `${` in s are unclosed too
            w.add("${")
            return i + 2
        name, after = s[i + 2:end], end + 1
    elif nxt and nxt in "@*123456789":
        name, after = nxt, i + 2
    else:
        m = _NAME.match(s, i + 1)
        if not m:
            w.add("$")
            return i + 1
        name, after = m.group(), m.end()
    w.literal = False
    if name.startswith("IFS") and (nxt == "{" or name == "IFS"):
        st.found.add("shell_ifs")
        w.add(" ")
    else:
        w.mark("shell_expansion_in_word")
    return after


def _ifs_end(s: str, i: int, st: _State) -> int:
    """Index after an unquoted `$IFS` or `${IFS...}` at s[i], else 0. It splits like a blank."""
    if s.startswith("${IFS", i):
        end = s.find("}", i + 2) if i < st.no_brace.get(s, i + 1) else -1
        if end < 0:
            st.no_brace[s] = i
        return end + 1
    m = _NAME.match(s, i + 1)
    return m.end() if m and m.group() == "IFS" else 0


def _backquote(s: str, i: int, w: _Word, st: _State) -> int:
    end = _quote_end(s, i, ansi=True)
    w.add(_substitute(s[i + 1:end], "`", "`" if end < len(s) else "", st))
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
                w.add(s[k + 1])
            k += 2
        elif c == "$":
            k = _dollar(s, k, w, st)
        elif c == "`":
            k = _backquote(s, k, w, st)
        else:
            w.add(c)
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
        if c in " \t" or c in _SEPARATORS:
            flush()
            segments.append(["space" if c in " \t" else "sep", c])
            i += 1
        elif c == "'" or s[i:i + 2] == "$'":
            ansi = c == "$"   # $'...' decodes escapes
            end = _quote_end(s, i + ansi, ansi)
            _empty_pair(s, i, end, st)
            w.mark("shell_quote_in_word")
            body = s[i + 1 + ansi:end]
            w.add(_decode(body, st) if ansi else body)
            w.mark("shell_quote_in_word")
            i = end + 1
        elif c == '"':
            i = _double(s, i, w, st)
        elif c == "$" and (end := _ifs_end(s, i, st)):
            st.found.add("shell_ifs")
            flush()
            segments.append(["space", " "])
            i = end
        elif c == "$":
            i = _double(s, i + 1, w, st) if s[i + 1:i + 2] == '"' else _dollar(s, i, w, st)
        elif c == "`":
            i = _backquote(s, i, w, st)
        elif c == "\\":
            if s[i + 1:i + 2] != "\n":   # backslash-newline drops
                w.mark("shell_quote_in_word")
                w.add(s[i + 1:i + 2] or "\\")
            i += 2
        else:
            w.add(c)
            i += 1
    flush()
    return segments


def _printf(args: list[str], st: _State) -> Optional[str]:
    if not args:
        return None
    fmt, rest, out, size = _decode(args[0], st), list(args[1:]), [], 0
    parts = _CONVERSION.split(fmt)            # text, conversion, text, ...
    if any(p not in ("%s", "%b", "%%") for p in parts[1::2]):
        return None
    consumes = any(p != "%%" for p in parts[1::2])
    while True:
        for k, part in enumerate(parts):
            if k % 2 == 0 or part == "%%":
                out.append(part[1:] if k % 2 else part)
            else:
                arg = rest.pop(0) if rest else ""
                out.append(_decode(arg, st) if part == "%b" else arg)
        size += len(fmt)
        if size > st.budget:
            raise _Bound
        if not rest or not consumes:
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
    return {"printf": _printf, "echo": _echo}.get(name, lambda *_: None)(args, st)


def _render(segments: list, st: _State) -> str:
    """Join the segments; decode the arguments of a `printf` or `echo` command once.

    A run of unquoted blanks is one space, as the shell splits words on it."""
    first, decoding, out = True, False, []
    for k, seg in enumerate(segments):
        if seg[0] == "space":
            if k and segments[k - 1][0] == "space":
                continue
            seg = seg[:1] + [" "]
        elif seg[0] == "sep":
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
