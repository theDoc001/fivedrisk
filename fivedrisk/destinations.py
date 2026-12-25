"""Destination parsing and the result type for the destination policy check."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class DestinationPolicyResult:
    """Outcome of a destination policy check."""

    decision: str
    reason: str
    destinations: tuple[str, ...]



def _normalize_destination(destination: str) -> str:
    """Normalize a destination into a lowercase host-ish token."""
    normalized = destination.strip().lower()
    normalized = re.sub(r"^[a-z][a-z0-9+.-]*://", "", normalized)
    normalized = normalized.split("/")[0]
    normalized = normalized.split("@")[-1]
    normalized = normalized.split(":")[0]
    return normalized


_URL_COMMAND = re.compile(r"(?i)\b(?:curl|wget)\b")
_HOST_COMMAND = re.compile(r"(?i)\b(?:ssh|scp|rsync)\b")
_QUOTE = re.compile(r"['\"]")
_RUN = re.compile(r"(?i)[a-z0-9.-]+")
_TLD_DOT = re.compile(r"(?i)\.(?=[a-z]{2})")
_LETTERS = re.compile(r"(?i)[a-z]+")
_SCHEME = re.compile(r"(?i)https?://(?=[^\s'\"<>])")
_URL_STOP = re.compile(r"[\s'\"<>]")


def _host_targets(text: str) -> list[tuple[int, int, int]]:
    """(run start, last dot, end) for each run of host characters with a `.` and two letters
    after it. A host starts anywhere in the run before that dot and ends after its letters."""
    out = []
    for run in _RUN.finditer(text):
        dots = [m.start() for m in _TLD_DOT.finditer(text, run.start() + 1, run.end())]
        if dots:
            out.append((run.start(), dots[-1], _LETTERS.match(text, dots[-1] + 1).end()))
    return out


def _url_targets(text: str) -> list[tuple[int, int, int]]:
    """The same form for each `http://` or `https://` URL: it starts at its scheme only."""
    stops = [m.start() for m in _URL_STOP.finditer(text)] + [len(text)]
    return [(m.start(), m.start() + 1, stops[bisect.bisect_left(stops, m.end())])
            for m in _SCHEME.finditer(text)]


def _after_command(text: str, command: re.Pattern, targets: list, colon: str = "") -> list[str]:
    """The first target after each command word, with at least one character and no quote
    between them, as `re.findall` returns it for `command[^'"]+?target`. One pass."""
    quotes = [m.start() for m in _QUOTE.finditer(text)]
    last = [dot for _, dot, _ in targets]       # a target starts before this position
    found, resume = [], 0
    for word in command.finditer(text):
        if word.start() < resume:
            continue
        first = word.end() + 1                   # one gap character at least
        i = bisect.bisect_right(last, first)
        if i == len(targets):
            break
        start = max(targets[i][0], first)
        q = bisect.bisect_left(quotes, word.end())
        if q < len(quotes) and quotes[q] < start:
            continue
        end = targets[i][2]
        found.append(text[start:end])
        resume = end + (1 if colon and text.startswith(colon, end) else 0)
    return found


def extract_external_destinations(tool_name: str, tool_input: Dict[str, Any]) -> list[str]:
    """Extract host destinations from runtime tool input."""
    candidates: set[str] = set()
    input_text = str(tool_input)

    # Optionally consume a userinfo segment (`user[:pass]@`) BEFORE capturing
    # the host, so `https://allowed.com@evil.com/x` resolves to `evil.com`, not the
    # allowlisted-looking `allowed.com` before the `@`.
    for match in re.findall(
        r"(?i)\b(?:https?|ssh)://(?:[a-z0-9.\-_~%!$&'()*+,;=:]+@)?([a-z0-9.-]+\.[a-z]{2,})",
        input_text,
    ):
        candidates.add(_normalize_destination(match))

    # A host or URL after `curl`/`wget` or `ssh`/`scp`/`rsync`, with no quote between: the first
    # one after each command word. `_after_command` reads the text once; the regex form of the
    # same rule (`\bcurl\b[^'"]+?(https?://...)`) rescans the rest of the text at each command
    # word, which is quadratic on a long command such as `ssh ` repeated.
    for match in _after_command(input_text, _URL_COMMAND, _url_targets(input_text)):
        candidates.add(_normalize_destination(match))

    for match in _after_command(input_text, _HOST_COMMAND, _host_targets(input_text), ":"):
        candidates.add(_normalize_destination(match))

    # D2 (dogfooding, 2026-09-10; fixed 2026-09-16). These keys used to be read only when
    # `tool_name` was literally "WebFetch" or "WebSearch". Every other integrator got no
    # structured destination extraction, and the gap was not uniform: the generic URL regex
    # above requires an alphabetic TLD, so a public host like `evil.example.com` survived a
    # custom tool name while `127.0.0.1` and `192.168.1.1` did not. Loopback and RFC1918 are
    # the class a destination control most exists to catch, so the control was blindest
    # exactly where it mattered. The key NAMES are the signal, not the tool's name.
    for key in ("url", "urls", "domain", "domains", "host", "hosts"):
        value = tool_input.get(key)
        if isinstance(value, str):
            candidates.add(_normalize_destination(value))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str):
                    candidates.add(_normalize_destination(item))

    return sorted(value for value in candidates if value)
