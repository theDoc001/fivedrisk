"""Destination parsing and the result type for the destination policy check."""

from __future__ import annotations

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


def extract_external_destinations(tool_name: str, tool_input: Dict[str, Any]) -> list[str]:
    """Extract host destinations from runtime tool input."""
    candidates: set[str] = set()
    input_text = str(tool_input)

    # M8: optionally consume a userinfo segment (`user[:pass]@`) BEFORE capturing
    # the host, so `https://allowed.com@evil.com/x` resolves to `evil.com`, not the
    # allowlisted-looking `allowed.com` before the `@`.
    for match in re.findall(
        r"(?i)\b(?:https?|ssh)://(?:[a-z0-9.\-_~%!$&'()*+,;=:]+@)?([a-z0-9.-]+\.[a-z]{2,})",
        input_text,
    ):
        candidates.add(_normalize_destination(match))

    # P0 (audit O1): the gap between the command and the URL/host is `[^'"]+?` — NOT
    # `(?:[^'"]|\s)+?`. The `|\s` branch was redundant (whitespace ∉ {', "} so it is already in
    # `[^'"]`) but its ambiguous overlap caused exponential backtracking on a long whitespace run
    # (measured 5.7s at 24 spaces after `curl`), freezing the gate. Dropping it is provably
    # language-identical and unambiguous. See test_redos_destination_extraction.
    for match in re.findall(r"(?i)\b(?:curl|wget)\b[^'\"]+?(https?://[^\s'\"<>]+)", input_text):
        candidates.add(_normalize_destination(match))

    for match in re.findall(r"(?i)\b(?:ssh|scp|rsync)\b[^'\"]+?([a-z0-9.-]+\.[a-z]{2,}):?", input_text):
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
