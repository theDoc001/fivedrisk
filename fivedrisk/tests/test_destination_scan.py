"""The destination scan reads a long command in time that grows with its length, and finds the
same hosts as the regular expressions it replaced."""

from __future__ import annotations

import random
import re
import time

import pytest

from fivedrisk.destinations import extract_external_destinations

# The two rules as regular expressions, as in 0.8.2. They rescan the rest of the text at each
# command word, so they are only run here on short text.
_URL_RULE = r"(?i)\b(?:curl|wget)\b[^'\"]+?(https?://[^\s'\"<>]+)"
_HOST_RULE = r"(?i)\b(?:ssh|scp|rsync)\b[^'\"]+?([a-z0-9.-]+\.[a-z]{2,}):?"
_PIECES = ["ssh", "scp", "rsync", "curl", "wget", " ", "  ", "-o", "x", "a.b", "h.io", "e.com",
           "host.example.com", "http://", "https://", "'", '"', ":", "/", "@", "u@h.dev", "-",
           ".", "ab", "Ssh", "CURL", "\n", "|", "tee", "<", ">", "1.2.3.4", "x.y.zz", "K"]


def _expected(text: str) -> list[str]:
    from fivedrisk.destinations import _normalize_destination
    found = {_normalize_destination(m) for m in re.findall(_URL_RULE, text)}
    found |= {_normalize_destination(m) for m in re.findall(_HOST_RULE, text)}
    found |= {_normalize_destination(m) for m in re.findall(
        r"(?i)\b(?:https?|ssh)://(?:[a-z0-9.\-_~%!$&'()*+,;=:]+@)?([a-z0-9.-]+\.[a-z]{2,})", text)}
    return sorted(value for value in found if value)


def test_the_scan_finds_what_the_regular_expressions_found():
    rng = random.Random(82)
    for _ in range(20_000):
        text = "".join(rng.choice(_PIECES) for _ in range(rng.randint(1, 14)))
        # str(tool_input) quotes the command; read the bare text the same way on both sides.
        got = extract_external_destinations("Bash", {"command": text})
        assert got == _expected(str({"command": text})), repr(text)


@pytest.mark.parametrize("unit", ["ssh ", "ssh -o ", "ssh -o X=y host ", "ssh -p 22 -i k -o A=b ",
                                  "curl ", "curl curl ", "curl x | tee a ", "scp a ",
                                  "rsync -e ssh ", "wget ", "ssh a" + "b" * 50 + " ",
                                  "ssh -o x ssh -o x ", "ssh a.b" + "c" * 40 + " ", "http://",
                                  "curl http://", "https://a.io", "ssh a.io"])
def test_the_scan_is_fast_on_a_long_command(unit):
    text = (unit * (100_000 // len(unit) + 1))[:100_000]
    start = time.process_time()
    extract_external_destinations("Bash", {"command": text})
    assert time.process_time() - start < 1.0, unit
