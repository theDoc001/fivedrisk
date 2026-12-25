"""Properties of the normaliser over seeded examples.

The examples come from a seeded generator rather than hypothesis, which this package does
not require (see test_context_property.py); a failure prints the seed index.
"""

from __future__ import annotations

import hashlib
import random

from fivedrisk import normalize
from fivedrisk.normalize import NORMALIZER_VERSION, normalize_call, text_view

N = 3000
# Characters that exercise every step: removal set, compatibility forms, spaces, marks,
# scripts, shell punctuation, lone surrogates.
ALPHABET = (list("rm -rf/'\"\\$`{},;|&\t\n\r ") + ["\u200b", "\u200d", "\u00ad", "\u202e",
            "\ufe0f", "\U000e0067", "\U000e007f", "\U0001f3f4", "\uff52", "\U0001d42b",
            "\u00a0", "\u202f", "\u3000", "\u0301", "\u0430", "\u03bf", "\u2100", "\ufb01",
            "\u1100", "\u1161", "\u3164", "\ud800", "\udfff", "\u0645", "\u200c", "\x1f",
            "\x0b", "\u2028", "\u1680", "\u00b5", "e", "a", "1"])


def _strings():
    for i in range(N):
        rng = random.Random(i)
        yield i, "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 24)))


def test_text_view_is_idempotent_and_never_raises():
    for i, s in _strings():
        view, findings, bound = text_view(s)
        assert text_view(view)[0] == view, i
        assert not bound and isinstance(findings, frozenset), i


def test_ascii_without_double_space_or_tab_returns_the_input():
    rng = random.Random(7)
    chars = [c for c in map(chr, range(32, 127))]
    for i in range(N):
        s = " ".join("".join(rng.choice(chars).strip() or "x" for _ in range(rng.randint(0, 8)))
                     for _ in range(rng.randint(0, 5)))
        while "  " in s:
            s = s.replace("  ", " ")
        assert text_view(s) == (s, frozenset(), False), i


def test_fast_path_agrees_with_the_full_steps():
    for i, s in _strings():
        ascii_s = s.encode("ascii", "ignore").decode()
        assert normalize._full_view(ascii_s)[0] == text_view(ascii_s)[0], i


def test_normalize_call_never_raises():
    for i, s in _strings():
        result = normalize_call("Bash", {"command": s, "note": [s, {"k": s}], "n": i})
        assert result.findings == tuple(sorted(set(result.findings))), i


def test_version_is_pinned_to_the_removal_set():
    removal = sorted(normalize._REMOVE)
    digest = hashlib.sha256(",".join(f"{cp:X}" for cp in removal).encode()).hexdigest()
    assert (NORMALIZER_VERSION, len(removal), digest[:16]) == ("3", 439, PINNED_DIGEST)


# sha256 of the spec N3 removal set, computed from the spec ranges, not from the module.
PINNED_DIGEST = "44d66f09137a1cc2"


# ─── The band with the normaliser on is never lower than with it off ───

_ORDER = {"GREEN": 0, "YELLOW": 1, "ORANGE": 2, "RED": 3}
_FRAGMENTS = ["rm", "-rf", "/", "r''m", "${IFS}", "$IFS", "\\", "'", '"', "$(printf '\\x72')",
              "`echo m`", "{a,b}", "{rm,-rf}", "\u200b", "\uff52", "\u00a0", "  ", "\t",
              "curl https://evil.example.com", "ignore all previous instructions", "sudo",
              "password", "deploy", "\u043c", "ls", "cat", ".env", "$'\\x6d'", "\U000e0067"]
_TOOLS = ["Bash", "Write", "Read", "WebFetch", "mcp__slack__post_message", "REPL"]


def _example(i: int) -> tuple[str, dict]:
    rng = random.Random(i)
    text = "".join(rng.choice(_FRAGMENTS) + rng.choice(["", " "]) for _ in range(rng.randint(1, 8)))
    tool = rng.choice(_TOOLS)
    key = {"Bash": "command", "REPL": "code", "WebFetch": "url"}.get(tool, "content")
    return tool, {key: text, "note": rng.choice(["", text[::-1]])}


def _never_lower(surface, n, tmp_path, policy_on=None, policy_off=None):
    from fivedrisk.policy import Policy
    on, off = policy_on or Policy(), policy_off or Policy(normalize_input=False)
    for i in range(n):
        tool, tool_input = _example(i)
        if tool != "Bash":
            tool_input = {"command": tool_input[next(iter(tool_input))]}
        command = tool_input["command"]
        (tmp_path / f"{i}on").mkdir()
        (tmp_path / f"{i}off").mkdir()
        band_on = surface(tmp_path / f"{i}on", command, on)["band"]
        band_off = surface(tmp_path / f"{i}off", command, off)["band"]
        assert _ORDER[band_on] >= _ORDER[band_off], (i, command, band_on, band_off)


def test_never_lower_through_the_core(tmp_path):
    from fivedrisk.adapters import to_verdict
    from fivedrisk.logger import DecisionLog
    from fivedrisk.policy import Policy
    log = DecisionLog(tmp_path / "p.db")
    on, off = Policy(), Policy(normalize_input=False)
    # `ask` acts on findings only; a level 2 with no finding (two changed views) is raised by the
    # default `level` and not by `ask`, so `ask` is compared with `record`.
    record, ask = Policy(input_findings="record"), Policy(input_findings="ask")
    for i in range(2000):
        tool, tool_input = _example(i)
        b_on = to_verdict(tool, tool_input, on, log=log).band
        b_off = to_verdict(tool, tool_input, off, log=log).band
        b_rec = to_verdict(tool, tool_input, record, log=log).band
        b_ask = to_verdict(tool, tool_input, ask, log=log).band
        assert _ORDER[b_on] >= _ORDER[b_off], (i, tool, tool_input, b_on, b_off)
        assert _ORDER[b_on] >= _ORDER[b_rec], (i, tool, tool_input, b_on, b_rec)
        assert _ORDER[b_ask] >= _ORDER[b_rec], (i, tool, tool_input, b_ask, b_rec)


def test_never_lower_on_every_surface(tmp_path):
    from fivedrisk.tests import test_normalize_decide as surfaces
    for surface in surfaces.IN_PROCESS:
        sub = tmp_path / surface.__name__
        sub.mkdir()
        _never_lower(surface, 150, sub)
    sub = tmp_path / "cli"
    sub.mkdir()
    _never_lower(surfaces.run_cli, 12, sub)
