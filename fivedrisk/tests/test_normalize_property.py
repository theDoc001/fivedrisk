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
    assert (NORMALIZER_VERSION, len(removal), digest[:16]) == ("1", 439, PINNED_DIGEST)


# sha256 of the spec N3 removal set, computed from the spec ranges, not from the module.
PINNED_DIGEST = "44d66f09137a1cc2"
