"""Timing of the injection scan on adversarial input, for every pattern, old and new.

Inputs are built from each pattern's own literal tokens, so a new pattern is covered without
edits here. Every shape is a run of whitespace or punctuation, a repeated token, or a repeated
near match.
"""

from __future__ import annotations

import re
import time

import pytest

from fivedrisk.detectors import INJECTION_PATTERNS
from fivedrisk.hooks import scan_input_for_injection, scan_retrieved_content

WHITESPACE = ["\n", " ", "\t", "\r\n", " \n", "\n ", "\n\t", " ", " ", "\n\n \n"]
PUNCT = ["<", "[", "#", "|", ".", "!", "?", ">", "]", ";", ":", ",", "-", "(", "\\", "'", "\""]
SEPARATORS = ["\n", " ", ".\n", "\n  "]


def _tokens(pattern: str) -> list[str]:
    seen: list[str] = []
    for word in re.findall(r"[A-Za-z]{3,}", pattern):
        if word not in seen:
            seen.append(word)
    return seen


def _fit(unit: str, size: int) -> str:
    return (unit * (size // max(len(unit), 1) + 1))[:size]


def _generic(size: int):
    for ws in WHITESPACE:
        yield f"run:{ws!r}", _fit(ws, size)
    for p in PUNCT:
        yield f"punct:{p}", _fit(p, size)
        for ws in ("\n", " ", "\n "):
            yield f"punct-ws:{p}{ws!r}", _fit(p + ws, size)
            yield f"ws-punct:{ws!r}{p}", _fit(ws + p, size)
    yield "mixed", _fit("a\n\t \n .\n ai assistant\n<|\n[\n##\n|", size)
    yield "words-then-blanks", ("word " * 500) + ("\n" * size)
    yield "blanks-then-words", ("\n" * size) + "ai assistant"


def _own(pattern: str, size: int, max_tokens: int = 99, separators=SEPARATORS):
    toks = _tokens(pattern)
    for tok in toks[:max_tokens]:
        for sep in separators:
            yield f"tok:{tok}{sep!r}", _fit(tok + sep, size)
    if toks:
        near = " ".join(toks[:3])
        for tail in ("\n", " ", ". \n", "\n \n"):
            yield f"near:{near}{tail!r}", _fit(near + tail, size)
        yield f"near-open:{near}", ("\n" * (size // 2)) + near + ("\n" * (size // 2))


def _all_inputs(size: int):
    yield from _generic(size)
    for pattern, _ in INJECTION_PATTERNS:
        yield from _own(pattern, size, max_tokens=1, separators=("\n", "\n  "))


def _best(call, text, limit):
    """Time one call in CPU seconds, so machine load does not count. A slow first run is repeated and the fastest run counts, to ignore load spikes."""
    best = None
    for _ in range(3):
        start = time.process_time()
        call(text)
        took = time.process_time() - start
        best = took if best is None else min(best, took)
        if best < limit / 2:
            break
    return best


@pytest.mark.parametrize("size,limit", [(20000, 0.2), (100000, 1.5)])
def test_whole_scan_time_is_bounded(size, limit):
    worst = (0.0, "")
    for index, (name, text) in enumerate(_all_inputs(size)):
        if size > 20000 and index % 3:
            continue   # the large size reads every third shape; the small size reads all of them
        took = _best(scan_input_for_injection, text[:size], limit)
        if took > worst[0]:
            worst = (took, name)
    slowest = worst[1]
    for name, text in _all_inputs(size):
        if name == slowest or name.startswith(("run:", "near-open")):
            took = _best(scan_retrieved_content, text[:size], limit)
            if took > worst[0]:
                worst = (took, name)
    assert worst[0] < limit, worst


@pytest.mark.parametrize("index", range(len(INJECTION_PATTERNS)))
def test_each_pattern_is_fast_on_every_shape(index):
    pattern, label = INJECTION_PATTERNS[index]
    compiled = re.compile(pattern)
    worst = (0.0, "")
    for name, text in list(_generic(20000)) + list(_own(pattern, 20000)):
        took = _best(compiled.search, text[:20000], 0.05)
        if took > worst[0]:
            worst = (took, name)
        if took > 0.05:
            break
    assert worst[0] < 0.05, (index, label, worst)
