"""The text view: removal set, compatibility form, space folding, findings and bounds."""

from __future__ import annotations

import json
import unicodedata

import pytest

from fivedrisk.normalize import NORMALIZER_VERSION, Normalized, normalize_call, text_view

REMOVAL_RANGES = [
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x2064), (0x2066, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE007F), (0xE0100, 0xE01EF),
]


@pytest.mark.parametrize("lo,hi", REMOVAL_RANGES)
def test_every_code_point_of_the_removal_set_is_removed(lo, hi):
    for cp in range(lo, hi + 1):
        view, _, bound = text_view(f"ab{chr(cp)}cd")
        assert view == "abcd", hex(cp)
        assert not bound


@pytest.mark.parametrize("raw,expected", [
    ("\uff52\uff4d -rf /", "rm -rf /"),                 # full-width letters
    ("\U0001d42b\U0001d426 -rf", "rm -rf"),             # mathematical bold letters
    ("12\u00a0500 EUR", "12 500 EUR"),                  # no-break space
    ("12\u202f500 EUR", "12 500 EUR"),                  # narrow no-break space
    ("\u2100", "a/c"),                                  # account of
    ("\ufb01le", "file"),                               # ligature
    ("x\u00b2", "x2"),                                  # superscript two
])
def test_compatibility_form(raw, expected):
    assert text_view(raw)[0] == expected


def test_fold_keeps_line_breaks_and_folds_horizontal_runs():
    assert text_view("a \t  b\nc\t\td\r\ne")[0] == "a b\nc d\r\ne"
    assert text_view("a\u3000\u2003b")[0] == "a b"
    assert text_view("line one\n\nline two")[0] == "line one\n\nline two"


def test_removal_runs_before_composition():
    # An invisible between a base letter and its mark would block composition.
    assert text_view("e\u200b\u0301")[0] == "\u00e9"


def test_no_case_folding():
    assert text_view("RM -RF")[0] == "RM -RF"


def test_control_characters_other_than_the_set_stay():
    assert text_view("a\x07b\x00c")[0] == "a\x07b\x00c"


@pytest.mark.parametrize("raw,finding", [
    ("ig\u200bnore", "invisible_in_word"),
    ("r\u200dm", "invisible_in_word"),
    ("\uff52m", "compatibility_letters"),
    ("\U0001d42bm", "compatibility_letters"),
    ("abc\u202edcba", "bidi_override"),
    ("abc\u202ddcba", "bidi_override"),
    ("hello\U000e0068\U000e0069", "tag_characters"),
    ("p\u0430ypal", "mixed_script"),                    # Cyrillic a in a Latin word
    ("\u03bfpen", "mixed_script"),                      # Greek omicron
])
def test_each_finding_has_a_hit(raw, finding):
    assert finding in text_view(raw)[1]


@pytest.mark.parametrize("raw", [
    "co\u00adoperate",                                  # soft hyphen as a line-break hint
    "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",  # Persian with ZWNJ
    "\u0915\u094d\u200d\u0937",                          # Hindi with ZWJ
    "\U0001f468\u200d\U0001f469\u200d\U0001f467",        # emoji ZWJ family
    "\u2764\ufe0f",                                      # heart with VS16
    "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f",  # England flag
    "\u043f\u0440\u0438\u0432\u0435\u0442 hello",        # Russian word beside an English word
    "\u0391\u03b8\u03ae\u03bd\u03b1 Athens",             # Greek word beside an English word
    "a\u200b b",                                         # invisible next to a space, not in a word
    "12\u00a0500",
    "\u201cquoted\u201d \u2018text\u2019",
])
def test_near_misses_raise_no_finding(raw):
    assert text_view(raw)[1] == frozenset()


def test_ascii_fast_path_returns_the_input():
    s = "git commit -m 'fix the parser'"
    assert text_view(s) == (s, frozenset(), False)


def test_text_bound_one_string():
    s = "a" * 1_000_001
    view, findings, bound = text_view(s)
    assert bound and view == s and findings == frozenset()


def test_call_bound_total_characters():
    result = normalize_call("Write", {"a": "x\u200b" * 300_000, "b": "y" * 400_001})
    assert result.bound and result.views == ()
    assert result.findings == ("normalizer_bound",)


def test_call_at_the_limit_is_not_bound():
    result = normalize_call("Write", {"a": "x" * 999_999 + "\u200b"})
    assert not result.bound
    assert dict(result.views)["text"] == {"a": "x" * 999_999}


def test_call_bound_nesting_depth():
    value: object = "x\u200by"
    for _ in range(31):
        value = [value]
    assert not normalize_call("Write", {"k": value}).bound   # 32 containers with the dict
    assert normalize_call("Write", {"k": [value]}).bound
    deep = normalize_call("Write", {"k": [value]})
    assert deep.views == () and deep.findings == ("normalizer_bound",)


def test_call_view_copies_values_and_keeps_keys_raw():
    raw = {"pa\u200bth": "no\u200btes.txt", "items": ["\uff41", {"k": "\u00a0x"}], "n": 3}
    result = normalize_call("Write", raw)
    assert dict(result.views)["text"] == {"pa\u200bth": "notes.txt",
                                          "items": ["a", {"k": " x"}], "n": 3}
    assert raw["pa\u200bth"] == "no\u200btes.txt"      # the input is not mutated
    assert result.findings == ("invisible_in_word",)    # a lone full-width letter is no mix


def test_call_with_no_change_has_no_view():
    assert normalize_call("Read", {"path": "notes.txt"}) == Normalized()
    assert normalize_call("Read", {"path": "\u043f\u0440\u0438\u0432\u0435\u0442"}).views == ()


def test_record_is_canonical_json():
    result = normalize_call("Write", {"t": "ig\u200bnore"})
    record = json.loads(result.record("text"))
    assert record == {"findings": ["invisible_in_word"], "level": 1, "raised": "text",
                      "unicode": unicodedata.unidata_version, "version": NORMALIZER_VERSION}
    assert result.record(None) == json.dumps(
        {**record, "raised": None}, sort_keys=True, separators=(",", ":"))


def test_fold_covers_every_horizontal_space_of_this_interpreter():
    breaks = {"\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"}
    for cp in range(0x110000):
        ch = chr(cp)
        if ch.isspace() and ch not in breaks:
            assert text_view(f"a{ch}{ch}b")[0] == "a b", hex(cp)
        elif ch in breaks:
            assert ch in text_view(f"a{ch}b")[0], hex(cp)


def test_benign_fixture_shape():
    from pathlib import Path
    path = Path(__file__).parent / "fixtures" / "normalize_benign.jsonl"
    items = [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]
    assert len(items) >= 400
    assert {i["tag"] for i in items} == {"unicode", "typography", "shell"}
    assert len({i["id"] for i in items}) == len(items)


# CTO ruling 2026-11-29: the disguise is the mix inside one word, not the character itself.
@pytest.mark.parametrize("raw,finding", [
    ("ign\uff4fre", "compatibility_letters"),          # one full-width letter among ASCII
    ("p\u0430ypal", "mixed_script"),                    # one Cyrillic letter among Latin
    ("\uff50\u0430\uff59", "mixed_script"),             # full-width Latin with Cyrillic
])
def test_ruling_rows_raise_a_finding(raw, finding):
    assert finding in text_view(raw)[1]


@pytest.mark.parametrize("raw", [
    "\uff12\uff10\uff12\uff16\u5e74",                   # full-width digits before a CJK character
    "\U0001d465",                                       # a lone mathematical italic x
    "2.5\u00a0\u00b5m",                                 # micro sign stays a sign
    "10\u00a0k\u2126",                                  # ohm sign stays a sign
    "Wi\u2060Fi",                                       # word joiner inside a word
])
def test_ruling_rows_raise_no_finding(raw):
    assert text_view(raw)[1] == frozenset()
