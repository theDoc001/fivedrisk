"""Check-digit validators: Luhn, IBAN mod 97, card and IBAN candidate finders.
Moved out of policy.py; policy.py re-exports every name."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator



# ─── Deterministic check-digit validators (pure booleans, no score) ───
# The G2 pattern-floor boundary: a structural pattern may be a tier-1 hard block ONLY when a
# check digit confirms the identifier is genuinely valid — otherwise a format-only match false-
# blocks ~90-99% of look-alikes (measured). These validate; they never classify or score.

def luhn(number: str) -> bool:
    """Luhn (mod-10) check-digit validity for a candidate PAN. Non-digits (spaces/dashes) are
    ignored; a sequence outside the 12-19 digit PAN range is rejected so a short/long number
    never floor-blocks.

    Digit test is ``str.isdecimal`` (Unicode category Nd), NOT ``str.isdigit``. The two differ on
    category-No characters — ``"²".isdigit()`` is True but ``int("²")`` raises, so the shipped
    ``isdigit`` form raised ValueError out of a hard floor on any superscript-bearing input (a
    crash in a gate, reachable from user text). Nd is also exactly what the ``\\d`` extractor
    matches, so validator and extractor now share ONE alphabet by construction — the property
    whose absence made every non-ASCII PAN invisible to the extractor while ``luhn`` accepted it.
    """
    digits = [int(c) for c in number if c.isdecimal()]
    if not 12 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_IBAN_SHAPE = re.compile(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}")


# The separators a PRINTED IBAN is actually broken on, beyond whitespace. ISO 13616 groups an IBAN
# in fours for human transcription, and what sits between the groups is whatever the source document
# used — which is very often not a space.
#
# OSS-19 2B. ``iban_mod97`` stripped ``\s`` alone, so an IBAN printed with a HYPHEN, or one carrying
# a ZERO-WIDTH character from a copy-paste out of a web page or a PDF, was rejected as malformed.
# That is a FAIL-OPEN and not a strictness: the caller's question is "is this a valid IBAN", and
# answering "no" to a valid IBAN with an invisible character in it means a value the operator can
# see is an IBAN is treated as though it were not one.
#
# The zero-width set is the load-bearing half. ZWSP/ZWNJ/ZWJ/word-joiner/BOM survive copy-paste,
# render as nothing, and are therefore invisible in every review that would otherwise catch them.
# A validator that fails open on a character no human can see fails open silently by construction.
#
# DELIBERATELY SCOPED TO THIS VALIDATOR. The PAN separator set (``_GROUP_SEPARATORS`` below) carries
# the same zero-width gap, and closing it there changes measured card false-block rates — that is
# its own pre-registered piece of work and is not smuggled in here.
_IBAN_SEPARATORS_BEYOND_WHITESPACE = frozenset(
    "-"                     # ASCII hyphen-minus, the ordinary printed grouping
    "­‑‒–"   # soft hyphen, non-breaking hyphen, figure dash, en dash
    "​‌‍⁠﻿"  # ZWSP, ZWNJ, ZWJ, word-joiner, ZWNBSP/BOM
)
# ``\s`` is KEPT as well as, never instead of: it reaches Unicode spaces (U+2000-2006, U+205F,
# U+3000, U+1680) that an explicit set would quietly drop, and narrowing the validator while
# widening it is exactly the kind of trade nobody notices.
_IBAN_STRIP = re.compile(
    "[\\s" + re.escape("".join(sorted(_IBAN_SEPARATORS_BEYOND_WHITESPACE))) + "]")

# The same alphabet, as an EXTRACTOR class. One character run between printed groups, horizontal
# whitespace OR one of the separators above. Line breaks stay excluded: an IBAN ending a line and
# joined to an uppercase token on the next is the bleed the uppercase/contiguous split exists to
# prevent. Run capped at ``_MAX_SEPARATOR_RUN`` (2) — longer is column padding in a laid-out table,
# not a printed IBAN's grouping.
_IBAN_SEP_CLASS = ("(?:[^\\S\\r\\n]|["
                   + re.escape("".join(sorted(_IBAN_SEPARATORS_BEYOND_WHITESPACE))) + "])")
_IBAN_CANDIDATE_UPPER = r"[A-Z]{2}[0-9]{2}(?:" + _IBAN_SEP_CLASS + r"{0,2}[A-Z0-9]){10,30}"


def iban_mod97(iban: str) -> bool:
    """ISO 13616 IBAN mod-97 validity.

    Whitespace, printed group separators (hyphen and dash forms) and zero-width characters are
    stripped, and the value is case folded; a value whose shape is not a well-formed IBAN (or whose
    mod-97 remainder != 1) is rejected.
    """
    s = _IBAN_STRIP.sub("", iban).upper()
    if not _IBAN_SHAPE.fullmatch(s):
        return False
    rearranged = s[4:] + s[:4]
    return int("".join(str(int(ch, 36)) for ch in rearranged)) % 97 == 1


# Unicode decimal digits (Nd), NOT ``[0-9]`` — the validator's alphabet. An ASCII-only extractor
# in front of a Unicode-aware validator is a silent fail-open: a PAN typed on a CJK-locale form or
# an IME (fullwidth U+FF10-19, Arabic-Indic U+0660-69) yielded ZERO candidates and walked through a
# tier-1 floor with no tooling at all.
_DIGIT_GROUP = re.compile(r"\d+")

# A printed PAN's group separator is whatever the source document used. ``luhn`` ignores every
# one of these; the extractor previously linked groups on exactly one of ``" "`` or ``"-"``, so a
# PAN pasted out of Word, a PDF, an HTML email or a spreadsheet cell (NBSP, thin space,
# non-breaking hyphen, en dash, tab, newline) or merely typed with a double space silently missed.
# Same root class as the alphabet gap: the validator was strictly more permissive than the
# extractor, and the extractor is the gate.
_GROUP_SEPARATORS = frozenset(
    " -"                                            # ASCII space / hyphen-minus
    "\t\n\r\f\v"                                    # spreadsheet cell, wrapped line, email body
    "     ⁠"          # NBSP, figure/thin/hair/narrow-NBSP, word-joiner
    "­‑‒–"                      # soft hyphen, non-breaking hyphen, figure/en dash
)
# A separator RUN longer than this is a layout gap (column padding), not a printed PAN's grouping.
# 2 admits the ordinary double space without letting an aligned table become one digit chain.
_MAX_SEPARATOR_RUN = 2

# Cheap first-character prune for :func:`_iin_plausible` — every issuer range below starts 2-6.
_IIN_LEAD = frozenset("23456")

# The group widths a payment card is actually PRINTED in. Card-scheme print grouping is a CLOSED
# set, and that closure is the structural fact this module had not been using: an EMBEDDED window
# asserts "a card number is typed here, next to something else", so the window must be SHAPED like
# a printed card — not merely be a Luhn-valid run of digits. The old form accepted every
# group-subsequence in [12,19], which is why the false-block rate scaled with chain length: a
# 12-group chain offers 19 windows, each clearing Luhn ~1-in-10.
_PAN_PRINT_GROUPINGS = frozenset({
    (4, 4, 4, 4),        # 16 — Visa, Mastercard, Discover, JCB, UnionPay-16
    (4, 4, 4, 4, 3),     # 19 — Visa-19, UnionPay-19
    (4, 6, 5),           # 15 — American Express
    (4, 6, 4),           # 14 — Diners Club
})

# Digits of the chain lying OUTSIDE the window. The embedded class exists to catch ONE printed
# card standing beside a short token in the same separator run — a sequence number, a batch id, an
# ISO date, a bank account number, a phone number. Past that the chain is a ledger run and a
# window cut out of its middle is not an identifier anybody printed.
#
# RAISED 8 -> 11 (2026-08-07). 8 was set to the width of an ISO date and was assumed to be the
# widest adjacent token; that assumption was wrong, and the two commonest identifiers a card is
# accidentally printed next to are both wider — a 9-digit bank account / ABA routing number and a
# 10-digit phone number. At 8 those were silently undetected for EVERY card scheme, on both
# sides, which is the shape the embedded class exists to catch. Measured cost of the raise on the
# mixed-width strata: 5 groups 0.57%, 6 groups 0.53%, 8 groups 0.17%, 12 groups 0.00% —
# Wilson95 upper 0.91%, inside the 2.00% budget. 11 is the widest token that keeps that true.
_MAX_EMBEDDED_CONTEXT_DIGITS = 11

# Lever A — ISSUER-LENGTH CONSISTENCY. IIN membership says a window starts in a published issuer
# range; it does not enforce what that range IMPLIES. Visa prints 13/16/19, Mastercard 16, Amex
# 15, Diners 14 (16/19 for the extended 36 range), JCB and UnionPay 16-19. A window whose IIN says
# Amex and whose length is 16 is not a card, and rejecting it costs no recall BY CONSTRUCTION —
# a real card satisfies its own scheme's length by definition.
#
# Deliberately a SUPERSET where a scheme's length is disputed (Diners 14/16/19, Discover 16/19,
# JCB/UnionPay 16-19). The falsifier for this lever is any recall loss on a generated PAN arm, so
# the table errs toward admitting: a narrower table would buy precision by rejecting real cards.
#
# EQUIVALENT-MUTANT NOTE (mutation audit 2026-08-07). Widening any entry to 17 or 18 kills no
# test, and cannot: no grouping in `_PAN_PRINT_GROUPINGS` sums to 17 or 18, so no embedded window
# is ever that long and those entries are unreachable. They stay because this table is a
# statement about what card SCHEMES print, not about what the extractor currently reaches — SHAPE
# owns reachability. Trimming it to the reachable lengths would silently start rejecting real
# cards the day a 17- or 18-digit grouping is added.
_ISSUER_LENGTHS: "tuple[tuple[str, tuple[int, ...]], ...]" = (
    ("visa", (13, 16, 19)),
    ("mastercard", (16,)),
    ("amex", (15,)),
    ("discover", (16, 19)),
    ("diners", (14, 16, 19)),
    ("jcb", (16, 17, 18, 19)),
    ("unionpay", (16, 17, 18, 19)),
)

# A printed card's expiry is MMYY, and it is the ONE token that corroborates rather than
# contradicts a card reading — see the CADENCE exception in :func:`_digit_run_candidates`. Only
# the month is constrained: a year range would be a threshold picked to hit a false-block number,
# and an expiry in the past is exactly what a leaked historical record contains.
_MAX_MONTH = 12


def _iin_schemes(digits: str) -> "tuple[str, ...]":
    """Which published issuer ranges a candidate's leading digits fall inside (possibly several).

    Sole owner of the IIN table. :func:`_iin_plausible` and :func:`_length_consistent` are both
    thin readings of this, so the membership test and the length test can never disagree about
    what scheme a prefix belongs to.
    """
    if len(digits) < 6:
        return ()
    p2, p3, p4, p6 = int(digits[:2]), int(digits[:3]), int(digits[:4]), int(digits[:6])
    hit = []
    if digits[0] == "4":
        hit.append("visa")
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        hit.append("mastercard")
    if p2 in (34, 37):
        hit.append("amex")
    if p4 == 6011 or p2 == 65 or 644 <= p3 <= 649 or 622126 <= p6 <= 622925:
        hit.append("discover")
    if 300 <= p3 <= 305 or p4 == 3095 or p2 == 36 or p2 in (38, 39):
        hit.append("diners")
    if 3528 <= p4 <= 3589:
        hit.append("jcb")
    if p2 == 62:
        hit.append("unionpay")
    return tuple(hit)


def _length_consistent(digits: str) -> bool:
    """Lever A. Does the candidate's LENGTH match what its own issuer range prints?

    A NARROWING CONJUNCT with zero recall cost by construction: a real card is issued at one of
    its scheme's lengths, so this can only reject windows that were never cards. Where a prefix
    falls in several ranges the union is taken, so an ambiguous prefix is never punished for the
    ambiguity.

    MEASURED PRECISION GAIN, AND IT IS SMALL — this is stated because it falsifies the
    prediction that motivated the lever. Over all 10^6 six-digit prefixes, IIN mass falls from
    28.84% to 26.84% at 16 digits: the only ranges 16 excludes are Amex (2.00%) and, on the
    narrowest defensible Diners table, Diners (3.61%). Sixteen digits is what Visa, Mastercard,
    Discover, JCB and UnionPay ALL print, so no length table can take 16-digit windows below
    23.23% and no length table can take the 16-digit floor below 10.006% x 23.23% = 2.33%. The
    lever is real and free at 13/14/15/17/18/19 digits; at 16 it cannot reach the 2.00% budget,
    and 16 is where the false-block mass lives.
    """
    lengths: "set[int]" = set()
    table = dict(_ISSUER_LENGTHS)
    for scheme in _iin_schemes(digits):
        lengths |= set(table[scheme])
    return len(digits) in lengths


def _expiry_shaped(group: str) -> bool:
    """Is this 4-digit group readable as a printed card expiry, MMYY?

    Month only (see :data:`_MAX_MONTH`). Used solely to corroborate a card reading in a
    uniform-cadence chain; never to reject one.

    EQUIVALENT-MUTANT NOTE (mutation audit 2026-08-07). Deleting the ``len(group) == 4`` test
    kills no test, and cannot: the only caller is :func:`_card_plus_expiry`, which runs only on a
    uniform chain whose window already passed SHAPE, and ``(4, 4, 4, 4)`` is the sole all-equal
    grouping in :data:`_PAN_PRINT_GROUPINGS` — so every group reaching here is 4 wide. The check
    is kept because MMYY is four digits BY DEFINITION and this predicate is named for that, not
    for its caller: without it ``"12"`` would read as a December.
    """
    return len(group) == 4 and 1 <= int(group[:2]) <= _MAX_MONTH


def _iin_plausible(digits: str) -> bool:
    """True when a candidate starts inside a published card-issuer (IIN/BIN) range.

    A NARROWING CONJUNCT, not a classifier: pure boolean, no score.
    Luhn alone accepts ~1 in 10 arbitrary digit runs; requiring a real issuer prefix cuts that
    by ~3x. Measured recall cost: 0/12000 synthetic PANs rejected across Visa, Mastercard (both
    51-55 and the 2221-2720 2-series), Amex, Discover, Diners, JCB and UnionPay — so it is
    strictly dominant over a length gate, which buys the same FP reduction only at 16 digits and
    costs 900/2400 genuine detections.

    Deliberately NOT applied to EXACT candidates (see :func:`_digit_run_candidates`): a
    private-label or unusual BIN printed as its own value must still floor-block. This gates only
    the speculative embedded windows, where the false-block mass actually lives.
    """
    return bool(_iin_schemes(digits))


def _rx_candidates(*patterns: "re.Pattern[str]") -> "Any":
    """Candidate generator built from bounded extractor patterns (no catastrophic backtracking)."""
    def _gen(text: str) -> "list[str]":
        return [m.group(0) for rx in patterns for m in rx.finditer(text)]
    return _gen


def _is_single_cadence(widths: "list[int]") -> bool:
    """Is this chain printed in ONE uniform group width, i.e. is it a single formatted reference?

    A NARROWING CONJUNCT for the embedded class (see :func:`_digit_run_candidates`), and the one
    that removes the false-block rate's scaling with chain length. Lot codes, serial numbers, GL
    account chains and employee-id runs are printed as a repeated fixed-width group; a payment
    card is printed in a grouping that TERMINATES at the card. So a window cut out of a uniform
    run is a cut through the middle of one reference, not a card standing next to something.

    NOT sufficient on its own — see :func:`_card_plus_expiry` for the one uniform chain that IS a
    card, and :func:`_digit_run_candidates` for what this conjunct cannot do.
    """
    return len(set(widths)) == 1


def _card_plus_expiry(widths: "list[int]", groups: "list[str]", i: int, j: int) -> bool:
    """Lever B. Is this uniform-cadence chain a card printed WITH ITS EXPIRY, not a reference?

    The corroborating-context lever and the CADENCE conjunct are the same problem with the sign
    flipped, and that is why they are one function. CADENCE discards a window because its
    neighbour repeats the cadence — but the strongest evidence that a digit window really is a
    printed card, the expiry date beside it, is a 4-digit token, which is exactly the card's own
    group width. So the commonest accidental card egress there is, ``4539 5787 6362 1486 0912``,
    makes the chain uniform and CADENCE throws it away. The signal and the suppressor were the
    same feature; this is the sign flip.

    The exception is a POSITIVE description of one artefact rather than a threshold: the chain is
    exactly one card grouping PLUS ONE further group, and that group reads as MMYY. Card-then-
    expiry and expiry-then-card both qualify; nothing else in a uniform chain does.

    Bounded by construction, which is the property CADENCE existed to protect. At most two windows
    are admitted and only from a 5-group chain, so this cannot reintroduce the scaling with chain
    length — a 12-group ledger run still yields nothing at all.
    """
    if len(widths) != (j - i + 1) + 1:
        return False                      # more than one group of context: a run, not an expiry
    return _expiry_shaped(groups[0] if i else groups[-1])


def _separator_links(gap: str) -> bool:
    """Do these characters BETWEEN two digit groups join them into one printed identifier?"""
    return 0 < len(gap) <= _MAX_SEPARATOR_RUN and all(c in _GROUP_SEPARATORS for c in gap)


def _digit_chains(text: str) -> "Iterator[tuple[str, list[int]]]":
    """Yield separator-linked digit runs as digits plus group-boundary offsets.

    Normalisation is 1:1 per character, so the offsets index the normalised string directly.
    """
    current: "list[str]" = []
    prev_end = -1
    for m in _DIGIT_GROUP.finditer(text):
        gap_end = m.start()
        gap_length = gap_end - prev_end
        linked = (
            bool(current)
            and 0 < gap_length <= _MAX_SEPARATOR_RUN
            and all(text[index] in _GROUP_SEPARATORS for index in range(prev_end, gap_end))
        )
        if linked:
            current.append(m.group(0))
        else:
            if current:
                yield _normalise(current)
            current = [m.group(0)]
        prev_end = m.end()
    if current:
        yield _normalise(current)


def _normalise(groups: "list[str]") -> "tuple[str, list[int]]":
    raw = "".join(groups)
    whole = raw if raw.isascii() else "".join(str(int(c)) for c in raw)
    offsets = [0]
    for g in groups:
        offsets.append(offsets[-1] + len(g))
    return whole, offsets


def _digit_run_candidates(text: str, lo: int = 12, hi: int = 19,
                          *, embedded: bool = True) -> "list[str]":
    """Candidate identifiers from one field's text, length-windowed to [lo, hi].

    TWO CLASSES, and the distinction is the whole design:

    * EXACT — the value a human reads as ONE identifier: a whole separator-linked chain
      (``4111 1111 1111 1111``), or a single digit group inside a longer chain
      (``4111111111111111`` in ``"445 4111111111111111 99"``). Grouping is presentation, so an
      exact candidate is grouping-INVARIANT by construction: the contiguous and the spaced
      rendering of one value produce the identical candidate. Measured false-block rate 0.0% at
      every chain-length stratum from 3 to 12 groups (n=1500/stratum), 0 misses on lone PANs.
    * EMBEDDED — a Luhn window spanning SOME of a longer chain (the PAN in
      ``"4111 1111 1111 1111 12"``). This is the only way to catch a PAN printed next to a
      sequence number, and it is where 100% of the false-block mass lives, because
      ``"4539 5787 6362 1486 12"`` is byte-identical whether it is (PAN, sequence) or one
      18-digit reference.

      FIVE NARROWING CONJUNCTS, all structural, all pure booleans. The first shipped already;
      the rest closed the length-scaling defect (42.2% at 12 groups -> 0.0%). The defect was
      never a threshold to tune: the rate was a function of HOW MANY windows the chain offers,
      so it had to be cut by admitting fewer windows, not by accepting fewer of them.

      1. IIN — the window starts inside a published issuer range (:func:`_iin_plausible`).
         ~3x fewer windows, 0/12000 recall cost.
      2. LENGTH — the window's length is one its own issuer range actually prints
         (:func:`_length_consistent`). Zero recall cost by construction, 0/12000 measured. Real
         but SMALL: at 16 digits it moves IIN mass only 28.84% -> 26.84%, because 16 is what
         Visa, Mastercard, Discover, JCB and UnionPay all print. See that function for why no
         length table can bring the 16-digit floor under the 2.00% budget.
      3. SHAPE — the window's group widths are a grouping a card is actually PRINTED in
         (:data:`_PAN_PRINT_GROUPINGS`). Kills every window cut at a non-card boundary; this
         alone takes 4 groups to 0.0% and 12 groups to 24.5%.
      4. CONTEXT — at most :data:`_MAX_EMBEDDED_CONTEXT_DIGITS` digits of the chain lie outside
         the window. A card printed beside a date, an account number or a phone number, not a
         window carved out of a ledger run.
      5. CADENCE — a chain whose groups ALL have the same width yields no embedded windows
         UNLESS the chain is one card grouping plus a single MMYY group
         (:func:`_card_plus_expiry`). One uniform cadence is normally one printed reference: lot
         codes, serial numbers, GL account chains and employee-id runs are formatted that way and
         cards are not. The exception exists because a card printed with its expiry is uniform by
         coincidence — an expiry is 4 digits and so is a card's group — so the unqualified rule
         discarded the commonest accidental egress there is.

      MEASURED COST, stated because every one of these is also an evasion path (a narrowing
      always is). What is NOT detected, and it is a declared limit rather than a queued fix:

      * a card in a NON-canonical grouping inside a longer chain (``"45395 78763 62148 6 12"``),
        SHAPE. The realistic instance is a 15- or 14-digit card re-cut into 4s — ``"3782 8224
        6310 005 12"`` rather than the printed ``"3782 822463 10005 12"``. In their OWN print
        groupings Amex 4-6-5, Diners 4-6-4 and Visa-19 4-4-4-4-3 miss 0/800 each, beside a
        neighbour included.
      * a card padded into the INTERIOR of a uniform-cadence chain — both sides, or a longer run
        (``"1234 4539 5787 6362 1486 5678"``). Closing this means admitting interior windows of a
        uniform chain, measured at 5.63% false-block for 5 groups, 8.00% at 6, 10.73% at 7,
        15.70% at 9 and 21.80% at 12 (n=3000/stratum) against a 2.00% budget. It is not closable
        at any price the budget allows.
      * a card between a label and its expiry, all one width (``"1111 <card> 1225"``). Widening
        the CADENCE exception from one context group to two recovers this 200/200 and costs 2.23%
        [Wilson95 2.83%] at 6 uniform groups — over budget, so it is withdrawn on the
        measurement.

      A card IS detected printed alone, contiguously, in prose, hyphenated, or beside a single
      neighbour of ANY width from 1 to 11 on either side — 132 scheme x width x side cells at
      200/200 each, which is the arm that governs. That claim was previously written as "beside
      any token of a DIFFERENT width" and it was FALSE: at ``_MAX_EMBEDDED_CONTEXT_DIGITS`` = 8
      every scheme missed every neighbour of width 9 or more, on both sides, and the recall arm
      sampled only widths 2 and 8 so it could not see it. The constant is now 11 and the arm
      sweeps 1..11.

      The embedded class is a backstop against ACCIDENTAL card egress, which is printed
      canonically. It is not, and cannot be, an anti-evasion control — an attacker who pads a
      card into a uniform run defeats it for 10 added characters, and the arithmetic above is why
      that cannot be fixed rather than an admission that it has not been.

    ``embedded=False`` yields the exact class alone — registered as ``luhn_exact`` so a deployer
    can author the precise class as a terminal block and the speculative class as an escalation,
    using the shipped per-rule :attr:`FloorRule.band`. Nothing here scores or fuses; both classes
    are independent booleans and the disposition is config, not code.

    BOUNDED WORK, WITHOUT TRUNCATION. The previous form returned early at a 256-candidate cap,
    which TRUNCATED the candidate list — a silent fail-OPEN reachable with no adversary (86
    benign order references before a PAN in one memo field, 2171 chars: 85 fired, 86 did not).
    A detection bound may degrade, refuse or escalate; it may never truncate and return False.
    The cap is gone. Work is now linear in the input: a chain of g groups yields at most
    g*(hi-lo+1) windows because the inner loop breaks past ``hi``, so no cap is needed for
    boundedness. The declared bound is the SHIPPED ``_MAX_HAYSTACK_CHARS`` (100,000 chars per
    field value), enforced fail-CLOSED in :func:`_checksum_hit` exactly as :func:`_patterns_hit`
    already does for ReDoS. Named overflow input: any single field value above that length —
    the axis fires rather than skipping the check.
    """
    out: "list[str]" = []
    for whole, offsets in _digit_chains(text):
        last = len(offsets) - 2                      # index of the final group
        widths = [offsets[k + 1] - offsets[k] for k in range(last + 1)]
        if lo <= len(whole) <= hi:
            out.append(whole)
        if last:                                     # multi-group chain: each group on its own
            for k in range(last + 1):
                if lo <= widths[k] <= hi:
                    out.append(whole[offsets[k]:offsets[k + 1]])
        if not embedded or not last:
            continue
        uniform = _is_single_cadence(widths)
        groups = [whole[offsets[k]:offsets[k + 1]] for k in range(last + 1)]
        for i in range(last + 1):
            a = offsets[i]
            if whole[a] not in _IIN_LEAD:            # cheap prune before any slicing
                continue
            for j in range(i, last + 1):
                length = offsets[j + 1] - a
                if length > hi:
                    break
                if length < lo or i == j or (i, j) == (0, last):
                    continue                         # already emitted as EXACT
                if tuple(widths[i:j + 1]) not in _PAN_PRINT_GROUPINGS:
                    continue                         # SHAPE
                if len(whole) - length > _MAX_EMBEDDED_CONTEXT_DIGITS:
                    continue                         # CONTEXT
                if uniform and not _card_plus_expiry(widths, groups, i, j):
                    continue                         # CADENCE, less its corroborated exception
                candidate = whole[a:offsets[j + 1]]
                if _iin_plausible(candidate) and _length_consistent(candidate):
                    out.append(candidate)
    return out


def _digit_run_candidates_exact(text: str, lo: int = 12, hi: int = 19) -> "list[str]":
    """The EXACT class only — see :func:`_digit_run_candidates`. Registered as ``luhn_exact``."""
    return _digit_run_candidates(text, lo, hi, embedded=False)


# Registry: validator name -> (candidate generator, boolean validator). The generator pulls
# plausibly-shaped tokens from ONE field's text; the validator confirms the check digit — so a
# ``checksum`` axis fires only on a genuinely-valid identifier. Two IBAN extractors so a
# candidate is found whether the IBAN is UPPERCASE (spaced OR contiguous — the standard printed
# form) or lowercase/contiguous, WITHOUT a case-insensitive space-tolerant pattern bleeding across
# whitespace into adjacent lowercase prose and corrupting an otherwise-valid neighbouring token
# (that bleed silently dropped the DE-corner token). iban_mod97 case-folds + strips spaces, so
# validation is case-agnostic; the split is purely about clean tokenisation (F-B: a lowercase IBAN
# now yields a candidate; the uppercase space-tolerant branch keeps spaced/cornered tokens clean).
# A lowercase-AND-spaced IBAN is out of scope (not required; documented).
#
# FALSE-POSITIVE NOTE — REWRITTEN 2026-08-06. The previous text claimed the near-zero floor was
# "a property of the COMPOSED rule (the shipped template ANDs a ``fields`` axis ..., measured
# 0-1/that)". That sentence was FALSE in three independent ways and is retained here only as the
# defect it was:
#   1. ``fields`` and ``checksum`` are ANDed INDEPENDENT predicates. An AND cannot improve the
#      conditional precision of its other conjunct. Conditional on a value sitting in a field the
#      rule scopes to, the composed rule fires at EXACTLY the bare rate — measured identical on
#      500/500 probes. ``fields`` buys EXPOSURE reduction, never PRECISION.
#   2. The denominator was wrong. 0/that was over ALL calls, not over calls the rule can fire on.
#      A 0-numerator claim over an in-scope stratum of n=0 is not quotable at all; it first
#      reaches the <=20% tier at n=16, <=10% at n=35, <=5% at n=73.
#   3. The corpus behind that figure was never committed anywhere, so the number was also
#      unreproducible: it was quoted without its artifact.
#      There is likewise no "shipped template" — ``luhn`` appears in no policy YAML in this repo.
#
# WHAT IS ACTUALLY MEASURED (2026-08-07, n=3000 per stratum, non-PAN values in a scoped field,
# report both arms or neither):
#
#   validator      4 groups  5 groups  6 groups  8 groups  12 groups | misses on valid PANs
#   luhn_exact         0.0%      0.0%      0.0%      0.0%       0.0% | 900/2400 (PAN sharing a
#                                                                    | digit chain with a neighbour)
#   luhn (before)      6.6%     13.4%     18.0%     26.4%      42.2% | 0/2400
#   luhn (now)         0.0%      0.0%      0.0%      0.0%       0.0% | 0/2400
#
# Uniform-cadence strata alone would be a self-flattering measurement (the corpus generator emits
# only those, and CADENCE targets exactly them), so the same arms were re-run on NON-uniform chains
# with widths drawn from {2,3,4,5,6}: 0.40% at 5 groups, 0.23% at 6, 0.00% at 8 and 12 (n=3000).
#
# THE RESIDUAL, which no narrowing removes. On the shape ``<3-digit id> <16 digits printed 4-4-4-4>
# <2-digit id>`` the rate is 87/3000 = 2.90% [Wilson95 2.35-3.56]. That value is byte-identical to
# (batch, PAN, qty); it is the collision the corpus proves irreducible, and 2.90% is simply
# P(Luhn) x P(IIN-plausible) = 10% x 29% for the ONE window such a chain offers. Any candidate
# class that admits even one PAN-shaped embedded window therefore has a ~2.9% false-block floor,
# which is ABOVE the 2.00% terminal-block budget. The budget is not reachable by narrowing; it is
# reachable only by admitting zero embedded windows, i.e. by ``luhn_exact``.
#
# So the two classes are a DISPOSITION choice and neither is "better":
#   luhn_exact — 0.0% everywhere. The only class that meets a terminal-block budget. Misses a
#                PAN that shares a digit chain with a neighbour (900/2400).
#   luhn       — 0.0% on uniform chains, <=0.40% on mixed chains, 2.90% on the irreducible shape.
#                0/2400 misses. Correct disposition is ESCALATION (``band:`` is per-rule).
# Authoring ``luhn`` at RED on digit-dense free text is still an outage, now a 2.9% one.
_CHECKSUM_VALIDATORS: "Dict[str, tuple[Any, Any]]" = {
    "iban_mod97": (
        _rx_candidates(
            # OSS-19 2A (2026-08-12) — EXTRACTOR/VALIDATOR PARITY. **INERT ON ITS OWN.**
            #
            # The extractor admitted exactly one ASCII space while ``iban_mod97`` strips every
            # Unicode whitespace character, so the VALIDATOR was strictly more permissive than the
            # EXTRACTOR and the extractor is the gate. Measured: an IBAN printed with a double
            # space, a tab, or an NBSP produced no candidate at all — the same root class as the
            # PAN separator gap fixed above, and a rule that cannot see its identifier does not
            # fail loudly, it simply never fires.
            #
            # WHAT THIS DOES NOT DO, AND THE MEASUREMENT THAT SAYS SO. A composed rule ANDs a
            # ``patterns`` axis with this ``checksum`` axis, and the shipped sanctions-IBAN template
            # carries the SAME single-space restriction in its pattern. So widening the extractor
            # alone changes NOTHING observable — the other conjunct still gates. 2x2 over a 20,000
            # value benign population of payment-document identifiers (EORI, MRN, VAT, tracking):
            #
            #                        pattern shipped   pattern widened
            #     extractor shipped          0.050%            0.050%
            #     extractor widened          0.050%          **0.175%**
            #
            # THE ABSOLUTE RATES ABOVE ARE NOT QUOTABLE AND ARE RECORDED HERE ONLY AS THE
            # MEASUREMENT THAT JUSTIFIED THIS CHANGE. The benign corpus that produced them no
            # longer exists and cannot be reproduced, so they are not a standing figure and must
            # not be cited outside this comment. What survives reproduction is the RATIO, 3.5x.
            # A rebuilt corpus would be authored after the result was already known, which is a
            # rationale and not a pre-registration, so rebuilding does not make these quotable
            # either; it changes what they can honestly say. A number whose corpus cannot be re-run
            # is evidence for the decision that was taken, not a property of the shipped code.
            #
            # **Neither widening alone moves the benign-fire rate; only both together** — and both
            # together is 3.5x the baseline. The pre-registered withdrawal threshold for this work
            # is *"if widening the separator class moves any existing stratum, withdraw and
            # re-scope"*, and every re-scope tried moves it too (run<=1 horizontal whitespace:
            # 0.130%, closing 6 of 7 forms; run<=2: 0.175%, closing 7 of 7). **There is no free
            # version.**
            #
            # So the TEMPLATE half is withheld pending a ruling on the trade — closing a total
            # evasion on a sanctions rule against +0.125pp benign escalation, on a rule that is now
            # tier-3 routed and therefore recoverable. This half lands because it is measured inert,
            # it removes a real validator/extractor inconsistency, and it is a precondition for both
            # the ruling and for 2B.
            #
            # ``[^\S\r\n]`` is horizontal whitespace: space, double space, tab, NBSP, thin/narrow
            # spaces. Line breaks are DELIBERATELY excluded. An IBAN ending a line, joined across
            # the break to an uppercase token starting the next, is precisely the bleed the
            # uppercase/contiguous split above exists to prevent, and admitting ``\n`` here would
            # reintroduce it on the widest branch.
            #
            # Run capped at 2, matching ``_MAX_SEPARATOR_RUN``: a longer run is column padding in a
            # laid-out table, not a printed IBAN's grouping.
            #
            # OSS-19 2B (2026-08-16) — ZWSP AND HYPHEN, the two forms 2A left open.
            #
            # They were left open on purpose, not missed: neither is whitespace, so ``\s`` matched
            # neither and ``[^\S\r\n]`` could not reach them, and admitting a candidate the validator
            # would then reject buys nothing. ``iban_mod97``'s contract is widened first (see
            # ``_IBAN_SEPARATORS_BEYOND_WHITESPACE`` above) and this class follows it, so extractor
            # and validator move together — the parity 2A was about in the first place.
            #
            # The separator class is BUILT FROM THE SAME FROZENSET the validator strips, rather than
            # written out again here. Two hand-maintained copies of one alphabet is precisely how the
            # original gap opened: the validator stripped a class the extractor could not produce.
            #
            # The extras need ALTERNATION, not insertion. ``[^\S\r\n]`` is a NEGATED class, so adding
            # a hyphen inside it would EXCLUDE the hyphen — the exact opposite of the intent, and it
            # would have read as correct.
            re.compile(_IBAN_CANDIDATE_UPPER),   # uppercase, separator-tolerant (run <= 2)
            re.compile(r"(?i)[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}")),      # any case, contiguous
        iban_mod97,
    ),
    "luhn": (_digit_run_candidates, luhn),
    "luhn_exact": (_digit_run_candidates_exact, luhn),
}
