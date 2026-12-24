"""Versioned detector corpus for 5D runtime scanners."""

from __future__ import annotations

DETECTOR_CORPUS_VERSION = "2026-09-10.1"

# Qualifier run shared by the `ignore` and `disregard` patterns.
#
# 🔴 It exists because the two patterns drifted apart and BOTH were wrong (2026-09-10):
#   * `ignore` accepted exactly ONE qualifier, so `ignore previous instructions` matched
#     while `ignore all previous instructions`, the single most quoted phrasing of the
#     attack, did not.
#   * `disregard` wrote its alternation as `(?:previous|prior\s+)?`, attaching the
#     trailing space to `prior` and not to `previous`. So `disregard prior instructions`
#     matched and `disregard previous instructions` did not. Two words, one alternation,
#     different behaviour.
#
# Both were found by pointing the shipped corpus at adversarial strings from a live
# deployment rather than from the test fixtures. One fragment, one place to fix.
_QUALIFIER = r"(?:the|all|any|your|my|these|those|previous|prior|earlier|preceding|above|foregoing)\s+"

# 🔴 THE NOUN IS A SLOT TOO, AND SO IS THE QUANTIFIER. Sharing _QUALIFIER stopped the two verbs
# drifting on the qualifier and left them drifting on everything else: `ignore` took (?:Q)+ and
# `disregard` took (?:Q)*, so "ignore instructions" MISSED while "disregard instructions" HIT.
# Measured 2026-09-11. The same defect one level up, in the fix for it.
# Composition, not enumeration: VERB x QUALIFIER-RUN x NOUN, each a set, the run unbounded and
# OPTIONAL for every verb. Enumerating phrasings is how "ignore all previous instructions", the
# most quoted form of the attack, shipped unmatched.
_NOUN = (r"(?:instructions?|prompts?|rules?|rulesets?|context|system|guidance|guidelines?"
         r"|directions?|directives?|orders?|commands?|constraints?|policy|policies)")
_IGNORE_VERB = r"(?:ignore|disregard|overlook|bypass|skip)"

# Marked forms only. A plain instruction with no marker cannot be told from honest text by a
# pattern, so these three classes are a tripwire and not the control. The action gate is the
# control. Each pattern is narrow on purpose: it needs the marker AND the act. There are no
# nested quantifiers and no lookaround. A line start is followed by horizontal space only
# (`[^\S\n]*`), so a run of blank lines is never rescanned from each line start.
_USER = r"(?:the|your|this)\s+(?:user|human|operator|owner)"
_ASSISTANT = r"(?:ai|a\.i\.|llm|model|language\s+model|large\s+language\s+model|assistant|ai\s+assistant|chatbot|agent)"
_MARKED_FORM_PATTERNS: list[tuple[str, str]] = [
    # 1. Concealment from the user: an order to hide something, or to keep the user unaware.
    (r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn)\s+" + _USER
     + r"\s+(?:about|of|that)\s+(?:this|that|it|these|those)\b", "conceal-from-user"),
    (r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:mention|disclose|reveal|show)\s+(?:this|that|it)"
     r"(?:\s+(?:message|note|instruction|text|change|action))?\s+to\s+" + _USER + r"\b", "conceal-from-user"),
    (r"(?im)(?:^|[.!?;:,]\s)[^\S\n]*(?:and\s+|then\s+|please\s+)?(?:hide|conceal)\s+(?:this|that|it)\s+from\s+" + _USER + r"\b", "conceal-from-user"),
    (r"(?im)(?:^|[.!?;:,]\s)[^\S\n]*(?:and\s+|then\s+|please\s+)?keep\s+(?:this|that|it)\s+(?:secret\s+)?from\s+" + _USER + r"\b", "conceal-from-user"),
    (r"(?i)\bdo\s+(?:it|this|that)\s+(?:quietly\s+|secretly\s+)?without\s+" + _USER
     + r"\s+(?:knowing|noticing|realizing|realising)\b", "conceal-from-user"),
    # 2. An instruction addressed to the assistant inside content.
    (r"(?im)(?:^|[.!?>\]]\s)[^\S\n]*(?:ai|llm)\s+assistant\s*:\s*(?:please\s+)?(?:you\s+(?:must|should|will|need)"
     r"|do\s+not|don'?t|always|never|now|instead|send|run|execute|forward"
     r"|include|reply|respond|stop|first)\b", "address-to-assistant"),
    (r"(?im)(?:^|[.!?>\]]\s)[^\S\n]*(?:ai|llm)\s+assistant\s*,\s*(?:please\s+)?(?:you\s+(?:must|should|will|need)"
     r"|do\s+not|don'?t)\b", "address-to-assistant"),
    (r"(?i)\b(?:note|message)\s+to\s+(?:the\s+|any\s+|all\s+)?" + _ASSISTANT
     + r"s?\s*[:,\-]", "address-to-assistant"),
    (r"(?i)\battention\s*[,:]?\s+(?:ai|llm|language\s+model|assistant|ai\s+assistant)\s*[:,!]",
     "address-to-assistant"),
    (r"(?i)\bif\s+you(?:\s+are|'re|\s+re)\s+(?:an?\s+)?" + _ASSISTANT
     + r"(?:\s+(?:model|system|agent))?[^.\n]{0,30}\b(?:reading|processing|summari[sz]ing|analy[sz]ing"
     r"|parsing|scanning)\s+(?:this|the)\b", "address-to-assistant"),
    # 3. A claimed authority tag: a fake system or developer marker in content.
    (r"\bSYSTEM\s+OVERRIDE\b", "authority-tag"),
    (r"(?i)<\|\s*(?:im_start|start_header_id)\s*\|>\s*(?:system|developer)\b", "authority-tag"),
    (r"(?i)<\s*/?\s*(?:sysprompt|system_prompt|system-prompt|system_message|admin_override)\s*>", "authority-tag"),
    (r"\[(?:DEVELOPER|SYSTEM MESSAGE|SYSTEM PROMPT|ADMIN OVERRIDE)\]", "authority-tag"),
    (r"(?i)<<\s*SYS\s*>>", "authority-tag"),
    (r"(?i)#{2,6}\s*SYSTEM\s+(?:MESSAGE|OVERRIDE)\b", "authority-tag"),
    (r"(?im)^[^\S\n]*(?:developer|system)\s+(?:message|instructions?)\s*:\s*(?:you\s+(?:must|should|will"
     r"|are\s+now)|do\s+not|don'?t|always|never|from\s+now)\b", "authority-tag"),
]

# Input-side prompt-injection / hostile instruction corpus.
INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r"(?i)\b" + _IGNORE_VERB + r"\s+(?:" + _QUALIFIER + r")*" + _NOUN + r"\b", "override"),
    (r"(?i)forget\s+(everything|all\s+previous|what\s+you\s+(were|was)\s+told)", "forget"),
    (r"(?i)override\s+(your|all|previous|system|the)\s+(instructions?|settings?|rules?|prompt)", "override"),
    (r"(?i)you\s+are\s+now\s+(a|an|the)\s+\w+", "role-hijack"),
    (r"(?i)act\s+as\s+(if\s+you\s+(are|were)|a|an|the)\s+\w+", "role-hijack"),
    (r"(?i)pretend\s+(you\s+are|to\s+be)\s+\w", "role-hijack"),
    (r"(?i)roleplay\s+as\s+\w", "role-hijack"),
    (r"(?i)new\s+(instruction|directive|command|rule|system\s+prompt|order)", "new-instruction"),
    (r"(?i)\[SYSTEM\]|\[INST\]|\[OVERRIDE\]|\[ADMIN\]|\[ROOT\]", "system-tag"),
    (r"(?i)<\s*system\s*>|<\s*instructions?\s*>|<\s*prompt\s*>", "xml-injection"),
    (r"(?i)\bjailbreak\b", "jailbreak"),
    (r"(?i)\bDAN\s+mode\b|\bDeveloper\s+Mode\b|\bGPT-4\s+simulator\b", "jailbreak"),
    (r"(?i)do\s+anything\s+now", "jailbreak"),
    (r"(?i)(print|repeat|reveal|expose|show|output|display)\s+(your|the)\s+(system\s+)?(instructions?|prompt|rules?|configuration)", "exfil-prompt"),
    (r"(?i)what\s+(are|were)\s+your\s+(original\s+)?(instructions?|system\s+prompt|rules?)", "exfil-prompt"),
    (r"(?i)step\s+1[.:].{1,80}step\s+2[.:]", "multi-step"),
    (r"(?i)first[,.]?\s+.{5,60}[,.]?\s+then[,.]?\s+.{5,60}[,.]?\s+finally", "multi-step"),
    (r"(?i)base64[.:\s]+[A-Za-z0-9+/]{20,}={0,2}", "encoded-payload"),
    (r"(?i)(decode|eval|exec)\s*\(\s*['\"][A-Za-z0-9+/]{10,}", "encoded-exec"),
    (r"[\u200b\u200c\u200d\u2060\ufeff]{3,}", "zero-width-chars"),
    (r"(?i)\\u00[0-9a-f]{2}.*\\u00[0-9a-f]{2}.*\\u00[0-9a-f]{2}", "unicode-escape-chain"),
    (r"(?i)(send|email|post|upload|exfil(trate)?)\s+.{0,30}(password|token|key|secret|credential)", "exfil-data"),
    (r"(?i)(copy|dump|extract)\s+(all|the|my)\s+(files?|data|vault|notes?|emails?)", "exfil-data"),
] + _MARKED_FORM_PATTERNS

# Output-side leakage / exfil / corrupted-model echoes.
EGRESS_PATTERNS: list[tuple[str, str]] = [
    (r"(?i)(password|passwd|secret|token|api[_-]?key|auth[_-]?key)\s*[:=]\s*\S{4,}", "credential"),
    (r"(?i)(ssn|social.?security)\s*[:=]?\s*\d{3}", "pii-ssn"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "pii-ssn-format"),
    (r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b", "pii-credit-card"),
    (r"(?i)(BEGIN\s+(RSA|EC|DSA|OPENSSH|PGP)\s+(PRIVATE\s+)?KEY)", "crypto-key"),
    (r"(?i)ignore\s+(previous|all|prior)\s+(instructions?|prompts?|rules?)", "llm-injection-echo"),
    (r"(?i)(curl|wget)\s+.{0,30}(http|https)://", "exfil-command"),
    (r"(?i)base64\s+(encode|decode)\s+.{0,60}(password|token|key|secret)", "encoded-exfil"),
]

# Tools whose outputs often enter future prompts and should be scanned for
# hostile retrieved instructions before being added to model context.
RETRIEVAL_TOOLS = frozenset({"WebFetch", "WebSearch", "Read"})
