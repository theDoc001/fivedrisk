# MITRE ATLAS: fivedrisk coverage

**Scope:** This document maps fivedrisk's runtime controls to MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems). ATLAS is a structured knowledge base of adversary tactics, techniques, and real-world case studies targeting AI and machine learning systems.

**MITRE ATLAS reference:** [atlas.mitre.org](https://atlas.mitre.org/). Version 5.4.0 (February 2026): 16 tactics, 84 techniques, 56 sub-techniques, 32 mitigations, 42 case studies.

**Document status:** this page maps fivedrisk controls to ATLAS techniques. It rates each row by what a test shows, not by a measured rate. Each technique row below has tests under its own marker in `fivedrisk/tests/test_atlas_coverage.py`, except the rows marked out of scope. `pytest -m "atlas_t0051 or atlas_t0051_000 or atlas_t0051_001 or atlas_t0050 or atlas_t0057 or atlas_t0048 or atlas_t0049 or atlas_t0040 or atlas_t0024 or atlas_t0064" --collect-only -q` selects 19 tests. A test checks that a control fires on a sample input. It does not measure how often the control fires on real attacks. No detection rate is measured or claimed.

**Tests per marker** (counted with `--collect-only`; a test can carry two markers):

| Marker | Technique | Tests |
|---|---|---|
| `atlas_t0051` | LLM Prompt Injection (any sub-technique) | 4 |
| `atlas_t0051_000` | Direct Prompt Injection | 1 |
| `atlas_t0051_001` | Indirect Prompt Injection | 1 |
| `atlas_t0050` | Command and Scripting Interpreter | 3 |
| `atlas_t0057` | LLM Data Leakage | 3 |
| `atlas_t0048` | External Harms | 2 |
| `atlas_t0049` | Tool Misuse | 2 |
| `atlas_t0040` | ML Model Inference API Access | 1 |
| `atlas_t0024` | Exfiltration via ML Inference API | 2 |
| `atlas_t0064` | Cascading | 2 |

The tactic table has no marker of its own. Its rows rest on the technique tests above and on the limits stated in each row. The mapping covers 10 techniques of the 84 that ATLAS lists, so it is a subset and not a full mapping.

**Status convention:** the ratings are defined in [What the ratings mean](#what-the-ratings-mean).
- **Out of scope**: ATLAS technique sits above (organizational) or below (training-time / model-layer) fivedrisk's runtime-action layer

---

## Coverage by tactic

ATLAS tactics that map to fivedrisk's runtime-action layer:

| ATLAS tactic | fivedrisk relevance | Status |
|---|---|---|
| Reconnaissance (AML.TA0002) | scan_input_for_injection matches prompt-exfiltration phrasings; the `configure()` destination lists block outbound calls. Limit: the scanner matches known phrasings only, and the destination lists are empty until the deployer sets them | Partial |
| ML Model Access (AML.TA0000) | tool_privilege dimension scores each tool call; the destination lists gate model endpoints. Limit: no default rule knows which endpoints serve a model; only a destination list that the deployer sets names them | Partial |
| Initial Access (AML.TA0003) | Injection scanner on tool input and retrieved-content scanner on tool output block a matched injection. Limit: they match known phrasings only; a reworded or translated instruction passes | Partial |
| Execution (AML.TA0005) | `@gate` blocks a RED-band action before it runs; the classifier flags subprocess and exec patterns. Limit: a call scored below RED runs, and a command that a script builds, decodes or fetches while it runs is not seen | Partial |
| Persistence (AML.TA0006) | The audit log records every decision, so a reviewer can look for persistence. It is a record, not a block | Mechanism only |
| Defense Evasion (AML.TA0007) | Scanner patterns for role hijack and jailbreak markers. From 0.8.0 a normalized copy removes invisible characters and folds compatibility letters, and a Bash command is also read as a shell reads it. Limit: base64, hex, percent-encoding and HTML entities in ordinary text are not decoded; look-alike letters are not mapped. | Partial |
| Discovery (AML.TA0009) | Prompt-exfiltration patterns in the injection scanner; file reads scored by path sensitivity. Limit: the scanner matches known phrasings only, and a read is scored by its path and tool, not by its purpose | Partial |
| Collection (AML.TA0035) | data_sensitivity dimension; the leakage scanner matches credentials, PII and keys in tool output. Limit: the leakage scanner uses fixed patterns; sensitive data in other forms passes | Partial |
| Exfiltration (AML.TA0010) | Output leakage scanner (PII, credentials, crypto keys); the destination lists block destinations they name. Limit: the leakage scanner uses fixed patterns, and the destination lists are empty until the deployer sets them | Partial |
| Impact (AML.TA0011) | Reversibility dimension; a RED band blocks the call before it runs. Limit: the default Bash rules raise only the command classes listed in Default command rules; other destructive commands are scored on tool defaults and content rules and can pass below RED. | Partial |

ATLAS tactics that sit outside fivedrisk's layer:

- **Resource Development (AML.TA0001)** — adversary infrastructure prep, not runtime
- **ML Model Poisoning (training data poisoning)** — training-time, not runtime
- **Lateral Movement (AML.TA0008)** — typically explicitly excluded by ATLAS for AI systems
- **Command and Control (AML.TA0036)** — typically explicitly excluded for AI systems

---

## Coverage by technique (illustrative subset)

This subset shows the shape of the mapping. A full per-technique mapping is not written.

| ATLAS technique | fivedrisk control | Status |
|---|---|---|
| AML.T0051 LLM Prompt Injection | scan_input_for_injection, regex patterns (override, role-hijack, jailbreak, system-tag, the word base64 followed by an encoded string (not decoded), exfil-data); from 0.8.0 tool input is also scanned in a normalized copy with invisible characters removed. The zero-width-chars pattern fires only when the scanner is called directly on text. Limit: it matches known phrasings only; a reworded or translated instruction passes. No detection rate is measured | Partial |
| AML.T0051.000 Direct Prompt Injection | Same as above. Limit: as above | Partial |
| AML.T0051.001 Indirect Prompt Injection | scan_retrieved_content runs the same patterns on WebFetch/WebSearch/Read outputs. Limit: known phrasings only, and only where the post-tool hook runs | Partial |
| AML.T0050 Command and Scripting Interpreter | classifier flags subprocess.*, os.system, os.popen, os.exec patterns; Bash overrides for the command classes in Default command rules. Limit: other commands are scored on tool defaults, and a command that a script builds while it runs is not seen | Partial |
| AML.T0057 LLM Data Leakage | output leakage scanner matches credentials, PII (SSN, credit card), crypto keys, injection-echo, exfiltration commands. Limit: fixed patterns only; data in other forms passes | Partial |
| AML.T0048 External Harms | external_impact dimension; classifier flags requests/httpx/aiohttp HTTP writes, boto3/cloud SDKs, payment APIs (stripe, paypal), social platform sends. Limit: it reads library and API names in the input; a call through a client it does not name is scored on tool defaults | Partial |
| AML.T0040 ML Model Inference API Access | destination policy allowlist/denylist for outbound endpoints. There is no default list | Mechanism only |
| AML.T0049 Tool Misuse | tool_privilege dimension; @gate decorator scores every tool call across all 5 dimensions before execution. Limit: a call is scored on its tool name and input; whether it fits the user's task is not checked | Partial |
| AML.T0024 Exfiltration via ML Inference API | output leakage scanner matches exfiltration patterns in model outputs. Limit: fixed patterns only | Partial |
| AML.T0058 Publish Hallucinated Entities | scope-limited: fivedrisk does not validate model outputs for factual accuracy. Out of scope |
| AML.T0064 Cascading | Session drift raises later actions in a session after it reaches sensitive data or a high band. Limit: it does not detect a sequence or a composition, and no detection rate is measured | Partial |

---

## What the ratings mean

- **Measured**: a detection rate and a false-refusal rate, each with denominator, method and version, are cited on this page. No row is Measured today.
- **Partial**: the default install has a control for this category, tests under the named marker exercise it, and the row states its limit after "Limit:".
- **Mechanism only**: the control exists only after the deployer configures it, or the row is a record or signal and not a block (for example the audit log as a persistence surface; destination policy with no default list).

**Out of scope**: the technique sits outside the runtime-action layer.

---

## What this document is not

This is not a compliance attestation. fivedrisk is open source, designed for environments where AI security threat catalogues matter, and the audit log fivedrisk produces may be useful as evidence inside a security programme. It does not make any deployment ATLAS-compliant on its own.

---

## Reproducing the coverage

Markers are registered in `pyproject.toml`. Run any technique:

```bash
pytest -m atlas_t0051        # all LLM Prompt Injection sub-techniques
pytest -m atlas_t0051_001    # Indirect prompt injection only
pytest -m atlas_t0064        # Cascading: session drift
pytest -m atlas_t0057        # LLM Data Leakage
```

Open work is tracked in the repository issues.
