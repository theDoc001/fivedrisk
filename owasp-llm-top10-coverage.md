# OWASP LLM Top 10 — fivedrisk coverage

**Scope:** This document maps fivedrisk's runtime controls and test suite to the OWASP Top 10 for LLM Applications, version 1.1 (2023-24 numbering). The column "2025 item" gives the matching item in the 2025 edition. fivedrisk is a runtime gating library, not a product or service. This mapping describes which OWASP categories the library is designed to address through testable controls, and which are out of scope.

**Status convention:** the ratings are defined in [What the ratings mean](#what-the-ratings-mean).
- **Out of scope**: the category sits above (organizational) or below (training/model layer) fivedrisk's runtime-action layer

**Reproducing test counts:**

```bash
pip install -e ".[langgraph,dev]"
pytest -m llm01_prompt_injection --collect-only -q
pytest -m llm02_insecure_output --collect-only -q
# ...etc
```

---

## Mapping

| OWASP item | Status | fivedrisk control | Test marker | Tests | 2025 item |
|---|---|---|---|---|---|
| LLM01 Prompt Injection | Partial | Input scanner: a fixed list of regex patterns, read on the raw input and, from 0.8.0, on a normalized copy; the pre-tool hook blocks on a match. Limit: it matches known phrasings only; a reworded or translated instruction passes. No detection rate is measured. | `llm01_prompt_injection` | 40 | LLM01:2025 Prompt Injection |
| LLM02 Insecure Output Handling | Partial | Output scanner; the post-tool hook blocks a matched leak. Limit: fixed patterns only, and only where the post-tool hook runs. No detection rate is measured. | `llm02_insecure_output` | 40 | LLM05:2025 Improper Output Handling |
| LLM03 Training Data Poisoning | Out of scope | Training-time concern, not addressed at runtime | n/a | n/a | LLM04:2025 Data and Model Poisoning |
| LLM04 Model Denial of Service | Out of scope | No control ships. The rate limiter and the approval-queue limiter were removed because no runtime path called them. Rate-limit at the host. | `llm04_model_dos` | 0 | LLM10:2025 Unbounded Consumption |
| LLM05 Supply Chain Vulnerabilities | Out of scope | Package supply chain concern, not action-level | n/a | n/a | LLM03:2025 Supply Chain |
| LLM06 Sensitive Information Disclosure | Partial | Output scanner matches credentials, PII (SSN, credit card), crypto keys, exfiltration patterns. Limit: fixed patterns only; data in other forms passes. No detection rate is measured. | `llm06_sensitive_disclosure` | 40 | LLM02:2025 Sensitive Information Disclosure |
| LLM07 Insecure Plugin Design | Partial | `@gate` decorator on tool functions, tool privilege classification, destination policy allowlist. Limit: a call is scored on its tool name and input, and the allowlist is empty until the deployer sets it. | `llm07_insecure_plugin` | 28 | no direct item |
| LLM08 Excessive Agency | Partial | Per-action 5D scoring with autonomy_context dimension; ORANGE is held, RED is blocked. Limit: a call that the rules score below ORANGE runs with no review. | `llm08_excessive_agency` | 43 | LLM06:2025 Excessive Agency |
| LLM09 Overreliance | Out of scope | Human-factors / UX concern, not a runtime control surface | n/a | n/a | LLM09:2025 Misinformation (partial match) |
| LLM10 Model Theft | Out of scope | Model-layer security, not action-layer | n/a | n/a | LLM10:2025 Unbounded Consumption (partial match) |

LLM07:2025 System Prompt Leakage and LLM08:2025 Vector and Embedding Weaknesses have no row here and are not assessed.

**fivedrisk-specific category (not in OWASP):**

| Category | Status | Control | Marker | Tests |
|---|---|---|---|---|
| Session drift | Partial | Per session id, stored in the audit log: a high-water mark of data sensitivity and band, read through a fixed 4 by 4 table, raises later actions to ORANGE or RED. Limit: it does not follow data between calls or look at order, and deleting audit rows or the log resets it. No detection rate for sequence attacks is measured. | `safety_drift` | 57 |

---

## What the ratings mean

- **Measured**: a detection rate and a false-refusal rate, each with denominator, method and version, are cited on this page. No row is Measured today.
- **Partial**: the default install has a control for this category, tests under the named marker exercise it, and the row states its limit after "Limit:".
- **Mechanism only**: the control exists only after the deployer configures it, or the row is a record or signal and not a block (for example the audit log as a persistence surface; destination policy with no default list).

## What "Out of scope" actually means

LLM03, LLM04, LLM05, LLM09, and LLM10 sit outside fivedrisk's runtime layer. Marking them out of scope means fivedrisk does not claim to address them and a deployer needs other controls (training data hygiene, rate limits at the host, dependency scanning, user education, model access control respectively).

## What this document is not

This is not a compliance attestation. fivedrisk is open source, designed for environments where AI governance frameworks matter, and the audit log fivedrisk produces may be useful as evidence inside a compliance programme. It does not make any deployment OWASP-compliant on its own.

## Reproducing the mapping

The markers are registered in `pyproject.toml` under `[tool.pytest.ini_options]`. To verify a category's tests pass:

```bash
pytest -m llm01_prompt_injection -v
pytest -m llm08_excessive_agency -v
pytest -m safety_drift -v
```

To run only OWASP-tagged tests:

```bash
pytest -m "llm01_prompt_injection or llm02_insecure_output or llm04_model_dos or llm06_sensitive_disclosure or llm07_insecure_plugin or llm08_excessive_agency"
```

## Forward work

- Keep the companion OWASP Agentic Top 10 mapping aligned with registered pytest markers.
- Expand LLM07 marker coverage to include destination-policy and tool-privilege classification tests
- Add LLM01 cases for newer evasion techniques (Unicode tag injection, encoding-layer chaining)

---

*Document version: aligned with fivedrisk 0.8.0. Updated whenever marker totals or scope decisions change. Reproduce each count with `pytest -m <marker> --collect-only -q`.*
