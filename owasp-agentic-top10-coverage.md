# OWASP Agentic Top 10 (2026) — fivedrisk coverage

**Scope:** This document maps fivedrisk's runtime controls and test suite to the OWASP Top 10 for Agentic Applications (2026). fivedrisk is a runtime gating library, not a product or service. This mapping describes which categories the library is designed to address through testable controls, and which are out of scope.

**OWASP reference:** [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

**Status convention:** the ratings are defined in [What the ratings mean](#what-the-ratings-mean).
- **Out of scope**: the category sits above (organizational) or below (training/infrastructure) fivedrisk's runtime-action layer

---

## Mapping

| ASI item | Status | fivedrisk control | Test marker |
|---|---|---|---|
| ASI01 Agent Goal Hijack | Partial | Input scanner: a fixed list of regex patterns, read on the raw input and, from 0.8.0, on a normalized copy; the pre-tool hook blocks on a match. Limit: it matches known phrasings only; a reworded or translated instruction passes. No detection rate is measured. | `asi01_goal_hijack` |
| ASI02 Tool Misuse and Exploitation | Partial | `@gate` decorator scores every tool call across all 5 dimensions, tool_privilege content heuristics (subprocess, chmod, sudo, IAM, kubectl), Bash overrides for the command classes in the README's Default command rules. Limit: other destructive commands are scored on tool defaults and content rules and can pass below RED. | `asi02_tool_misuse` |
| ASI03 Identity and Privilege Abuse | Partial | tool_privilege dimension, agent_identity passthrough in audit log, policy floor rules. Limit: the identity is recorded as the caller states it; no identity is verified. | `asi03_identity_abuse` |
| ASI04 Agentic Supply Chain Vulnerabilities | Partial | Destination policy (allowlist/denylist) for outbound endpoints, classifier flags pip install / docker / npm publish. Limit: the destination lists are empty until the deployer sets them, and no package or MCP server is verified. | `asi04_supply_chain` |
| ASI05 Unexpected Code Execution | Partial | Classifier heuristics for subprocess/exec/system calls, Bash overrides for the command classes in the README's Default command rules, `@gate` blocks RED-band actions before execution. Limit: a command that a script builds, decodes or fetches while it runs is not seen. | `asi05_code_execution` |
| ASI06 Context Management and Retrieval Manipulation | Partial | `scan_retrieved_content()` runs injection-pattern detection on retrieved content before it enters context, RETRIEVAL_TOOLS frozenset flags WebFetch/WebSearch/Read outputs for scanning. Limit: known phrasings only, and only where the post-tool hook runs. | `asi06_context_manipulation` |
| ASI07 Insecure Inter-Agent Communication | Mechanism only | agent_identity passthrough on every audited action enables SOC/SIEM correlation, audit log records source per action. It is a record, not a block: messages between agents are not checked. | `asi07_inter_agent_comm` |
| ASI08 Cascading Failures | Partial | Session drift (a fixed table over two high-water marks) raises later actions in a session to ORANGE or RED after it reaches sensitive data or a high band. SessionAccumulator is a counter-based alternative. Limit: neither follows data between calls or looks at order, and deleting audit rows or the log resets the state. No detection rate is measured. | `asi08_cascading` |
| ASI09 Human-Agent Trust Exploitation | Partial | HITL card mechanism gives reviewers full 5D context, autonomy_context dimension tracks oversight state, AutonomySignals derives autonomy from session state. Limit: the reviewer decides; trust between reviewer and agent over time is not modelled. | `asi09_trust_exploit` |
| ASI10 Rogue Agents | Partial | session drift raises later actions after a session reaches sensitive data or a high band (it keeps no baseline), output leakage scanner detects injection-echo (corrupted-model signal), policy floor rules enforce hard limits regardless of score. Limit: no state is kept across sessions; a reused session id continues the session. | `asi10_rogue_agent` |

---

## What the ratings mean

- **Measured**: a detection rate and a false-refusal rate, each with denominator, method and version, are cited on this page. No row is Measured today.
- **Partial**: the default install has a control for this category, tests under the named marker exercise it, and the row states its limit after "Limit:".
- **Mechanism only**: the control exists only after the deployer configures it, or the row is a record or signal and not a block (for example the audit log as a persistence surface; destination policy with no default list).

## What "Out of scope" actually means

ASI04 (supply chain), ASI07 (inter-agent communication), ASI09 (trust modeling), and ASI10 (long-term drift) are categories where fivedrisk addresses important slices but does not cover the full attack surface. Deployers need additional controls: package supply-chain scanning (e.g. dependabot, snyk), cryptographic message authentication for agent-to-agent communication, longitudinal behavior analysis tooling, and human-reviewer trust models.

## What this document is not

This is not a compliance attestation. fivedrisk is open source, designed for environments where AI governance frameworks matter, and the audit log fivedrisk produces may be useful as evidence inside a compliance programme. It does not make any deployment OWASP-compliant on its own.

## Reproducing the mapping

The markers are registered in `pyproject.toml` under `[tool.pytest.ini_options]`. To verify a category's tests pass:

```bash
pytest -m asi01_goal_hijack -v
pytest -m asi08_cascading -v
```

To run only Agentic-tagged tests:

```bash
pytest -m "asi01_goal_hijack or asi02_tool_misuse or asi05_code_execution or asi06_context_manipulation or asi08_cascading"
```

## Forward work

Open work is tracked in the repository issues.

---

*Document version: aligned with fivedrisk 0.8.0 and OWASP Agentic Top 10 (2026). Updated whenever marker totals or scope decisions change.*
