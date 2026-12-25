# Architecture

## Deterministic first, optional semantic second

The stages answer different questions. fivedrisk asks whether an action is permitted: rules evaluated over the action envelope, its policy, the caller's identity and the session's drift state, stored in the audit log, with the record naming the policy that decided. A semantic scanner asks whether a span of text is malicious or sensitive, which is a judgment. fivedrisk does not bundle or invoke a semantic scanner. A deployment may add one for explicitly named ambiguity classes, but it may only preserve or raise the deterministic severity, never lower it. YELLOW is opt-in and its score range folds into GREEN by default; ORANGE remains approval-required.

The order is the design. The deterministic stage runs first and reaches a verdict with no model call, so every action it resolves costs no inference, no round trip and no tokens, and no prompt leaves your estate. An optional semantic stage runs only for ambiguity classes the deployment explicitly routes.

They run in series because the questions differ, not because one is a cheaper version of the other. A deterministic gate fails by holding a wrong rule, which you can read, test and fix. A semantic scanner fails by making a wrong call on an input nobody anticipated. Neither failure mode substitutes for the other.

How much of your action volume reaches an optional second stage depends on your traffic and policy. Measure that fraction, latency, and compute on your deployment rather than taking a number from a README.

```
agent action
    │
    ▼
[fivedrisk]  ← deterministic, audited
    │
    ├── GREEN  ─────────────► execute
    ├── YELLOW ───────────► execute / enhanced log  (opt-in band)
    ├── ORANGE ─► held (Claude Code: ask; others: block)
    └── RED    ─────────────► block, audit, alert
```

The arrows show the shipped default dispositions, not the definition of each band.
A band is severity; a deployment may remap its disposition. Optional observer routing
is deployment-owned and is not shown as a shipped path. Concrete adapters below state
where their integration contract deliberately blocks or requests approval.

**What it is.** A runtime action-governance layer for AI agents. Per-action 5D scoring, HITL escalation, an audit log that is hash-chained (`verify_chain()` detects an edited row; the file is not write-protected), session drift (a high-water mark read through a fixed table), identity capture, and an NDJSON event stream for SIEM. Think OPA for AI agents.

**What it is not.** A general LLM guardrail suite, a semantic content scanner, or a replacement for one. It is the deterministic pre-filter that lets a semantic scanner and your own governance practices (tool and scope narrowing, prompt guardrails, system prompts) scale.

fivedrisk assesses whether an action is **safe to run** (dangerous, out-of-policy, or out-of-pattern), not whether the agent's decision is **correct or high quality**. It is a security gate, not a quality judge. Full scope: [`docs/spec/scope.md`](spec/scope.md).

## Features

- **5D scoring engine**: deterministic, about 120µs per action (p50) on Apple silicon in 0.9.0, no LLM calls. See [Performance](performance.md) for full numbers.
- **Session drift**: raises later actions in a session after it has reached sensitive data or a high band. See [Session drift](session-drift.md).
- **Session accumulator**: O(1) counter-based drift tracking for the common case.
- **Injection scanner**: a fixed list of regex patterns for instruction override, role hijack and prompt exfiltration. From 0.8.0 it also reads a normalized copy of the input. It does not decode base64 or hex in ordinary text.
- **Input normalization**: a `Bash` command is also read as a shell reads it, and every string is also read with invisible characters removed and in Unicode compatibility form. A copy can raise a band, never lower one; the tool receives the original input. See [`docs/input-normalization.md`](input-normalization.md), including what it cannot see.
- **Output leakage scanner**: PII, credentials, crypto keys, injection-echo detection.
- **`@gate` decorator**: wrap any sync or async function with full 5D gating.
- **Native host hooks**: Claude Agent SDK, Claude Code, LangGraph, OpenAI Agents SDK, and a language-agnostic gateway. See [Where 5D runs](adapters.md).
- **Destination policy**: allowlist / denylist for outbound endpoints.
- **Audit log**: a SQLite decision log, an audit log that is hash-chained; `verify_chain()` detects an edited row. The file is not write-protected. An optional NDJSON event stream feeds SIEM delivery; every action is recorded.
- **Tamper-evident audit chain**: `verify_chain()` over a per-row hash chain reports the first row that does not recompute, plus six audit columns recording the acting principal, the policy content hash and the full outcome sequence. Evidence, not proof. See [`docs/audit-trail.md`](audit-trail.md).
- **Security policy**: supported versions, how to report a vulnerability, and the advisory for 0.6.0 and earlier: [`SECURITY.md`](../SECURITY.md).
- **Policy floor enforcement**: floor rules in `policy.yaml` cannot be overridden at runtime.
- **Defence-in-depth test suite**: see [Benchmark and test suite](benchmarks.md) for the full attack-class coverage.
- **Regression suite.** Acceptance, adversarial, integration, packaging, and
  documentation contracts are exercised in CI without a hand-maintained count.

## Module layout

```text
fivedrisk/
├── schema.py        # Band, Action, ScoredAction, HITLCard, ModelClass
├── scorer.py        # score(), model routing
├── classifier.py    # classify_tool_call() with policy baselines
├── hooks.py         # @gate, Agent SDK hooks, injection/leakage scanners
├── drift.py         # SessionAccumulator (O(1) counter-based)
├── markov.py        # MarkovDriftTracker, Gauss-Jordan, absorption probs
├── detectors.py     # Versioned detector corpus
├── policy.py        # Policy dataclass + YAML loader
├── router.py        # ModelRouter, EscalationSignal
├── logger.py        # DecisionLog (SQLite, hash-chained, not write-protected)
├── adapters.py      # to_verdict() — the shared verdict socket + band→sentinel map
├── framework_adapters.py # CrewAI / OpenAI / ADK / Pydantic AI / MS Agent Framework shims
├── claude_code.py   # Claude Code structured PreToolUse/PostToolUse hook
├── langgraph_node.py# LangGraph integration
├── gateway.py       # JSON-lines gateway for non-Python hosts
├── benchmarks.py    # 39-case offline benchmark harness
└── tests/           # regression and acceptance suite

clients/typescript/  # fivedrisk-gateway client (Vercel AI SDK + Genkit)
```
