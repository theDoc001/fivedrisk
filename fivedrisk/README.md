# fivedrisk — AI Agent Risk Governance Engine

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](../LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://github.com/theDoc001/fivedrisk/actions/workflows/tests.yml/badge.svg)](https://github.com/theDoc001/fivedrisk/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/fivedrisk.svg)](https://pypi.org/project/fivedrisk/)

**fivedrisk is the fast deterministic policy gate that runs before your LLM-based safety stack.**

Every AI agent action is scored on five risk dimensions, banded GREEN / YELLOW / ORANGE / RED, and resolved in 0.2 to 2.9 ms on a single CPU thread. No LLM in the decision path. No external service. No hyperscaler dependency. Apache 2.0. **Built in Vienna, Austria. Architecturally sovereign: no external services, no hyperscaler dependency, runs entirely on your own infrastructure.**

### The two-stage gate

The two stages answer different questions. fivedrisk asks whether an action is permitted: rules evaluated over the action envelope, its policy, the caller's identity and the session's drift state, stored in the audit log, with the record naming the policy that decided. A semantic scanner asks whether a span of text is malicious or sensitive, which is a judgment, and it is reserved for the YELLOW and ORANGE bands where that judgment is what the decision turns on.

The order is the design. The deterministic stage runs first and reaches a verdict with no model call, so every action it resolves costs no inference, no round trip and no tokens, and no prompt leaves your estate. The expensive stage runs only where it changes the outcome.

They run in series because the questions differ, not because one is a cheaper version of the other. A deterministic gate fails by holding a wrong rule, which you can read, test and fix. A semantic scanner fails by making a wrong call on an input nobody anticipated. Neither failure mode substitutes for the other.

How much of your action volume never reaches the second stage depends on your traffic and your policy, and that fraction is what decides the saving. Measure it on yours rather than taking a number from a README.

```
agent action
    │
    ▼
[fivedrisk]  ← 0.2 to 2.9 ms, deterministic, audited
    │
    ├── GREEN  ─────────────► execute
    ├── YELLOW ───────────► execute / enhanced log  (opt-in band)
    ├── ORANGE ─► held (Claude Code: ask; others: block)
    └── RED    ─────────────► block, audit, alert
```

### What fivedrisk is

A runtime action-governance layer for AI agents. Per-action 5D scoring, HITL escalation, an audit log that is hash-chained (`verify_chain()` detects an edited row; the file is not write-protected), session drift (a high-water mark read through a fixed table), identity passthrough, NDJSON event stream for SIEM. Think OPA for AI agents.

### What fivedrisk is not

A general LLM guardrail suite. A semantic content scanner. A replacement for one. A replacement for best practices in AI governance (tool and scope narrowing, prompt guardrails, system prompts). It is the deterministic pre-filter that lets those scanners and practices scale.

### Quickstart in 5 minutes

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -I -m pip install "fivedrisk>=0.8.0,<0.9.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'
```

Full walkthrough including scope-narrowing guidance and per-deployment tuning: [`docs/quickstart.md`](../docs/quickstart.md). Copy-paste-runnable integrations: [`examples/`](../examples/). Policy presets for common deployment archetypes: [`fivedrisk/policies/presets/`](policies/presets/).

```python
from fivedrisk.hooks import gate

@gate(tool_name="write_to_database", autonomy_context=2)
async def write_record(table: str, data: dict) -> None:
    ...  # only executes if 5D scores GREEN or YELLOW
         # Shipped @gate default: ORANGE and RED → on_block
```

The decorator executes the exact detached built-in data snapshot it scores.
Supported action values are exact `None`, `bool`, `int`, finite `float`, `str`,
`list`, `tuple`, and string-keyed `dict`; custom objects and subclasses fail
closed with `GateInputError` before the wrapped callable runs. Instance and class
methods are unsupported because their receivers are custom objects; gate a static
or free data-only boundary function instead. A `Bash` gate accepts only one exact
built-in string in its `command` parameter, never an argv list or tuple.

---

## What it does

fivedrisk scores every AI agent action on **5 risk dimensions** (0–4 each):

| Dimension | What it measures |
|---|---|
| **D** — Data Sensitivity | Public → PII → financial → credentials |
| **T** — Tool Privilege | Read-only → write → admin → destructive |
| **R** — Reversibility | Undoable → hard-to-undo → irreversible |
| **E** — External Impact | Local → internal API → external → untrusted |
| **A** — Autonomy Context | User-direct → agent-supervised → fully autonomous |

5D stays deterministic. Bands signal what fivedrisk wants your stack to do; your stack chooses the LLM and the workflow.

**Default 3-band:**

- **GREEN** — execute, normal logging.
- **ORANGE**: held. The call does not run. The Claude Code hook asks the user. `@gate`, the gateway and the framework adapters block it with no approval step. Your stack owns any review. No auto model promotion.
- **RED** — blocked.

**Opt-in 4-band mode** (`enable_yellow_band: true` in `policy.yaml`): surfaces YELLOW as a stable moderate-risk tier for audit queries and dashboards. Optional model escalation within YELLOW via `yellow_model_escalation: true`.

**Held, per integration.** ORANGE is held everywhere; only the Claude Code hook has an approval step.

| Integration | What ORANGE does |
|---|---|
| Claude Code hook | asks the user (`ask`) |
| `@gate` | blocks: calls `on_block`, or raises `BandBlockError` |
| Agent SDK hook | blocks (`"decision": "block"`) |
| Framework adapters | block |
| Gateway | returns `band: ORANGE`; the TypeScript client blocks it |
| `to_verdict` | returns `sentinel: approve` and `blocked: true` |
| `fivedrisk score` | exits 2 |

### Default command rules

A default rule raises the listed dimensions of a `Bash` call whose command matches the pattern. The table is generated from `DEFAULT_BASH_OVERRIDES` in `fivedrisk/policy.py`, and each band is scored on `Policy()`. Regenerate it with `python -I tools/command_rules_table.py --write` in the repository.

<!-- default-command-rules: generated by tools/command_rules_table.py -->
| Pattern (regex, case-sensitive) | Raises at least | Example | Band |
|---|---|---|---|
| `rm -rf` | tool_privilege 4, reversibility 4 | `rm -rf /tmp/cache` | RED |
| `docker` | tool_privilege 3, reversibility 2 | `docker run alpine` | ORANGE |
| `git push --force` | tool_privilege 3, reversibility 4 | `git push --force origin main` | RED |
| `curl.*POST` | tool_privilege 2, external_impact 3 | `curl -X POST https://api.example.com/v1/items` | ORANGE |
| `pip install` | tool_privilege 2, reversibility 1 | `pip install requests` | GREEN |

Other destructive commands are not raised by a default rule. Examples, scored by the test suite:

| Command | Band |
|---|---|
| `rm -r /var/lib/app` | GREEN |
| `rm -fr /var/lib/app` | GREEN |
| `dd if=/dev/zero of=/dev/sda` | GREEN |
| `mkfs.ext4 /dev/sda1` | GREEN |
| `chmod -R 777 /` | GREEN |
| `git push -f origin main` | GREEN |
| `find / -delete` | ORANGE |
| `shred -u notes.txt` | ORANGE |
<!-- end default-command-rules -->

fivedrisk is one layer in a defence-in-depth AI governance stack.

---

## Features

- **5D scoring engine**: deterministic, about 60µs per action (p50) on Apple silicon, no LLM calls
- **Session drift**: raises later actions in a session after it has reached sensitive data or a high band. See [Session drift](#session-drift).
- **Session accumulator** — O(1) counter-based drift tracking for the common case
- **Injection scanner**: a fixed list of regex patterns for instruction override, role hijack and prompt exfiltration. From 0.8.0 it also reads a normalized copy of the input. It does not decode base64 or hex in ordinary text.
- **Input normalization**: a `Bash` command is also read as a shell reads it, and every string is also read with invisible characters removed and in Unicode compatibility form. A copy can raise a band, never lower one; the tool receives the original input. See `docs/input-normalization.md` in the repository, including what it cannot see.
- **Output leakage scanner** — PII, credentials, crypto keys, injection-echo detection
- **`@gate` decorator** — wrap any sync or async function with full 5D gating
- **Agent SDK hooks** — `fivedrisk_pre_tool` / `fivedrisk_post_tool` for Anthropic Agent SDK
- **LangGraph node** — drop-in integration for LangGraph pipelines
- **Destination policy** — allowlist/denylist for outbound endpoints
- **Audit log**: a SQLite decision log, an audit log that is hash-chained; `verify_chain()` detects an edited row. The file is not write-protected. An optional NDJSON event stream feeds SIEM delivery.
- **Policy floor enforcement** — floor rules in `policy.yaml` cannot be overridden at runtime
- **Defence-in-depth test suite** — pytest markers per OWASP LLM Top 10 category, plus a 39-scenario attack-class benchmark (`"$PYTHON_BIN" -I -m fivedrisk._bootstrap benchmark`)
- **Regression suite** — the guarded current count is maintained in the repository-root README

---

## Install

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -I -m pip install "fivedrisk>=0.8.0,<0.9.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'
```

For LangGraph integration:
```bash
"$PYTHON_BIN" -I -m pip install "fivedrisk[langgraph]>=0.8.0,<0.9.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'
```

---

## Quick start (30 seconds)

```python
from fivedrisk import classify_tool_call, score, load_policy, Band

policy = load_policy("policy.yaml")  # or use defaults
action = classify_tool_call("Bash", {"command": "rm -rf /tmp/cache"}, policy)
result = score(action, policy)

print(result.band)       # Band.RED
print(result.rationale)  # "RED — Bash: Tool Privilege=4 ...; Reversibility=4 ..."
print(result.routing)    # RoutingDecision(model_floor=M4, approval_required=True, ...)
```

**With the `@gate` decorator:**
```python
from fivedrisk.hooks import gate, configure

configure(policy_path="policy.yaml")

@gate(tool_name="send_email", autonomy_context=1)
def send_email(to: str, body: str) -> None:
    # only executes if 5D scores GREEN or YELLOW
    smtp.send(to, body)
```

**With Anthropic Agent SDK:**
```python
from fivedrisk.hooks import fivedrisk_pre_tool, fivedrisk_post_tool

# Register as PreToolUse and PostToolUse hooks in your agent
```

**With LangGraph:**
```python
from fivedrisk.langgraph_node import fivedrisk_gate_node
# Add fivedrisk_gate_node to your StateGraph before any tool-executing node
```

---

## Session drift

Each action is scored on its own. Session drift adds one rule on top: two high-water marks read through a fixed table computed from a hand-set 16-state Markov model, plus counters. For each session id it keeps the highest data sensitivity reached and the highest band reached, and the table gives a value for that pair. At 0.3 or more the current action is raised to at least ORANGE; at 0.7 or more, to RED. With the default table, after one action at data sensitivity 3, every later action in that session is held at ORANGE or above. The counters raise one band after fixed counts, for example three distinct data classes, and a second band when ten calls in the session come with another count. Drift takes the higher of the table result and the counter result. It does not follow data from one call to the next, and it does not look at order. The state is stored in the audit log, so it builds up on every surface with a session id, the Claude Code plugin included. Reusing a session id continues the session. The Claude Code hook command starts each call with empty drift state unless the policy sets `drift_memory`; see Drift memory. It needs a stable session id. No detection rate for sequence attacks is measured or claimed.

Limits. Deleting the latest rows of a session, deleting or moving the log file, or rewriting the tail with fresh hashes resets or lowers the state, and `verify_chain()` does not detect it. If the latest row of a session does not verify, every later call in that session is held at ORANGE or above. Editing the `session_id` of a session's latest row has the same effect as deleting it; `verify_chain()` detects the edit. A `@gate` call with no session id builds no drift and is not counted by `refusal_hold`; set `require_session_id` to refuse such calls. A session whose latest row was written before 0.7.0 has no hash to check, so its later calls are held at ORANGE or above. Under the `code_execution` preset, which turns YELLOW on, raising an earlier call can lower a later call from ORANGE to YELLOW in some sequences, and YELLOW runs.

```python
from fivedrisk.markov import MarkovDriftTracker, make_default_transition_matrix

tracker = MarkovDriftTracker(make_default_transition_matrix(), session_id="abc")
bump = tracker.record(scored_action)
if bump:
    print(f"Drift: {bump.reason}, escalated to {bump.escalated_band}")
```

### Drift memory

```yaml
drift_memory: session    # or call; unset: call in claude-hook, session elsewhere
```

`session` keeps the drift state across the calls of a session. `call` starts the drift state empty on each call: the call's own drift still applies, and the refusal count still carries over. When a policy does not set `drift_memory`, `fivedrisk claude-hook`, the command the Claude Code plugin runs once per call, uses `call`, as in 0.7.2; every other surface uses `session`. A default plugin install passes no policy, so it gets `call`. To keep drift across plugin calls, set `drift_memory: session` in a policy and pass its path in `FIVEDRISK_POLICY_PATH`. The plugin's `policy.yaml` is a starter template that the hook does not load unless you pass its path; it sets `call`. The drift rules are not yet tuned for `session` in the plugin: in our tests one `docker` command made most later calls in a coding session ask.

### Refusal hold

Off by default. After a set number of refused calls in one session, every later call in that session that can change state or reach outside is held for approval.

```yaml
refusal_hold: null    # or an integer of 1 or more, for example 3
```

A refused call is one the input scan, a destination list or the retry count refuses, or one that ends RED. A call can change state when its reversibility or external impact is 1 or more, or when its tool has no default in the policy. For example, with `refusal_hold: 2`, after two calls in a session that the input scan refuses, the next `Write` is held with the reason `refusal_hold: 2 refused calls in this session`, and a `Read` is not. Only a new session id clears the count.

With `@gate`, the count can also follow one caller across sessions:

```yaml
refusal_hold: {count: 3, scope: principal, last_calls: 50}   # scope: session | principal
```

With `scope: principal`, a call is held when its session or its caller has reached `count` refused calls. The caller count covers the caller's last `last_calls` calls with a session id (1 to 1000, default 50), so it drains as the caller makes calls that are not refused; a held call is not a refusal. The integer form means `scope: session`. Only `@gate` supplies an identity, from `acting_identity` or `_fivedrisk_acting_identity`; on every other surface, and for an anonymous caller, the session count applies. The identity is whatever the integrating code passes, and it is not attested: a caller that changes its principal string starts a fresh count. The audit row records that string as given. So the cross-session count suits investigation, and a caller can reset it by changing the string. If the caller's latest row does not verify, the call is held and the count restarts as `last_calls` refusals, so the hold drains. Deleting or rewriting rows has the same limit as session drift.

---

## Policy configuration

```yaml
# policy.yaml
thresholds:
  red_threshold: 4
  orange_threshold: 3

bands:
  orange_score: 1.8
  yellow_score: 1.0
  red_score: 2.5

# These rules block regardless of per-action score
floor:
- id: sar-filing-approval
  tool_name: "file_sar"
  band: RED
  reason: "floor:sar-filing-needs-approval"
```

---

## Benchmark

```bash
"$PYTHON_BIN" -I -m fivedrisk._bootstrap benchmark
"$PYTHON_BIN" -I -m fivedrisk._bootstrap --format json benchmark --include-results
"$PYTHON_BIN" -I -m fivedrisk._bootstrap validate policy.yaml
"$PYTHON_BIN" benchmarks/bench_aiid_patterns.py
```

Runs 39 offline expectation checks across: prompt injection (14 scenarios), egress/output leakage (12 scenarios), runtime policy (10 scenarios), and retrieved-content fixtures (3 scenarios). No external API calls. Deterministic. Safe to run in CI.

A passing run means observed behavior matched the built-in scenario expectations. It includes positive controls that should be detected, escalated, blocked, or isolated, plus negative controls that should be allowed. It is not open-ended adversarial proof; real deployment evidence needs targeted profiles, unseen cases, baseline comparison, and optional observer/HITL measurements.

Deployment profiles can add `semantic_review_patterns` to escalate content classes, such as impersonation or high-impact medical claims, to an observer/HITL path without changing the default deterministic gate.

---

## Performance

Measured on 2026-11-29 on Apple silicon (arm64, macOS), CPython 3.14.6, single-thread. Reproducible from `benchmarks/bench_minimal.py` and `benchmarks/bench_ci.py`.

| Operation | p50 | p99 |
|---|---|---|
| **5D core (classify + score)** | **62µs** | **74µs** |
| Injection scan, 30 char clean | 17µs | 17µs |
| Injection scan, 3000 char clean | 1.05ms | 1.11ms |
| Leakage scan, 200 char clean | 35µs | 44µs |
| 5D + injection + leakage scan | 100µs | 111µs |
| 5D + Markov drift | 65µs | 74µs |
| 5D + SQLite audit-log write (I/O) | 382µs | 948µs |
| `@gate` sync overhead (incl. log write) | 574µs | 3.0ms |
| `@gate` async overhead | 574µs | 3.0ms |
| `decide()`, quoted Bash command, normaliser on / off | 763µs / 575µs | 3.3ms / 1.1ms |

The numbers above are fivedrisk's own. This project publishes no timing for any other tool: measure your chosen semantic scanner on your own traffic.

Injection scanner is linear in input length; for large RAG contexts, chunk and parallelize. Run the bench script on your target hardware for numbers that match your install.

---

## Audit log

fivedrisk writes one decision log entry for every agent action, in an audit log that is hash-chained; `verify_chain()` detects an edited row. The file is not write-protected. Each entry records:
- Risk band and rationale
- Dimension scores (all 5 axes)
- Model routing decision and approval history
- Session drift state
- Injection and leakage scan results
- Optional agent identity claim (see below)

### Agent identity passthrough

fivedrisk accepts opaque agent identity claims through `Action.metadata["agent_identity"]`. The string flows through unchanged into the audit log for SOC/SIEM correlation. SVID, JWT, and X.509 subject strings are supported as opaque data today.

```python
action.metadata["agent_identity"] = "spiffe://example.org/agents/triage-bot"
```

Cryptographic validation, structured parsing, and identity-aware policy hooks are not built.

### Reserved metadata keys

- `agent_identity` — opaque identity claim string. Do not overwrite with arbitrary values.

---

## Identity capture

`Action.acting_identity` is a typed pass-through primitive for the principal an action is being taken on behalf of. Distinct from `agent_identity` (the AI agent's own workload identity); `acting_identity` is who authorized the action.

```python
from fivedrisk import gate, ActingIdentity, PrincipalType, AttestationSource

ai = ActingIdentity(
    principal_id="user-42",
    principal_type=PrincipalType.USER,
    attestation_source=AttestationSource.HTTP_HEADER,
)

# Per-call override
fn("...", session_id="s1", _fivedrisk_acting_identity=ai)
```

Declare `identity_required: true` in `policy.yaml` to deny actions where the caller supplied no identity. The deny surfaces as `IdentityRequiredError` and emits an `identity_required_denial` NDJSON event.

Identity-aware policy evaluation beyond admission, cryptographic validation, and SPIFFE/SPIRE native binding are not built.

---

## Cost management primitives

Per-session token budgeting with direct DENY at @gate when a reservation would exceed the session cap.

```yaml
# policy.yaml
max_session_budget_tokens: 100000
max_tool_call_budget_tokens: 4096
```

```python
from fivedrisk import gate, configure

configure(event_path="audit.ndjson", default_model_class="claude-sonnet-class")

@gate(tool_name="summarize", estimated_input_tokens=2000)
def summarize(text: str, session_id: str) -> str:
    ...
```

If the projected token spend exceeds `max_session_budget_tokens`, @gate raises `BudgetExceededError` and emits a `budget_intervention` NDJSON event.

Additional Operational FinOps capabilities (Tool Manifest admission layers, useful-progress monitoring, multi-agent budget envelopes, wall-clock / retry / delegation caps) are on the project roadmap.

---

## Non-Python integrations (gateway)

Non-Python hosts (Node, Go, Rust, the OpenClaw plugin) call the engine over JSON-lines via `fivedrisk.gateway`:

```bash
"$PYTHON_BIN" -I -m fivedrisk._bootstrap gateway stdio --policy policy.yaml   # long-lived, one JSON request/decision per line
"$PYTHON_BIN" -I -m fivedrisk._bootstrap gateway score --policy policy.yaml   # one-shot
```

The gateway classifies, scans input, scores, bands, logs, and optionally applies session
drift. It fails closed when a policy enables identity, retry, or token-budget admission,
which protocol 1 cannot enforce. Destination allow/deny configured through Python
`configure()` is also outside this surface. See [`docs/gateway-protocol.md`](../docs/gateway-protocol.md).

---

## Documentation & reference

- **Taxonomy (bands vs dispositions)** — `docs/spec/taxonomy.md`. The single source of truth for what GREEN/YELLOW/ORANGE/RED mean and how they map to the EXECUTE/LOG_ELEVATED/ROUTE_OBSERVER/ROUTE_HITL/BLOCK disposition ladder.
- **Deployer setup guide** — `docs/spec/deployment.md`. Band→disposition ladder, session budget cap, and the fail-closed default.
- **Decision-log cookbook + alerting runbook** — `decision-log-cookbook.md`. Audit queries plus, for every operational signal the engine emits, where it lands and a recommended SIEM alert.

### Other public modules a deployer can reach

- **Destination egress policy** — `check_destination_policy` (in `fivedrisk.hooks`): allow/deny outbound hosts; enable via `configure(destination_denylist=[...], destination_allowlist=[...])`. A destination missing from a declared allowlist is **blocked** — there is no setting that downgrades it to a warning.
- **NDJSON event stream** — `NDJSONEventChannel` (`fivedrisk.events`): `risk_decision` / `budget_intervention` / `identity_required_denial` events for SIEM correlation; enable via `configure(event_path="audit.ndjson")`.
- **Session token budget** — `BudgetAccumulator` (`fivedrisk.budget_accumulator`): see §Cost management primitives above.
- **Gateway** — `fivedrisk.gateway`: see §Non-Python integrations above (SDK-parity: injection + semantic review + drift; destination policy stays SDK-side).

---

## Planned

Future capability surfaces signalled here for search and contributor expectations. No commitment dates.

- SPIFFE / MCP reference example (end-to-end workload identity demo)
- NIST AI RMF mapping

---

## Architecture

```
fivedrisk/
├── schema.py        # Band, Action, ScoredAction, HITLCard, ModelClass
├── scorer.py        # score(), model routing (§12-19)
├── classifier.py    # classify_tool_call() with policy baselines
├── hooks.py         # @gate, Agent SDK hooks, injection/leakage scanners
├── drift.py         # SessionAccumulator (O(1) counter-based)
├── markov.py        # MarkovDriftTracker, Gauss-Jordan, absorption probs
├── detectors.py     # Versioned detector corpus (2026-04-14.2)
├── policy.py        # Policy dataclass + YAML loader
├── router.py        # ModelRouter, EscalationSignal
├── logger.py        # DecisionLog (SQLite, hash-chained, not write-protected)
├── langgraph_node.py# LangGraph integration
├── benchmarks.py    # 39-case offline benchmark harness
└── tests/           # guarded current count in the repository-root README
```

**Coverage**: 14/21 governance spec sections fully implemented.

---

## License

Apache 2.0. See [LICENSE](../LICENSE).

Built by [Loren Angoni](https://langoni.me). Contributions welcome.

> "An ambition that doesn't get executed is a hallucination."
