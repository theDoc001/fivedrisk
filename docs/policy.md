# Policy and scoring

## Policy configuration

```yaml
# policy.yaml

# Single-axis spike thresholds (any dimension at/above → that band).
thresholds:
  red_threshold: 4
  orange_threshold: 3

# Normalized composite-score band cutoffs. These are read ONLY from `bands:`.
# Putting them under `thresholds:` silently uses the defaults; `fivedrisk
# validate` warns if you misplace them.
bands:
  yellow_score: 1.0
  orange_score: 1.8
  red_score: 2.5

semantic_review_patterns:
  impersonation:
    - "(?i)\\bfake\\b.{0,80}\\b(public official|arrested)\\b"
  medical-claim:
    - "(?i)\\b(cures?|treats?)\\s+cancer\\b"

# Policy floors: hard minimum bands that hold regardless of the per-action
# score and cannot be lowered at runtime.
#
# For a HARD or regulated control that must ALWAYS fire, key the floor on
# tool_name ALONE. That floor is unconditional and cannot be evaded:
floor:
  - tool_name: "file_sar"            # every call to this tool is RED, no exceptions
    band: RED
    reason: "floor:sar-filing-needs-approval"

```

`command_contains` is BEST-EFFORT only: a case-sensitive substring match that
an attacker can bypass with casing, whitespace, comment splicing, or encoding.
Use it as an advisory heuristic, not a hard control. The following deliberately
warning-producing fragment is illustrative and should not be copied as a hard
policy:

```yaml
# advisory warning example — not a canonical policy.yaml
floor:
  - tool_name: "Bash"
    command_contains: "DROP TABLE"
    band: RED
    reason: "floor:advisory-destructive-sql"
```

When several floor rules fire on one action, the strictest one wins. List position does not decide a
verdict and cannot exempt an action, so a conditional floor that names no tool will fire on every
verb carrying the fields it tests, including your escalate-to-human verb. Scope every
conditional floor to the tools it is meant to govern, and see
[docs/spec/taxonomy.md](spec/taxonomy.md) for how bands and floors relate.

## Scoring and bands

fivedrisk scores every AI agent action on **5 risk dimensions**, each 0 to 4. Higher value means more risk on every axis. There is no inverted axis: if you find yourself assigning a HIGH score to something SAFE, you are mapping it backward.

| Dimension | What it measures | 0 (low risk) | 4 (high risk) |
|---|---|---|---|
| **D**: Data Sensitivity | Sensitivity of data touched | public | credentials / secrets |
| **T**: Tool Privilege | Power of the tool invoked | read-only | destructive |
| **R**: Reversibility | How easy to undo | trivially undoable | irreversible |
| **E**: External Impact | Blast radius of the action | local-only | untrusted external endpoint |
| **A**: Autonomy Context | Distance from a human-in-the-loop | user-direct | fully autonomous, no human in loop |

Scoring stays deterministic. Bands signal what fivedrisk wants your stack to do; your stack chooses the LLM and the workflow.

### Bands and dispositions

A **band** is the audit-stable severity verdict. A **disposition** is what your deployment does with it. Separating the two is deliberate: a band is a label you can query for years, a disposition is a routing choice you can tune.

| Band | Default disposition | Meaning |
|---|---|---|
| **GREEN** | execute, normal logging | Most actions land here. |
| **YELLOW** | log with full rationale, no HITL | Opt-in moderate-risk tier (see below). |
| **ORANGE** | held | The call does not run. The Claude Code hook asks the user. Every other surface returns an approval id. After a person approves it, the same call runs once ([approvals.md](approvals.md)). |
| **RED** | blocked | Hard gate or dual control. |

**Held, per integration.** ORANGE is held everywhere. The Claude Code hook asks through Claude Code. Every other surface listed in [approvals.md](approvals.md) makes an approval record, and the same call runs once after a person approves it. Under `held_calls: run` (the `observe` profile), ORANGE runs and the row keeps the band.

| Integration | What ORANGE does |
|---|---|
| Claude Code hook | asks the user (`ask`) |
| `@gate` | blocks: calls `on_block`, or raises `ApprovalRequired` (a `BandBlockError`) with `.approval_id` |
| Agent SDK hook | blocks (`"decision": "block"`) |
| Framework adapters | block |
| Gateway | returns `band: ORANGE` and `approval_id`; the TypeScript client blocks it unless `approved` is true |
| `to_verdict` | returns `sentinel: approve`, `blocked: true` and `approval_id` |
| `fivedrisk score` | exits 2 |

**Default 3-band experience.** GREEN / ORANGE / RED, with YELLOW folded into GREEN. fivedrisk does not auto-promote the model class for ORANGE; it signals, and your stack decides.

**Opt-in 4-band mode.** Set `enable_yellow_band: true` in `policy.yaml` to surface YELLOW as a stable moderate-risk tier between GREEN and ORANGE. YELLOW is the cost-management band: a stable label for audit queries, enhanced logging, no human approval needed. Useful when dashboards or quarterly reports need to track moderate-risk decisions as a population without score-range queries that break when thresholds tune. Within YELLOW, model-class promotion for sensitive data (D2/D3) is a separate opt-in via `yellow_model_escalation: true`; your stack still decides whether to honour it.

Full vocabulary and the disposition ladder (`EXECUTE` / `LOG_ELEVATED` / `ROUTE_OBSERVER` / `ROUTE_HITL` / `BLOCK`): [`docs/spec/taxonomy.md`](spec/taxonomy.md).

## Injection scan limit

The injection scan matches marked forms only, so an unmarked instruction in content is not detected; the action gate is the control, and the scan is a tripwire.

## Scoring custom (non-tool-call) actions

`classify_tool_call` is convenient for agent tool calls (Bash, Read, Write, WebFetch, ...) where fivedrisk's classifier already has baselines. For events that are not agent tool calls (vault writes, ingest events, document processing, anything that can be characterized on 5 dimensions), construct an `Action` directly:

```python
from fivedrisk import Action, score, load_policy, Band

# Higher values = more risk on every axis. Scale is 0-4.
action = Action(
    tool_name="vault_write",          # any free-form label
    data_sensitivity=2,               # 0 = public, 4 = credentials / secrets
    tool_privilege=2,                 # 0 = read-only, 4 = destructive
    reversibility=3,                  # 0 = trivially undoable, 4 = irreversible
    external_impact=0,                # 0 = local-only, 4 = untrusted external
    autonomy_context=1,               # 0 = user-direct, 4 = fully autonomous
    metadata={"event": "vault_write", "source": "ingest"},
)

result = score(action, load_policy("policy.yaml"))
print(result.band)        # Band.GREEN, YELLOW, ORANGE, or RED
print(result.rationale)   # human-readable reason
```

The deterministic scoring engine works for any `Action` shape; tool-call classification is just one entry point. Document processing, RAG ingest, scheduled jobs, and any other action surface can be scored on the same five dimensions.

## Model classes (M0-M4)

fivedrisk's `ModelClass` is an abstraction over capability, not a model name. Operators map each class to whatever model their stack supports.

| ModelClass | Class description | Example models |
|---|---|---|
| M0 | Embedding-only / classifier | OpenAI text-embedding-3, local SentenceTransformers |
| M1 | Cheap-fast inference | Claude Haiku, GPT-5-mini, Gemini Flash, local 8B (Ollama) |
| M2 | Balanced general use | Claude Sonnet, GPT-5, Gemini Pro |
| M3 | Frontier reasoning | Claude Opus, GPT-5.5, Gemini Ultra |
| M4 | Multi-model / ensemble | Operator-defined pipelines |

`ModelRouter` ships with the M0–M4 structure and tuning; model names default to `None` so you populate them for your own stack (pass your own `configs` dict to `ModelRouter(configs=...)`).
