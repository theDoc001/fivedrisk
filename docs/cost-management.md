# Cost management primitives

Per-session token budgeting with a direct DENY at the `@gate` boundary when a reservation would exceed the session cap.

```yaml
# policy.yaml
max_session_budget_tokens: 100000   # session-level token cap
max_tool_call_budget_tokens: 4096   # per-call output cap (optional)
```

```python
from fivedrisk import gate, configure

configure(
    event_path="audit-events.ndjson",
    default_model_class="claude-sonnet-class",  # or "gpt-4-class", etc.
)

@gate(tool_name="summarize", estimated_input_tokens=2000)
def summarize_document(text: str, session_id: str) -> str:
    # Reservation is checked BEFORE this runs.
    # If projected spend > max_session_budget_tokens, raises BudgetExceededError.
    ...
```

**How admission works.**

1. `policy.admit_session(workflow_type)` is deprecated. It always admits, and no runtime path calls it. The checks below are the ones that run.
2. Before each `@gate`-wrapped call, fivedrisk looks up the tool's worst-case token cost from `token_costs.py` and calls `BudgetAccumulator.reserve_for_tool_call()`.
3. If the reservation would exceed `max_session_budget_tokens`, the `@gate` raises `BudgetExceededError`. The action does not run; a `budget_intervention` NDJSON event is emitted.
4. If the reservation succeeds, the action proceeds through the normal 5D scoring path.

**A call needs a session id.** With `max_session_budget_tokens` set, an `@gate` call that carries no session id is refused with `SessionRequiredError`. Before 0.9.0 such a call ran with no reservation and no warning. A cap cannot count a call that belongs to no session. `@gate` reads the session id only from a parameter named `session_id` that holds a non-empty string. It reads no other name, and it does not read a `session_id` that arrives through `**kwargs`. The call writes one audit row with source `gate-session-block`, and `fivedrisk validate` warns about the setting. The other surfaces (`to_verdict`, the SDK hook, the gateway, the MCP server, the LiteLLM guardrail, the `score` command) refuse any policy that sets a cap, with or without a session id. Only `@gate` enforces it.

**Example `budget_intervention` event:**

```json
{
  "event_type": "budget_intervention",
  "timestamp": "2026-05-10T14:23:01.123Z",
  "trace_id": "a1b2c3d4-...",
  "session_id": "s1",
  "reason_code": "BUDGET_CAP_EXCEEDED",
  "cumulative_token_spend": 95000,
  "max_session_budget_tokens": 100000,
  "pressure_ratio": 0.95,
  "reserved_tokens": 8000,
  "tool_id": "call-abc",
  "tool_name": "summarize"
}
```

**What ships.** Session-level token budget cap, per-tool-call worst-case reservation, direct DENY admission, the NDJSON `budget_intervention` event, and a provider-published token cost table (OpenAI GPT-4-class, Anthropic Claude Sonnet/Opus, Google Gemini Pro, Mistral Large).

Additional operational FinOps capabilities (tool-manifest admission layers, useful-progress monitoring, multi-agent budget envelopes, wall-clock caps, retry-count caps, delegation-depth caps, historical baseline admission, post-step reconciliation) are on the roadmap.
