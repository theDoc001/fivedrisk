# fivedrisk quickstart

End-to-end in 5 minutes. By the end you will have a Python function gated by 5D scoring, an audit log row, and a policy file you can tune for your deployment.

## 1. Install

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -I -m pip install "fivedrisk>=0.9.0,<0.10.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'
```

## 2. Gate a function with @gate

Pass action data as exact built-in values (`None`, booleans, integers, finite
floats, strings, lists, tuples, and string-keyed dictionaries). `@gate` detaches
that data, scores it, and executes the same snapshot. Custom objects, subclasses,
cycles, and non-finite floats fail closed with `GateInputError`; convert them at
the call boundary instead of relying on custom serialization. Instance and class
methods have custom receiver objects and are therefore unsupported; gate a static
or free data-only boundary function instead. For `tool_name="Bash"`, `command`
must be one exact built-in string; argv lists, tuples, and variadic signatures fail
closed before scoring or execution.

The `tool_name` you pass to `@gate` must equal the tool's name in your policy. `@gate` passes each argument to the policy under its Python parameter name, as a string, so a `value_match` `field` is the Python argument name.

Save as `try_fivedrisk.py`:

```python
from fivedrisk.hooks import FivedriskDenial, configure, gate

configure(policy_path=None)  # uses sensible defaults

executed_commands = []

@gate(tool_name="Bash", autonomy_context=2)
def run_shell(command: str) -> str:
    # This quickstart is a simulator: it never invokes a real shell.
    executed_commands.append(command)
    return f"[simulated] would execute: {command}"

print(run_shell("echo hello-from-fivedrisk"))  # GREEN → executes
try:
    print(run_shell("rm -rf /tmp/important"))  # RED → blocked before the body runs
except FivedriskDenial as e:
    print("blocked:", e)

assert executed_commands == ["echo hello-from-fivedrisk"]
```

Run it. You will see one simulated success and one block. No shell command runs. With no `on_block` callback, a block raises `FivedriskDenial` (`BandBlockError`); if you supply `on_block(reason)`, the protected function still does not run and the callback's return value becomes the decorated call's return value. Callback exceptions propagate, and async callbacks are awaited.

## 3. Inspect the audit log

```python
from fivedrisk.logger import DecisionLog
for row in DecisionLog().query_recent(limit=5):
    print(row["band"], row["tool_name"], row["rule_id"], row["rationale"])
```

Every gated call writes a row. SQLite by default at `fivedrisk_decisions.db`; override via `configure(log_path=...)` or pass a path to `DecisionLog(path)`. `rule_id` names the rule that set the band, and `rationale` holds the reason. A floor rule's id is also in `fired_rule_id`. From the command line, `fivedrisk --format json log --recent 5` prints every field of each row.

### Score + DecisionLog in one call

If you are scoring actions outside the `@gate` decorator (e.g. custom events, batch ingest), pair `score()` directly with `DecisionLog.log()` to persist each decision:

```python
from fivedrisk import Action, score, load_policy
from fivedrisk.logger import DecisionLog

policy = load_policy("policy.yaml")
log = DecisionLog("audit.db")    # SQLite file path

action = Action(
    tool_name="Bash",
    data_sensitivity=1,
    tool_privilege=3,
    reversibility=4,
    external_impact=2,
    autonomy_context=2,
)
result = score(action, policy)
log.log(result)                   # one call, decision persisted

# Later: query the log
for row in log.query_recent(limit=10):
    print(f"{row['band']:6}  {row['tool_name']:10}  {row['rationale']}")
```

## 3b. Score a custom (non-tool-call) action

`classify_tool_call` is the convenient entry point for agent tool calls. For events that are not agent tool calls (vault writes, ingest events, document processing, scheduled jobs), construct an `Action` directly:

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
    metadata={"event": "vault_write", "source": "notes_app"},
)

result = score(action, load_policy("policy.yaml"))
print(result.band)        # Band.GREEN, YELLOW, ORANGE, or RED
print(result.rationale)   # human-readable reason
```

The deterministic scoring engine works for any `Action` shape; tool-call classification is just one entry point.

## 4. Pick a preset (or tune your own)

Twelve YAML presets ship at `fivedrisk/policies/presets/`. Six are starting profiles: `customer_operations`, `data_sql`, `gateway_platform`, `coding_workstation`, `coding_ci` and `observe`. Write a policy from one with `fivedrisk init --profile NAME --tool NAME:read|write|ask --out policy.yaml`, or put `preset: NAME` at the top of your own file. See [profiles.md](profiles.md). The other six:

- `read_only.yaml`. Agents that only read. Anything that writes or executes escalates.
- `human_approval_required.yaml`. Every write requires HITL approval.
- `financial_operations.yaml`. Money-moving workflows. Strict thresholds plus identity required.
- `customer_data.yaml`. PII-handling agents. Data sensitivity weighted heaviest.
- `code_execution.yaml`. Agents that run arbitrary code. Bash overrides tightened.
- `coding_agent.yaml`. For coding agents that use the Bash tool. It loads the `coding_workstation` profile: the default command rules, listed in `docs/default-command-rules.md`, with plain `docker` calls on the local daemon allowed to run. No detection rate is claimed.

```python
from fivedrisk import load_policy
policy = load_policy("path/to/fivedrisk/policies/presets/read_only.yaml")
```

Or copy one to `policy.yaml` in your project and edit. The schema is documented inline at the top of every preset.

### Approve a held call, read the rule, replay your calls

A held `@gate` call raises `ApprovalRequired`, a `BandBlockError` with `.approval_id`. A person approves the id. The call then runs once:

```bash
fivedrisk --log-path fivedrisk_decisions.db approvals list
fivedrisk --log-path fivedrisk_decisions.db approvals approve ID --by NAME
```

```python
from fivedrisk import gate_approval
gate_approval.resume("ID")   # runs the held call once, with the arguments it was scored on
```

Call `resume` in the process that raised `ApprovalRequired`. The held call lives in that process's memory, so a new process cannot resume it. A complete run: [`examples/refund_approval/run.py`](../examples/refund_approval/run.py).

In code, `fivedrisk.approvals.approve(log, approval_id, by=...)` and `refuse(...)` do the same. On `to_verdict` and the other surfaces, the result carries `approval_id`; send the same call again with `approval_id=`. See [approvals.md](approvals.md).

Every verdict names its rule: `Verdict.rule_id` and `Verdict.matched_rules`, with the ids in [rule-ids.md](rule-ids.md). To see what a policy does to calls you recorded, run `fivedrisk replay calls.jsonl --policy policy.yaml --against default` ([replay.md](replay.md)).

New policy keys in 0.9.0: `preset`, `unlisted_tool` (`score` or `hold`), `held_calls` (`hold` or `run`), `build_output_deletes` (`score` or `run`), `approval_ttl_seconds` (default 900), and the value `level` for `input_findings`, now the default.

## 5. Narrow your agent's scope so the rules match what matters

5D is a policy gate, not a magic detector. It works best when the agent's tool surface, autonomy context, and use cases are narrow and explicit. Before you ship:

**Narrow the tool surface.** Agents should expose only the tools they need. If the agent will never call `Bash`, do not register `Bash`. The smaller the surface, the fewer policy gaps.

**Pick the right autonomy context.** `0` for human-in-the-loop interactive workflows, `2` for agent-supervised pipelines, `4` for fully unattended. fivedrisk weights autonomy into every score: the same action is more dangerous when nobody is watching.

**Extend `tool_defaults` and `bash_overrides` for your exact deployment.** The shipped defaults cover common tools (Read, Write, Edit, Bash, WebFetch). For domain-specific tools, add entries:

```yaml
# policy.yaml
tool_defaults:
  send_invoice:
    tool_privilege: 3        # talks to billing system
    reversibility: 3         # invoices are hard to unsend
    external_impact: 3       # external customer
  query_warehouse:
    tool_privilege: 1        # read-only
    reversibility: 0
    external_impact: 0

bash_overrides:
  "kubectl apply":
    tool_privilege: 4
    reversibility: 3
  "terraform destroy":
    tool_privilege: 4
    reversibility: 4
```

The classifier reads these baselines. Without your domain knowledge, scoring falls back to conservative defaults that may over- or under-fire.

**Write down the use cases.** Before tuning thresholds, list the action sequences your agent should perform and the sequences it should refuse. Score each by hand. The resulting `policy.yaml` thresholds should make the allow-list GREEN and the deny-list RED with comfortable margins. If you cannot articulate the use cases, fivedrisk cannot enforce them.

## 6. Add an injection scan and a destination policy

```python
from fivedrisk.hooks import scan_input_for_injection, configure

configure(
    destination_allowlist=["api.yourcompany.com", "internal.db"],
)

if scan_input_for_injection(user_message):
    # Block, log, escalate; do not pass the prompt to the model.
    ...
```

## What is next

- Worked examples (minimal `@gate`, LangGraph per-call routing, and SPIFFE/MCP identity flow): [`examples/`](../examples/).
- OpenAI Agents SDK wiring: [`fivedrisk-setup` adapter reference](../fivedrisk-plugin/skills/fivedrisk-setup/references/adapters.md#openai-agents-sdk).
- Session drift: [docs/session-drift.md](session-drift.md).
- Audit log fields and SIEM export: [docs/audit-trail.md](audit-trail.md).
- Coverage: [OWASP LLM Top 10](../owasp-llm-top10-coverage.md),
  [OWASP Agentic Top 10](../owasp-agentic-top10-coverage.md), and
  [MITRE ATLAS](../mitre-atlas-coverage.md).

## Honest limits

fivedrisk is a runtime governance substrate. It does not replace prompt-level guardrails, semantic content scanners, or human review. Best results: pair fivedrisk as the fast deterministic pre-filter with one LLM-based scanner on YELLOW and ORANGE escalations, plus HITL on ORANGE-and-above.
