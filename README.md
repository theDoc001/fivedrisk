# Govern runtime, govern risk.

**fivedrisk (5D): the open policy gate for AI agents** · open source · Python · Apache-2.0 · built in Vienna, Austria · [5d.langoni.me](https://5d.langoni.me)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/theDoc001/fivedrisk/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://github.com/theDoc001/fivedrisk/actions/workflows/tests.yml/badge.svg)](https://github.com/theDoc001/fivedrisk/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/fivedrisk.svg)](https://pypi.org/project/fivedrisk/)

**Deterministic rules decide before a tool call runs, and every decision is on record.**

fivedrisk (5D) is an open-source Python library that checks each AI agent tool call against your rules before it runs: safe calls run, risky calls are held for review, forbidden calls stop, and every decision goes into a hash-chained audit log. You may know this kind of tool as agent guardrails, tool-call approval, human-in-the-loop control or runtime governance.

**Your agents can do the job. The risk is the one action that ends up in the annual report:** a payment to the wrong account, a wiped production database, a client email that should never have gone out.

If you run agents, you know the three versions of the problem. The approval prompt that nobody reads any more. The action that nobody can explain afterwards. The agent that could do more than its job needed. 5D puts a rule in front of each one. The [use cases](https://5d.langoni.me/use-cases/) on the project site walk through real incidents.

**Deterministic is the point.** The rules are code. They decide from the call, your policy, the caller's identity and the session state, with no AI model in the decision, so a wrong verdict traces to a rule you can read, test and fix. Optionally, you can add an LLM as an observer on held calls: it can escalate a call and can never approve one, and fivedrisk does not bundle or invoke one. The observer is also the place for the question 5D does not ask. 5D assesses whether an action is safe to run, not whether the agent's decision is correct or of high quality.

A personal project, not a product or service. See [Status and disclaimer](#status-and-disclaimer).

Sections A to F walk through the tool in the order you meet it: write rules, wrap a function, see how a verdict is reached, then read the record. The Quickstart is in section B. If you would rather have your coding agent do the setup on a real agent, go to [The setup skill](#the-setup-skill).

| | Section |
|---|---|
| A | [Your rules live in one file you can read](#a-your-rules-live-in-one-file-you-can-read) |
| B | [Each call is checked before it runs](#b-each-call-is-checked-before-it-runs) (Quickstart) |
| C | [Deterministic decisions](#c-deterministic-decisions) |
| D | [It runs inside your process](#d-it-runs-inside-your-process) |
| E | [Every decision names the rule that made it](#e-every-decision-names-the-rule-that-made-it) |
| F | [An edited record shows](#f-an-edited-record-shows) |
| | [The setup skill](#the-setup-skill) · [Also in the box](#also-in-the-box) · [Regulatory and framework context](#regulatory-and-framework-context) · [Integrations](#integrations) · [Limits](#limits) · [Documentation](#documentation) |

## A. Your rules live in one file you can read

**You decide what an agent may do, in a YAML file that a reviewer can read line by line.**

How it works. A policy file holds two things. `tool_defaults` gives each tool a risk baseline. `floor` rules set a minimum band for a tool, an argument value or a tool you did not list. Floor rules cannot be overridden at runtime, and when several fire the strictest one wins.

Example. This file holds a five-figure payment, holds mail to an outside address, stops a backup deletion and lets a balance read run:

```yaml
tool_defaults:
  read_balance: {tool_privilege: 0, reversibility: 0, external_impact: 0}
floor:
  - id: no-backup-deletion
    tools: {mode: block, values: [delete_backups]}
    band: RED
    reason: an agent never deletes backups
  - id: five-figure-payment
    tools: {mode: block, values: [send_payment]}
    value_match: {field: amount, kind: regex, values: ['^[0-9]{5,}']}
    band: ORANGE
    reason: a five-figure payment needs a second person
  - id: email-outside-the-firm
    tools: {mode: block, values: [send_email]}
    value_match: {field: to, kind: regex, mode: allow, values: ['@yourfirm\.example$']}
    band: ORANGE
    reason: mail to an outside address needs a second person
  - id: unlisted-tool
    tools: {mode: allow, values: [read_balance, send_payment, send_email, delete_backups]}
    band: ORANGE
    reason: a tool this policy does not list is held
```

Three things to know before you rely on it:
- **Unlisted tools.** Without the last rule, a tool the policy does not describe scores zero and runs. With it, that tool is held.
- **Value rules are patterns, not numeric comparisons.** The payment rule matches an amount that starts with five or more digits. An amount sent as text with a separator, such as 48,000.00, does not match.
- **Errors.** If the input is invalid or the engine errors, the call blocks.

Finding. With no policy file, 32 default rules cover `Bash` commands. They hold recursive delete in any flag order, `dd` to a device, force push in its common spellings, a download piped to a shell and a read of a credential file sent out on one line, among other classes. A command such as `rm -r /var/lib/app` or `git push -f origin main` scored GREEN before 0.9.0 and is now held. The full table is in [`docs/default-command-rules.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/default-command-rules.md), and the page lists what the rules do not match. The defaults are a starting point. Write floors for your own tools.

Tip. Check a policy file before you load it with `fivedrisk validate`. Put a `reason` that contains `#` in quotes; YAML cuts an unquoted value at ` #`. Key a control that must always fire on `tool_name` alone; `command_contains` is a best-effort substring match. Twelve presets ship in [`fivedrisk/policies/presets/`](https://github.com/theDoc001/fivedrisk/blob/main/fivedrisk/policies/presets/); six of them are the starting profiles in section B. Policy settings: [`docs/policy.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/policy.md).

## B. Each call is checked before it runs

**A held or blocked function body never executes.**

How it works. You wrap a function with `@gate`. On each call the gate snapshots the arguments, scores that snapshot and executes the same snapshot, so the call that runs is the call that was checked. The verdict is one of four bands.

Why rules and not more prompts. People who approve prompts all day stop reading them. Anthropic reports that Claude Code users accept 93% of permission prompts and calls the effect approval fatigue ([source](https://www.anthropic.com/research/claude-code-auto-mode), March 2026). A rule does not tire: it lets the safe calls through without a prompt and keeps a person for the few calls that need one.

| Band | Default disposition |
|---|---|
| GREEN | runs, normal logging |
| YELLOW | opt-in (`enable_yellow_band: true`); runs, logged with full rationale. Your stack can pass each YELLOW decision from the `event_path` stream to an observer LLM that you run; 5D ships no observer and no routing for one. Folded into GREEN by default |
| ORANGE | held: the call does not run. The Claude Code hook asks the user. Every other surface returns an approval id; after a person approves it, the same call runs once |
| RED | blocked |

### Quickstart

This is the two-minute version on one function. To have your coding agent profile a real agent, draft its policy and wire the gate, get the setup skill: see [The setup skill](#the-setup-skill) below, or its page on [skills.sh](https://www.skills.sh/thedoc001/fivedrisk/fivedrisk-setup).

Install. The runtime is the Python package `fivedrisk`, version 0.9.x, with one dependency (PyYAML). The install check and the VCS option are in [`docs/install.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/install.md).

```bash
python3 -I -m pip install "fivedrisk>=0.9.0,<0.10.0"
```

The `-I` flag runs Python in isolated mode, so the install ignores your user site-packages and `PYTHON*` environment variables. Use a virtual environment if you have one.

To get a verdict on one shell command from the terminal, with nothing run and nothing logged: `fivedrisk score '{"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}' --dry-run`. It prints RED and exits 2.

Pick a starting profile. Tell `init` what your agent does and name its tools. It writes a policy file that you read, validate and load. After each tool name, `read` and `write` mean the tool runs, and `ask` means it is held for a person. Every call is logged. A `write` tool scores YELLOW when you turn that band on.

```bash
fivedrisk init --profile customer_operations --tool lookup_order:read --tool issue_refund:ask --out policy.yaml
fivedrisk validate policy.yaml
```

| Profile | For an agent that |
|---|---|
| `customer_operations` | looks up orders, writes tickets, sends messages, may refund |
| `data_sql` | runs SQL through a query tool |
| `gateway_platform` | calls HTTP endpoints, MCP servers and a code sandbox |
| `coding_workstation` | writes code and runs shell commands on your machine; local `docker` runs |
| `coding_ci` | does the same in a CI job with no person at the keyboard |
| `observe` | you want to watch first: held calls run and are logged, RED still blocks |

The first three hold a tool you did not list. Run `fivedrisk init` with no `--profile` on a terminal and it asks. Details: [`docs/profiles.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/profiles.md).

Wrap one function. Save the block as `quickstart.py` and run `python quickstart.py`. This one uses the default rules and a stand-in body, so no shell starts. It does not load the `policy.yaml` from the step above. To load that file, change the `configure` line to `configure(log_path="decisions.db", policy_path="policy.yaml")`.

```python
from fivedrisk.hooks import gate, configure
from fivedrisk.logger import DecisionLog

configure(log_path="decisions.db")
ran = []

@gate(tool_name="Bash")
def run_shell(command: str) -> str:
    ran.append(command)
    return f"would run: {command}"

for command in ("pip install requests", "docker run alpine", "rm -rf /tmp/cache"):
    try:
        print(run_shell(command))
    except Exception as exc:
        print(type(exc).__name__, exc)

print(ran)
print(DecisionLog("decisions.db").verify_chain())
```

Output on a new log, verified on fivedrisk 0.9.0. GREEN runs the function, ORANGE is held and RED is blocked. On a later run, `checked` also counts the earlier rows.

```
would run: pip install requests
ApprovalRequired 5D ORANGE — Bash: Tool Privilege=3 (≥ ORANGE threshold 3)
BandBlockError 5D RED — Bash: Tool Privilege=4 (≥ RED threshold 4); Reversibility=4 (≥ RED threshold 4)
['pip install requests']
{'ok': True, 'checked': 3, 'skipped_pre_chain': 0, 'first_bad_id': None, 'reason': None}
```

`ran` holds only the first command. `ApprovalRequired` is a `BandBlockError`; both import from `fivedrisk.hooks`. To handle a held or blocked call without an exception, pass `on_block` to `@gate`. The `tool_name` you pass to `@gate` must equal the tool's name in the policy. `@gate` passes each argument to the policy under its Python parameter name, as a string. So a `value_match` `field` is the Python argument name.

Read the record. With no `log_path`, the log file is `fivedrisk_decisions.db` in the working directory. `fivedrisk --log-path decisions.db --format json log --recent 3` prints every field of the last three rows. `rule_id` names the rule that set the band, such as `shell.rm_rf`, and `rationale` holds the reason. A floor rule's id is also in `fired_rule_id`. The same in Python: [`docs/quickstart.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/quickstart.md#3-inspect-the-audit-log).

Approve a held call. `ApprovalRequired` carries `.approval_id`. A person runs `fivedrisk --log-path decisions.db approvals approve ID --by NAME`. Then `fivedrisk.gate_approval.resume(ID)` runs the held call once, with the arguments it was scored on. **The process that raised `ApprovalRequired` must stay alive and call `resume`.** The held call lives in its memory; a new process cannot resume it. A changed input, a second use or an expired id blocks. A complete run in one process: [`examples/refund_approval/run.py`](https://github.com/theDoc001/fivedrisk/blob/main/examples/refund_approval/run.py). The other surfaces, the callback and the limits: [`docs/approvals.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/approvals.md).

Example with the policy from section A. Three functions wrapped with `@gate`, each called once. The code is [`examples/payment_policy/run.py`](https://github.com/theDoc001/fivedrisk/blob/main/examples/payment_policy/run.py). Output, with each exception shortened to its type, band and reason:

```
read_balance   -> balance: 1,204,311.20 EUR
send_payment   -> ApprovalRequired: ORANGE [a five-figure payment needs a second person]
delete_backups -> BandBlockError: RED [an agent never deletes backups]
function bodies that executed: ['read_balance']
```

Tip. `@gate` accepts arguments of the exact built-in types `None`, `bool`, `int`, finite `float`, `str`, `list`, `tuple` and string-keyed `dict`. Other objects raise `GateInputError` before the function runs. Sync and async functions are both wrapped. Instance and class methods are unsupported; gate a static or free function.

Framework context. EU AI Act, human oversight of high-risk systems: a person must be able to step in or stop the system. In 5D, a held ORANGE call is one place to put that person.

Tip. For a value an attacker would want to swap, such as a payee account, a request-binding rule checks that one argument against the user's request and holds the call when the value is not in it.  Reference: [`docs/quickstart.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/quickstart.md), [`docs/request-binding.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/request-binding.md).

## C. Deterministic decisions

**The same rules decide every time, and you can read why.**

How it works. A call that hits a floor rule takes that rule's band. A call that hits no rule is scored in code on five dimensions, each 0 to 4. Higher means more risk on every axis.

| Dimension | 0 | 4 |
|---|---|---|
| **D** Data Sensitivity | public | credentials or secrets |
| **T** Tool Privilege | read-only | destructive |
| **R** Reversibility | trivially undoable | irreversible |
| **E** External Impact | local-only | untrusted external endpoint |
| **A** Autonomy Context | user-direct | fully autonomous, no human in the loop |

No AI model is in this path. Optionally, you can route held calls to an LLM as an observer. It may preserve or raise the rule-based severity and never lower it. fivedrisk ships none; the routing is yours.

When the gate cannot decide, the call does not run. Every surface decides through one core, and that core turns any classify error into one audited block. Invalid input or an engine error blocks the call. A call too large to read (over 1,000,000 characters, nested over 32 levels, or a Bash command over 100,000 characters) is held at ORANGE with the finding `normalizer_bound`.

Disguised input. A `Bash` command is also read as a shell reads it, and every string is also read with invisible characters removed and in Unicode compatibility form. A normalized copy can raise a band, never lower one. A command the normalizer had to undo is also raised by its level, at most to ORANGE. The tool receives the original input.

Framework context. NIST AI RMF, the Govern and Manage functions: documented rules for how an AI system may act, and a way to act on a risk when it shows. A 5D policy file with named rules is one such document.

Reference: [`docs/spec/taxonomy.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/spec/taxonomy.md), [`docs/spec/scope.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/spec/scope.md), [`docs/input-normalization.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/input-normalization.md), [`docs/scripted-tool-calls.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/scripted-tool-calls.md).

## D. It runs inside your process

**No prompt leaves your estate to reach a verdict.**

How it works. The rules read the tool name and the arguments in-process, with no network call. The gate itself sends nothing. There is no external service.

Figure. Measured on 2026-12-25 for 0.9.0 on Apple silicon (arm64, macOS 26.6, Darwin 25.6), CPython 3.14.11, single-thread, with `benchmarks/bench_minimal.py` and `benchmarks/bench_ci.py` (the `@gate` rows), 2K to 10K samples per scenario. The machine was not quiet: other jobs ran, the one-minute load average was 3.8 to 6.7, and macOS offers no CPU pinning. Each benchmark ran three times on 0.9.0 and three times on 0.8.2, taking turns. Each row is the run with the lowest p50, and the 0.8.2 column is the same choice from the same session. Read the ratio, not the absolute figure; the p99 figures carry the most noise.

| Operation | p50 | p95 | p99 | 0.8.2 p50, same session | 0.9.0 / 0.8.2 |
|---|---|---|---|---|---|
| 5D core (classify + score) | 122µs | 128µs | 147µs | 62µs | 1.97 |
| 5D + SQLite audit-log write | 503µs | 702µs | 3.2ms | 426µs | 1.18 |
| `@gate` sync decorator, includes the audit-log write | 793µs | 1.0ms | 2.6ms | 612µs | 1.30 |

0.9.0 reads 32 default command rules on the raw command and on each normalized view of it; 0.8.2 read 5 rules on the raw command only. These are fivedrisk's own numbers on the stated hardware. Absolute numbers vary with hardware, interpreter and resolved dependencies. Run `python benchmarks/bench_minimal.py` on your target hardware. Full table: [`docs/performance.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/performance.md). Method: [`benchmarks/README.md`](https://github.com/theDoc001/fivedrisk/blob/main/benchmarks/README.md) and [`docs/benchmarks.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/benchmarks.md).

## E. Every decision names the rule that made it

**When someone asks why a payment was held, you show which rule decided and under which policy version.**

This is the section for the person who answers afterwards: the security lead in the incident review, the risk owner, the auditor who asks which control allowed the action.

How it works. Every decision is one row in a local SQLite log: tool, band, the rule that fired, its reason, the policy version, and a hash of the input. The log keeps the hash, not the input, so keep your own record of what was to be paid.

The rule has a name. The `rule_id` column and `Verdict.rule_id` name the rule that set the band, such as `floor:five-figure-payment`, `shell.rm_rf` or `score.composite`. `matched_rules` lists every rule that raised a score. The ids: [`docs/rule-ids.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/rule-ids.md).

Since 0.7.0 six columns answer who authorised a call, which policy content decided it, and whether a row changed: `acting_principal_id`, `acting_principal_type`, `outcome_history`, `config_hash`, `prev_hash`, `record_hash`. `config_hash` comes from `Policy.content_hash()`, which covers every field that can change a verdict, so two policies with the same version string and different rules stay distinguishable.

A copy for your SIEM. Set `event_path` in `configure()`, or the environment variable `FIVEDRISK_EVENT_PATH`, and every surface writes one JSON line per decision row: the row id and hash, tool, band, rule id, policy hash and the five risk scores. The event holds no input text.

Framework context. EU AI Act, record-keeping for high-risk systems: events are logged automatically while the system runs, and deployers keep those logs. The 5D decision log is one such record for the calls that pass the gate.

Reference: [`docs/audit-trail.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/audit-trail.md), queries in [`decision-log-cookbook.md`](https://github.com/theDoc001/fivedrisk/blob/main/decision-log-cookbook.md).

## F. An edited record shows

**Change one row and the check names it.**

How it works. Each row carries the hash of the row before it. `DecisionLog.verify_chain()` recomputes the chain and reports the first row that does not recompute. A writer on the same host can rewrite the tail with consistent hashes, so take an anchor: `fivedrisk log --head` prints the last row id and hash. Store it where the gate host cannot write, and check with `fivedrisk log --verify --anchor FILE`. A pass means the hashed fields of the rows up to the anchored row are unchanged since the anchor was taken. Outcome and metadata fields are not hashed. See [`docs/audit-trail.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/audit-trail.md).

Example. Three rows, verified, one row changed by hand, verified again (two keys that do not bear on the result are left out):

```
before: {'ok': True,  'checked': 3, 'first_bad_id': None}
after:  {'ok': False, 'checked': 1, 'first_bad_id': 2,
         'reason': 'record_hash does not recompute ...'}
```

The check stops at the first bad row, which is why it reports 1 row checked.

That is evidence, not proof. The file is not write-protected, and anything that can write the file can rewrite the whole chain. `Policy.content_hash()` is a content digest, not a signature. For a copy the host cannot touch, use the `event_path` stream from section E.

Framework context. DORA, logging for financial entities: logs are protected against tampering and unauthorised change. The 5D hash chain shows a change; protecting the file is your platform's job.

## The setup skill

**Your coding agent does the setup, and you confirm each step.**

What it does. `fivedrisk-setup` is a skill, a set of instructions your coding agent follows. It works in four steps:
1. Reads what your agent is for, from a system prompt you redact or a description of its goals.
2. Drafts a deployment profile and a policy file, and asks you to confirm each inferred fact before it becomes policy.
3. Wires the gate into your adapter, in front of the tool calls.
4. Tests it on your setup: one call that runs, one that is held or blocked, and the rows in the log.

When to use it. Use the Quickstart in section B to see the gate work on one function. Use the skill when you have a real agent that can move money, change data, touch infrastructure or act on identities, and you need a policy for it and a check through its own adapter.

How to get the best result:
- **Give it a redacted prompt or a goals-and-boundaries description.** Never credentials, customer data or unnecessary confidential content. Your coding agent's model sees that text; the gate itself sends nothing.
- **Confirm the extracted facts before it generates policy.** The deployment profile is not runtime configuration.
- **Run the last step on your real adapter.** The framework adapters are tested against local fakes, so the skill repeats the run on your setup: one harmless allowed call and one simulated denied call, both checked in the log.
- **Ask for it by name:** "Use fivedrisk-setup to design a 5D risk profile for my agent."

What it does not do. Installing the skill alone enforces nothing. It does not install the Python runtime or activate a hook in the agent's execution path. A supported runtime adapter must sit on the actual execution path. No observer runtime is bundled. Its scripts need a POSIX environment with Bash; native Windows without WSL is not supported in 0.9.x.

Install it with the [Skills CLI](https://www.skills.sh/docs/cli):

```bash
git clone --branch v0.9.0 --depth 1 https://github.com/theDoc001/fivedrisk.git
cd fivedrisk
npx --yes skills@1.7.2 add . --skill fivedrisk-setup
```

The Claude Code hooks are a separate install with their own settings. With `FIVEDRISK_PYTHON` or `FIVEDRISK_AUDIT_PATH` unset, those hooks block every tool call. Read [`fivedrisk-plugin/README.md`](https://github.com/theDoc001/fivedrisk/blob/main/fivedrisk-plugin/README.md) first.

## Also in the box

- **Session drift.** Per session id the gate keeps the highest data sensitivity and the highest band reached. A fixed table gives a value for that pair: at 0.3 or more the current action is raised to at least ORANGE, at 0.7 or more to RED. Set `drift_memory: session` or `call` in the policy. Details: [`docs/session-drift.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/session-drift.md).
- **Refusal hold.** Off by default (`refusal_hold: null`). After a set number of refused calls in a session, later calls that can change state or reach outside are held. See [`docs/session-drift.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/session-drift.md).
- **Token budget.** With `max_session_budget_tokens` set, `@gate` raises `BudgetExceededError` before a call that would exceed the cap. A call with no `session_id` argument is refused when the cap is set. See [`docs/cost-management.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/cost-management.md).
- **Input and output scans.** A fixed list of regex patterns for instruction override, role hijack and prompt exfiltration on input, plus three marked forms (concealment from the user, an instruction addressed to the assistant, a claimed authority tag); PII, credentials and crypto keys on output.
- **Destination policy.** An allowlist or denylist for outbound endpoints, on `@gate`, the LangGraph node and the SDK pre-tool hook after `configure()`. See [`docs/adapters.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/adapters.md).
- **Coding-agent preset.** `coding_agent` loads the `coding_workstation` profile: the default command rules, with plain `docker` on the local daemon allowed to run. No detection rate is claimed. See [`docs/profiles.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/profiles.md).
- **Replay.** `fivedrisk replay calls.jsonl --policy policy.yaml --against default` scores recorded calls, runs no tool, and lists each call with its band, rule id and reason.
  It counts the calls that go higher or lower under the second policy. See [`docs/replay.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/replay.md).
- **MCP server.** One advisory tool, `check_tool_call`, over stdio. It returns the verdict; it does not intercept, so the calling agent can ignore it. See [`docs/mcp.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/mcp.md).
- **LiteLLM guardrail.** Refuses tool calls that a model returns, and MCP calls through the LiteLLM gateway, when the verdict is not to run. Streamed responses are held until the check passes. Tested against a live litellm 1.115.0 proxy. See [`docs/litellm.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/litellm.md).
- **agentgateway guardrail.** Refuses MCP tool calls through agentgateway when the verdict is not to run, as its remote guardrail over gRPC. Tested against a live agentgateway 1.8.1. See [`docs/agentgateway.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/agentgateway.md).
- **Identity capture.** Agent identity and acting identity pass through to the log and the event stream as given. They are not verified. `identity_required: true` denies a `@gate` call with no identity. See [`docs/identity.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/identity.md).

## Regulatory and framework context

5D is designed for environments where AI governance frameworks matter: a record of each agent action, and a human check on the risky ones. The project site shows the same flow step by step: [action flow](https://5d.langoni.me/action-flow/) and [evidence](https://5d.langoni.me/evidence/). The people who approve an agent answer for what it does.

How it was made. 5D was born out of necessity. I was building Dot, an autonomous personal AI assistant, and I was not comfortable with what it could do on its own. When I looked for a gate to put in front of its actions, I found nothing that ran without a hyperscaler, decided by rules I could read, and was designed with the EU AI Act's ideas of oversight and record-keeping in mind. So I built one, and the research below shaped it. 5D is not alone in this space today, and it is meant to sit beside other controls, not replace them.

The five dimensions are 5D's own synthesis. OWASP's agentic-security work supplies failure and attack patterns, NIST AI RMF supplies lifecycle and impact discipline, the EU AI Act supplies oversight, traceability and foreseeable-risk context, and MITRE ATLAS supplies adversarial scenarios for testing. None of those bodies derived, certified, approved or endorsed the dimensions.

What it does not do. The framework notes at the end of sections B, C, E and F name what a feature relates to. They are context, not a legal reading: the EU AI Act duties named here apply to high-risk systems, with application dates that the Commission currently gives as 2 December 2027 and 2 August 2028 depending on the system. None of the mappings is a compliance attestation. Using fivedrisk does not make a system compliant with the EU AI Act or with any other law or standard. Whether a rule applies depends on jurisdiction, role, system, data and the law in force at the time. No field mapping from the audit log to a record-keeping framework ships today; it is on the [roadmap](https://github.com/theDoc001/fivedrisk/blob/main/docs/roadmap.md). Accountability stays with you.

How it fits your operations. The gate produces outputs that your own processes can take as inputs:

| What your operations need | What 5D gives you as an input | Where |
|---|---|---|
| A record of what an agent did and why | one row per decision with the rule that fired and the policy content hash | section E |
| A person in the loop for risky actions | ORANGE calls are held; the Claude Code hook asks the user, and other surfaces give an approval id that a person approves | section B |
| A way to tell whether a record changed | `verify_chain()`; evidence, not proof | section F |
| Events in your monitoring | the `event_path` JSON-lines stream | section E |

Where it has been mapped. The ratings below are the ones the mapping files state. Partial means the default install has a control for the category, tests exercise it, and the row states its limit. No row in either OWASP file is rated Measured.

| Reference | In this repository | Rating stated there |
|---|---|---|
| OWASP Top 10 for LLM Applications | [`owasp-llm-top10-coverage.md`](https://github.com/theDoc001/fivedrisk/blob/main/owasp-llm-top10-coverage.md) | 5 of 10 Partial, 5 of 10 Out of scope |
| OWASP Top 10 for Agentic Applications (2026) | [`owasp-agentic-top10-coverage.md`](https://github.com/theDoc001/fivedrisk/blob/main/owasp-agentic-top10-coverage.md) | 9 of 10 Partial, 1 of 10 Mechanism only |
| MITRE ATLAS | [`mitre-atlas-coverage.md`](https://github.com/theDoc001/fivedrisk/blob/main/mitre-atlas-coverage.md) | written for an earlier release; no rating is quoted here until it is revised |
| NIST AI RMF | context only: note in section C; a mapping is on the roadmap | none |
| EU AI Act | context only: notes in sections B and E | none |
| DORA | context only: note in section F | none |

## Integrations

| Host | Entry point |
|---|---|
| Any Python function, sync or async | `fivedrisk.hooks.gate` |
| CrewAI | `make_crewai_pre_tool_hook` |
| OpenAI Agents SDK | `make_openai_tool_input_guardrail` |
| Google ADK | `make_adk_before_tool_callback` |
| Pydantic AI (MCP tools) | `make_pydantic_process_tool_call` |
| Microsoft Agent Framework | `make_ms_agent_framework_middleware` |
| LangGraph | `fivedrisk_gate_node`, `route_by_band` |
| Claude Agent SDK | `fivedrisk_pre_tool`, `fivedrisk_post_tool` |
| Claude Code | `python3 -I -m fivedrisk._bootstrap claude-hook` |
| Vercel AI SDK, Genkit (Node/TS) | `guardVercelTool`, `guardGenkitTool` in the `fivedrisk-gateway` client (packed from `clients/typescript`; not on the npm registry) |
| Node, Go, Rust and other hosts | `python3 -I -m fivedrisk._bootstrap gateway stdio` (JSON-lines) |

The framework adapters are built against the frameworks' documented APIs and tested with local fakes, not against each live framework. Pin the framework version and prove that a harmless RED call cannot execute before you rely on one.

The surfaces do not enforce the same controls. Identity, retry and token-budget admission are enforced on `@gate` only; on every other surface a policy that enables one of them blocks. Destination control is not provided on the framework factories, the gateway or the Claude Code hook. Wiring for each framework, the control matrix and the gateway commands: [`docs/adapters.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/adapters.md). Gateway contract: [`docs/gateway-protocol.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/gateway-protocol.md).

## Limits

- **5D does not find your agents.** It governs the agents that load it. An agent you do not know about, or one that was never wired to the gate, is outside it.
- **Only routed calls are covered.** A tool path that does not pass through the gate, such as a raw shell or another MCP server, is not covered. That stays with you.
- **An approval is same host, same user.** The approval record sits next to the decision log. `--by` is a name the approver types, not a proven identity. An agent that can run any code as the same user can write the approval itself. Claude Code keeps its own prompt and makes no record. See [`docs/approvals.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/approvals.md).
- **The log is a local file.** It is not write-protected. Deleting the latest rows of a session resets or lowers drift state, and `verify_chain()` does not detect it.
- **The injection scanner is a fixed regex list.** It matches known phrasings only; a reworded or translated instruction passes. It does not decode base64 or hex in ordinary text. No detection rate is measured.
- **Session drift is not sequence detection.** It does not follow data from one call to the next and does not look at order. No detection rate for sequence attacks is measured or claimed.
- **Drift is not tuned for the Claude Code plugin in `session` mode.** In our tests one held command made most later calls in a coding session ask. The plugin default is `call`.
- **Adapters are 0.x-provisional.** Entry-point names are expected to hold until 1.0 (see [`docs/api-stability.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/api-stability.md)). Pin a patch version, for example `fivedrisk==0.9.0`, if you embed it.

## Documentation

| Topic | Where |
|---|---|
| Project site: use cases, action flow, evidence | [5d.langoni.me](https://5d.langoni.me) |
| Quickstart, presets, custom actions | [`docs/quickstart.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/quickstart.md) |
| Starting profiles, `fivedrisk init`, replay | [`docs/profiles.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/profiles.md), [`docs/replay.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/replay.md) |
| Approving a held call, rule ids | [`docs/approvals.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/approvals.md), [`docs/rule-ids.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/rule-ids.md) |
| Install, install check, API quick start | [`docs/install.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/install.md) |
| Policy settings, scoring, bands, model classes | [`docs/policy.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/policy.md) |
| Default command rules | [`docs/default-command-rules.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/default-command-rules.md) |
| Session drift, drift memory, refusal hold | [`docs/session-drift.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/session-drift.md) |
| Identity | [`docs/identity.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/identity.md) |
| Cost management | [`docs/cost-management.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/cost-management.md) |
| Adapters, control matrix, gateway commands | [`docs/adapters.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/adapters.md) |
| What happens when the gate itself fails | [`docs/fail-closed.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/fail-closed.md) |
| Performance | [`docs/performance.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/performance.md) |
| Benchmark and test suite | [`docs/benchmarks.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/benchmarks.md) |
| API stability, architecture, roadmap | [`docs/api-stability.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/api-stability.md), [`docs/architecture.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/architecture.md), [`docs/roadmap.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/roadmap.md) |
| Scope, bands and dispositions, deployment | [`docs/spec/`](https://github.com/theDoc001/fivedrisk/blob/main/docs/spec/) |
| Audit log and `verify_chain()` | [`docs/audit-trail.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/audit-trail.md), [`decision-log-cookbook.md`](https://github.com/theDoc001/fivedrisk/blob/main/decision-log-cookbook.md) |
| Request binding | [`docs/request-binding.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/request-binding.md) |
| Input normalization, scripted tool calls | [`docs/input-normalization.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/input-normalization.md), [`docs/scripted-tool-calls.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/scripted-tool-calls.md) |
| Gateway protocol for non-Python hosts | [`docs/gateway-protocol.md`](https://github.com/theDoc001/fivedrisk/blob/main/docs/gateway-protocol.md) |
| Setup skill and Claude Code hooks | [`fivedrisk-plugin/README.md`](https://github.com/theDoc001/fivedrisk/blob/main/fivedrisk-plugin/README.md) |
| Benchmarks and method | [`benchmarks/README.md`](https://github.com/theDoc001/fivedrisk/blob/main/benchmarks/README.md) |
| Threat-catalogue mappings | [`owasp-llm-top10-coverage.md`](https://github.com/theDoc001/fivedrisk/blob/main/owasp-llm-top10-coverage.md), [`owasp-agentic-top10-coverage.md`](https://github.com/theDoc001/fivedrisk/blob/main/owasp-agentic-top10-coverage.md), [`mitre-atlas-coverage.md`](https://github.com/theDoc001/fivedrisk/blob/main/mitre-atlas-coverage.md) |
| Changes | [`CHANGELOG.md`](https://github.com/theDoc001/fivedrisk/blob/main/CHANGELOG.md) |
| Reporting a vulnerability | [`SECURITY.md`](https://github.com/theDoc001/fivedrisk/blob/main/SECURITY.md) |

## Status and disclaimer

fivedrisk is a personal project, not a product or service. I started it after looking at the security implications of my own AI agent and wanting to harden it. Nothing here is legal advice or a compliance claim, and using it does not make a system compliant with the EU AI Act or any other law or standard. It is provided "as is", without warranties, under the Apache License, Version 2.0; see section 7 (disclaimer of warranty) and section 8 (limitation of liability).

## License

Apache 2.0. See [LICENSE](https://github.com/theDoc001/fivedrisk/blob/main/LICENSE). Built in Vienna, Austria by [Loren Angoni](https://langoni.me). Contributions welcome.

<!-- mcp-name: io.github.theDoc001/fivedrisk -->
