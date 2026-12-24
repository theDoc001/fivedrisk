# Where 5D runs

fivedrisk is an ingredient you drop into your agent stack, not a platform you migrate to. Drop it in via a decorator, a native framework adapter, a structured host hook, or the language-agnostic gateway. Everything below ships today. Not sure which one? Run the setup skill's `detect_framework.py` and it prints the adapter + one-line wiring for what you already have installed.

**Agent frameworks**: provisional adapters built against the frameworks' documented
APIs and tested with local fakes. Pin the framework version and prove a harmless RED
call cannot execute before relying on one. Every adapter is a thin shim over the shared
`fivedrisk.to_verdict` path; RED and ORANGE stop, and invalid input or engine errors fail
closed. A held ORANGE call names an approval id. After a person approves it, the same call runs
once when the host sends the id back; see [Approving a held call](approvals.md). Copy-paste wiring: [`references/adapters.md`](../fivedrisk-plugin/skills/fivedrisk-setup/references/adapters.md).

| Framework | How you wire it | Entry point |
|---|---|---|
| **CrewAI** | `PRE_TOOL_CALL` hook (blocks via `HookAborted`) | `make_crewai_pre_tool_hook` |
| **OpenAI Agents SDK** | Tool-input guardrail (`reject_content`) | `make_openai_tool_input_guardrail` |
| **Google ADK** | `before_tool_callback` (block-dict) | `make_adk_before_tool_callback` |
| **Pydantic AI** | MCP `process_tool_call` (substitute result) | `make_pydantic_process_tool_call` |
| **Microsoft Agent Framework** | Function-invocation middleware (short-circuit) | `make_ms_agent_framework_middleware` |
| **LangGraph** | Gate node in front of tool-executing nodes | `fivedrisk_gate_node`, `route_by_band` |
| **Anthropic Claude Agent SDK** | PreToolUse / PostToolUse hooks | `fivedrisk_pre_tool`, `fivedrisk_post_tool` |
| **Vercel AI SDK / Genkit** (Node/TS) | `fivedrisk-gateway` client, packed from `clients/typescript` (not on the npm registry); guard your tools | `guardVercelTool`, `guardGenkitTool` |
| **Any Python function** | `@gate` decorator, sync or async | `fivedrisk.hooks.gate` |
| **LiteLLM** | Custom guardrail on returned tool calls and MCP gateway calls ([`docs/litellm.md`](litellm.md)) | `fivedrisk.litellm_guardrail.FiveDRiskGuardrail` |
| **agentgateway** | Remote MCP guardrail (gRPC) on `tools/call` ([`docs/agentgateway.md`](agentgateway.md)) | `python -m fivedrisk.agentgateway_guardrail` |

**Implementation surfaces**: where you run it, independent of framework.

| Surface | How you wire it | Entry point |
|---|---|---|
| **Claude Code** | PreToolUse gate (ORANGE → native `ask`) + PostToolUse verify | `"$PYTHON_BIN" -I -m fivedrisk._bootstrap claude-hook` |
| **Any non-Python host** (Node, Go, Rust, TypeScript) | Long-lived JSON-lines subprocess | `"$PYTHON_BIN" -I -m fivedrisk._bootstrap gateway stdio` |
| **OpenClaw** | TypeScript plugin over the gateway | [`5d-claw-security`](https://github.com/theDoc001/5d-claw-security) |
| **Setup / field engineering** | Detect your framework; select, copy, and validate an operator-owned policy; verify install | [`fivedrisk-setup` skill](../fivedrisk-plugin/skills/fivedrisk-setup/) |

Install the advisory setup skill directly from this public repository with the
[Skills CLI](https://www.skills.sh/docs/cli):

```bash
git clone --branch v0.9.0 --depth 1 https://github.com/theDoc001/fivedrisk.git
cd fivedrisk
npx --yes skills@1.7.2 add . --skill fivedrisk-setup
```

The skill helps design and verify a deployment. It does not install the Python
runtime or intercept an agent's tool calls by itself.

**The gateway** lets any language call the engine over JSON-lines:

```bash
"$PYTHON_BIN" -I -m fivedrisk._bootstrap --policy policy.yaml --log-path /absolute/path/fivedrisk.db gateway stdio
"$PYTHON_BIN" -I -m fivedrisk._bootstrap --policy policy.yaml --log-path /absolute/path/fivedrisk.db gateway score
```

The gateway classifies, scans input, scores, optionally applies session drift, and logs.
A held ORANGE call returns an `approval_id`; see [Approving a held call](approvals.md).
It fails closed when a policy enables identity, retry, or token-budget admission because
protocol 1 cannot enforce those controls. Destination allow/deny configured through
Python `configure()` is also outside this surface. See the complete
[`protocol 1 contract`](gateway-protocol.md).

| Surface | Input scans | Session drift | Identity / retry / token admission | Destination control | Audit selection |
|---|---|---|---|---|---|
| `@gate` | yes | yes | enforced | enforced after `configure()` | `configure(log_path=...)` |
| Framework factories | yes | with a static ID or resolver | unsupported policies block | not provided | `log=DecisionLog(...)` |
| LangGraph node | yes | from state | unsupported policies block | enforced after `configure()` | `log=` |
| JSON-lines gateway | yes | from request | unsupported policies block | not provided | required `--log-path` in deployment wiring |
| SDK `fivedrisk_pre_tool` | yes | from payload | unsupported policies block | enforced after `configure()` | `configure(log_path=...)` |
| Claude structured hook | yes | from payload | unsupported policies block | not provided | required CLI/configured path |

Scripted tool calls (a model-written script that makes many calls): see [what the gate sees](scripted-tool-calls.md), including what a text scan of the script cannot see.
