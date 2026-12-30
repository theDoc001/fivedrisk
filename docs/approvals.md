# Approving a held call

An ORANGE call is held: it does not run. On every surface except Claude Code, a held call
gets an approval record. A person approves the record. The same call then runs once.

Use this page to wire the approval step into your host.

## The flow

1. The surface holds an ORANGE call and returns an approval id.
2. A person approves or refuses the id.
3. Your host sends the same call again with the id.
4. The call runs once, or it is blocked.

The record lives in the same SQLite file as the decision log. Each use writes one row to the
chained log, with source `approval-used`. `verify_chain()` covers it.

## What a held call returns, per surface

| Surface | A held call returns | How the host sends the id back |
|---|---|---|
| `to_verdict` | `Verdict.approval_id`, sentinel `approve` | `to_verdict(..., approval_id=ID)` |
| `@gate` | raises `ApprovalRequired`, with `.approval_id` | `fivedrisk.gate_approval.resume(ID)` |
| Gateway (JSON lines) | `approval_id` in the response, band `ORANGE` | `approval_id` in the request |
| LiteLLM guardrail | the refusal message ends with `[approval id: ID]` | `request_data["fivedrisk_approval_ids"] = {tool_call_id: ID}`; for an MCP gateway call, `request_data["fivedrisk_approval_id"] = ID` |
| agentgateway guardrail | the tool result text ends with `[approval id: ID] (dec-N)` | the header `x-fivedrisk-approval-id: ID` on the same call in the same MCP session, mapped to the `approval_id` metadata field ([`docs/agentgateway.md`](agentgateway.md)) |
| CrewAI, ADK, OpenAI Agents, Pydantic AI, Microsoft Agent Framework | the block text ends with `[approval id: ID]`; ADK and OpenAI also carry `fivedrisk_approval_id` in the result | `approval_id_resolver=fn` on the factory. `fn` receives the framework's own context object and returns the id or `None` |
| MCP server tool `check_tool_call` | `approval_id` in the result | the `approval_id` argument |
| LangGraph node | `fivedrisk_approval_id` in the state | put `approval_id` in the state and run the node again |

A call that runs on an approval returns band `ORANGE` and sentinel `execute`. Check the
sentinel or the `allowed` field, not the band. On the gateway the response has
`"approved": true`. On the LangGraph node the state has `fivedrisk_approved: true`, and
`route_by_band` returns `"approved"`. Add that edge to your graph.

If the store cannot make a record, the call stays held and has no id. The result then carries
`approval_error` where the surface has a field for it. If the store cannot be reached when
you send an id, the call is blocked.

A RED call never gets an id.

A call sent with an id passes the same admission checks as a fresh call before the approval
is used: the session check, `identity_required` and the session budget. `resume(ID)` uses the
identity and the token estimate of the held call, charges the call to the session budget, and
raises the `@gate` error, such as `BudgetExceededError`, when a check refuses it.

## A held `@gate` call, from hold to run

A held `@gate` call is kept in the memory of the process that raised `ApprovalRequired`.
That process must stay alive and call `gate_approval.resume(ID)`. A person can approve the id
from a terminal with the command line, or the code can call `approvals.approve`. A new process
cannot resume the call: it gets `no held @gate call with this id in this process`.

[`examples/refund_approval/run.py`](../examples/refund_approval/run.py) does each step in one
process. Its policy comes from
`fivedrisk init --profile customer_operations --tool lookup_order:read --tool issue_refund:ask`.
Output:

```
1. lookup_order -> order A-1001: 2 items, paid 89.90 EUR
2. issue_refund -> held: ApprovalRequired
3. approved by support-lead
4. resume -> refunded 89.90 EUR on order A-1001
5. resume again -> blocked: BandBlockError
function bodies that executed: ['lookup_order', 'issue_refund']
```

## Three ways to approve

### 1. The command line

```bash
fivedrisk approvals list
fivedrisk approvals approve ID --by NAME
fivedrisk approvals refuse ID --by NAME
```

Use the same log path your surface uses.

### 2. The `on_pending` callback

`configure(on_pending=fn)` calls `fn(record)` once for each new record, on every surface in
the process. Use it to notify a person. If `fn` raises, fivedrisk warns and the call stays
held. Approve with `approvals.approve(log, record.approval_id, by="NAME")`.

### 3. Your own review step

Show the person the tool name and input. Call `approvals.approve` or `approvals.refuse`.
Then run the call again with the id. `examples/langgraph_review.py` does this in a LangGraph
graph: the review node calls `interrupt`, the graph resumes with the checkpointed input, and
the call runs once.

## The rules of an approval

- **Exact call.** The approval binds the tool name, the input, the session id and the policy
  content. A changed byte in the input, a different session id or a changed policy blocks.
- **One use.** After one run the record is `used`. A second use blocks.
- **Expiry.** A record expires after `approval_ttl_seconds` (default 900). An expired record
  blocks. The value is at most 86400, one day. A larger value fails at policy load.
- **Refused or pending.** A refused record blocks. A record not yet approved blocks.
- **Plain JSON only.** An input that is not plain JSON gets no record.
- **Fail closed.** An error in the store blocks the call.

## Limits

- **Same host and same user.** The store is a file next to the decision log. Anyone who can
  write that file can approve.
- **The approver name is stated, not proven.** `--by` is text that the approver types.
  fivedrisk does not check who they are.
- **Code that runs as that user can get around it.** An agent that can run any code as the
  same user can write the approval itself. The default policy blocks a shell command that
  names the state files, or `fivedrisk approvals` with any subcommand but `list`. That rule
  matches text. It does not catch a name built from pieces in code, a glob or variable in place
  of `fivedrisk` or a state path, arguments read from a file, an alias defined in an earlier
  command, or a script file that calls the approval step. [rule-ids.md](rule-ids.md) lists the forms it reads. To close
  the gap, run the approver where the agent's shell cannot write the log file: as another
  user, on another host or in another container.
- **Claude Code keeps its own prompt.** The Claude Code hook asks through Claude Code and
  makes no approval record.
- **Not shared between hosts.** A `@gate` call that waits for `resume` is held in memory in
  one process. Past 1,000 held calls the oldest is dropped.
