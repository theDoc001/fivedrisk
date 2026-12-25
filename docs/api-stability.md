# Public API stability

The following symbols are stable for the 0.x series. Breaking changes to these require a major version bump (0.x to 1.0):

- `fivedrisk.score()`
- `fivedrisk.classify_tool_call()`
- `fivedrisk.Action`
- `fivedrisk.ScoredAction`
- `fivedrisk.Band`
- `fivedrisk.Policy`
- `fivedrisk.load_policy()`
- `fivedrisk.DecisionLog`
- `fivedrisk.hooks.gate`

The framework adapters, the Claude Code hook, and the TypeScript gateway client added in 0.6.0 are stabilising; their entry-point names are expected to hold, but treat them as 0.x-provisional until 1.0.

Added in 0.9.0, 0.x-provisional like the adapters: documented, expected to hold, and changed before 1.0 only with a CHANGELOG warning:

- `fivedrisk.hooks.ApprovalRequired` (a `BandBlockError` with `.approval_id`)
- `fivedrisk.approvals`: `approve`, `refuse`, `pending`, `consume` and the `PendingApproval` record
- `fivedrisk.gate_approval.resume`
- `Verdict.rule_id`, `Verdict.matched_rules`, `Verdict.approval_id`, `Verdict.approval_error`, and `ScoredAction.rule_id` and `matched_rules`
- the `approval_id` argument of `to_verdict` and the same field on the gateway, LiteLLM, MCP, framework and LangGraph surfaces
- `configure(on_pending=...)` and the environment variable `FIVEDRISK_EVENT_PATH`
- the policy keys `preset`, `unlisted_tool`, `held_calls`, `build_output_deletes`, `approval_ttl_seconds`, and the value `level` of `input_findings`
- the commands `fivedrisk init`, `fivedrisk replay` and `fivedrisk approvals list|approve|refuse`
- the rule ids listed in [rule-ids.md](rule-ids.md)

Everything else (internal modules, undocumented helpers, future modules added in patch versions) may change between minor versions. Pin to a supported patch version (for example `fivedrisk==0.9.0`) if you embed fivedrisk into a downstream project.
