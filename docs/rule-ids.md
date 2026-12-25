# Rule ids

Every decision names the rule that made it. Use the rule id to find out why a call was held or blocked, and to count decisions by rule in the audit log.

## Where the rule id is

| Place | Field | Holds |
|---|---|---|
| `ScoredAction` | `rule_id` | The id of the source that set the final band. |
| `ScoredAction` | `matched_rules` | Every source that raised a dimension or the band, in order. |
| `Verdict` (from `to_verdict`) | `rule_id`, `matched_rules` | The same values. On a block before scoring, the id of the block. |
| Decision log | columns `rule_id`, `matched_rules` | The same values. `matched_rules` is a JSON list. |
| Claude Code hook | `permissionDecisionReason` | The reason ends with `[rule: <id>]` on an ask or a deny. |

`fired_rule_id` keeps its meaning: the `id` of the policy floor that matched, or none. The `rationale` text is unchanged.

The two log columns join the hash chain only on a row where they hold a value. A row written before 0.9.0 has NULL in both, and it still verifies. A row written by 0.9.0 cannot have its rule id changed without breaking the chain.

## How the rule id is chosen

1. The classifier records which source set each of the five dimensions.
2. If a dimension at the spike threshold set the band, the rule id is the source of that dimension. If two dimensions are at the same highest value, the first in the order data sensitivity, tool privilege, reversibility, external impact, autonomy wins.
3. Otherwise the composite score set the band, and the rule id is `score.composite`. A GREEN call always has `score.composite`.
4. Each later step that raises the band takes over the rule id: `script_scan: ask`, a floor, a hold, drift.
5. A step that does not raise the band does not change the rule id.

A GREEN call has no rule id in `matched_rules` unless a source raised a dimension. So a call whose `matched_rules` holds only `tool_default:<tool>` or `unlisted_tool` matched no rule.

## The ids

| Id | Source |
|---|---|
| `shell.<name>` | A default command rule. The names are in [default-command-rules.md](default-command-rules.md). |
| `shell.network_tool` | The network tool check on a shell command (curl, ssh, git push and others). It raises external impact to 2. |
| `bash.<8 hex>` | A rule in your `bash_overrides` with no `id:`. The hex is the start of the SHA-256 of the pattern. |
| your `id:` | A rule in your `bash_overrides` that has an `id:` key, as in `'make deploy': {tool_privilege: 3, id: team.deploy}`. |
| `content.<name>` | A content pattern in the classifier, such as `content.secret_word` or `content.delete_word`. The names are in `fivedrisk/classifier.py`. |
| `tool_default:<tool>` | The tool baseline in `tool_defaults`. |
| `unlisted_tool` | The tool has no entry in `tool_defaults`. With `unlisted_tool: hold`, this id also names the hold. |
| `autonomy.caller`, `autonomy.signals` | The autonomy dimension, given by the caller or derived from signals. |
| `dimension.<name>` | A dimension with no recorded source, on an `Action` built by hand. |
| `score.composite` | The composite score set the band. |
| `floor:<id>`, `floor:<index>` | A policy floor raised the band. The index counts from 0 in the `floor` list. |
| `script_scan.ask` | `script_scan: ask` capped the band at ORANGE. |
| `normalizer.bound` | The input is past a normalizer limit. |
| `input_findings.ask` | `input_findings: ask` held the call. |
| `normalizer.level2` | `input_findings: level`, the default, raised the band one step for a level 2 command. |
| `normalizer.level3` | `input_findings: level`, the default, held a level 3 command at ORANGE. |
| `drift.<name>` | Session drift raised the band, such as `drift.markov_absorption` or `drift.external_contact`. |
| `refusal_hold` | `refusal_hold` held the call. |
| `session.unverified`, `session.log_fallback`, `session.principal_unverified` | A session state hold. |
| `retry_budget` | The retry budget blocked the call. |

Ids of a block before scoring:

| Id | Block |
|---|---|
| `input.invalid` | The call failed input validation. |
| `session.required` | A session id is required and none was given. |
| `admission.<control>` | An admission control, such as `admission.identity_required` or `admission.max_session_budget_tokens`. |
| `scan.<kind>` | The input scan, such as `scan.injection` or `scan.semantic_review`. |
| `destination.deny` | A destination list. |
| `error.<Type>` | An error in a layer. The call fails closed. |

## The self-approval rule

`shell.fivedrisk_self_approval` blocks a shell command or a script that does one of these:

- runs `approvals approve` or `approvals refuse`, by any command name;
- names the `.fivedrisk` directory, in any letter case, or the file `fivedrisk_decisions.db`;
- imports `fivedrisk.approvals`.

It blocks a read of those files too, because a pattern cannot tell a read from a write.

Limits:

- It is a text pattern. A command that builds the name at run time, such as `$HOME/.f*drisk`, is not matched.
- It reads the shell command and the `code` and `script` text of a call. It does not read a file that a script opens later.
- An agent that runs code as the same user on the same host can defeat it. Run the approver as another user to close that gap.
