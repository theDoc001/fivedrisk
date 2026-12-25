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
| `shell.rm_build_output` | `build_output_deletes: run` let a delete of build output run. This id is added to `matched_rules` only; `rule_id` names the source of the band of the rest of the command, such as `score.composite`. See [profiles.md](profiles.md#coding_workstation). |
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
| `approval.unknown` | The call sent an approval id that the store does not hold. |
| `approval.not_approved` | The approval record is still pending. |
| `approval.refused` | The approval record was refused. |
| `approval.used` | The approval record was used once already. |
| `approval.expired` | The approval record is past `approval_ttl_seconds`. |
| `approval.different_call` | The call is not the call that was approved: another input, tool, session or policy. |
| `approval.not_plain_json` | The input cannot be compared with the approved input, because it is not plain JSON. |
| `approval.error` | The approval store failed. The call fails closed. |

A call that runs on an approval has the id `approval` and a row with source `approval-used`.

## Outcomes

With `held_calls: run`, an ORANGE call runs. Its row keeps the band ORANGE and the rule id that set it, and its `outcome` is `ran_unheld`. No approval record is made.

## The self-approval rule

`shell.fivedrisk_self_approval` blocks a shell command or a script that does one of these:

- has the word `fivedrisk` and then, in the same command segment, the word `approvals` followed by any word other than `list`, `--help` or `-h`. So `fivedrisk approvals approve`, `fivedrisk approvals -- approve`, `fivedrisk approvals a?prove` and `fivedrisk approvals "$X"` are RED, and `fivedrisk approvals list` runs. A wrapper such as `sudo` or `env` before `fivedrisk`, a path such as `/opt/v/bin/fivedrisk`, and `python -m fivedrisk` count;
- has the word `approvals` and then, in the same command segment, the word `approve` or `refuse`, a `$` or a backtick. Words between them, such as `--` or `--by me`, do not matter;
- names `fivedrisk.cli` or imports `fivedrisk`, and has the word `approvals` anywhere in the command;
- names the `.fivedrisk` directory, in any letter case, or the file `fivedrisk_decisions.db`;
- imports `fivedrisk.approvals`.

It blocks a read of those files too, because a pattern cannot tell a read from a write. `fivedrisk approvals list` runs.

The rule matches text. It is not a barrier. It does not catch these forms:

- a name built at run time from pieces, such as `importlib.import_module('five' + 'drisk.cli')` or `$HOME/.f*drisk`;
- a glob or a variable in place of the word `fivedrisk` or in a state path, such as `f?vedrisk approvals a?prove x` or `rm ~/.five*/*.db`;
- arguments read from a file or a pipe, such as `xargs fivedrisk < args.txt`;
- an alias or a shell function defined in an earlier command, then called by its own name;
- a script file that the agent writes and then runs, because the rule does not read a file that a command opens later.

The real control is where the approver runs. Run it where the agent's shell cannot write the log file: as another user, on another host, or in another container. See [approvals.md](approvals.md).
