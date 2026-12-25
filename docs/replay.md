# Replay recorded calls

Run `fivedrisk replay` to see what a policy would decide about tool calls an agent already made. It scores each call and executes nothing.

## Run it

```bash
fivedrisk replay CALLS.jsonl [--policy P] [--against Q] [--json] [--fail-on-lower]
```

- `--policy` and `--against` take a policy file, a packaged preset name such as `coding_agent`, or the word `default` for the library default. With no `--policy`, the default policy scores.
- Options go before or after the calls file.
- `--against Q` scores each call a second time under Q. The report counts calls whose band is higher, lower or the same under Q, and lists each lower call.
- `--fail-on-lower` makes the exit code 1 if any call gets a lower band under Q. It needs `--against`.
- `--json` prints one JSON object with the same content as the text report.
- Each input line is `{"tool_name": "...", "tool_input": {...}, "session_id": "optional"}`.
- A malformed line is reported with its line number, and the run goes on.

Exit codes: 0 for a report, 1 for `--fail-on-lower` with a lower band, 2 for a missing file or a policy that cannot be loaded.

From a source checkout, `"$PYTHON_BIN" examples/replay_calls.py CALLS.jsonl --policy P` runs the same code.

## Sections of the report

1. Counts by band.
2. Every call: its line number, tool, band, sentinel (`execute`, `approve` or `block`) and `rule_id`. The ids are listed in [rule-ids.md](rule-ids.md). A call that is not GREEN also shows its reason after the rule id. The reason is the bracketed text of the verdict's rationale, or the rationale after its score prefix.
3. Calls no rule covered: calls whose matched rules (`matched_rules`) are only `tool_default:<tool>` or `unlisted_tool`. They are grouped by tool name, with a `tool_defaults` snippet to fill in. The snippet holds placeholders. You choose the numbers.
4. With `--against`: band changes, higher and lower, and each lower call.
5. Malformed lines.

## Output on the sample file

```
Replay of recorded calls against examples/payment_policy/policy.yaml
Policy content hash: 32fc944fccd4abed
Total calls scored: 8
Calls per band: GREEN 4, YELLOW 0, ORANGE 3, RED 1

Every call:
  line 1: read_balance GREEN execute score.composite
  line 2: send_payment ORANGE approve floor:five-figure-payment: a five-figure payment needs a second person
  line 3: send_payment GREEN execute score.composite
  line 4: send_email GREEN execute score.composite
  line 5: send_email ORANGE approve floor:email-outside-the-firm: mail to an outside address needs a second person
  line 6: delete_backups RED block floor:no-backup-deletion: an agent never deletes backups
  line 7: export_ledger ORANGE approve floor:unlisted-tool: a tool this policy does not list is held
  line 9: read_balance GREEN execute score.composite

Calls no rule covered:
  read_balance: 2 call(s), first at line 1
  send_email: 1 call(s), first at line 4
  send_payment: 1 call(s), first at line 3
Add an entry for each tool, then set the numbers:
tool_defaults:
  "read_balance":
    tool_privilege: 0  # set 0 to 4
    reversibility: 0  # set 0 to 4
    external_impact: 0  # set 0 to 4
  "send_email":
    tool_privilege: 0  # set 0 to 4
    reversibility: 0  # set 0 to 4
    external_impact: 0  # set 0 to 4
  "send_payment":
    tool_privilege: 0  # set 0 to 4
    reversibility: 0  # set 0 to 4
    external_impact: 0  # set 0 to 4

Malformed lines (1), not scored:
  line 8: not valid JSON (Expecting ',' delimiter)

No tool ran and no row was written to any existing log.
```

## Where the log goes

The command writes its decision log inside a temporary directory and deletes it at exit. It does not open a log you already have. It writes nothing under your home folder and nothing next to the input file.

## Memory

The calls file is read one line at a time. Each scored call goes to a spool file in the temporary directory. The report is written from that file. Memory holds the counts, one entry per distinct tool, and the malformed and lower calls. A file of 10,000 calls peaked at 1.0 MB of Python allocations in the test run.

## What the report does not show

- A GREEN call shows no reason text, only its rule id.
- Each call is scored on its own. Calls that carry the same `session_id` share the throwaway log, so they build session drift in file order when the policy uses it. Calls without a `session_id` build none.
- Admission controls that exist only on `@gate`, such as acting identity and budget reservations, are not exercised.
- A call that no rule covered is not a call that is safe. It means only that the tool baseline or the unlisted-tool rule set the score.
- A band change under `--against` is a change in this file of calls. It says nothing about calls that are not in the file.
- This is not a shadow mode for live traffic. It reads one file once.

## Make a calls file from your agent

No trace importer exists. Have your agent host write one JSON object per tool call to a file as the call happens, with the tool name, the arguments, and the session id if you have one. Write only the call, not the result. Then run `fivedrisk replay` on that file with the policy you want to test.
