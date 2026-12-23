# Replay recorded calls

Use this recipe to see what a policy would decide about tool calls an agent already made. It scores each call and executes nothing. It is a recipe in `examples/`, not a CLI command.

## Run it

From the root of a source checkout:

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" examples/replay_calls.py --policy examples/payment_policy/policy.yaml examples/replay_calls.sample.jsonl
```

Add `--json` to print the same report as one JSON object. Each input line is `{"tool_name": "...", "tool_input": {...}, "session_id": "optional"}`. A malformed line is reported with its line number, and the run goes on. The exit code is 0 unless the policy or the calls file cannot be read (exit 2).

## Output on the sample file

```
Replay of recorded calls against examples/payment_policy/policy.yaml
Policy content hash: c680b144a337f5cc
Total calls scored: 8
Calls per band: GREEN 4, YELLOW 0, ORANGE 3, RED 1

Calls that are not GREEN:
  line 2: send_payment ORANGE: ORANGE - send_payment: normalized score 0.00 ≥ 1.8 [a five-figure payment needs a second person]
  line 5: send_email ORANGE: ORANGE - send_email: normalized score 0.00 ≥ 1.8 [mail to an outside address needs a second person]
  line 6: delete_backups RED: RED - delete_backups: max_dim=0 [an agent never deletes backups]
  line 7: export_ledger ORANGE: ORANGE - export_ledger: normalized score 0.21 ≥ 1.8 [a tool this policy does not list is held]

Malformed lines (1), not scored:
  line 8: not valid JSON (Expecting ',' delimiter)

No tool ran and no row was written to any existing log.
```

## Where the log goes

The recipe writes its decision log inside a temporary directory and deletes it at exit. It does not open a log you already have. It writes nothing next to the input file.

## Limits

- Each call is scored on its own. Calls that carry the same `session_id` share the throwaway log, so they build session drift in file order when the policy uses it. Calls without a `session_id` build none.
- Admission controls that exist only on `@gate` are not exercised.
- This is not a shadow mode for live traffic. It reads one file once.
- The verdict does not say reliably which rule fired. The report has no section for calls that no rule named. It prints the reason text of each verdict instead.

## Make a calls file from your agent

No trace importer exists. Have your agent host write one JSON object per tool call to a file as the call happens, with the tool name, the arguments, and the session id if you have one. Write only the call, not the result. Then run the recipe on that file with the policy you want to test.
