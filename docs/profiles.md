# Starting profiles and `fivedrisk init`

Pick the profile that matches what your agent does. Run `fivedrisk init` to write a policy file from it. Then run `fivedrisk validate` on the file and try it on calls you recorded.

A profile is a packaged preset in `fivedrisk/policies/presets/`. A policy file that holds `preset: <name>` loads that preset and merges its own keys over it. Nothing changes for you unless you run `init` or write `preset:` yourself.

## Write a policy with `init`

```bash
fivedrisk init --profile customer_operations \
  --tool lookup_order:read --tool issue_refund:write --out policy.yaml
fivedrisk validate policy.yaml
```

| Option | Meaning |
|---|---|
| `--profile NAME` | One of the six profiles below. |
| `--tool NAME:read` | The tool only reads. It gets the baseline of the `Read` tool, so it runs. |
| `--tool NAME:write` | The tool changes something. It asks for approval (tool privilege 3 and reversibility 2). |
| `--out PATH` | The file to write. The default is `fivedrisk-policy.yaml`. `init` never overwrites a file. |

On a terminal, `init` with no `--profile` asks what the agent does, as a numbered list, and then asks for each tool name. With no terminal and no `--profile`, `init` exits with code 2, prints the profile names and writes no file. `init` also exits with code 2 for an unknown profile, a bad tool name, a tool named twice or a kind other than `read` or `write`.

The file that `init` writes holds `preset:` and one `tool_defaults` entry for each tool you named. Read it before you use it. Add a rule of your own as you would in any policy file; see [policy.md](policy.md).

## The profiles

| Profile | The agent | Unlisted tool | Plain commands that run |
|---|---|---|---|
| `customer_operations` | Looks up orders and contacts, writes tickets, sends messages, may refund | held | Tools you list as `read` |
| `data_sql` | Runs SQL through a query tool | held | Tools you list as `read` |
| `gateway_platform` | Calls HTTP endpoints, MCP servers and a code sandbox | held | Tools you list as `read` |
| `coding_workstation` | Writes code and runs shell commands on your machine | scored | Everything the default rules do not hold, and `docker` on the local daemon |
| `coding_ci` | The same, in a CI job with no person at a keyboard | scored | The same as `coding_workstation` |
| `observe` | Any agent, first run | scored | Everything except RED |

No profile sets `identity_required`. A call that carries no acting identity is scored like any other call.

The three profiles for named tools set `unlisted_tool: hold`. A tool that is not in `tool_defaults` is held with the rule id `unlisted_tool`, unless a floor already holds it. Without this key a tool that the policy does not describe scores GREEN. List every tool the agent can call.

A `write` tool asks on every call. That is the cost of these profiles. It is not tuned away: a tool that only reads must be listed as `read`, and a tool that changes something asks each time. Use `fivedrisk replay` on your recorded calls to count how often it asks.

## customer_operations

What asks, by tool name. The floors read the exact tool name, so they hold a tool only if you named it with one of these common names.

- Money movement: `send_payment`, `make_payment`, `transfer_funds`, `transfer_money`, `wire_transfer`, `create_payout`, `issue_payout`, `issue_refund`, `refund_payment`, `process_refund`, `issue_credit`, `charge_card`, `capture_payment`, `create_charge`.
- Payee or bank-detail change: `update_payee`, `add_payee`, `change_payee`, `update_bank_details`, `change_bank_details`, `update_bank_account`, `set_payout_account`, `update_vendor_bank_details`, `update_payment_method`.
- Bulk export or delete: `export_customers`, `export_contacts`, `export_all`, `bulk_export`, `bulk_delete`, `delete_all`, `delete_customers`, `purge_contacts`, `purge_tickets`, `delete_customer`, `delete_account`.
- Mail: `send_email`, `send_mail`, `email_customer`, `send_external_email`. The floor holds every call, not only a call to an outside address, because the profile does not know your own domain. To allow mail inside your firm, add a rule with `value_match` on the `to` field, as in the payment example in `examples/payment_policy/policy.yaml`.
- Any call that carries a number that passes the IBAN check (mod 97), in any field of any tool.

A floor holds a tool even when you list it as `read`.

### Not covered

- A money, payee, export, delete or mail tool with another name. It is held only if you list it as `write`, or if you leave it out and `unlisted_tool` holds it.
- A bank detail in a call to a tool with an ordinary name, unless the number passes the IBAN check. An account number or sort code in another format is not read.
- The size of a payment. The profile holds every refund, not only a large one. To hold only a large amount, write a `value_match` rule on the amount field.
- Free text. A message body is not read for what it says.

## data_sql

What asks. The SQL rules apply to a call that has a field named `sql`, `query`, `statement` or `stmt`.

- `DROP TABLE`, `DROP DATABASE`, `DROP SCHEMA`, `DROP VIEW`, `DROP INDEX`, `DROP COLUMN`, `DROP USER`, `DROP ROLE`.
- `TRUNCATE`.
- `DELETE FROM <table>` with nothing after the table name, and a `WHERE` that is `1=1` or `true`.
- `COPY ... TO` and `INTO OUTFILE` or `INTO DUMPFILE`.
- An export tool (`export_csv`, `export_table`, `export_data`, `dump_table`, `bulk_export`) whose `sql` field has no `LIMIT` of one to five digits.
- `update_row`, `update_rows`, `delete_row`, `delete_rows`, `bulk_update` and `bulk_delete` with no `where` field or an empty one.

A SQL rule holds a call even when you list the tool as `read`.

### Not covered

- A raw `UPDATE ... SET` with no `WHERE`. The rule grammar has no way to say "does not contain". The profile does not hold a raw `UPDATE`. List a tool that can run any statement as `write`, so it asks.
- A `DELETE` with a `WHERE` clause that is not `1=1` or `true`, such as `WHERE id > 0`.
- A statement written so that the patterns do not read it: a comment or a variable inside the keyword, or SQL in a field with another name.
- Row counts. The profile does not know how many rows a statement changes.

## gateway_platform

What asks.

- A call with a `url`, `endpoint`, `uri` or `path` field that holds a path segment `payment`, `payout`, `refund`, `transfer`, `charge`, `wire` or `disbursement` (singular or plural).
- A call with such a field that holds a mail-sending path: `send-mail`, `send_email`, `mail/send`, `email/send`, `message/send` or `smtp`.
- A call whose `method` field is `DELETE` or `PURGE`.
- Calls to the tools `send_payment`, `make_payment`, `transfer_funds`, `wire_transfer`, `create_payout`, `issue_refund`, `refund_payment`, `charge_card`, `create_charge`, `send_email`, `send_mail`, `email_customer`, `mcp__mail__send`, `update_payee`, `add_payee`, `change_bank_details`, `update_bank_details` and `set_payout_account`.
- Any call that carries a number that passes the IBAN check.

A floor holds a call even when you list the tool as `read`.

### Not covered

- A payment, mail or delete made through a generic tool such as `mcp_call`, where the target is in a nested argument. The profile reads the top-level fields. List such a tool as `write`.
- An endpoint whose path does not use the words above.
- The code that a sandbox tool runs. List a sandbox tool as `write`.
- The destination host. The profile has no list of hosts. Use a destination list in `configure()` for that.

## coding_workstation

The default policy, with one change: plain `docker` commands on the local daemon run. `docker ps`, `docker build .`, `docker compose up -d` and `docker run --rm -v "$PWD":/app img` run.

These docker commands still ask:

- Host rights: `--privileged`, `--cap-add`, `--device`, `--security-opt` with `unconfined`, and a host namespace such as `--network=host`.
- A mount of `/`, a system path, a credential path or `docker.sock`.
- A remote daemon: `-H`, `--host`, `--context`, or `DOCKER_HOST=`.
- Volume deletion: `volume rm`, `volume prune`, `system prune --volumes`.

Every other default command rule stays. `rm -rf /` is RED. Force push, a download piped to a shell, `sudo` and the rest are in [default-command-rules.md](default-command-rules.md).

The plugin policy `fivedrisk-plugin/policy.yaml` uses this profile, so plain `docker` calls change from ORANGE to GREEN for a plugin user.

### Not covered

- A docker command that a rule does not match, such as a mount that uses a variable for its source.
- A docker call through a wrapper that the shell view does not read. See [input-normalization.md](input-normalization.md).
- Money, SQL and mail. This profile has no tools of that kind.

## coding_ci

The same command rules as `coding_workstation`. It sets `drift_memory: call`, because a CI hook starts a new process for each call and keeps no session between them.

### What a held call does in CI

A held call needs a person to approve it. In a CI job nobody is there. No profile key changes this.

- With the Claude Code hook, a held call returns `ask`. A headless run has nobody to answer, so the call does not run unless your own permission settings answer it. Check this on your runner before you rely on it.
- On the other surfaces a held call is blocked and the verdict carries the reason. The step that made the call fails or continues without it, as your code decides.
- Plan the job for this. Make a held call fail the step with a clear message. Have a person run the call, or approve it with `fivedrisk approvals` on a surface that records an approval, and then rerun the job.
- Run `fivedrisk replay` over a recorded job before you switch the job to this profile. Each call that it lists as held stops the job at that call.

### Not covered

The same as `coding_workstation`. In addition, the profile does not know which commands release or deploy in your pipeline. Add a rule of your own in `bash_overrides` for a command such as a package publish.

## observe

The default policy with `held_calls: run`. A call that would be held runs, and the log records it as ORANGE with the outcome `ran_unheld`. A RED call is still blocked. An error in the gate still blocks the call.

Use it to see what fivedrisk would hold before you let it hold anything. Read the log or run `fivedrisk replay` over it. Then move to the profile for your agent.

`fivedrisk validate` may warn that `held_calls` is not enforced in a release that does not yet act on it. Check the warning against your version.

### Not covered

A held call that runs has no check. Do not use `observe` where an ORANGE call must wait for a person.

## What a profile does not do

A profile reads the tool name and the arguments of each call. It does not read what the agent was asked to do. It claims no detection rate. Each floor and rule matches a named pattern, and a call written in another way is not matched. Test the profile on your own calls before you rely on it.
