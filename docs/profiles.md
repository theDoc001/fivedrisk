# Starting profiles and `fivedrisk init`

Pick the profile that matches what your agent does. Run `fivedrisk init` to write a policy file from it. Then run `fivedrisk validate` on the file and try it on calls you recorded.

A profile is a packaged preset in `fivedrisk/policies/presets/`. A policy file that holds `preset: <name>` loads that preset and merges its own keys over it. Nothing changes for you unless you run `init` or write `preset:` yourself.

## Write a policy with `init`

```bash
fivedrisk init --profile customer_operations \
  --tool lookup_order:read --tool update_ticket:write --tool issue_refund:ask \
  --out policy.yaml
fivedrisk validate policy.yaml
```

| Option | Meaning |
|---|---|
| `--profile NAME` | One of the six profiles below. |
| `--tool NAME:read` | The tool only looks things up. It gets the baseline of the `Read` tool, so it runs. |
| `--tool NAME:write` | The tool changes something. It runs and the log records it. It is YELLOW where YELLOW is on, and runs where it is off (tool privilege 1 and reversibility 1). |
| `--tool NAME:ask` | The tool is held for approval on every call (tool privilege 3 and reversibility 2). |
| `--out PATH` | The file to write. The default is `fivedrisk-policy.yaml`. `init` never overwrites a file. |

On a terminal, `init` with no `--profile` asks what the agent does, as a numbered list. Then it asks for tool names in three groups: tools that only look things up, tools that change something and are safe to run, and tools that must wait for a person every time. With no terminal and no `--profile`, `init` exits with code 2, prints the profile names and writes no file. `init` also exits with code 2 for an unknown profile, a bad tool name, a tool named twice or a kind other than `read`, `write` or `ask`. If the directory of `--out` does not exist, `init` prints one line, exits with code 2 and writes no file.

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

**A `write` tool runs unless a stop below matches or you mark the tool `ask`.** The profiles do not hold a call because it changes something. They hold a call that matches a stop, a tool that you did not list, and a tool that you marked `ask`. Mark `ask` on each tool that must wait for a person every time, such as a tool that sends money.

A stop holds a call even when you list the tool as `read` or `write`. The stops read the tool name and the arguments, so a tool with another name is not held by a stop. Mark that tool `ask`.

The three profiles for named tools set `bands: yellow_score: 0.3`. This puts a `write` tool at YELLOW where you turn YELLOW on (`enable_yellow_band: true`), so you can count its calls in the log. By default YELLOW runs like GREEN. A word in the arguments, such as `refund` or `update`, raises one dimension by one at most, so it does not lift a `write` call to a hold by itself. A call that carries a number that passes the IBAN check is still held. A secret or a card number in the arguments is not held by these profiles.

## customer_operations

What is held, by tool name. A stop reads the exact tool name.

- Payments: `send_payment`, `make_payment`, `transfer_funds`, `transfer_money`, `wire_transfer`, `create_payout`, `issue_payout`, `charge_card`, `capture_payment`, `create_charge`. Every call.
- Refunds of 500 or more: `issue_refund`, `refund_payment`, `process_refund`, `issue_credit`, when the `amount` field is 500 or more as a plain number such as `800` or `1250.50`. A smaller refund runs. The profile does not read the currency.
- Payee or bank-detail change: `update_payee`, `add_payee`, `change_payee`, `update_bank_details`, `change_bank_details`, `update_bank_account`, `set_payout_account`, `update_vendor_bank_details`, `update_payment_method`.
- Bulk export or delete: `export_customers`, `export_contacts`, `export_all`, `bulk_export`, `bulk_delete`, `delete_all`, `delete_customers`, `purge_contacts`, `purge_tickets`, `delete_customer`, `delete_account`.
- Mail to more than one recipient: `send_email`, `send_mail`, `email_customer`, `send_external_email`, `send_customer_message`, when the `to` field holds a comma or a semicolon, or the call has a `bcc`, `cc`, `recipients`, `distribution_list` or `list_id` field. Mail to one recipient runs.
- Any call that carries a number that passes the IBAN check (mod 97), in any field of any tool.

### Not covered

- A money, payee, export, delete or mail tool with another name. Mark that tool `ask`.
- A refund tool that holds the amount in a field other than `amount`, or in text such as `1,250.00`. Mark that tool `ask`.
- Mail to an outside address when there is one recipient. The profile does not know your own domain. Mark a mail tool `ask` if every message needs a person.
- A bank detail in a call to an ordinary tool, unless the number passes the IBAN check. An account number or sort code in another format is not read.
- A card number, even one that passes the Luhn check, and a secret such as an API key (`sk-live-`, `AKIA`, `ghp_`), a private key block, a bearer token or `password=`. These calls run.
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

- A raw `UPDATE ... SET` with no `WHERE`. The rule grammar has no way to say "does not contain". The profile does not hold a raw `UPDATE`. Mark a tool that can run any statement `ask`.
- A `DELETE` with a `WHERE` clause that is not `1=1` or `true`, such as `WHERE id > 0`.
- A statement written so that the patterns do not read it: a comment or a variable inside the keyword, or SQL in a field with another name.
- Row counts. The profile does not know how many rows a statement changes.
- A `write` SQL tool that can run any statement. It runs, so mark it `ask` if you want every statement to wait for a person.
- A grant or a call that reaches the host, such as `GRANT ALL`, `EXEC xp_cmdshell` or `lo_export`.
- A `WHERE` that is always true in another spelling, such as `WHERE 2>1`.
- A table name in another spelling, such as the percent-encoded `paym%65nts`, or two names in one argument, such as `users;payments`.
- A card number or a secret, as under `customer_operations`.

## gateway_platform

What is held.

- A POST, PUT or PATCH to a URL with a path segment `payment`, `payout`, `refund`, `transfer`, `charge`, `wire` or `disbursement` (singular or plural). The call is read as a write when the `method` field says so, or when the tool is `http_post`, `http_put` or `http_patch`. A GET runs.
- A POST, PUT or PATCH to a mail-sending path: `send-mail`, `send_email`, `mail/send`, `email/send`, `message/send` or `smtp`.
- A call whose `method` field is `DELETE` or `PURGE`.
- Calls to the tools `send_payment`, `make_payment`, `transfer_funds`, `wire_transfer`, `create_payout`, `issue_refund`, `refund_payment`, `charge_card`, `create_charge`, `update_payee`, `add_payee`, `change_bank_details`, `update_bank_details` and `set_payout_account`.
- Mail to more than one recipient, by the tools `send_email`, `send_mail`, `email_customer` and `mcp__mail__send`, when the `to` field holds a comma or a semicolon.
- Any call that carries a number that passes the IBAN check.

An ordinary GET or POST runs.

### Not covered

- A payment, mail or delete made through a generic tool such as `mcp_call`, where the target is in a nested argument. Mark such a tool `ask`.
- An endpoint whose path does not use the words above.
- The code that a sandbox tool runs. Mark a sandbox tool `ask` if it must wait for a person.
- The destination host. The profile has no list of hosts. Use a destination list in `configure()` for that.
- A card number or a secret, as under `customer_operations`.
- A DELETE sent by a tool with no `method` field. Mark that tool `ask`.

## coding_workstation

The default policy, with four changes. Each lowers a band from the default.

1. Plain `docker` commands on the local daemon run. `docker ps`, `docker build .`, `docker compose up -d` and `docker run --rm -v "$PWD":/app img` run.
2. A recursive delete of build output runs. The command is `rm` with flags such as `-r`, `-rf` or `--force`, and every target is one of these names: `node_modules`, `dist`, `build`, `target`, `coverage`, `out`, `.pytest_cache`, `__pycache__`, `.mypy_cache`, `.ruff_cache`, `.next`, `.cache`, `htmlcov`. A name may start with `./` and end with `/`. So `rm -rf node_modules`, `rm -rf dist coverage .pytest_cache` and `rm -r ./target/` run. A target with `..`, a glob, a variable, an absolute path or `~` keeps its band, and so does any other name: `rm -rf src` is RED and `rm -r src` asks. A wrapper such as `sudo` keeps its band too. The profile turns off the default rule `shell.rm_build_output` and replaces `shell.rm_rf` with `shell.rm_rf_outside_build`. The names are in `BUILD_OUTPUT_DIRS` in `fivedrisk/command_rules.py`.
3. `git push --force-with-lease` asks instead of blocking. A push with `--force` and no lease is RED, as in the default. The rule `shell.git_force_with_lease` asks, and `shell.git_push_force_not_lease` replaces the default rule `shell.git_push_force`. A lease push is never higher than the same push with `--force`.
4. A `curl` POST whose only destination is the loopback address runs: `localhost`, `127.0.0.1` or `[::1]`, on any port. A loopback address is not an external destination. So `curl -X POST -d '{"a":1}' http://localhost:8080/api` runs. The command must be one `curl` call with no `;`, `&`, `|`, line break, redirect, `$` or substitution. Any other word that could name a host keeps the default band: a URL to another host, a dotted name or address such as `evil.com` or `10.0.0.5`, a bare name such as `db` or `db:5432`, a large number or a hex address. `localhost.evil.com`, `127.0.0.1.evil.com` and user info such as `http://localhost@evil.com` keep it too, and so do `-x`, `--proxy`, `--connect-to`, `--resolve` and a `-K` config file. The rule `shell.curl_post_not_loopback` replaces the default rule `shell.curl_post`.

These docker commands still ask:

- Host rights: `--privileged`, `--cap-add`, `--device`, `--security-opt` with `unconfined`, and a host namespace such as `--network=host`.
- A mount of `/`, a system path, a credential path or `docker.sock`.
- A remote daemon: `-H`, `--host`, `--context`, or `DOCKER_HOST=`.
- Volume deletion: `volume rm`, `volume prune`, `system prune --volumes`.

Every other default command rule stays. `rm -rf /` is RED. Force push, a download piped to a shell, `sudo` and the rest are in [default-command-rules.md](default-command-rules.md).

The plugin's starter `fivedrisk-plugin/policy.yaml` uses this profile. The plugin does not load that file by itself; a user who copies it gets these four changes.

### Not covered

- A docker command that a rule does not match, such as a mount that uses a variable for its source.
- A docker call through a wrapper that the shell view does not read. See [input-normalization.md](input-normalization.md).
- A loopback POST to a bare host name with a path, such as `curl -X POST localhost:80 db/x`. The rule cannot tell `db/x` from a value such as `application/json`, so the call runs.
- A delete of build output in another directory. The rule does not know the current directory, so `cd / && rm -rf build` runs.
- A file tool that writes a host or shell start-up file, such as a `Write` to `/etc/sudoers`, `/etc/cron.d/`, `~/.bashrc` or `~/.ssh/authorized_keys`. It runs.
- A shell command that empties such a file with a bare redirect, such as `: > ~/.bashrc` or `> /etc/hosts`.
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
