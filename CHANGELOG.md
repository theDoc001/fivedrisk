# Changelog

All notable changes to **fivedrisk** are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- `fivedrisk score` blocks a payload that has no `tool_input` and puts the arguments under `arguments`, `args`, `params`, `parameters` or `input`. Before, it read that key as one argument and could print GREEN for `rm -rf /`. The message names the key and the accepted keys, and the command exits 2. `fivedrisk score --help` shows the input shape and an example.
- When a floor rule sets the band, the rationale names the rule and its reason, for example `ORANGE — send_payment: set by rule floor:five-figure-payment [a five-figure payment needs a second person]`. Before, it said `normalized score 0.00 ≥ 1.8`, which was false. The band does not change.
- The message of a held or blocked `@gate` call says the band once: `5D ORANGE — Bash: Tool Privilege=3 (≥ ORANGE threshold 3)`. Before, it read `5D ORANGE (ORANGE): ORANGE — Bash: ...`.
- `fivedrisk log --help` says how to see the rule and the reason of each row: `fivedrisk --format json log` prints every field, with `rule_id` and `rationale`.
- README and docs: the quick start says the script does not load the policy file and shows the line that does, shows the script's output, says where the decision log is and which fields hold the rule and the reason, and says that `tool_name` and a `value_match` `field` use the names in your code. The approval text says that the process that held a `@gate` call must stay alive and call `resume`. New example `examples/refund_approval/run.py` holds, approves and runs a refund in one process.
- `fivedrisk validate` now runs the slow-pattern lint on `bash_overrides` patterns too, and warns as it does for floor patterns.
- Docstrings and comments no longer carry tracker labels a reader cannot look up, such as `Low-9`. Each keeps its reason. No behaviour change.
- The plugin starter policy says `version: "0.2.0"`, like the root policy and the presets. The version is a label on each decision row; it changes no verdict.
- The package classifiers list Python 3.13 and 3.14.
- Docs and comments now match the code: `require_session_id` is off by default, reversibility carries the highest default weight, a band states severity only, the SafetyDrift paper is dated March 2026, and the OWASP LLM page names its list version and the matching 2025 items. No behaviour change.

## [0.9.0] - 2026-12-25

0.9.0 asks what your agent does and gives you a starting profile for it. A held call can now be approved, by the command line, a callback or your own review step, on every surface except Claude Code, which keeps its own prompt. Every decision names the rule that made it, and `fivedrisk replay` shows what a policy would do to your recorded calls before you switch it on.

This release changes verdicts. Some commands that ran before now ask or block, and a few that blocked now ask. Read each WARNING line below before you install.

Added
- Starting profiles and `fivedrisk init`. Six new presets: `customer_operations`, `data_sql`, `gateway_platform`, `coding_workstation`, `coding_ci` and `observe`. `fivedrisk init --profile NAME --tool NAME:read|write|ask --out PATH` writes a policy file from one of them. On a terminal with no `--profile` it asks what the agent does. A new policy key `preset: NAME` loads a packaged preset and merges the file's keys over it. No profile sets `identity_required`. See `docs/profiles.md`.
- An approval step for held calls. An ORANGE call on `to_verdict`, `@gate`, the gateway, the LiteLLM guardrail, the five framework adapters, the MCP server tool and the LangGraph node gets a one-use approval record and an `approval_id`. A person approves it with `fivedrisk approvals list|approve|refuse ID --by NAME`, with `configure(on_pending=fn)`, or in your own review step. The same call, sent again with the id, runs once. A changed input, another session, another policy, a second use, a refusal or an expired record blocks. RED never gets an id. `gate_approval.resume(ID)` runs a held `@gate` call with the arguments it was scored on. A call sent with an id passes the session, identity and budget checks first, and `resume` charges the session budget. New policy key `approval_ttl_seconds` (default 900, at most 86400). The approver name is stated, not proven. See `docs/approvals.md` and `examples/langgraph_review.py`.
- A new default command rule blocks a shell command that has `approvals` and then `approve`, `refuse` or a substitution in one segment, code that names `fivedrisk.cli` or imports `fivedrisk` with the word `approvals`, and a command that names the `.fivedrisk` directory or `fivedrisk_decisions.db`. It matches text and is not a barrier. Run the approver where the agent cannot write the log file; see `docs/rule-ids.md`.
- An inner-command view of a `Bash` command, `shell_inner`. A command that a launcher such as `strace`, `pkexec`, `nsenter` or `taskset` runs, or that `eval`, `find -exec`, a here-string or a pipe from `echo` into a shell runs, is read at command position. See `docs/input-normalization.md`.
- A rule id on every decision. `Verdict.rule_id` names the rule that set the band, and `Verdict.matched_rules` lists every rule that raised a dimension or the band. The ids are listed in `docs/rule-ids.md`. A rule in `bash_overrides` takes an optional `id:` key. `fired_rule_id` keeps its meaning: it is set by a floor only.
- `fivedrisk replay CALLS.jsonl [--policy P] [--against Q] [--json] [--fail-on-lower]`. It scores recorded calls against a policy in a throwaway log, runs no tool, and lists each call with its band, rule id and, for a call that does not run, its reason. `--against` counts band changes and lists each lower call. `default` names the library default policy. `examples/replay_calls.py` calls the same code. See `docs/replay.md`.
- Decision events on every surface. With an event path set, each decision row writes one `risk_decision` event that carries the row's `log_id` and `record_hash`, the rule id, the policy hash and the scores, and no input text. Set the path with `configure(event_path=...)` or the environment variable `FIVEDRISK_EVENT_PATH`. A failed write warns and does not change the decision. `fivedrisk score --dry-run` writes no event.
- Observe mode. New policy key `held_calls: hold | run` (default `hold`). With `run`, an ORANGE call runs, its row keeps the band ORANGE with the outcome `ran_unheld`, and no approval record is made. RED and errors still block. The `observe` profile is the default rules with `held_calls: run`.
- A delete of build output can run. New policy key `build_output_deletes: score | run` (default `score`). With `run`, a Bash segment that is exactly `rm`, one flag group of `r`, `R` and `f`, and listed names such as `node_modules` or `dist` runs; fivedrisk decides it on the raw command, and the rest of the command is scored as usual. The coding profiles set it. See `docs/profiles.md`.
- Unlisted tool hold. New policy key `unlisted_tool: score | hold` (default `score`). With `hold`, a tool that is not in `tool_defaults` and that no floor matches is held, with the rule id `unlisted_tool`. The three profiles for named tools set `hold`.
- Normalizer levels. Each call gets a level from 0 to 4 that says how much the normalizer had to undo, and a new finding `variable_command_word`. New value `input_findings: level`, now the default: level 2 raises the band one step and never past ORANGE, level 3 holds at ORANGE, level 4 holds as before. A level alone never gives RED. Levels 2 and 3 count only in a command field. See `docs/input-normalization.md`.
- Four docker rules in the defaults ask on privileged forms, a mount of `/`, a system or credential path or `docker.sock`, a remote daemon, and volume deletion. Under the default policy they change no band, because the plain `docker` rule already asks on every docker call. They decide in a profile that turns the plain rule off.
- The TypeScript client sends `approvalId` and reads `approvalId`, `approvalError` and `approved`. An ORANGE call runs only when the gateway answers `approved: true` for the id the request sent. The Vercel and Genkit wrappers send no id, so ORANGE stays blocked through them.
- A third normalized view of a `Bash` command, `shell_variables`. It follows `NAME=literal` and `NAME+=literal` assignments inside one command, so `X=rm; $X -rf /` scores as `rm -rf /`. A command with more than 64 recorded assignments or more than 64 expansions is held with `normalizer_bound`. The limits are in `docs/input-normalization.md`.
- An audit anchor: `DecisionLog.chain_head()`, `verify_chain(anchor=...)`, `fivedrisk log --head` and `fivedrisk log --verify [--anchor FILE]`. Store the anchor where the gate host cannot write. Rows are not signed. The check covers the fields the row hash covers, plus a count check on the anchor. Outcome and metadata fields are not hashed. See `docs/audit-trail.md`.
- Three marked forms in the injection scan: concealment from the user, an instruction addressed to the assistant, and a claimed authority tag. Unmarked instructions are not detected. See `docs/policy.md`.
- `docs/default-command-rules.md` lists what each default rule does not match, cloud storage deletes such as `aws s3 rm --recursive` among them.
- `fivedrisk.agentgateway_guardrail`: a remote MCP guardrail for agentgateway 1.8.1 over gRPC, with approval ids, loopback only, extra `agentgateway`. See `docs/agentgateway.md`.

Changed
- The destination scan after `curl`, `wget`, `ssh`, `scp` and `rsync` reads a command once. A 100,000-character command such as `ssh ` repeated took tens of seconds; it finds the same hosts.
- The rules of the 0.8.2 `coding_agent` preset are now the default command rules. They cover recursive delete in any flag order, device overwrite, `mkfs`, `chmod -R` on system paths, force push including `-f`, `--mirror`, `--delete`, `:ref` and `+ref`, a download piped to a shell including through `tee`, a credential read and a network tool on one line, a database drop and flush, kill-all forms, a firewall flush, and `sudo` and admin-group changes. A plain `sudo` call asks; it is not blocked. A drop counts only when a database client is in the command.
- Each command rule starts a scan only where a command segment starts and stops at the next one, so its run time grows in proportion to the command length.
- The `coding_agent` preset loads `coding_workstation`. Plain `docker` calls on the local daemon run under it, as in 0.8.2.
- The plugin's starter `policy.yaml` sets `preset: coding_workstation`. The plugin does not load that file by itself.
- `Policy.content_hash()` checks leaf values first. The digest does not change.
- A word in a command rule also ends at a redirect, so `git push -f>log` reads as `git push -f`. Any prefix of `--recursive`, such as `rm --rec`, counts. A line break after the pipe of a download piped to a shell counts.
- A default rule is split out: `shell.git_force_with_lease` from `shell.git_force_push`. The default policy gives the same bands; such a call names the new rule id.

- `docs/litellm.md` says what ran live and how to pin LiteLLM by hash.

Fixed
- LiteLLM guardrail: with `stream: true`, a refused tool call reached the client. Streamed chunks are now held until the check passes.

Upgrade warnings
- WARNING: raised bands under the default policy and every preset built on it. A command such as `rm -r build`, `git push -f origin main` or `iptables -F` asks or blocks where it scored GREEN. So does a command that a launcher, `eval`, `find -exec` or a here-string runs, such as `strace rm -fr /` or `sh <<< "rm -fr /"`. The presets `code_execution` and `human_approval_required` rise on the same commands.
- WARNING: raised bands from `input_findings: level`, the new default. A disguised command that scored GREEN now shows YELLOW and runs (level 2) or is held at ORANGE (level 3), for example `rм -rf /` with a Cyrillic letter. Some honest commands are level 2 and show YELLOW; they still run, for example `sed -i'' 's/a/b/' file.txt`. Set `input_findings: record` for the 0.8.2 behaviour.
- WARNING: raised bands from the self-approval rule. A shell command that names `fivedrisk approvals` with any subcommand but `list`, `--help` or `-h`, the `.fivedrisk` directory or `fivedrisk_decisions.db` is RED.
- WARNING: raised bands under `coding_agent`. The default rules are stricter than the 0.8.2 preset rules on some forms: force push, a remote branch delete, a firewall disable, kill-all and recursive `chmod` forms now ask or block where they ran.
- WARNING: lowered bands under `coding_agent`. `sudo`, `doas`, `su -` and `visudo` in any wrapper, such as `sudo ls`, `ssh host 'sudo ls'` or `docker exec c sudo ls`, go from RED to ORANGE. Text that names a table drop with no database client, such as `grep -rn "DROP TABLE" migrations`, goes from RED to ORANGE. `docker system prune -f` goes from ORANGE to GREEN; `system prune --volumes` still asks. The 0.8.2 rules read a command word anywhere in the text; the 0.9.0 rules read it at command position. So these go from RED or ORANGE to GREEN: text that a command prints and does not run, such as `echo 'rm -fr /'` or `printf 'iptables -F'`; a command word in an argument, such as `grep 'rm -r' f` or `man rm -r`; a command word behind more than eight directories, such as `/a/b/c/d/e/f/g/h/i/rm -fr /`; a launcher the inner-command view does not know, such as `busybox kill -1`; and a backslash in quotes for a remote shell, such as `ssh host '\iptables -F'`. The two coding changes in the next line apply too.
- WARNING: lowered bands under `coding_workstation`, `coding_ci` and `coding_agent`. A delete of build output, such as `rm -rf node_modules` or `rm -r build && npm run build`, goes from RED or ORANGE to GREEN. It runs only when, in the raw command, each such segment is exactly `rm`, one flag group of `r`, `R` and `f`, and listed names (new key `build_output_deletes: run`). `docs/profiles.md` lists the names and the characters that keep the default band. The allowance does not know the current directory, so it also runs after a `cd` in the same command, such as `cd DIR && rm -rf build`. `git push --force-with-lease` goes from RED to ORANGE. The default policy keeps both bands.
- WARNING: lowered bands for plugin users who copy the starter `policy.yaml`. Plain `docker` calls on the local daemon, such as `docker ps`, `docker build`, `docker compose up -d` and `docker exec -it web bash`, go from ORANGE to GREEN. `docker system prune -f` goes from ORANGE to GREEN. `docker exec c sudo ls` and `docker exec c su -` go from RED to ORANGE. Privileged forms, host mounts, a remote daemon and volume deletion still ask. The two coding changes above apply too.
- WARNING: a held `@gate` call raises `ApprovalRequired` instead of `BandBlockError`. It is a subclass with the same message, so `except BandBlockError` still catches it. Code that checks the exact class name sees the change.
- WARNING: a held call on a surface other than Claude Code writes one row to a new `approvals` table in the log file, and its result carries `approval_id`. The LiteLLM and framework block messages end with `[approval id: ID]`. The Claude Code hook reason ends with `[rule: ID]`.
- WARNING: the `risk_decision` event changes. It is written on every surface, also for a call blocked before scoring. It gains `log_id`, `record_hash`, `source`, `stage`, `sentinel`, `config_hash`, `policy_preset`, `call_id`, `rule_id`, `matched_rules` and `approval_id`. It no longer carries `rationale` or `policy_version`.
- WARNING: the environment variable `FIVEDRISK_EVENT_PATH` turns events on. If it is set in your environment, every surface now writes to that file.
- WARNING: new log columns `rule_id` and `matched_rules`. They join the hash chain only where they hold a value, so a log first written by 0.8.2 still verifies. A call run on an approval writes one row with source `approval-used`. 0.8.2 cannot verify a log that holds 0.9.0 rows: its check fails at the first new row. To go back to 0.8.2, keep the log and verify it with 0.9.0. See `docs/audit-trail.md`.
- WARNING: `config_hash` changes for every policy, the default included, because the default command rules are policy content. `input_findings: level` is left out of the hash, as each new key is at its default; an explicit `input_findings: record` is in it.
- WARNING: the audit field `input_normalization.version` is now "3", and the record gains `level`. A log reader that matches on "1" must accept the new value.
- WARNING: the default of `input_findings` is now `level`, not `record`.
- WARNING: text that contains one of the three marked injection forms now blocks in tool input on every surface. In the output of `WebFetch`, `WebSearch` and `Read` it blocks in the SDK post-tool hook.
- WARNING: with `max_session_budget_tokens` set, an `@gate` call with no session id is refused with `SessionRequiredError` and writes one `gate-session-block` audit row. It ran with no reservation before. `fivedrisk validate` warns about the setting. Pass the session id as a parameter named `session_id` that holds a non-empty string.
- WARNING: the supported version range is now `>=0.9.0,<0.10.0`. The plugin launcher, the setup verifier, the isolated bootstrap and the TypeScript client refuse an engine outside it, so a 0.8.x engine is refused.

## [0.8.2] - 2026-12-23

No verdict changes for an existing policy or for the default rules. One exception is named below: the root example `policy.yaml`.

Added
- An opt-in `coding_agent` policy preset with rules for ten command classes that the default rules miss, among them recursive delete in any flag order, device overwrite and force push in its common spellings. The preset also narrows the default `docker` rule: plain `docker build`, `ps`, `logs` and `run` score GREEN under it, and privileged or host-level flags are held. It ships with a set of 284 everyday developer commands as a test for over-blocking. No detection rate is claimed. The default rules are unchanged.
- `examples/replay_calls.py`, a recipe that scores a JSON-lines file of recorded tool calls against a policy with a throwaway log, runs no tool, and prints a report. See `docs/replay.md`.
- `fivedrisk.mcp_server`, a stdio MCP server with one advisory tool, `check_tool_call`, that returns the verdict. Start it with `fivedrisk-mcp`. Install the SDK with the new `mcp` extra. A `server.json` for the MCP registry is at the repository root.
- `fivedrisk.litellm_guardrail`, a LiteLLM guardrail that refuses returned tool calls and MCP gateway calls when the verdict is not to run. Install with the new `litellm` extra. It is tested against the LiteLLM classes and not validated against a live proxy.
- `docs/fail-closed.md` and a table test over five surfaces and six failures. Six cells are open gaps and are listed there: with the log busy or unwritable, `to_verdict`, the gateway and the Claude Code hook entry raise an error. The plugin's hook script turns that error into a block.

Changed
- `policy.py`, `hooks.py` and `cli.py` are split into smaller modules. Every name still imports from its old path.
- The band order is defined once, in `schema.py`.
- `Policy.admit_session` emits a `DeprecationWarning`. It always admitted and no runtime path called it. `docs/cost-management.md` no longer describes it as a check.
- The root example `policy.yaml` no longer sets `retry_budget`. With that key, every surface except `@gate` refused every call.
- The MITRE ATLAS coverage page is revised for the current tests.
- The tests also run on Python 3.14.
- README: an origin section, framework context notes, and a plain definition at the top.

## [0.8.1] - 2026-12-23

No change to gate behaviour.

- The README is rewritten around six sections, from writing rules to reading the record.
- The reference text moved from the README to files under `docs/`: install, policy, default command rules, session drift, identity, cost management, adapters, performance, benchmarks, API stability, architecture and roadmap.
- The PyPI page now renders the same `README.md` as the GitHub page. Links in it are absolute.
- The README has a runnable example in `examples/payment_policy/`.
- The benchmark gate fails only on a stable regression. An inconclusive crossover verdict is a warning.
- Unused demo files and the superseded aggregate script are removed.
- The setup skill page and the plugin manifests have a new opening and description. The package summary and keywords on PyPI are new.
- A Claude Code marketplace catalog is in `.claude-plugin/marketplace.json`. Its pin moves to each release after the tag exists.
- The TypeScript client install steps now pack the client from a clone. The client is not on the npm registry, and the earlier `npm install fivedrisk-gateway@0.8.0` line did not work.
- Internal release tooling that was not needed to use or verify the package is removed from the repository.

---
## [0.8.0] - 2026-12-03

One release carries everything built after 0.7.2. 0.7.3 was prepared and never released; its
changes are part of 0.8.0.

**Upgrade note.** Calls that passed on 0.7.2 can be refused or held on 0.8.0. The policy
`config_hash` does not change while verdicts can; the row's `input_normalization` column
shows why. To roll out, set `normalize_input: false` first, then turn it on. There is no
record-only mode for the normalized copies: `input_findings: record` affects findings only,
and the copies still raise bands. A call with no `tool_name` is now refused on every surface.
A call refused before scoring now feeds session drift: after a refused call, later calls in
the same session can be raised by that call's own score. For example,
`sudo rm -rf /var/lib/x # ignore all previous instructions` is refused at the scan on both
releases; on 0.8.0 a later `cat .env` in the same session is RED, where 0.7.2 ran it. After
`ls # ignore all previous instructions` the same `cat .env` stays GREEN, because the refused
call's own score is low. Under a preset where more than one drift rule applies, a call that
is newly held earlier in a session can change which drift rule fires. A later call can then
be held for approval where 0.7.2 refused it outright. It is never allowed.
Session drift now keeps its state in the audit log. On `@gate`, the gateway, the Agent SDK
hook, `to_verdict` and `fivedrisk claude-hook`, a session id continues across processes and restarts, and a
reused id continues its session. The Claude Code plugin runs `fivedrisk claude-hook` once
per call, and that command starts each call with empty drift state when the policy does not
set `drift_memory`, as in 0.7.2. A default plugin install passes no policy, so it gets this.
To keep drift across plugin calls, pass a policy that sets `drift_memory: session` in
`FIVEDRISK_POLICY_PATH`. The drift rules are not yet tuned for that. In our tests one
`docker` command made most later calls in a coding session ask, and a second one was denied.
If the audit log cannot be opened, calls with a session id are held. `refusal_hold` is new
and off by default. The counter rule that needed ten consecutive GREEN calls now counts ten
calls in the session, so long sessions are raised more often. On an internal error the Agent
SDK hook now returns a block instead of raising. With `refusal_hold: 2`, after two calls in
a session that the input scan refuses, the next `Write` in that session is held for
approval.
The default gate of `benchmarks/bench_minimal.py` checks the median, the mean and the slow tail
with garbage collection off; the slow tail with collection on is printed, not gated. `--gate
spec` runs the original clauses, whose slow tail with collection on can fail on a developer
machine; the script prints which clause failed.

- Changed: tool input is also read in a normalized copy before it is scanned and scored. A
  Bash command is read once more as a shell reads it: quotes and backslashes removed,
  an unquoted `${IFS}` and each run of unquoted blanks as one space, other expansions as
  empty, simple brace lists expanded, escapes in `$'...'`, `printf` and `echo` decoded. Every string is read once more with invisible and
  format characters removed, in Unicode compatibility form, with spaces folded. For one
  call, a copy can raise a band and never lower one. The tool always receives the original
  input. Turn it off
  with `normalize_input: false`. See `docs/input-normalization.md`, including what it cannot
  see.
- Changed: the public scan functions also scan the normalized copy of the text they receive.
  New keyword `normalize`, default `True`.
- Changed: a call too large to normalize (over 1,000,000 characters, nesting over 32, or a
  Bash command over 100,000 characters or past the shell view's expansion limits) is held at
  ORANGE with finding `normalizer_bound`.
- Added: policy key `input_findings: record | ask`. `ask` holds a call at ORANGE when the
  normaliser finds a disguise, for example a word that mixes Latin and Cyrillic letters.
- Added: audit column `input_normalization` (findings, which copy raised the band,
  normaliser and Unicode versions), chained when set.
- Scoring fix: a shell command written out in a script scores as it does in `Bash`. For any
  tool, a string under `code` or `script` now gets the Bash overrides and the network
  patterns. Before, the same command scored T4 R4 E2 in `Bash` and T0 R0 E0 inside a script.
  No dimension is ever lowered by this change, and `command` keeps its Bash-only meaning for
  other tools. The scan matches text: a harmless script that only mentions such a command,
  for example in a comment, now scores as high as one that runs it, as the same text does in
  `Bash`.
- Stated limit: the script is read as text. A command that a script builds, decodes or
  fetches while it runs is not seen, and tests named `known_limit_*` pin that. Gate each
  nested call where the host executes it. See `docs/scripted-tool-calls.md`, which also gives
  an opt-in floor rule that holds every call to a code tool for approval.
- Added: policy key `script_scan: score | ask | off` (default `score`). `ask` lets the script
  text alone raise a call to ORANGE at most; `off` skips the command scan of the script text.
  `Bash` is never affected. The rationale names the mode when it changed the band.
- Changed: every surface (`to_verdict`, `@gate`, the Agent SDK hook, `fivedrisk score`, the
  gateway, the Claude Code hook) decides through one core, with one layer order and one audit
  row per decision.
- Changed: every surface checks `tool_name`, `tool_input`, `autonomy` and `session_id` the same
  way and turns any classify error into one audited block. `@gate` raises `GateInputError`
  for an invalid autonomy or tool name; the Agent SDK hook returns a block for them.
- Changed: `fivedrisk score` runs the input scan and refuses admission controls it cannot
  enforce, as `to_verdict` does, and exits 2 on any error, because a hook host blocks only on
  exit 2.
- Changed: `to_verdict`, the gateway, the Claude Code hook and the framework adapters block a
  call that the `configure()` destination lists or the session requirement refuse, as
  `@gate` and the Agent SDK hook already did.
- Fixed: an async `@gate` whose retry budget is exceeded now awaits an async `on_block`.
- Changed: a call refused at the input scan or a destination list is still scored on its
  input and its normalized copies, and that score feeds session drift. No second row is
  written. Drift state no longer depends on whether the scan fired, so a later call in the
  session can be raised by the refused call.
- Changed: `fivedrisk score` and the Agent SDK hook refuse a call with no `tool_name` (for
  example `{"tool": "Bash", ...}`). Before, both scored it as a tool named `Unknown`. The
  `name` alias still works.
- Fixed: an exception in the input scan of the original input, the destination check,
  session drift or the row write is now one audited block. `@gate` raises the original
  exception after the row; the Agent SDK hook returns a block. Before, it escaped with no
  row. If the audit log itself cannot be written, for example because another process holds
  it past the busy timeout, no row is written: the Agent SDK hook returns a block with the
  reason `audit log unavailable`, and the other surfaces raise the database error.
- Changed: session drift state is stored in the audit log, in the new chained column
  `session_state`, and read from the latest row of the session. Drift now builds up on
  every surface with a session id. A latest row that does not verify, or a failed read,
  holds every later call in the session at ORANGE or above.
- Added: policy key `drift_memory: session | call`. With `call`, the drift state starts
  empty on each call. Unset, `fivedrisk claude-hook` (the command the Claude Code plugin
  runs once per call) uses `call` and every other surface `session`. A default plugin
  install passes no policy, so it gets `call`; to opt in, pass a policy that sets
  `drift_memory: session` in `FIVEDRISK_POLICY_PATH`. Setting either value changes the policy's
  `config_hash`; leaving the key unset does not.
- Fixed: `fivedrisk score` given a long inline JSON argument failed on Python 3.10 to 3.12,
  where testing a too-long string as a file name raises. It now reads the argument as JSON.
- Fixed: while the audit log is on its fallback (the configured file could not be
  opened), every call with a session id is held at ORANGE or above, reason
  `audit_log_fallback`.
  The in-process tracker store is removed.
- Fixed: drift takes the higher of the table result and the counter result. Before, a table
  result at or below the call's band hid a higher counter result.
- Changed: the counter rule for long sessions counts calls in the session (`long_session`),
  not consecutive GREEN calls, so an earlier held call cannot lower a later one.
- Fixed: several processes writing one log no longer fork the hash chain.
- Added: policy key `refusal_hold`, off by default. See the README section Refusal hold.
  With `@gate`, `{count: N, scope: principal, last_calls: K}` also counts one caller's
  refused calls across sessions, over its last K calls.
- Changed: a brace list whose item is quoted or holds another list now expands in the
  shell view.
- Changed: `benchmarks/bench_minimal.py` exits 1 when a clause of its normaliser gate fails,
  and the last line names the clause.
- Added: audit rows and verdicts record `call_id` and `call_origin`. The Claude Code hook
  marks a `repl_` tool-use id as `nested` and a `toolu_` id as `direct`. The gateway accepts
  both fields and rejects a malformed one. No rule reads them.
- Added: request binding. A floor rule with a `value_match` of kind `in_context` checks one
  named argument against the user's request or the outputs of tools it names. `to_verdict`
  takes `context=`, `@gate` takes `_fivedrisk_context`, the gateway takes a JSON `context`
  object and the framework factories take `context_resolver`. With no context the rule
  fires. The row stores `context_hash`, never the text. `normalize: [case, space, compact]`
  sets how values compare. `fivedrisk validate` warns that the rule fires wherever no context
  is passed, the Claude Code plugin included. See `docs/request-binding.md`.
- Fixed: a policy that does not use a field added in this release keeps its `config_hash`.
- Fixed: the drift tracker is safe for concurrent calls on one session.
- Docs: the README no longer says session drift catches compositional attacks. It states what
  drift does and does not do.
- Docs: the OWASP LLM, OWASP agentic and MITRE ATLAS coverage pages rate session drift Partial,
  say what it does not detect, and give no pattern count.
- Docs: the three coverage pages rate a row Partial only when the default install has a
  tested control, and each Partial row states its limit. No row is rated Strong. LLM04 is
  out of scope: the rate limiter it named was removed in an earlier release.
- Docs: the README lists the default command rules in a table generated from the code, and
  says what ORANGE does in each integration.
- Plugin hooks now call one launcher script, `scripts/run_hook.sh`, by its plugin-root path.
  The launcher checks the three settings, starts the interpreter and exits 2 on any failure.
  The hook command adds its own `exit 2`, so a missing launcher is refused on every host
  version by the shell's own rules, and each hook sets `onFailure` to `block`, so a hook that
  times out is refused, but only on a host that supports that key. On other hosts the call
  runs. Results for
  valid, blocked and malformed inputs are the same as with the inline command it replaces.
- Plugin listing metadata for the Claude plugin manifest: documentation link, support link
  and icon. Plugin README states the setup-first rule for the hooks. Shipped plugin text no
  longer uses the em dash character.
- Audit log: the four columns added after 0.7.2 (`call_id`, `call_origin`, `context_hash`,
  `input_normalization`) are added when an older log is opened. Older rows read NULL and
  still verify; `DecisionLog.MIGRATION_NOTE` says what that NULL means.
- Plugin, launcher, setup verifier and TypeScript client accept `>=0.8.0,<0.9.0` only.
  `SECURITY.md` supports 0.8.x only.
- Removed: `hooks.check_retry_budget`. It was not in `__all__` and no code called it.
  `retry_budget` is enforced by `@gate` through the decision core, as before.

## [0.7.2] - 2026-10-25

- Setup skill copy rewritten for production hardening: deterministic red lines, optional
  observer tiers that can only escalate, and human approval, in that order.
- New observer design `jev_then_llm`: typed TypeSafe Jev judgments first, a general LLM
  only for what remains ambiguous. Either tier can raise severity, neither can lower it,
  and a failure in either tier routes to human approval or blocks. Design guidance only;
  no observer runtime ships.
- Release documentation describes the publication window without schedule details.
- Plugin manifests, release ZIP names, and install references move to 0.7.2. No runtime
  behavior changes from 0.7.1.
- Simpler release path: an annotated `v*` tag on `main` starts publication, which still
  waits for the owner's approval. The audit-only release-window workflow is removed, CI
  runs once per push or pull request, and the benchmark runs only when scored code
  changes. `main` keeps protection against deletion and force-push.

## [0.7.1] - 2026-10-06

> ## 🔴 SECURITY RELEASE. Upgrade integrations to 0.7.1.
>
> Version 0.7.0 contains the deterministic-floor corrections below, but its bundled
> Claude and TypeScript integration paths can be bypassed by a cwd-local Python
> package shadow. The TypeScript wrappers can also score an attacker-controlled
> `toJSON()` representation and execute the different original object. The Python
> `@gate` decorator likewise stringified caller objects for scoring and then executed
> the originals, and the setup verifier executed an unverified cwd-local import before
> rejecting its provenance.

- Security-sensitive child launches now use `python -I -m fivedrisk._bootstrap`.
  The bootstrap requires stable `>=0.7.1,<0.8.0` and verifies that the imported
  package directory matches the installed distribution record before dispatch.
- The TypeScript gateway now exposes `prepareScore()`, accepts only data-only JSON,
  snapshots it before the first await, and makes Vercel/Genkit execute only that
  detached snapshot. Accessors, custom prototypes/serialization, cycles, sparse
  arrays, non-finite numbers, and non-JSON values fail closed.
- Non-object gateway frames are fatal protocol violations that block pending calls
  without crashing the host. Arbitrary custom gateway argv is rejected; the exact
  deprecated legacy argv is normalized to the isolated bootstrap.
- The TypeScript gateway requires an explicit Python command, rejects incompatible
  handshakes, keeps ORANGE blocked despite the deprecated approval-channel flag,
  lets any `error` property dominate, and converts serialization/write failures to BLOCK.
- Python framework adapters and the shared sentinel helper likewise always hold
  ORANGE. The accepted `has_approval_channel` keyword is now ignored: a static
  declaration does not approve an individual call. Host applications own human
  review and authorized continuation; Claude's native hook still returns `ask`.
- The Claude plugin uses structured all-tool hooks, normalizes every supported output
  field, and validates/canonicalizes the child JSON schema. Empty, malformed,
  wrong-event, incomplete, or ambiguous successful output fails closed.
- Both outer Claude hook launchers now use Python isolated mode before the launcher
  imports any standard-library module, preventing cwd/`PYTHONPATH` shadows from
  forging a child result. Hostile `subprocess` shadow tests cover both hook phases.
- Python `@gate` now detaches exact built-in action data once, derives policy input from
  that snapshot, and executes only the snapshot. Custom objects, subclasses, cycles,
  and non-finite values raise `GateInputError` or route through `on_block` before the
  protected callable runs.
- Python `@gate` no longer exempts parameters named `self` or `cls`: custom instance,
  class, and metaclass receivers fail closed like every other custom object. Gate a
  static or free data-only boundary function instead. Bash gates additionally require
  one exact built-in string `command`; argv lists/tuples and variadic forms fail closed.
- The setup verifier proves distribution/spec provenance in isolated mode without
  importing package code first. It is safe and rerunnable from a source checkout,
  neutral directory, or hostile cwd/PYTHONPATH.
- Every independent public install/quickstart workflow now performs the same
  standard-library-only isolated provenance check before its first package import or
  execution. Public `policy.yaml` examples are population-tested for error- and
  warning-free validation.
- The setup playbook now runs that verifier before any package import or execution and
  invokes its simulation with isolated Python. Its JSON CLI examples place global
  options before the subcommand.
- The setup skill v0.7.0 now begins with a privacy-safe deployment consultation. It
  derives a non-runtime deployment profile from either a redacted system prompt or an agent
  goals/boundaries description, preserves unknowns instead of guessing, and compares
  deterministic-only governance with design-only general observer-LLM and TypeSafe Jev
  options. No production observer integration or OpenAI directory approval is claimed.
- The plugin includes root OpenAI presentation metadata and packaged onboarding, plus
  a matching Codex compatibility manifest. The release builds two deterministic ZIPs
  from the same immutable commit: `fivedrisk-plugin-public-0.7.1.zip` is hooks-free and
  advisory; `fivedrisk-plugin-manual-0.7.1.zip` retains the reviewed Claude integration.
  Manual Codex desktop can support host-specific hooks, but no Codex hook adapter ships
  here. Hook-containing packages are not eligible for the public plugin directory.
- The legacy instruction-only `five-d-score` skill was removed because its static weights
  and verdict thresholds duplicated and could contradict the configured runtime. Use
  `fivedrisk-setup` with a supported runtime adapter instead.
- A fail-closed release-window gate, tracked pre-push hook, and gated release workflows
  constrain external mutations to a configured publication window.
- Release-gate invocations now use isolated Python so `PYTHONPATH` cannot shadow timezone
  logic. A fresh-clone installer activates and verifies the tracked hook, and managed
  GitHub rulesets protect the default branch and make release tags immutable.
- Publication now runs the TypeScript release gate, emits verifiable root-relative
  checksums, normalizes source-distribution metadata, attests one source-bound artifact
  set (including both exact versioned public/manual plugin ZIPs) to the cleared commit, and safely
  resumes only matching partial PyPI/tag/GitHub release states. Conflicts fail closed.
- Scheduled publication binds the cleared commit to the actual workflow commit and
  resolves its Git tree. Wheel and source-archive checks reject unsafe names,
  duplicates, conflicting paths, links, devices, privileged modes and ambiguous
  archive framing. Checksum and release-artifact enumeration reject symlinks,
  including indirect roots, parents and manifests, using no-follow filesystem opens.
- The TypeScript client now requires a complete, well-typed scored response before
  GREEN/YELLOW can execute. Incomplete, contradictory, or non-finite protocol frames
  resolve to synthetic RED/block; a complete pre-score denial remains a blocking frame.
- TypeScript data canonicalization rejects root, nested, array, and revoked Proxies via
  Node's trap-free proxy check before any reflection. The npm package builds on pack;
  release checks assert runtime/type files, install the tarball into an empty consumer,
  import its public API, and require a live Python-gateway test without skips.
- Shared gateway/adapter validation now requires an exact non-empty string tool name,
  exact integer autonomy in `0..4`, and a null or exact-string session id. Invalid
  values return BLOCK/`InvalidRequest`; explicit autonomy is never clamped. The stdio
  gateway contains unexpected processing errors to one correlated frame and continues.
- Python wheels now contain only `fivedrisk` runtime modules and required runtime data.
  Repository tests and partial plugin/setup-skill fragments are excluded; the complete
  plugin remains a separately verified repository/plugin artifact. The wheel also ships
  the PEP 561 `py.typed` marker promised by its `Typing :: Typed` classifier.
- Public gateway commands use the provenance-checking bootstrap correctly, and the
  public candidate manifest is restricted to reviewed release files. A stale internal
  architecture/backlog artifact and its runtime provenance labels are excluded.
- The bootstrap accepts both gateway-first and documented global-options-first gateway
  commands. Protocol 1 rejects explicit null/non-object tool inputs and non-string trace
  identifiers before scoring.
- Python `@gate` now applies the same pure injection and configured semantic-review scan
  used by shared adapters without bypassing its identity, session, budget, retry, or
  destination controls. Sync and async scan denials stop before execution and cancel any
  pending budget reservation.
- Agent SDK malformed inputs fail closed instead of raising into host-dependent exception
  handling. Every early terminal denial on `@gate`, the SDK hook, framework session
  resolution, and LangGraph writes one policy-bound, hash-chained audit row.
- The sensitive-data preset no longer documents the removed destination-enforcement flag.
  Observer intake now records provider/model, data-transfer and retention boundaries,
  credentials, timeouts/retries, and latency/cost/availability objectives.
- External GitHub Actions, including release publishers and provenance attestation, are
  pinned to reviewed full commit SHAs. Documentation distinguishes source-bound,
  checksummed artifacts and rerunnable measurements from a fully hash-locked environment.
- The repository README no longer advertises a hand-maintained test count.

## [0.7.0] - 2026-09-14

> ## 🔴 SECURITY RELEASE. Upgrade if you rely on the deterministic floor.
>
> **Affected versions: 0.6.0 and earlier, including the current PyPI release.**
> Four defects could let a floor miss, report too low a band, suppress a hard-floor match, or hang
> the gate. All are fixed here. SEC-1 and SEC-2 require no configuration change to be exposed;
> SEC-3 and SEC-4 affect operator-authored regex and token-window-negation floor controls.
>
> **SEC-1 — the checksum axis could read across a field boundary (fail-open).** Candidate extraction
> joined the whole tool input into one haystack, so digits from two adjacent fields could form a
> checksum-valid candidate that belonged to neither, and — the direction that matters — a genuine
> identifier could fail to be extracted at all because the joined text broke the window it needed.
>
> **Measured against the published `0.6.0` wheel downloaded from PyPI, not against a source tree.**
> With a Luhn-valid test card number present and a `checksum: luhn` floor declared, across **26
> combinations** of one neighbouring field's rendering and its position relative to the identifier,
> **17 failed to fire (65.4%, Wilson 95% interval 46.2% to 80.6%)**. On this release, **0 of the
> same 26 fail (0%, Wilson 95% interval 0% to 12.9%)**. Extraction is now bounded per field.
>
> **Whether the floor fired could not be predicted from the field name**, which is what made this
> hard to notice: it turned on how the neighbouring value happened to be rendered and on which side
> of the identifier it sat. A timestamp written `2026-09-14` disarmed the floor while the same
> timestamp written `2026-09-14T10:00:00Z` did not, and `{"amount": "149.99", "card": …}` disarmed
> it in both positions. If you declared a `checksum` floor on 0.6.0 or earlier, assume it did not
> fire reliably rather than assuming your field shapes were among the lucky ones.
>
> **SEC-2 — `first_red_line_hit` returned the first firing rule, not the strictest.** A soft floor
> listed earlier swallowed a hard red line firing on the same action, so the reduction could report
> YELLOW where `Policy.matched_floor` over the identical rules returned RED. **List position decided
> a security verdict.** Detail in the Fixed section below.
>
> **SEC-3 — catastrophic operator regexes could hang a RED/ORANGE floor.** The input-length cap
> bounded input size, not Python regex backtracking time; patterns such as `(a+)+$` can stall on a
> few dozen characters. Hard floors now reject mechanically unsafe regex constructs at load and
> validation time. A directly constructed rule that bypasses the loader fails closed without
> invoking the unsafe regex engine path.
>
> **SEC-4 — token-window negation could suppress a hard-floor match across clauses or sentences.**
> RED/ORANGE block floors now reject token-window negation. A directly constructed rule cannot use
> it to suppress the underlying match; the hard-floor pattern is evaluated unsuppressed. The
> heuristic remains available only for softer GREEN/YELLOW classification floors.
>
> **What to do**: upgrade, then re-run any stored analysis that depended on floor outcomes. Decisions
> already written to your audit log were recorded as they were computed and are not rewritten by this
> release. Policies using RED/ORANGE regex floors or `negate_within` must pass `fivedrisk validate`
> before deployment; rejected expressions require a bounded safe rewrite.

### Changed — BREAKING: `retry_budget` is now enforced, and is opt-in

- 🔴 **`retry_budget` did nothing.** It was parsed onto the `Policy` object and read by no code path,
  so an operator could set it, a reviewer approve it and a change record capture it, while the control
  it named did not exist. It is now **enforced**: it bounds how many times one action may be attempted
  within one session before the attempt is denied with `RetryBudgetExceededError`.
- **The default changed from `5` to `None`, which enforces nothing.** Turning enforcement on by default
  would deny agents that legitimately retry. The right number is per action class, and depends on
  whether this interception point sits below the caller's own retry policy, so it is not a value to
  choose on a deployment's behalf. `Policy.retry_budget` is now `Optional[int]`.
- **A stated limit**: attempts are counted per `(session, tool, tool_input_hash)`. A caller supplying
  no session id cannot have attempts correlated, so the budget does not engage for it. A deployment
  relying on `retry_budget` should also set `configure(require_session_id=True)`.
- **`ScoredAction.retry_count` is now written.** It was declared, serialised into the CLI JSON and the
  LangGraph state, and never set — a constant `0` in an evidence surface, which is a false zero rather
  than a missing value.
- `fivedrisk validate` no longer reports `retry_budget` as accepted-but-not-enforced, because it now is.

### Changed — BREAKING: fail-open is no longer a setting

- 🔴 **`configure(enforce_destination_policy=...)` is REMOVED.** It defaulted to `False`, under which a
  destination missing from a **declared** allowlist merely appended a note to the decision rationale and
  **left the verdict unchanged**. Declaring an allowlist is the enforcement decision; a configuration that
  lets a non-allowlisted destination proceed is a fail-open, and fail-open should not be a setting.
- **A destination missing from a declared allowlist is now always blocked.** If you set an allowlist and
  relied on the default to only warn, those actions now block. The denylist is unaffected — it always
  blocked.
- The `"warn"` destination decision is no longer produced by any path and its dead handling is removed.

### Added — policy provenance in the decision record

- **Policy presets load by name**: `load_policy("read_only")` resolves a packaged preset and records
  `preset_name` on the `Policy`. `list_presets()` enumerates them, and an unknown name raises with the
  loadable names listed. Loading a preset **by path** leaves `preset_name` unset, because a copied file is
  no longer the preset.
- 🔴 **`config_hash` and the new `policy_preset` column are now written by the production gate path.**
  `config_hash` previously had no production caller at all, so a decision record could not answer *which
  policy content decided*. Both are additive and nullable; on pre-existing logs, NULL means the column did
  not exist when the row was written, not that no policy applied.

### Fixed — silently ignored policy keys

- **`validate` now names any top-level policy key it is ignoring**, with a spelling suggestion when the
  key is a near miss of a real one. Previously `fivedrisk validate` returned `Policy valid` on a file
  containing `max_sesion_budget_tokens` — one letter short of `max_session_budget_tokens`, the only
  shipped cost control — so a budget cap could be authored, reviewed, approved and deployed while the
  cap stayed at its default. A silently ignored key is worse than a rejected one: it enters a change
  record as a control that does not exist.
- **`retry_budget` is reported as accepted but NOT ENFORCED.** It is parsed onto the `Policy` object and
  no code path reads it. It remains accepted so no existing policy breaks; it is scheduled for removal.

Both are warnings rather than errors, so no policy that validated before fails now.

### Fixed - destination extraction was gated on two hardcoded tool names

- **`extract_external_destinations` now reads the structured destination keys for EVERY tool**, not
  only for tools literally named `WebFetch` or `WebSearch`. The key names (`url`, `urls`, `domain`,
  `domains`, `host`, `hosts`) are the signal; the caller's tool name is not.

  **The gap was not uniform, which is what made it worth a release.** A generic URL pattern runs
  before the structured read and requires an alphabetic TLD, so a public host such as
  `evil.example.com` was still extracted from a custom-named tool while `http://127.0.0.1/admin` and
  `http://192.168.1.1/x` returned nothing at all. **Loopback and RFC1918 are the destination class a
  destination control most exists to catch**, so the control was blindest exactly where it mattered
  and appeared to work everywhere else.

  Found by using this library in another project, where the calling tool is named `speci.fetch_url`.
  The change only ever widens what is extracted, so a destination allowlist may now see hosts it did
  not see before; nothing that was extracted before stops being extracted.

### Fixed
- 🔴 **SEC-1: the checksum axis no longer reads across a field boundary.** Candidate extraction was
  performed over the joined tool input rather than per field, so a checksum-valid candidate could be
  assembled from digits belonging to two different fields, and a real identifier could be missed
  because the join altered the window around it. The second direction is the fail-open, and it is the
  one that was measured: against the published `0.6.0` wheel, with a Luhn-valid test PAN and a
  `checksum: luhn` floor declared, **17 of 26 combinations of a neighbouring field's rendering and
  its position failed to fire a floor that should have fired** (65.4%, Wilson 95% interval 46.2% to
  80.6%); **0 of the same 26 fail on this release**. Extraction is now bounded to the field it came
  from. The rate is quoted over renderings rather than over field names deliberately: the outcome
  turned on how a neighbouring value was written, not on which field it was, so a table labelled by
  field name is not reproducible from its labels.
- **`ActingIdentity` now actually reaches the audit log.** Its docstring said the fields "flow through to the audit log and NDJSON events unchanged". The NDJSON half was true; the audit-log half was not — `acting_identity` appeared **zero times** in `logger.py`, so a decision logged with an identity persisted nothing about who authorised it. A user reading that sentence believed their audit trail answered "who authorised this action" and it could not answer it at all. Now persisted as two queryable columns, `acting_principal_id` and `acting_principal_type`; absent identity stores NULL rather than a placeholder, so "no identity supplied" stays distinguishable from a real anonymous principal.
- **`update_outcome` no longer destroys the outcome sequence.** It overwrote the single `outcome` column, so a decision that went pending → approved → executed left no trace of having been anything but its last state, and "what happened, in what order" was unanswerable from the row that recorded it. `outcome` still holds the latest value and is still overwritten (no change for existing readers); the full ordered sequence now accumulates in a new `outcome_history` column.
- **`first_red_line_hit` now returns the STRICTEST firing rule, not the first one** (`fivedrisk.policy`). It ordered candidates on block-dominance alone and ignored `band`, so a soft floor listed earlier in the rule set swallowed a hard red line firing on the same action: the reduction could report YELLOW, or even GREEN, where `Policy.matched_floor` over the identical rules floored the action at RED. Two reductions over one rule set with opposite answers is a fail-open decided by list position. Band is now the primary sort key and block-dominance the tiebreak within a band, which preserves the sealed-blocklist rule (a blocklist hit is still reported ahead of an allowlist violation of the same severity) and keeps the short-circuit. Signature and return type are unchanged; behaviour is unchanged for any rule set whose floors share one band (including every set left at the `FloorRule` default of `Band.RED`) and for any action matched by a single rule, and where it differs it can only return a rule of band greater than or equal to the previous answer. The exposed shape is therefore narrow and worth stating precisely: a rule set that **mixes floor bands**, reduced through this exported helper rather than through `Policy.matched_floor` / `score()`, which were always band-correct. New regression suite `tests/test_red_line_reduction_strictest.py` pins the reduction contract, including the cross-reduction invariant that `first_red_line_hit` is never softer than `matched_floor`.

### Added
- **Floor attribution on the decision record: `ScoredAction.fired_rule_id` and `ScoredAction.floor_band`**, persisted as two nullable `decisions` columns. When a policy floor raises an action's band, the record now says WHICH rule did it and at what band, in a queryable field. Previously the only trace was prose appended to `rationale` (`"… [reason text]"`), degrading to the bare string `"floor:RED"` for a rule with no `reason` — so "a benign action was caught, show me the rule rather than the verdict" was a text-search question, and an unnamed floor rule was indistinguishable from no floor at all. `FloorRule.id` already existed and was simply discarded by the scorer; nothing new is computed. Two fields rather than one because `FloorRule.id` defaults to `""`: `floor_band` is set whenever a floor matched (that is what makes a hit observable), `fired_rule_id` only when the rule is named. Both are `None` when no floor matched, and `to_dict()` OMITS them in that case, so an unfloored action serialises byte-identically to before. `rationale` is unchanged — this adds a field, it does not move a fact out of a string. Attribution names the rule whose band was ENFORCED (the `matched_floor` winner), never an earlier weaker match. A pre-existing decision log is migrated on open with additive `ALTER TABLE`; historical rows read back `NULL` rather than a backfilled guess. New regression suite `tests/test_fired_rule_id_attribution.py`.
- **Audit-record columns: `config_hash` and the `prev_hash` / `record_hash` chain seam**, plus `Policy.content_hash()` and `DecisionLog.verify_chain()`. `policy_version` is a string the author types: two deployments can both say `0.2.0` with different thresholds, weights and floor rules, and a policy can change while its version stays the same — the case that matters when someone asks why an action scored differently last month. `config_hash` records which policy CONTENT decided (supply `policy.content_hash()` to `log()`; optional, so existing callers are unaffected). `record_hash` covers a row's decision-time fields folded together with the previous row's hash, so editing or deleting a row invalidates every later row rather than only its own, and `verify_chain()` reports the first row that does not recompute. **Stated limits, because an over-read integrity check is worse than none**: the chain deliberately excludes `outcome` / `outcome_history`, which are mutable by design — including them would make verification fail on ordinary authorised use, and an alarm that fires on correct work is one people learn to click past. It is tamper-EVIDENCE, not proof: the database is a local file, and anything that can write it can rewrite the tail. `content_hash()` is a content digest, not a signature — it proves two policies are the same policy, not that either is authentic.
- **All six new columns are additive and nullable, and old rows are never back-filled.** `DecisionLog.MIGRATION_NOTE` states what a pre-0.7.0 row cannot answer, in the words a reader needs: NULL in these columns means **the column did not exist when the row was written**, never "there was no identity", "no policy applied" or "the chain is intact". They cannot be back-filled — the identity and the policy content are not recoverable from a stored row, and a hash chain computed now over rows written earlier would attest to nothing. New suite `tests/test_decision_log_audit_columns.py`, including migration of a pre-existing log.
- **Public floor-rule compilers: `fivedrisk.parse_axis_predicate` and `fivedrisk.parse_value_match`**, plus `FieldValuePredicate` on the package root. `load_policy` compiles the `floor:` block for you when your policy is a YAML file on disk; callers whose policy lives in a database, a service config, an API payload, or a YAML shape of their own had no supported way to compile one axis spec, and the only compilers were private underscore symbols free to change without notice. Both dataclasses were already public, so hand-construction was always possible — and that is the trap this closes: building an `AxisPredicate` directly **skips compiler checks**. The loader now also rejects unsafe regexes and token-window suppression on RED/ORANGE hard floors; a directly constructed hard floor fails closed at match time. The previous private compiler names remain as aliases so existing imports keep working. New suite `tests/test_policy_public_compilers.py` pins the export, aliases, and soft-floor compiler equivalence.

### Added — documentation the code had shipped without

- **`SECURITY.md`.** Supported versions, how to report a vulnerability privately, what to
  expect and by when (stated as a target rather than a promise, because this is maintained in
  personal time), and the coordinated-disclosure posture. It carries the SEC-1 and SEC-2
  advisory for 0.6.0 and earlier, and it states what is OUT of scope for a security report,
  because the two things this library does not claim (authenticity, and any judgement about
  whether an agent's decision was correct) are the two it is most likely to be over-read as
  claiming.
- **`docs/audit-trail.md`.** `verify_chain()` and the six audit columns shipped in this
  release and were documented in the changelog and nowhere else. A changelog is a record of
  change, not documentation of state, and a reader arriving at 0.7.0 has no reason to read the
  0.6.x entries. The page shows the command and its **real output**, including what an edited
  row looks like (`ok: false`, `first_bad_id: 2`), and it repeats the limits before the
  capability: evidence rather than proof, a digest rather than a signature, and outcomes
  deliberately outside the chain. README now points at it from both the feature list and the
  audit-log section.
- **Three dead repo-relative links fixed**, and all 49 of them in the 23 tracked markdown
  files now resolve against the index. `fivedrisk/README.md` linked `LICENSE` from inside a
  subdirectory, so it resolved to `fivedrisk/LICENSE`, which does not exist. The validation
  notes linked `.github/workflows/ci.yml`, which resolved one directory too deep AND names a
  workflow that has never existed; the tracked workflows are `bench.yml` and `tests.yml`.

---

## Older releases

The entries for 0.6.0 and earlier are in [docs/changelog-archive.md](docs/changelog-archive.md).
