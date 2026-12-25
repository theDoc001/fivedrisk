# Changelog

All notable changes to **fivedrisk** are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] - 2026-12-25

0.9.0 asks what your agent does and gives you a starting profile for it. A held call can now be approved, by the command line, a callback or your own review step, on every surface except Claude Code, which keeps its own prompt. Every decision names the rule that made it, and `fivedrisk replay` shows what a policy would do to your recorded calls before you switch it on.

This release changes verdicts. Some commands that ran before now ask or block, and a few that blocked now ask. Read each WARNING line below before you install.

Added
- Starting profiles and `fivedrisk init`. Six new presets: `customer_operations`, `data_sql`, `gateway_platform`, `coding_workstation`, `coding_ci` and `observe`. `fivedrisk init --profile NAME --tool NAME:read|write|ask --out PATH` writes a policy file from one of them. On a terminal with no `--profile` it asks what the agent does. A new policy key `preset: NAME` loads a packaged preset and merges the file's keys over it. No profile sets `identity_required`. See `docs/profiles.md`.
- An approval step for held calls. An ORANGE call on `to_verdict`, `@gate`, the gateway, the LiteLLM guardrail, the five framework adapters, the MCP server tool and the LangGraph node gets a one-use approval record and an `approval_id`. A person approves it with `fivedrisk approvals list|approve|refuse ID --by NAME`, with `configure(on_pending=fn)`, or in your own review step. The same call, sent again with the id, runs once. A changed input, another session, another policy, a second use, a refusal or an expired record blocks. RED never gets an id. `gate_approval.resume(ID)` runs a held `@gate` call with the arguments it was scored on. New policy key `approval_ttl_seconds` (default 900). The approver name is stated, not proven. See `docs/approvals.md` and `examples/langgraph_review.py`.
- A new default command rule blocks a shell command that runs `approvals approve` or `approvals refuse`, or that names the `.fivedrisk` directory or `fivedrisk_decisions.db`. It matches text only; see `docs/rule-ids.md`.
- A rule id on every decision. `Verdict.rule_id` names the rule that set the band, and `Verdict.matched_rules` lists every rule that raised a dimension or the band. The ids are listed in `docs/rule-ids.md`. A rule in `bash_overrides` takes an optional `id:` key. `fired_rule_id` keeps its meaning: it is set by a floor only.
- `fivedrisk replay CALLS.jsonl [--policy P] [--against Q] [--json] [--fail-on-lower]`. It scores recorded calls against a policy in a throwaway log, runs no tool, and lists each call with its band, rule id and, for a call that does not run, its reason. `--against` counts band changes and lists each lower call. `default` names the library default policy. `examples/replay_calls.py` calls the same code. See `docs/replay.md`.
- Decision events on every surface. With an event path set, each decision row writes one `risk_decision` event that carries the row's `log_id` and `record_hash`, the rule id, the policy hash and the scores, and no input text. Set the path with `configure(event_path=...)` or the environment variable `FIVEDRISK_EVENT_PATH`. A failed write warns and does not change the decision. `fivedrisk score --dry-run` writes no event.
- Observe mode. New policy key `held_calls: hold | run` (default `hold`). With `run`, an ORANGE call runs, its row keeps the band ORANGE with the outcome `ran_unheld`, and no approval record is made. RED and errors still block. The `observe` profile is the default rules with `held_calls: run`.
- Unlisted tool hold. New policy key `unlisted_tool: score | hold` (default `score`). With `hold`, a tool that is not in `tool_defaults` and that no floor matches is held, with the rule id `unlisted_tool`. The three profiles for named tools set `hold`.
- Normalizer levels. Each call gets a level from 0 to 4 that says how much the normalizer had to undo, and a new finding `variable_command_word`. New value `input_findings: level`, now the default: level 2 raises the band one step and never past ORANGE, level 3 holds at ORANGE, level 4 holds as before. A level alone never gives RED. Levels 2 and 3 count only in a command field. See `docs/input-normalization.md`.
- Four docker rules in the defaults ask on privileged forms, a mount of `/`, a system or credential path or `docker.sock`, a remote daemon, and volume deletion. Under the default policy they change no band, because the plain `docker` rule already asks on every docker call. They decide in a profile that turns the plain rule off.
- The TypeScript client sends `approvalId` and reads `approvalId`, `approvalError` and `approved`. An ORANGE call runs only when the gateway answers `approved: true` for the id the request sent. The Vercel and Genkit wrappers send no id, so ORANGE stays blocked through them.
- A third normalized view of a `Bash` command, `shell_variables`. It follows `NAME=literal` and `NAME+=literal` assignments inside one command, so `X=rm; $X -rf /` scores as `rm -rf /`. A command with more than 64 recorded assignments or more than 64 expansions is held with `normalizer_bound`. The limits are in `docs/input-normalization.md`.
- An audit anchor: `DecisionLog.chain_head()`, `verify_chain(anchor=...)`, `fivedrisk log --head` and `fivedrisk log --verify [--anchor FILE]`. Store the anchor where the gate host cannot write. Rows are not signed. The check covers the fields the row hash covers, plus a count check on the anchor. Outcome and metadata fields are not hashed. See `docs/audit-trail.md`.
- Three marked forms in the injection scan: concealment from the user, an instruction addressed to the assistant, and a claimed authority tag. Unmarked instructions are not detected. See `docs/policy.md`.
- `docs/default-command-rules.md` lists what each default rule does not match, cloud storage deletes such as `aws s3 rm --recursive` among them.

Changed
- The rules of the 0.8.2 `coding_agent` preset are now the default command rules. They cover recursive delete in any flag order, device overwrite, `mkfs`, `chmod -R` on system paths, force push including `-f`, `--mirror`, `--delete`, `:ref` and `+ref`, a download piped to a shell including through `tee`, a credential read and a network tool on one line, a database drop and flush, kill-all forms, a firewall flush, and `sudo` and admin-group changes. A plain `sudo` call asks; it is not blocked. A drop counts only when a database client is in the command.
- Each command rule starts a scan only where a command segment starts and stops at the next one, so its run time grows in proportion to the command length.
- The `coding_agent` preset loads `coding_workstation`. Plain `docker` calls on the local daemon run under it, as in 0.8.2.
- The plugin's `policy.yaml` sets `preset: coding_workstation`.
- `Policy.content_hash()` checks leaf values first. The digest does not change.

Upgrade warnings
- WARNING: raised bands under the default policy and every preset built on it. A command such as `rm -r build`, `git push -f origin main` or `iptables -F` asks or blocks where it scored GREEN. The presets `code_execution` and `human_approval_required` rise on the same commands.
- WARNING: raised bands from `input_findings: level`, the new default. A disguised command that scored GREEN now shows YELLOW and runs (level 2) or is held at ORANGE (level 3), for example `rм -rf /` with a Cyrillic letter. Some honest commands are level 2 and show YELLOW; they still run, for example `sed -i'' 's/a/b/' file.txt`. Set `input_findings: record` for the 0.8.2 behaviour.
- WARNING: raised bands from the self-approval rule. A shell command that names `fivedrisk approvals approve`, the `.fivedrisk` directory or `fivedrisk_decisions.db` is RED.
- WARNING: raised bands under `coding_agent`. The default rules are stricter than the 0.8.2 preset rules on some forms: force push, a remote branch delete, a firewall disable, kill-all and recursive `chmod` forms now ask or block where they ran.
- WARNING: lowered bands under `coding_agent`. `sudo`, `doas`, `su -` and `visudo` in any wrapper, such as `sudo ls`, `ssh host 'sudo ls'` or `docker exec c sudo ls`, go from RED to ORANGE. Text that names a table drop with no database client, such as `grep -rn "DROP TABLE" migrations`, goes from RED to ORANGE. `docker system prune -f` goes from ORANGE to GREEN; `system prune --volumes` still asks.
- WARNING: lowered bands for plugin users. Plain `docker` calls on the local daemon, such as `docker ps`, `docker build`, `docker compose up -d` and `docker exec -it web bash`, go from ORANGE to GREEN. `docker system prune -f` goes from ORANGE to GREEN. `docker exec c sudo ls` and `docker exec c su -` go from RED to ORANGE. Privileged forms, host mounts, a remote daemon and volume deletion still ask.
- WARNING: a held `@gate` call raises `ApprovalRequired` instead of `BandBlockError`. It is a subclass with the same message, so `except BandBlockError` still catches it. Code that checks the exact class name sees the change.
- WARNING: a held call on a surface other than Claude Code writes one row to a new `approvals` table in the log file, and its result carries `approval_id`. The LiteLLM and framework block messages end with `[approval id: ID]`. The Claude Code hook reason ends with `[rule: ID]`.
- WARNING: the `risk_decision` event changes. It is written on every surface, also for a call blocked before scoring. It gains `log_id`, `record_hash`, `source`, `stage`, `sentinel`, `config_hash`, `policy_preset`, `call_id`, `rule_id`, `matched_rules` and `approval_id`. It no longer carries `rationale` or `policy_version`.
- WARNING: the environment variable `FIVEDRISK_EVENT_PATH` turns events on. If it is set in your environment, every surface now writes to that file.
- WARNING: new log columns `rule_id` and `matched_rules`. They join the hash chain only where they hold a value, so a log first written by 0.8.2 still verifies. A call run on an approval writes one row with source `approval-used`.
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
## [0.6.0] - 2026-07-25

> **0.6.0** — framework integrations. Adds provisional, fail-closed adapters for five agent frameworks over one shared verdict path, a structured Claude Code hook, a TypeScript gateway client, a setup skill, two new red-line floor axes, and an opt-in decision-memory primitive. No break to the nine locked public symbols. Folds in the prepared-but-unpublished 0.5.4 remediation cycle.

### Added
- **Adapter kit** (`fivedrisk.adapters`) — `to_verdict()`, the one canonical scoring path every integration builds on (extracted from the gateway with no behavior change), plus the canonical never-demote `band_to_sentinel()` map (RED→block, ORANGE never execute, unknown→block).
- **Native framework adapters** (`fivedrisk.framework_adapters`) — thin fail-closed shims for **CrewAI** (`make_crewai_pre_tool_hook`), **OpenAI Agents SDK** (`make_openai_tool_input_guardrail`), **Google ADK** (`make_adk_before_tool_callback`), **Pydantic AI** (`make_pydantic_process_tool_call`), and **Microsoft Agent Framework** (`make_ms_agent_framework_middleware`). Frameworks are optional deps (lazy-imported); the package stays PyYAML-only.
- **Claude Code structured hook** (`fivedrisk.claude_code`, CLI `fivedrisk claude-hook`) — PreToolUse gate that maps ORANGE to Claude Code's native `ask` (human approval) instead of a hard deny, plus a PostToolUse verify-close that normalizes the tool-output field so egress leaks are actually scanned.
- **TypeScript gateway client** (`clients/typescript`, npm `fivedrisk-gateway`) — gate any JS/TS agent through the engine over the JSON-lines gateway, with guards for **Vercel AI SDK** (`guardVercelTool`) and **Genkit** (`guardGenkitTool`). Fails closed on every transport failure.
- **Setup skill** (`fivedrisk-setup`) — install → detect your framework → wire the adapter → verify → run an example, plus a field-engineering reference.
- **Red-line floor matcher axes** (`fivedrisk.policy`) — `value_match` (`FieldValuePredicate`) binds a predicate to a NAMED field's VALUE (not the joined haystack of all values), and an opt-in token-window negation (`negate_within` / `negate_cues`) can suppress a pattern hit on GREEN/YELLOW classification floors. RED/ORANGE block floors reject that suppression. Regex axes treat an oversize (>100k) haystack as a hit rather than truncating and silently missing a token past the cap, while hard floors also reject mechanically unsafe regex constructs because input length alone cannot bound backtracking time. `value_match` scans every same-named field so a case-variant key cannot shadow a dangerous value.
- **Decision memory** (opt-in, `fivedrisk.logger`) — a store for decisions you explicitly choose to keep. Storage-only and inert by default: it has no engine consumer, so a remembered decision can never override or demote a fresh score.

### Fixed
- `examples/minimal_gate.py` caught `ValueError`, but `@gate` raises `BandBlockError` (a `FivedriskDenial`, which deliberately does not subclass `ValueError`), so the demo crashed on the RED block it exists to show. Fixed and regression-locked.

---
## [0.5.4] - 2026-07-13

> **0.5.4** (2026-07 remediation cycle, audit `CODE_AUDIT_2026-07-06.md`). No public-API break: the nine locked symbols (`score`, `classify_tool_call`, `Action`, `ScoredAction`, `Band`, `Policy`, `load_policy`, `DecisionLog`, `hooks.gate`) are unchanged.

### Fixed — engine correctness
- **Bash-override risk downgrade (H1).** `Policy.get_bash_overrides` now takes the per-dimension **max** across matching patterns; `docker exec … rm -rf` no longer scores lower (ORANGE) than plain `rm -rf` (RED).
- **Drift (Low-11/Low-12/M16/M17).** The Markov tracker keeps feeding its counter fallback in the high-risk regime; `_apply_drift` re-routes with the effective policy (honors `yellow_model_escalation`); unobserved absorbing states get identity rows; markov input validation raises `ValueError` (survives `python -O`).
- **`@gate` policy binding (M3).** Policy/log resolve at call time, so a `configure()` after decoration is honored (was silently pinned to defaults).
- **Unconfigured hook overhead (M4).** A shared default `DecisionLog` replaces per-call construction (no per-call schema DDL).
- **Session-state growth + thread safety (M1/M2).** Budget reservation and per-session state are lock-guarded; `_drift_trackers`/`_budget_accumulators` are FIFO-capped.
- **Destination userinfo bypass (M8).** `https://allowed@evil.com` now resolves to `evil.com`.
- **Policy regex safety (M5).** A malformed `bash_overrides` regex is skipped (defined best-effort) instead of crashing scoring; `validate` compiles them.
- **PostToolUse egress blocks are now audited (M7).** `DecisionLog.log_egress_block` records leakage/injection-echo/semantic-review blocks.
- **Decision-log fallback path (M18).** Falls back to a per-uid `0700` temp subdir, not a squattable fixed name.
- **`DecisionLog` corrupted-file recovery.** Catches `DatabaseError` (superclass) and falls back to a writable temp DB.
- **langgraph node (M14) / minimal example (M15).** Docstrings match the real band contract; the destructive example is simulated (no real shell).

### Fixed — integrations (C1/H6–H10, M12)
- **OpenClaw plugin ↔ gateway wire protocol (C1).** Reconciled: gateway emits a startup `{"ready", protocol_version}` handshake + echoes request `id`; the plugin conforms (flat request/decision, startup timeout). Live end-to-end test added.
- **Claude Code hook (H6).** ORANGE now exits `2` (blocks) with stderr guidance; the plugin reads hook input from stdin, not an empty env var.
- **Generated-policy YAML injection (H7) + duplicate `tool_defaults` (H8).** Keys are allowlisted; generated entries merge into the preset's block instead of overwriting it.
- **Playbook CLI commands (H9), skill demo policy load (H10), bridge reliability (M12).** Corrected to real subcommands; `configure(policy_path=…)`; stdin error listener, null-line guard, restart mutex, per-child timers.

### Fixed — CI & docs (H5/M13/M19, M7)
- **Perf-regression gate (H5/M13).** Env mismatch now fails instead of skipping; CI runs on a baseline-matched runner; median-of-N + ratio-and-absolute gate removes false failures.
- **Test-count reconciliation (M19).** README claim matches the live count; the docs-currency guard is now strict.
- **Canonical docs (M7).** `docs/spec/taxonomy.md` (bands vs dispositions), `docs/spec/deployment.md`, and a decision-log alerting runbook.

### Added
- **`scan-output` CLI subcommand (E1).** Wraps the shipped `fivedrisk_post_tool` egress scan (leakage / injection-echo) so the Claude Code plugin's PostToolUse hook can block on tool output (`python -m fivedrisk scan-output -`, exit 2 on block).
- **Gateway shared evaluation path (E2).** `fivedrisk.gateway` (non-Python hosts) reuses the SDK input layers: prompt-injection scan + policy-driven semantic review before scoring (a hit blocks), and Markov session-drift after scoring. Identity, retry, token-budget admission, and destination policy remain outside protocol 1.
- **`FivedriskDenial`** base exception (see below).
- **`SessionRequiredError` / `DestinationBlockError`** — two new `FivedriskDenial` subclasses for the session-required and destination-policy gate blocks (see the Changed — BEHAVIOR note).
- **`validate` floor-control warning.** `fivedrisk validate` now warns when a RED/ORANGE floor rule is gated on `command_contains` — a best-effort, case-sensitive substring that is evadable (casing/whitespace/encoding). Hard/regulated controls should key on `tool_name` alone (unconditional). `FloorRule` docstring + README floor example updated to steer hard controls to `tool_name`-only floors.

### Fixed — validate accuracy
- **`green_score` placement warning (docs-guard follow-up).** `green_score` is removed from the band-score placement-warning key set: it is the "everything below yellow" floor (always 0.0) and `load_policy` never reads it from `bands:`, so warning an operator to "move it under `bands:`" was misleading (it is inert wherever placed). The placement warning now only covers the three keys `bands:` actually reads (`yellow_score`/`orange_score`/`red_score`).

### Fixed — test isolation
- **Autouse config-flag reset (`tests/conftest.py`).** `configure()` mutates process-global flags (`require_session_id`, destination allow/deny lists); a test that set one leaked it into later tests, making the suite order-dependent. An autouse fixture now restores those scalar flags to their module defaults after each test.

### Changed — BEHAVIOR
- **Denial exceptions no longer subclass `ValueError` (Low-9).** `BudgetExceededError` and `IdentityRequiredError` now subclass a new `FivedriskDenial` base, not `ValueError`. A gate DENY that subclassed `ValueError` was silently swallowed by any caller's broad `except ValueError` — a fail-open. **Action required if you caught denials via `except ValueError`:** catch `FivedriskDenial` (or the specific subclasses) instead.
- **Sibling `@gate` blocks now fail-closed (Low-9 follow-up).** The two remaining `@gate` DENY sites that still raised a bare `ValueError` — the **session-required** block and the **destination-policy** block (sync + async) — now raise `SessionRequiredError` and `DestinationBlockError` (both `FivedriskDenial` subclasses), so a caller's broad `except ValueError` can no longer swallow them and let the action run. **Action required if you caught these via `except ValueError`:** catch `FivedriskDenial` (or the specific subclasses) instead. Adversarial QA reproducers cover both sites.
- **Model routing ships no opinionated model names (Low-5).** `DEFAULT_MODEL_CONFIGS` model names are now `None` (M0–M4 structure + tuning + `configs=` override retained); populate models for your own stack. `ModelConfig.is_local`/`is_cloud` now derive from the model class/tier. The cost table (`token_costs.py`) is unchanged.
- **`EscalationSignal.confidence` defaults to `None` (Low-3)** — "not reported" no longer forces escalation (was `0.0`, which always escalated a default-constructed signal).

### Fixed — low-severity batch (L1–L22)
- Reversibility classifier lookahead removed (Low-2); router `get_config` no longer KeyErrors (Low-4); token_costs docstring matches code (Low-8); `DecisionLog` sets `busy_timeout` for concurrent writers (Low-13); benchmark percentile off-by-one + no in-place sort (Low-14); benchmark temp DBs pid-unique + cleaned up (Low-16); CI runs the bench once (Low-18); `tests/golden_set/*.json` now ships in the wheel (Low-19); plus Low-1/6/7/15/17/22. `rate_limit_check` + HITL-queue counters (dead, never invoked) removed (Low-10); `configure()` drops the `rate_limit_max`/`hitl_queue_max` kwargs.

---
## [0.5.3] (2026-06-15)

DX patch release. Six small documentation and clarity fixes captured from the first external embed (Speci ingest scoring) plus the previously-landed `gateway.py` IPC module. No public API or schema changes. No behavior changes.

### Added (DX)
- **"Score a custom (non-tool-call) action" recipe** in `README.md` and `docs/quickstart.md`. Constructing an `Action` directly with the five dimensions is now documented for vault writes, ingest events, scheduled jobs, and any event that is not an agent tool call.
- **Dimension scale + direction statement** at every definition site. `schema.py` module header, `Action` dataclass docstring, and the `README.md` Dimensions table now all carry the explicit anchor: scores run 0 to 4, higher = more risk on every axis, no inverted axis. Speci-style silent inversion (HIGH score for SAFE actions) is now flagged in plain text.
- **M0 to M4 example-model mapping table** in `README.md`, `router.py` module docstring, and the `ModelClass` enum docstring. Includes example mappings for OpenAI, Anthropic, Google, and local-model deployments. The class is an abstraction over capability, not a model name.
- **`score()` + `DecisionLog` one-call quickstart** in `docs/quickstart.md`. Pairs `score()` with `DecisionLog.log()` for callers scoring outside the `@gate` decorator.
- **Public API stability section** in `README.md`. Names the nine stable public symbols (`score`, `classify_tool_call`, `Action`, `ScoredAction`, `Band`, `Policy`, `load_policy`, `DecisionLog`, `hooks.gate`); breaking changes to these require a major version bump.
- **`fivedrisk.gateway` IPC module** (`python -m fivedrisk.gateway stdio|score|resolve`). Persistent stdio and one-shot subprocess modes that let non-Python plugins (OpenClaw, Node, Go, Rust) call the scoring engine over JSON-lines. See `gateway.py` module docstring for the request/response shape.

### Changed (DX)
- **`score()` docstring** in `scorer.py` now explicitly documents the YELLOW-fold behavior: by default YELLOW collapses into GREEN (3-band experience); set `enable_yellow_band: true` in `policy.yaml` for the 4-band audit-log experience. Previously documented only as an inline code comment.
- **Duplicate `DIM_MAX` constant** removed from `scorer.py`. The canonical definition lives in `schema.py`; `scorer.py` now imports it. Tightens the schema dependency and removes a code smell.

### Notes
- Test count: 444 passing, 0 failing (unchanged across the DX patch).
- No PyPI long_description action needed; pulls from `fivedrisk/README.md` on twine upload.
- Downstream consumers embedding fivedrisk are recommended to pin a specific patch version (`fivedrisk==0.5.3`) until they have tested against the next release. The Public API stability section names which symbols are safe across patch versions.

---
## [0.5.2] — 2026-05-23

Hygiene-and-DX release. Repositions fivedrisk as the deterministic pre-filter that runs BEFORE LLM-based guards, adds a five-preset policy library, ships three copy-paste-runnable examples, and lands a 5-minute quickstart. No public API or schema changes. Test count unchanged at 424 passing, 0 failing.

### Added
- **Policy presets** (`fivedrisk/policies/presets/`). Five YAML presets covering common deployment archetypes: `read_only.yaml`, `human_approval_required.yaml`, `financial_operations.yaml`, `customer_data.yaml`, `code_execution.yaml`. Load with `load_policy("path/to/preset.yaml")` or use as a starting point for your own policy. Each preset documents the threshold reasoning inline.
- **Examples** (`examples/`). Two new runnable integrations: `minimal_gate.py` (smallest possible `@gate` wiring) and `langgraph_multi_step.py` (the `fivedrisk_gate_node` inside a LangGraph state machine, routing GREEN, YELLOW, ORANGE, RED to the right edges). An OpenAI Agents SDK integration example is queued for a later release once it has been validated end-to-end against the live SDK.
- **Quickstart** (`docs/quickstart.md`). Under-100-line end-to-end walkthrough a developer can run in 5 minutes. Includes scope-narrowing guidance: narrow the agent's tool surface, narrow the autonomy context, and extend `policy.yaml` `tool_defaults` and `bash_overrides` to match your exact deployment.

### Changed
- **Sovereign-AI framing.** "Built in Vienna, Austria. Architecturally sovereign: no external services, no hyperscaler dependency, runs entirely on your own infrastructure." Replaces ambiguous regulatory-anchoring language with concrete architectural facts.

### Notes
- v0.5.1 was tagged locally on 2026-05-19 but never reached PyPI. The docs-only README changes from 0.5.1 are bundled into 0.5.2; no separate 0.5.1 publish.
- CLAUDE.md quality rule #7 now mandates PyPI publish before every git tag push. The 0.5.1 gap is what motivated the rule.
- Pre-commit lint extended. Two additional regex locks added covering commercial-brand seeding and premature deployment-maturity phrasing. Enforced on every staged diff.

---
## [0.5.1] — 2026-05-19

Docs-only release. No code, behavior, or test changes from v0.5.0.

### Changed
- README opener refreshed to lead with worldview positioning: deterministic action-layer governance, open source, local-first, no hyperscaler dependency. The library is unchanged; the positioning catches up with how it has been used in practice.

### Notes
- pyproject version bumped 0.5.0 → 0.5.1 to mark the documentation refresh.
- No PyPI long_description action needed; it pulls from `dev/fivedrisk/README.md` on twine upload.
- Manual GitHub UI step: update repo description on github.com/theDoc001/fivedrisk to align with new README opener.

---
## [0.4.1] — 2026-05-08

Patch release. No API breakage; ships safely on top of any v0.4.0 install.

### Fixed
- **Plugin hooks: bash variable expansion (Bug 1)**. `dev/fivedrisk-plugin/hooks/hooks.json` was wrapping `$TOOL_INPUT` and `$TOOL_RESULT` in single quotes, which prevents shell expansion. The plugin was scoring the literal string `$TOOL_INPUT` on every PreToolUse / PostToolUse hook. Switched to escaped double quotes so the variables expand at the shell level before the value reaches the scorer.
- **Plugin hooks: argparse positioning (Bug 2)**. `--format` is a top-level CLI flag, not a subcommand flag. The hook command now invokes `python -m fivedrisk --format json score -` (top-level flag before subcommand). PostToolUse adds `--dry-run` so accidental write attempts on read-only filesystems do not bubble up as hook failures.
- **Logger resilience (Bug 3)**. `DecisionLog.__init__` now wraps schema initialization in a try/except. If the configured DB path is unwritable (read-only FS, sandbox restriction, missing parent directory), the logger falls back to the system temp directory and emits a `RuntimeWarning` describing the fallback. The agent is no longer taken down by a logging-side I/O error. A `fallback_active` attribute is exposed for callers that want to detect the condition. Two new tests cover the unwritable-path scenario.

### Test count
- 311 passing, 0 failing (was 308 / 1 in v0.4.0). The previously-failing `test_langgraph_blocks_when_session_required_and_missing` passes after the logger resilience fix; two new tests added for the fallback path itself.

### Notes
- The plugin is now end-to-end operable on any environment where the system temp directory is writable. Read-only or sandbox-restricted filesystems no longer crash the hook chain.
- Pitch claim "309 tests with 0 failures" should be updated to "311 tests with 0 failures" after this patch lands publicly.

---

## [0.5.0] — Unreleased (first PyPI release)

Major release. DEV-008 full 5D classification, DEV-003 Markov audit, cost-management MVP, acting-identity primitive, NDJSON event emission, MITRE ATLAS coverage with real tests, OWASP Agentic Top 10 coverage doc, 3-band default with opt-in 4-band compliance model, audit pass, pre-publish cleanup. First release to PyPI.

### Added (cost-management + identity capture sprint)
- **Cost-management primitives**. New `BudgetAccumulator` (per-session token spend with reservation, commit, cancel), `token_costs.py` table for common LLM classes (OpenAI GPT-4-class, Anthropic Claude Sonnet/Opus, Google Gemini Pro, Mistral Large). New `Policy` attributes `max_session_budget_tokens` and `max_tool_call_budget_tokens`. `Policy.admit_session()` admission check. `@gate` extended with per-tool-call reservation enforcement that raises `BudgetExceededError` when projected spend exceeds the configured cap. NDJSON `budget_intervention` event records every rejection. Additional Operational FinOps capabilities (multi-agent budget envelopes, useful-progress monitoring, wall-clock and retry caps) are on the project roadmap.
- **Acting identity primitive**. New `ActingIdentity` dataclass with `PrincipalType` (USER/SERVICE/ROLE/AGENT/ANONYMOUS) and `AttestationSource` (HTTP_HEADER/JWT_CLAIM/ENV_VAR/AGENT_DECLARED/NONE) enums, optional `roles` and `data_scope`. `Action.acting_identity` field flows through to audit log and NDJSON events. New `Policy.identity_required` attribute denies ANONYMOUS callers with `IdentityRequiredError` and emits `identity_required_denial` NDJSON event. Identity-aware policy evaluation beyond admission is on the project roadmap.
- **NDJSON event emission layer** (`events.NDJSONEventChannel`). Sibling to the SQLite `DecisionLog`. Emits `risk_decision`, `budget_intervention`, and `identity_required_denial` events with shared `trace_id` and `session_id` correlation. SIEM-friendly stream format. Best-effort write; failures warn but do not interrupt the action pipeline. Configured via `configure(event_path=...)`.
- `@gate` accepts new optional kwargs `_fivedrisk_acting_identity`, `_fivedrisk_model_class`, `_fivedrisk_input_tokens` for per-call override of decorator defaults.
- `configure()` extended with `event_path`, `default_model_class`, `default_estimated_input_tokens` parameters.

### Changed (DEV-008 — true 5D classification)
- `classifier.py` rewritten with content heuristics across all four content dimensions (D, T, R, E); `tool_privilege` now has 6 content heuristic patterns where it had none before.
- New `AutonomySignals` dataclass on `schema.py` for hybrid autonomy derivation (caller passes signals dict, classifier derives autonomy_context). `classify_tool_call` accepts `autonomy_signals` kwarg; explicit `autonomy_context` int still wins when both are provided.
- New `tests/test_classifier_per_dim.py` with 56 tests covering all five dimensions.

### Changed (audit / cleanup)
- **BREAKING**: Removed legacy 3-band shim. `Band.GO`, `Band.ASK`, `Band.STOP` aliases deleted along with `score_light()` and the `Policy` fields `stop_threshold`, `ask_threshold`, `composite_ask`. The canonical band system is 4-band (`GREEN`, `YELLOW`, `ORANGE`, `RED`). No installed users existed at v0.4.1 publish time, so this is the cheapest moment to make this break.
- `policy.yaml` defaults rewritten to drop legacy threshold keys. Two sample policy files updated.
- `__version__` now read dynamically via `importlib.metadata` instead of a hardcoded string.
- README LangGraph example fixed: `fivedrisk_node` → `fivedrisk_gate_node` (the real export name).
- README `Performance` section added with measured p50/p95/p99 numbers from `benchmarks/bench_minimal.py` (~40-70µs p50 for 5D core, ~5ms p50 including SQLite audit-log write). Replaces the stale "~0.3ms scoring" claim.
- `policy.tier` vestigial field removed (no consumers).

### Added (other)
- **Agent identity passthrough** via `Action.metadata["agent_identity"]`. Opaque string flows through to the audit log for SOC/SIEM correlation. README documents the reserved key. Structured parsing and identity-aware policy hooks for `agent_identity` (workload identity) are post-OSS scope.
- `benchmarks/bench_minimal.py` reproduces published performance numbers. Self-bootstrapping import (works without pip editable install) for compatibility with sync-client paths and Python 3.14.
- README `Planned` section listing future capability surfaces (SPIFFE/MCP reference, MITRE ATLAS coverage, NIST AI RMF mapping, OWASP Agentic Top 10 coverage, regulatory crosswalks, decision log analysis cookbook).
- ARCHITECTURE.md §18 row flipped from ❌ BACKLOG to ⚠️ PARTIAL (opaque identity passthrough only).
- YELLOW band documentation expanded to highlight cost-management benefits (automatic model routing, enhanced audit logging without HITL latency).
- New beacon coverage docs: `owasp-agentic-top10-coverage.md`, `mitre-atlas-coverage.md`, `decision-log-cookbook.md`.
- New example: `examples/spiffe_mcp_passthrough.py` runnable end-to-end pattern with mocks for SPIRE workload API and MCP server.

### Band system: 3-band default, opt-in 4-band

- `Policy.enable_yellow_band: bool = False`. Default is a 3-band experience (GREEN / ORANGE / RED). Score ranges that would have landed YELLOW now return GREEN, removing configuration friction for users who do not need a moderate-risk tier.
- Set `enable_yellow_band: true` in `policy.yaml` for the 4-band compliance model. Adds a stable YELLOW label for audit queries and dashboards. Within YELLOW, model-class promotion for sensitive data is a separate opt-in via `yellow_model_escalation: true`.
- `_route_model` in `scorer.py` no longer auto-promotes the model class for ORANGE. ORANGE signals `approval_required=True`; the caller's HITL stack decides what model the reviewer (or AI-assisted HITL pipeline) uses.
- ORANGE no longer forbids `downgrade_allowed`; the routing recommendation is advisory across all bands.

### Notes
- Test count: 405 (was 311 in v0.4.1). DEV-008 added 56 tests; cost MVP + identity + NDJSON added 42 tests; shim removal removed 4.
- Per-action overhead measurement: ~40-70µs p50 / ~59-294µs p99 for the classify + score core path (sandbox aarch64 vs M1 macOS). Audit-log write dominates at ~5ms p50 in default SQLite configuration; configure WAL mode or async writes for sub-millisecond per-action gating.

### Changed
- **BREAKING**: Removed legacy 3-band shim. `Band.GO`, `Band.ASK`, `Band.STOP` aliases deleted along with `score_light()` and the `Policy` fields `stop_threshold`, `ask_threshold`, `composite_ask`. The canonical band system is 4-band (`GREEN`, `YELLOW`, `ORANGE`, `RED`). No installed users existed at v0.4.1 publish time, so this is the cheapest moment to make this break.
- `policy.yaml` defaults rewritten to drop the legacy threshold keys. Two sample policy files updated.
- `__version__` now read dynamically via `importlib.metadata` instead of a hardcoded string.
- README LangGraph example fixed: `fivedrisk_node` → `fivedrisk_gate_node` (the real export name).
- README `Performance` section added with measured p50/p95/p99 numbers from `benchmarks/bench_minimal.py` (~40µs p50 for 5D core, ~5ms p50 including SQLite audit-log write). Replaces the stale "~0.3ms scoring" claim.
- `policy.tier` vestigial field removed (no consumers).

### Added
- **Agent identity passthrough** via `Action.metadata["agent_identity"]`. Opaque string flows through to the audit log for SOC/SIEM correlation. README documents the reserved key. Structured parsing and identity-aware policy hooks are post-OSS scope.
- `benchmarks/bench_minimal.py` reproduces the published performance numbers.
- README `Planned` section listing future capability surfaces (SPIFFE/MCP reference, MITRE ATLAS coverage, NIST AI RMF mapping, OWASP Agentic Top 10 coverage, regulatory crosswalks, decision log analysis cookbook).
- ARCHITECTURE.md §18 row flipped from ❌ BACKLOG to ⚠️ PARTIAL (opaque identity passthrough only).
- YELLOW band documentation expanded to highlight cost-management benefits (automatic model routing, enhanced audit logging without HITL latency).

### Fixed
- Pre-existing tier-talk and stale-docstring sweep: `drift.py`, `ARCHITECTURE.md`, `CHANGELOG.md`, `VALIDATION_NOTES_2026-04-14.md`. The runtime path uses the 16-state Markov chain; prior documentation incorrectly framed it as planned.

### Notes
- Test count: 307 (was 311 in v0.4.1). Four shim-validation tests removed alongside the shim.
- Per-action overhead measurement: ~40µs p50 / ~59µs p99 for the classify + score core path. Audit-log write dominates at ~5ms p50 in default SQLite configuration; configure WAL mode or async writes for sub-millisecond per-action gating.

---

## [Unreleased] — v0.5.0 planned

Target ship: TBD.

### Added (post-v0.4.0 housekeeping, pre-PyPI release)
- Apache-2.0 LICENSE file at repo root (closes the GitHub "no recognised LICENSE" API gap)
- CHANGELOG.md (this file) following Keep a Changelog format
- `.gitignore` entries for sync-client duplicates (`* 2.*`)
- GitHub Actions CI workflow (`.github/workflows/tests.yml`) running pytest on Python 3.10 and 3.12
- Live Tests badge in README backed by GitHub Actions (replaces the static badge)
- pytest markers tagging tests against OWASP LLM Top 10 categories (`llm01_prompt_injection`, `llm02_insecure_output`, `llm04_model_dos`, `llm06_sensitive_disclosure`, `llm07_insecure_plugin`, `llm08_excessive_agency`) plus a fivedrisk-specific `safety_drift` marker
- `owasp-llm-top10-coverage.md` mapping OWASP LLM Top 10 categories to fivedrisk controls and test markers
- pyproject.toml metadata: project urls now point to `theDoc001/fivedrisk`, description and keywords sanitised, Changelog url added
- **First PyPI release** (this Unreleased section ships as v0.4.0 on PyPI)

### Planned (v0.5.0)
- E (Exposure) and A (Authority) dimension scoring (DEV-008), full 5-dimensional model
- R-dimension Markov accumulator (DEV-003 Option A), closes session-level reversibility gap
- `@gate` latency benchmark suite plus published p50/p95/p99 numbers
- OWASP Agentic Top 10 coverage report (separate from the OWASP LLM Top 10 doc shipped in 0.4.0)
- 5D-schema-v0.1 working draft published as `docs/spec/5d-schema-v0.1.md`

---

## [0.4.0] — 2026-04-16

### Added
- SafetyDrift MVP (`drift.py`): session-level cumulative risk accumulator across 5 attack scenarios. O(1) per action, no Markov math at this tier.
- Full Markov chain SafetyDrift (16-state, 4×4) shipped in `markov.py`; default in the runtime hooks.
- Injection scanner (`hooks.py:scan_input_for_injection`): 24 regex patterns, zero external dependencies.
- Output leakage scanner (`hooks.py:scan_output_for_leakage`): credentials, PII (SSN, credit card), crypto keys, injection-echo detection, exfiltration command patterns.
- `@gate` decorator for sync and async functions.
- Rate limiting / DoS defense (`hooks.py:rate_limit_check`): sliding window 120/60s, burst detection 30/10s, HITL queue depth limiter.
- LangGraph integration node (`langgraph_node.py`).
- 309 tests across the package.

### Changed
- Auto-approve permanently removed from planner — HITL always required (P-004).
- `/approve` command accepts optional instructions parameter.

### Notes
- Apache-2.0 (per repo description and pitch material). LICENSE file added post-v0.4.0 during pre-release housekeeping (see Unreleased).

---

## Earlier

Pre-v0.4.0 history is captured in `ARCHITECTURE.md` (spec-coverage matrix from v0.3.0 baseline) and `VALIDATION_NOTES_2026-04-14.md`.
