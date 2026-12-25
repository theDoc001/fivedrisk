# Scripted tool calls: what the gate sees

Some agent hosts let the model write one script that makes many tool calls. This page says what fivedrisk scores in that case, and what it cannot see.

## Three places a call can be scored

| Where | What fivedrisk sees | Strength |
|---|---|---|
| Each nested call, where the host runs it | The real tool name and the real arguments, after the script has built them | The stronger point to gate, where the host supports it (an experimental host feature, tested in one session) |
| The script, as text | A command that is written out in the script | A second, weaker signal |
| The code tool, by name | Nothing about the content: a rule you write holds every call to that tool | A floor for hosts that run code directly |

## Each nested call
Put the gate where each call executes. A gate on the host side of a tool function scores every call that reaches the function, whoever wrote the call. In a host that sends each call from a script back through its tool hooks, the hook scores each nested call under the tool's usual name. In Claude Code 2.1.332 with Code Mode on, we ran this once: the pre-tool hook fired for each call made from a script, under the tool's usual name, and a hook that refused one call stopped that call only. One session is not a guarantee, and the feature is experimental. Check your host's documentation, then test it: run a script that makes one call the policy must stop, and read the decision log.

## The script as text
From 0.8.0, a shell command written out in a `code` or `script` field scores as it does in `Bash`. This reads the text of the script and nothing else.

The scan matches text, not meaning. A harmless script that only mentions a dangerous command, for example in a comment or a string, scores as high as a script that runs it. The same text in a `Bash` command scores the same way. Expect such a script to be held or denied, and keep command text out of comments in scripts that must pass.

The text scan does not see a command that the script builds, decodes or fetches while it runs. String concatenation, an encoded string held in a variable, character-by-character assembly and a command read from a tool result all score as harmless text. The tests named `known_limit_*` in `fivedrisk/tests/test_code_carrying_tools.py` pin this. Do not treat the script-level score as protection against a script that hides its commands.

## A floor for a code tool
If your host's code tool runs processes directly, no nested call exists and the gate sees one opaque action. You can hold every call to that tool for approval with one floor rule. It is not in the default policy, because it asks about every script, harmless ones included.

```yaml
floor:
  - id: code-tool-needs-approval
    tools: {mode: block, values: [REPL]}
    band: ORANGE
    reason: a script can build its commands while it runs, so every call to this tool is held for approval
```

Replace `REPL` with the name your host gives its code tool. A sandbox for the code tool is a separate control and this rule does not replace it.

## Choose how the script text counts: `script_scan`
The script scan is a hint, not a gate. Stop dangerous actions where each call runs, with its real arguments. The policy key `script_scan` sets how much the hint counts. It applies to a string under `code` or `script` on any tool except `Bash`. It does not depend on the tool's name, and it never changes how a `Bash` command scores.

```yaml
script_scan: "ask"   # score (default) | ask | off. Quote "off": YAML reads a bare off as false.
```

| Value | What the script text does |
|---|---|
| `score` (default) | A command written in the script scores as it does in `Bash`. The behaviour described above. |
| `ask` | The script text alone raises the call to ORANGE at most, never to RED. A RED from anything else still stands: a floor rule, a tool baseline, or the generic content scan of the whole input. |
| `off` | The command scan does not read the script text. The generic content scan of the whole input still runs. |

When `ask` or `off` changes the band, the rationale on the decision and on the audit row ends with `[script_scan=ask: ...]` or `[script_scan=off: ...]`.

What ORANGE means depends on the surface. On the Claude Code hook, ORANGE asks a person to approve the call. On `@gate`, the gateway and the framework adapters, ORANGE holds the call and returns an approval id. After a person approves the id, the same call runs once ([approvals.md](approvals.md)).

`ask` is weaker than `score` on a host that runs processes straight from a script and has a person who approves calls: `rm -rf /` in a script becomes a call that person can approve, while the same text in `Bash` stays RED. `off` is sound only where the host gates each nested call. Before you choose `ask` or `off`, run the test in "Each nested call" above on your host.
