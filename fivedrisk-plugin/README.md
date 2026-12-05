# fivedrisk: the open policy gate for AI agents

Agent runtime security and governance. An agent with tools can move money, change data
and touch infrastructure, and a prompt does not stop a call. fivedrisk checks each tool
call against your rules before it runs: safe calls run, risky calls are held, forbidden
calls stop, and every decision is logged with the rule that made it.

This folder holds two things:

- **The setup skill.** Start with a redacted system prompt or a description of the
  agent's goals and likely actions. The skill helps you confirm deployment facts, design
  a five-dimensional risk profile, compare deterministic-only governance with
  observer-LLM or TypeSafe Jev designs, configure a supported runtime adapter, and verify
  the real execution boundary. The profile is not runtime configuration, and no observer
  runtime is bundled.
- **The Claude Code hooks.** A pre-tool hook and a post-tool hook that put the gate in
  front of Claude Code's own tool calls.

Open source, Apache-2.0. Not a product or service.

## What this plugin runs, writes and sends

| | Setup skill | Claude Code hooks |
|---|---|---|
| Runs | Nothing by itself. Your coding agent follows the playbook. With your approval, Step 1 installs the `fivedrisk` package with `pip` into the interpreter you choose, and later steps run the bundled scripts `detect_framework.py`, `verify-install.sh` and `example_gate.py`. | `scripts/run_hook.sh` before and after every tool call. It starts the interpreter you name in `FIVEDRISK_PYTHON`, which runs the installed `fivedrisk` package (0.8.x). |
| Reads | The redacted prompt or goals you give it, and the project files you point it at. | The hook input from Claude Code (tool name, tool input, tool output) and, if set, the policy file in `FIVEDRISK_POLICY_PATH`. |
| Writes | The deployment profile and policy file you approve, in your project. | One row per decision to the SQLite file in `FIVEDRISK_AUDIT_PATH`. The row holds a hash of the tool input, not the input. |
| Sends | The Step 1 install contacts the package index you approve. Nothing else. Your coding agent's model sees the text you give the skill, as with any prompt. | Nothing. The hooks open no network connection and call no model. |

If `FIVEDRISK_PYTHON` or `FIVEDRISK_AUDIT_PATH` is unset, or the interpreter fails, the
hooks block every tool call. Run `/plugin disable fivedrisk` to turn the plugin off.

The plugin manifest version follows the bundled package/repository release. The
setup skill has its own independently managed artifact version.

## Choose the right artifact

Both release ZIPs are deterministic builds of the same immutable Git commit and contain
the same consultant skill, references, examples, and installation/verification helpers.

| Artifact | Purpose | Enforcement boundary |
|---|---|---|
| `fivedrisk-plugin-public-0.8.0.zip` | Hooks-free ChatGPT/Codex public-directory submission candidate | Advisory only; no automatic host enforcement |
| `fivedrisk-plugin-manual-0.8.0.zip` | Manually reviewed local integration | Includes the reviewed Claude-specific hooks; requires verified runtime setup |

Skill execution is advisory and does not intercept tool calls. In ChatGPT, Codex, and
other compatible hosts, installing the public artifact does not install the Python
runtime, configure a live agent, or make its tools safe. A supported runtime adapter must
sit on the actual execution path before you claim enforcement. If the host cannot access
that environment, use the consultation and configuration artifacts, and have the operator
run the checks there.

Manually installed Codex desktop plugins and Claude Code plugins can use host-specific
lifecycle hooks when available. Hook protocols are not interchangeable: this release's
reviewed integration is Claude-specific, not a Codex hook implementation. Do not enable
the Claude launcher in Codex. Any ZIP containing lifecycle hooks is **not eligible for the public plugin directory**;
submit only the `public` ZIP. GitHub publication is not OpenAI directory approval.

The root `plugin.json` is the portable manifest. OpenAI presentation metadata and
`onboardingSkill` live under `extensions.com.openai`; the onboarding path resolves to the
packaged `./skills/fivedrisk-setup/SKILL.md`. `.codex-plugin/plugin.json` is the compatibility
projection. Root OpenAI settings replace, rather than merge with, the compatibility
settings. Both identify the same one auto-discovered skill: `fivedrisk-setup`.

## Start the consultation

Install the advisory setup skill directly from this public repository with the
[Skills CLI](https://www.skills.sh/docs/cli):

```bash
git clone --branch v0.8.0 --depth 1 https://github.com/theDoc001/fivedrisk.git
cd fivedrisk
npx --yes skills@1.7.2 add . --skill fivedrisk-setup
```

The packaged verifier and manual Claude hook commands require a POSIX environment with
Bash. Native Windows without WSL is not supported by those scripts in 0.8.0.

This installs the consultant skill. It does not install the Python runtime or
activate a hook in the agent's execution path.

After installing the advisory package in a compatible host, run its setup action or ask:
“Use fivedrisk-setup to design a 5D risk profile for my agent.” Provide only a redacted
prompt or goals/boundaries description, never credentials, customer data, or unnecessary
confidential content. Confirm the extracted facts before generating runtime policy.

For manual hook installation, review `manual/README.md` inside the manual ZIP or the
[manual integration guide](https://github.com/theDoc001/fivedrisk/tree/main/fivedrisk-plugin/manual).
The source directory contains that manual integration; do not upload the whole directory
to a public-directory portal. To install from the Claude Code
marketplace catalog, which is the file `.claude-plugin/marketplace.json` at the repository
root, pinned to a release tag, run `/plugin marketplace add theDoc001/fivedrisk` and then
`/plugin install fivedrisk@fivedrisk`. Set `FIVEDRISK_PYTHON` and `FIVEDRISK_AUDIT_PATH` before you
enable the plugin: with either one unset, the hooks block every tool call. Run
`/plugin disable fivedrisk` to turn the plugin off.

Public directory submission still requires publisher-owned listing/privacy information,
host installation/onboarding checks, and portal review. The manifest does not invent
privacy/terms URLs or claim that those human publication steps have already happened.

## License

Apache-2.0. Authored by Loren, March 2026.
