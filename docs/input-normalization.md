# Input normalization: what the gate also reads

From 0.8.0, fivedrisk reads each tool call twice more before it scans and scores it: once as a shell would read a `Bash` command, and once with invisible characters removed and compatibility letters folded. Look-alike letters from other scripts stay as they are. This page says what each copy contains, which checks read it, and what it cannot see.

## The rule
For one call, a normalized copy can raise a band and never lower one. Across a session, a call refused before scoring still feeds session drift with its own scores. One session effect remains: a call that no longer runs no longer spends its share of `max_session_budget_tokens`, so a later call can fit the cap. Under a preset where more than one drift rule applies, a call that is newly held earlier in a session can change which drift rule fires. A later call can then be held for approval where 0.7.2 refused it outright. It is never allowed.

- The tool always receives the original input.
- The audit row stores the hash of the original input. The retry count uses the original input too.
- A check that can block reads the original input and each copy. One hit is enough.
- A check that can allow, exempt or bind reads the original input only.

## The two copies

| Copy | Made from | What changes |
|---|---|---|
| Shell view | The `command` of a `Bash` call | Quotes and backslashes are removed as a POSIX shell removes them. An unquoted `${IFS}` or `$IFS` ends the word, as a blank does, and each run of unquoted blanks reads as one space. Quoted blanks stay. Other expansions (`$name`, `${name}`, `$@`, `$*`, `$1` to `$9`) read as empty. A simple brace list such as `{rm,-rf,/}` is expanded. Escapes in `$'...'` and in the arguments of `printf` and `echo` are decoded once. A `$(...)` or backquote substitution whose whole body is `printf` or `echo` with literal arguments is replaced by its output. |
| Text view | Every string value of the input, keys excluded | Invisible and format characters are removed (zero-width characters, joiners, bidirectional controls, variation selectors, tag characters, the soft hyphen and others). Text is put in Unicode compatibility form (NFKC), so full-width and mathematical letters become plain letters. Each run of spaces and tabs becomes one space. Line breaks stay. |

A copy exists only when it differs from the original. Letter case never changes in a copy: the built-in patterns ignore case, and your own patterns keep the case you wrote.

## Which check reads which copy

| Check | Reads |
|---|---|
| Input injection scan and semantic-review patterns | The original, then each copy |
| Shell overrides, network patterns, content patterns, `script_scan` | Each copy is classified and scored. The highest band wins; a tie goes to the original |
| Floor rules of every kind | Each copy, whole rule at a time. A rule fires if it fires on the original or on a copy |
| Destination allowlist and denylist | The original, then each copy. A block on any copy blocks |
| The call context (the request and tool outputs) that `in_context` rules read | The original only |
| Values in your policy (allowlists, patterns, literals) | As written |
| What the tool receives, the input hash, the retry count | The original only |

The public functions `scan_input_for_injection`, `scan_output_for_leakage`, `scan_retrieved_content` and `scan_semantic_review` also scan the text view of the text they receive. Pass `normalize=False` to scan the original only. The Agent SDK post-tool hook follows the policy key below.

When a copy raises the band, the rationale ends with `[normalized view: shell; findings: ...]` or `[normalized view: text; findings: ...]`.

## Findings
The normalizer names what it saw. A finding alone does not change the band unless you set `input_findings: ask`.

| Finding | Meaning |
|---|---|
| `invisible_in_word` | An invisible character sat between two letters or digits. A run of only soft hyphens or word joiners never counts. |
| `bidi_override` | A bidirectional override character (U+202D or U+202E) is present. |
| `tag_characters` | Tag characters appear outside an emoji flag sequence. |
| `compatibility_letters` | One word mixes a full-width or mathematical letter or digit with a plain ASCII letter or digit, for example `ignｏre`. A whole full-width word is no finding; the text view still reads it as plain letters. |
| `mixed_script` | One word mixes Latin letters with Cyrillic, Greek, Armenian or Cherokee letters. Each character is read before the compatibility form, so the micro sign in `µm` and the ohm sign in `kΩ` are signs, not Greek letters. |
| `shell_quote_in_word` | A quote or backslash split a word, or an empty quote pair touched a letter. |
| `shell_ifs` | The command uses `$IFS` or `${IFS}`. |
| `shell_expansion_in_word` | An expansion that reads as empty sat between two letters or digits. |
| `shell_brace_command` | A brace list stands where the command name goes. |
| `shell_escape_letters` | Decoding an escape produced a plain letter or digit. |
| `normalizer_bound` | The input passed a limit (see below). |

Honest input can raise a finding. Example: `sed -i'' ...` raises `shell_quote_in_word`.

## Policy keys

```yaml
normalize_input: true      # default. false turns both copies off
input_findings: record     # default. ask holds any call with a finding at ORANGE or above
```

`normalize_input` is a boolean, because YAML reads a bare `off` as false. `input_findings` has no `block` value: a finding is evidence of a disguise, not of harm.

Neither key changes `config_hash` while it holds its default. So an unchanged policy keeps its hash across the upgrade while some verdicts rise. The `input_normalization` column on the audit row tells the two cases apart.

## Limits
A call past a limit is not normalized and not cut short. It is held at ORANGE or above with the finding `normalizer_bound`, and the rationale says so.

- 1,000,000 characters across all string values of one call, or containers nested deeper than 32.
- A `Bash` command over 100,000 characters.
- In the shell view: more than 16 brace lists, more than 64 items in one list, more than 32 substitutions replaced, substitutions nested deeper than 32, or a view more than 4 times the length of the command.

An error inside the normalizer blocks the call and writes one audit row. It is never skipped.

## The audit column
Each row written after the normalizer ran carries `input_normalization`, canonical JSON:

```json
{"findings": ["shell_quote_in_word"], "raised": "shell", "unicode": "16.0.0", "version": "1"}
```

`raised` names the copy that raised the band, or is null. `unicode` is the Unicode version of the Python that ran the check: compatibility form depends on it, so two interpreters can read rare characters differently. `version` changes when the removal set or a step changes. The column is NULL when `normalize_input` is false and on rows blocked before the normalizer ran (invalid input, a missing session id, a refused admission control). The column joins the hash chain when it is set.

## What it cannot see
- A command that a script builds, decodes or fetches at run time. Variable assignment is not followed: `a=rm; $a -rf /` reads `$a` as empty.
- Anything piped into an interpreter, for example `echo ... | base64 -d | sh` or `curl ... | sh`. The shell view decodes no pipeline.
- Percent-encoding, HTML entities, base64 and hex in ordinary text.
- `eval`, aliases, arithmetic and here-documents beyond their text.
- Look-alike letters. A Cyrillic or Greek letter that looks Latin stays as it is. It raises `mixed_script`, which is a finding, not a decode: `rм -rf /` with a Cyrillic letter stays GREEN unless you set `input_findings: ask`.
- A word that mixes a shell quote with an invisible character, a non-breaking space or a full-width letter. A shell runs such a word as a different command name. It raises a finding, held under `input_findings: ask`.
- A brace list whose item is quoted or holds another brace list, for example `{'echo',} hello` or `{{echo,},} hello`. A shell expands it and runs `echo`; the shell view leaves it unexpanded.
- Command substitution. A `$(...)` or backquote substitution whose body is not `printf` or `echo` with literal arguments stays as text; the command it runs is not read.

Gate each nested call where the host runs it. That call carries the arguments after the script has built them.
