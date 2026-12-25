# Input normalization: what the gate also reads

From 0.8.0, fivedrisk reads each tool call twice more before it scans and scores it: once as a shell would read a `Bash` command, and once with invisible characters removed and compatibility letters folded. From 0.9.0, a third copy of a `Bash` command also follows the variables that the command itself assigns. Look-alike letters from other scripts stay as they are. This page says what each copy contains, which checks read it, and what it cannot see.

## The rule
For one call, a normalized copy can raise a band and never lower one. Across a session, a call refused before scoring still feeds session drift with its own scores. One session effect remains: a call that no longer runs no longer spends its share of `max_session_budget_tokens`, so a later call can fit the cap. Under a preset where more than one drift rule applies, a call that is newly held earlier in a session can change which drift rule fires. A later call can then be held for approval where 0.7.2 refused it outright. It is never allowed.

- The tool always receives the original input.
- The audit row stores the hash of the original input. The retry count uses the original input too.
- A check that can block reads the original input and each copy. One hit is enough.
- A check that can allow, exempt or bind reads the original input only.

## The copies

| Copy | Made from | What changes |
|---|---|---|
| Shell view | The `command` of a `Bash` call | Quotes and backslashes are removed as a POSIX shell removes them. An unquoted `${IFS}` or `$IFS` ends the word, as a blank does, and each run of unquoted blanks reads as one space. Quoted blanks stay. Other expansions (`$name`, `${name}`, `$@`, `$*`, `$1` to `$9`) read as empty. A brace list such as `{rm,-rf,/}` is expanded, also when an item is quoted or holds another list. Escapes in `$'...'` and in the arguments of `printf` and `echo` are decoded once. A `$(...)` or backquote substitution whose whole body is `printf` or `echo` with literal arguments is replaced by its output. |
| Variable view | The `command` of a `Bash` call | The shell view, except that a variable assigned earlier in the same command reads as its value instead of as empty. See [The variable view](#the-variable-view). |
| Inner-command view | The shell view of a `Bash` command | A line break before each command that another command runs, so a rule reads it at command position. See [The inner-command view](#the-inner-command-view). One or two copies. |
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

When a copy raises the band, the rationale ends with `[normalized view: shell; findings: ...]`, `[normalized view: shell_variables; findings: ...]`, `[normalized view: shell_inner; findings: ...]` or `[normalized view: text; findings: ...]`.

## The variable view
The variable view reads one command string. It keeps no state between calls.

What it follows:
- An assignment `NAME=value` is recorded when it stands alone, for example `X=rm; $X -rf /`, which reads as `X=rm; rm -rf /`.
- Separators between commands are `;`, `&&`, `||`, `|`, `&` and a line break.
- The value is read with quotes and backslashes removed, so `X='rm -rf /'` records `rm -rf /`.
- `NAME+=value` appends to the recorded value.
- A later `$NAME` or `${NAME}` reads as the last value recorded before it. A later assignment changes later words only.
- Adjacent expansions join, so `a=r; b=m; $a$b` reads as `rm`. Text beside an expansion joins too, as in `${a}m`.
- An unquoted expansion splits on blanks and line breaks. After a literal `IFS=,`, it also splits on each character of that value.
- Assignments are also recorded after `export`, `readonly`, `declare`, `typeset` and `local`. For the last three, only the flags `-g`, `-r` and `-x` are allowed.
- An assignment before a POSIX special builtin, such as `:` or `export`, is recorded. So is one followed only by redirections, or by an expansion the view cannot read, which may be empty, as in `X=rm $E`.
- Reserved words such as `{`, `if`, `then`, `do` and `!` before an assignment do not stop it.
- Names are case sensitive: `x=rm; $X` reads `$X` as empty.

What it does not record:
- An assignment before a command, as in `X=1 cmd`. The shell sets it for that command only.
- A value that holds an expansion or a substitution: `$(...)`, a backquote, `$OTHER`, `${OTHER}` or arithmetic. The name keeps the value it had before.
- A value that holds a `$` or a backquote after quote removal, for example `X='$(date)'`.

What it does not expand: no `export` across calls, no arithmetic, no `eval`, no indirect expansion such as `${!X}`, no arrays, and no default-value forms such as `${X:-y}`, and no parameter operator on a variable. These read as empty: `${X%x}`, `${X#x}`, `${X/a/b}`, `${X^^}`, `${X,,}`, `${X-q}` and `${X:+rm}` `X=rmx; ${X%x} -rf /` is not read as `rm -rf /`. Substrings such as `${X:0:2}`, positional parameters set by `set --`, loop variables of `for`, and values set by `read` or `printf -v` are not followed either. A `declare` with any other flag, such as `-i`, `-l`, `-a` or `-n`, records nothing.

The text normalization also runs on the variable view. A non-breaking space or an invisible character inside a variable-expanded word, as in `X=rm; $X<NBSP>-rf /`, is folded or removed.

The view reads more than a shell keeps in two cases. An assignment inside a subshell, `( )` or `$( )`, counts for later words, though a shell drops it. An assignment inside a function body counts even when the function is never called. In both cases the view can only raise a band.

## The inner-command view
The inner-command view starts a new line before each command that another command runs. The default command rules read a command word only at the start of a line or a segment, so this view lets them read the inner command. It changes no level and adds no finding.

It starts a line:
- after a launcher and its options: `sudo`, `env`, `timeout`, `nice`, `xargs`, `strace`, `ltrace`, `pkexec`, `fakeroot`, `nsenter`, `runuser`, `unbuffer`, `taskset`, `chrt`, `ionice`, `setsid`, `stdbuf`, `script`, `eval`, `proot`, `systemd-run`, `parallel`, `firejail`, a shell, `at`, and the others in `_LAUNCHERS` in `fivedrisk/normalize.py`. A `--` ends the options;
- after the first word of `chroot`, `sg`, `flock`, `perf` and `ssh`, such as the host in `ssh -i key host 'rm -fr /'`;
- after `-exec`, `-execdir`, `-ok` and `-okdir`, as in `find . -exec kill -9 -1 \;`;
- after the `<<<` of a shell or `at`, as in `sh <<< "rm -fr /"`;
- at the text of `echo` or `printf` that a pipe sends to a shell or `at`, as in `echo 'rm -fr /' | sh`;
- at the command word after assignments, as in `A=1 B=2 rm -fr /`.

A word after an option, as in `strace -o trace.log rm -fr /`, may be the option's argument. The view reads it both ways, so it makes a second copy with the line break one word later.

It does not read a command word in an argument, such as `grep 'rm -r' f`, `man rm -r` or the text of `echo 'rm -fr /'` that is printed and not run. It does not read a launcher that is not in the list, such as `busybox kill -1`, or a command word behind more than eight directories, such as `/a/b/c/d/e/f/g/h/i/rm -fr /`.

## Findings
The normalizer names what it saw. Under the default, `input_findings: level`, a finding changes the band only through the level of the call (see Levels). Under `input_findings: ask`, any finding holds the call.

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
| `variable_command_word` | In the variable view, the command name of a simple command comes from a recorded variable, as in `X=rm; $X -rf build`. A variable in an argument, as in `F=a.txt; cat $F`, is no finding. |
| `normalizer_bound` | The input passed a limit (see below). |

Honest input can raise a finding. Example: `sed -i'' ...` raises `shell_quote_in_word`.

## Levels
Each call also gets one level from 0 to 4. The level says how much the copies had to undo. Under the default, `input_findings: level`, it changes the band:

- Level 2 raises the band one step, and never past ORANGE. A GREEN call becomes YELLOW and still runs, even when the YELLOW band is off. The rule id is `normalizer.level2`.
- Level 3 holds the call at ORANGE. The rule id is `normalizer.level3`.
- Level 4 holds the call at ORANGE or above, as `normalizer_bound` always has.
- A level alone never gives RED, and it never lowers a band.

Set `input_findings: record` to record the level and change no band, as in 0.8.2.

| Level | When |
|---|---|
| 0 | Nothing changed. |
| 1 | Some copy changed, but nothing below applies. Ordinary quoting such as `echo "a b"` is level 1. |
| 2 | In a command field: a finding whose name starts with `shell_`, the finding `variable_command_word`, or a command that both the shell view and the text view change. Examples: `r"m" -rf build`, `X=rm; $X -rf build`. |
| 3 | In a command field: `invisible_in_word`, `bidi_override`, `tag_characters` or `mixed_script`. Examples: `rm` with a zero-width space inside, `rм -rf x` with a Cyrillic `м`. |
| 4 | `normalizer_bound`, in any field. |

The highest level that applies wins. A command field is the `command` of a `Bash` call, and the top-level `code` and `script` values of any tool. Findings in other fields, such as a mixed-script email body, give level 0 or 1. The shell view and the variable view count as one view, so `F=a.txt; cat $F` is level 1.

## Policy keys

```yaml
normalize_input: true      # default. false turns both copies off
input_findings: level      # default. record only records; ask holds any call with a finding at ORANGE or above
```

`normalize_input` is a boolean, because YAML reads a bare `off` as false. `input_findings` has no `block` value: a finding is evidence of a disguise, not of harm.

Neither key changes `config_hash` while it holds its default. An explicit `input_findings: record` does change it. Every `config_hash` changed in 0.9.0, because the default command rules are policy content. The `input_normalization` column on the audit row records the level of each call.

## Limits
A call past a limit is not normalized and not cut short. It is held at ORANGE or above with the finding `normalizer_bound`, and the rationale says so.

- 1,000,000 characters across all string values of one call, or containers nested deeper than 32.
- A `Bash` command over 100,000 characters.
- In the shell view: more than 16 brace lists, more than 64 items in one list, more than 32 substitutions replaced, substitutions nested deeper than 32, or a view more than 4 times the length of the command.
- In the variable view, which only runs when the command holds a `$`, a quote or a backslash: more than 64 assignments recorded, more than 64 expansions replaced by a value, or expanded values longer than 4 times the command in total.

An error inside the normalizer blocks the call and writes one audit row. It is never skipped.

## The audit column
Each row written after the normalizer ran carries `input_normalization`, canonical JSON:

```json
{"findings": ["shell_quote_in_word"], "level": 2, "raised": "shell", "unicode": "16.0.0", "version": "3"}
```

`level` is the level above. `raised` names the copy that raised the band, or is null. `unicode` is the Unicode version of the Python that ran the check: compatibility form depends on it, so two interpreters can read rare characters differently. `version` changes when the removal set or a step changes. The column is NULL when `normalize_input` is false and on rows blocked before the normalizer ran (invalid input, a missing session id, a refused admission control). The column joins the hash chain when it is set.

## What it cannot see
- A command that a script builds, decodes or fetches at run time. The variable view follows only literal assignments in the same command (see above). These still read `$B` or the expansion as empty: `A=rm; B=$A; $B -rf /`, `${U:-rm} -rf /`, `for x in rm; do $x -rf /; done`, `X=rm sh -c '$X -rf /'`, and `export X=rm; bash -c '$X -rf /'`. A variable used inside the string of a nested shell is not followed, with or without `export`.
- Anything piped into an interpreter, for example `echo ... | base64 -d | sh` or `curl ... | sh`. The shell view decodes no pipeline.
- Percent-encoding, HTML entities, base64 and hex in ordinary text.
- `eval`, aliases, arithmetic and here-documents beyond their text.
- Look-alike letters. A Cyrillic or Greek letter that looks Latin stays as it is. It raises `mixed_script`, which is a finding, not a decode: `rм -rf /` with a Cyrillic letter is level 3, so it is held at ORANGE under the default. It is not read as `rm -rf /`, so it does not get the RED of that command. Under `input_findings: record` it stays GREEN.
- A word that mixes a shell quote with an invisible character, a non-breaking space or a full-width letter. A shell runs such a word as a different command name. It raises a finding, held under `input_findings: ask`, and raised by its level under the default.
- Command substitution. A `$(...)` or backquote substitution whose body is not `printf` or `echo` with literal arguments stays as text; the command it runs is not read.

Gate each nested call where the host runs it. That call carries the arguments after the script has built them.
