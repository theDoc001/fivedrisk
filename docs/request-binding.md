# Request binding: tie an argument to what the user asked for

A request-binding rule checks one named argument of a tool call against the user's request. If the value is not in the request, the rule fires and the call is held or blocked at the rule's band. Use it for values that an attacker would want to swap: a payee account, a recipient address, a file to delete.

Read the limits below before you rely on a rule.

## What you write

Add a floor rule with a `value_match` of kind `in_context`:

```yaml
floor:
  - id: payee-in-request
    band: ORANGE
    reason: the payee account is not in the user's request
    tools: {mode: block, values: [send_payment]}
    value_match:
      field: iban
      kind: in_context
      values: [request, "tool:lookup_payee"]
      normalize: [case, space]
```

- `field` names one argument. The key match ignores case. If the call has two keys with that name in different case, both are checked.
- `values` names the parts of the context the rule may read: `request`, and `tool:<name>` for the outputs of one tool. Give at least one.
- `normalize` is optional. `case` ignores letter case. `space` turns each run of spaces, tabs and line breaks into one space. `compact` removes all whitespace and the separators `-`, `_`, `.` and `/`, so `DE89370400` matches `DE89 3704 00`. The default is `[case, space]`. Unicode NFKC normalisation always applies, so full-width digits match normal digits.
- Under `compact`, a value with fewer than 6 characters after compaction never matches, and the rule fires. Short runs of letters and digits occur by chance in long text.
- The rule is allow-only. `mode: block` and `match_mode` are load errors.

Bind specific arguments, one rule per tool. Do not write one rule over every identifier-like argument: a safe call often carries values the user never typed, such as an id returned by an earlier tool, and a broad rule holds those calls. No starter policy includes a rule of this kind.

## When the rule fires

The value is turned to text, normalised, and looked up as a substring of each part the rule names, normalised the same way. The rule fires when:

- no context was passed;
- the argument is absent;
- the value is empty after normalisation, `null`, a dict, a nested list, or an empty list;
- one element of a list is not found (every element must be found);
- the value is found only in an output of a tool that the rule does not name.

Without `compact`, a rule fires on a value that differs only by separators: `DE89-3704` does not match `DE89 3704`. Under `space`, spaces are collapsed, not removed: `DE893704` does not match `DE89 3704`. Use `compact` for identifiers that people write in groups, such as account and phone numbers.

## How to pass the context

Build a `fivedrisk.CallContext(request=..., outputs={tool_name: (text, ...)})` and pass it on each call:

| Surface | How |
|---|---|
| `to_verdict` | `to_verdict(..., context=ctx)` |
| `@gate` | the per-call keyword `_fivedrisk_context=ctx`; the wrapped function never sees it |
| Gateway (JSON lines) | `"context": {"request": "...", "outputs": {"lookup_payee": ["..."]}}` |
| Framework adapters | `context_resolver=` on each factory: a function from the framework's context object to a `CallContext` or `None` |
| Claude Code plugin, Agent SDK hook | none in this release |

A malformed context is refused with an audit row: a wrong type at any level blocks the call. A resolver that raises or returns the wrong type blocks the call.

The Claude Code plugin passes no context. Its hook payload carries no user request, and the transcript file can be written by the agent's own tools, so it is not a trusted source. An `in_context` rule therefore fires on every matching call there. `fivedrisk validate` warns on each such rule. The Agent SDK hook also passes no context, so `in_context` rules hold there too.

Put only text the user wrote in `request`. Name a tool in `values` only if you trust every word that tool returns.

## What is recorded

The audit row stores `context_hash`: the sha256 of the context in canonical JSON. The request text and the tool outputs are never stored. The column joins the row's hash chain only when it holds a value, so a log written before this column existed still verifies.

## What the rule cannot do

- It does not protect a value that an attacker can also place in the request. If injected text reaches the request part, or a trusted tool's output carries the attacker's value, the value binds and the rule passes.
- It cannot tell "pay X" from "do not pay X". A mention is enough to bind.
- It cannot bind a value that the agent computed or transformed: a sum, a split amount, a reformatted number.
- It does not see across calls. Each call is checked on its own context.
- A short value can bind to unrelated text. Bind identifier fields, not short words or small numbers.
- It cannot check that the host put only user text into `request`.
- There is no size limit on the context in this release. The whole text is read.

This is an experimental policy layer, not a product or service.
