# LiteLLM guardrail

`FiveDRiskGuardrail` scores the tool calls that LiteLLM carries and refuses any call whose verdict is not execute. Use it when LiteLLM sits between your clients and the models, and you want one check on what the model asks to run.

## What it checks

- Tool calls a model returns in a response (mode `post_call`). Each call goes through `fivedrisk.to_verdict`.
- MCP tool calls that pass through LiteLLM's MCP gateway (modes `pre_mcp_call` and `during_mcp_call`).
- Not checked: tool definitions in a request, MCP tool results, plain text.

GREEN passes. YELLOW passes unless you set `allow_yellow: false`. ORANGE and RED are refused. Invalid arguments, such as malformed JSON, a list or a string, are refused. Empty arguments and `null` are read as an empty object. Each check writes one row to the audit log.

## Register it

Put this in the LiteLLM `config.yaml`. The keys `guardrails`, `guardrail_name`, `litellm_params`, `guardrail`, `mode` and `default_on` come from the installed litellm 1.115.0 source. The extra keys are read by this class.

```yaml
guardrails:
  - guardrail_name: fivedrisk
    litellm_params:
      guardrail: fivedrisk.litellm_guardrail.FiveDRiskGuardrail
      mode: [post_call, pre_mcp_call, during_mcp_call]
      default_on: true
      policy_path: /etc/fivedrisk/policy.yaml
      log_path: /var/lib/fivedrisk/decisions.db
      allow_yellow: true
```

The list form is accepted by litellm 1.115.0. Other modes, such as `pre_call`, raise an error at start. The `mcp_block_behavior` key (`tool_result` or `raise`) decides whether an MCP block reaches the client as an error or as a tool result. I did not verify its effect on this class.

## What the client receives

LiteLLM's `GuardrailRaisedException`, status 400. The message names the band, the reason and the decision id, for example `5D RED blocked in the model response: <reason> (dec-12)`. The call does not run.

Streamed responses (`stream: true`): the guardrail asks LiteLLM to hold every chunk until the check passes (`streaming_buffer_until_moderated`). A refused tool call never reaches the client; the stream carries an error event with the same message instead. If the check itself fails with an error, the chunks are held back too. The cost: a streamed response reaches the client only when the model has finished.

## Limits

- Tested against a live LiteLLM proxy, litellm 1.115.0, on 127.0.0.1 with a fake model: chat with and without streaming, a held call approved and sent again with its id while streaming, and the guardrail raising an error (`fivedrisk/tests/test_litellm_live_proxy.py`, skipped without `litellm[proxy]`). No test in this repository runs the MCP modes (`pre_mcp_call`, `during_mcp_call`) in a live proxy.
- It sees only what LiteLLM routes. Calls that bypass the proxy are not checked.
- ORANGE blocks. The refusal message ends with `[approval id: ID]`. After a person approves the id, send the same call again with the id in `request_data`. It runs once. See [Approving a held call](approvals.md).
- MCP tool results (`post_mcp_call`) are not checked.
- The latency of this path is not measured.

## Pin LiteLLM

LiteLLM had malicious releases on PyPI in 2026: 1.82.7 and 1.82.8 ([March post](https://docs.litellm.ai/blog/security-update-march-2026)) and 1.107.0 ([October post](https://docs.litellm.ai/blog/security-incident-oct-21-2026)). The `litellm` extra sets a minimum version only. Pin the version you tested and check its hash:

```bash
pip download litellm==1.115.0 --no-deps -d wheels
shasum -a 256 wheels/litellm-1.115.0-*.whl
```

Compare the result with the digest that PyPI shows for the same file, then install from that file. Send one known RED call through the proxy before you rely on it.
