# agentgateway guardrail

`fivedrisk.agentgateway_guardrail` scores the MCP tool calls that pass through [agentgateway](https://agentgateway.dev) and refuses any call whose verdict is not execute. Use it when agentgateway sits between your agents and their MCP servers, and you want one check on every `tools/call` without changing the agents.

agentgateway calls a remote MCP guardrail over gRPC (the `ExtMcp` protocol). This module serves that protocol on your machine. The gateway sends each request to it before the request reaches the MCP server.

## What it checks

- `tools/call` requests. Each one goes through `fivedrisk.to_verdict`.
- Other MCP methods, such as `tools/list` or `initialize`, pass without a decision.
- Not checked: tool results (the response phase passes unchanged), LLM traffic, calls that do not go through the gateway.

A call passes only when the verdict is execute; with the default rules that means GREEN and YELLOW. Any other verdict is refused. Invalid params are refused before scoring and write no audit row: larger than 256 KiB (change it with `--max-params-bytes`), not JSON, not an object, a `name` that is missing or not a string, or `arguments` that are not an object. Missing `arguments` are read as an empty object. Each scored `tools/call` writes one row to the audit log.

## Run it

Install the extra and start the service:

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -I -m pip install "fivedrisk[agentgateway]>=0.9.0,<0.10.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'
"$PYTHON_BIN" -I -m fivedrisk.agentgateway_guardrail --listen 127.0.0.1:19090 --policy policy.yaml --log decisions.db
```

The third line checks that Python loads the `fivedrisk` you just installed, not a copy elsewhere on the path.

The service listens on a loopback address or a `unix:` socket only. It has no TLS, so it refuses any other address. Run it on the same host as the gateway.

## Register it

Add a remote processor to the route in the agentgateway config. The keys come from the agentgateway 1.8.1 config schema.

```yaml
policies:
  mcpGuardrails:
    processors:
    - kind: remote
      host: "127.0.0.1:19090"
      failureMode: failClosed
      methods: {"tools/call": request}
      policies:
        http:
          requestTimeout: 1s
      metadata:
        session_id: mcp.sessionId
        call_id: request.headers["x-request-id"]
        approval_id: '"x-fivedrisk-approval-id" in request.headers ? request.headers["x-fivedrisk-approval-id"] : ""'
```

- `failureMode: failClosed` is the gateway default. Keep it. With `failOpen`, every call passes while the service is down, and every call whose check takes longer than `requestTimeout` passes unchecked.
- `requestTimeout` bounds how long the gateway waits for the check. With `failClosed`, a slower check refuses the call. Checks run one at a time, so a burst of calls can wait for each other; set the timeout above your measured delay.
- `metadata` is optional. `session_id` turns on session drift for the MCP session. `call_id` is written to the audit row, so you can join it with the gateway's own logs. `approval_id` carries an approval id from the client's `x-fivedrisk-approval-id` header; see below. The `call_id` line was not run in a test; `session_id` and `approval_id` were.

## What the client receives

A refused call returns a tool result with `isError: true`. Its text names the band, the reason and the decision id, for example `5D RED: <reason> (dec-12)`. The MCP server does not receive the call.

## Approving a held call

A held ORANGE call also names a one-use approval id: `5D ORANGE: <reason> [approval id: ID] (dec-12)`. To run it:

1. A person approves the id: `fivedrisk approvals approve ID --by NAME --log decisions.db`.
2. The client sends the same call again, in the same MCP session, with the header `x-fivedrisk-approval-id: ID`.

The call runs once. A changed input, another session, a second use, a refusal or an expired record blocks. RED never gets an id. See [Approving a held call](approvals.md).

## Limits

- Tested in-process over gRPC, and live against agentgateway 1.8.1 on 127.0.0.1 with a stdio MCP server: a RED call refused before the server, a harmless call passed, an approved ORANGE call ran once, every call refused with the service down, and a check slower than `requestTimeout` refused under `failClosed` and passed unchecked under `failOpen` (`fivedrisk/tests/test_agentgateway_guardrail.py`; the live part runs when `FIVEDRISK_AGENTGATEWAY_BIN` names the binary).
- Not tested: HTTP MCP targets, the Kubernetes setup.
- ORANGE blocks until a person approves its id. The approver name is stated, not proven.
- Rules match on the tool name the MCP server exposes. A server that names its shell tool `bash` or `mcp__x__Bash` does not match a rule written for `Bash`. Check the names in `tools/list` against your policy.
- Added delay, measured on one Mac (Apple silicon, 8 cores, busy with other work at load 4 to 6, Python 3.12, agentgateway 1.8.1, stdio MCP server, default policy, audit log on): 1,000 harmless `tools/call` requests from 8 clients at once, the same run with and without the guardrail, 3 runs. The guardrail added 13 to 17 ms at the median and 18 to 43 ms at the 99th percentile. Measure on your own setup before you rely on a figure.
- The service runs one check at a time. Parallel calls wait their turn. A large input takes longer to score: on the machine above, about 0.6 s for a 100 KB shell command and 1 to 2 s at the 256 KiB cap. Calls behind it wait that long. Inputs over the cap are refused at once.
- The protocol file is vendored from agentgateway v1.8.1 (`fivedrisk/_vendor/agentgateway/`). A later gateway version can change the protocol. Pin your gateway version and send one known RED call before you rely on it.
