# MCP server (advisory)

The fivedrisk MCP server gives an agent one tool, `check_tool_call`, that scores a proposed tool call and returns the verdict. It advises only. It does not intercept or stop anything, and the calling agent can ignore the answer. To stop a call, use a hook or a framework adapter (see `docs/adapters.md`).

## Install

Install `fivedrisk` and the MCP SDK. The last line checks that the `fivedrisk` that Python imports is the one pip installed, as in [install.md](install.md). The server supports `mcp` 2.x, which needs Python 3.11 or later. It also tries the 1.x class `FastMCP`, which is not tested here.

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -I -m pip install "fivedrisk[mcp]>=0.9.0,<0.10.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'
```

## Run

```bash
"$PYTHON_BIN" -I -m fivedrisk.mcp_server --policy policy.yaml --log-path decisions.db
```

Both flags are optional and work as in `python -m fivedrisk.gateway stdio`. The server talks MCP over stdio and prints nothing else to stdout. If the SDK is missing, the command exits with a one-line message on stderr that names the SDK to install.

## Client configuration

```json
{
  "mcpServers": {
    "fivedrisk": {
      "command": "python",
      "args": ["-m", "fivedrisk.mcp_server", "--policy", "policy.yaml", "--log-path", "decisions.db"]
    }
  }
}
```

Replace `python` with the full path to the interpreter that has `fivedrisk` and `mcp` installed.

## The tool

`check_tool_call(tool_name, tool_input, session_id?, approval_id?)`. `tool_input` is a JSON object. `session_id` is optional and turns on session drift tracking for that id. `approval_id` is optional: send it back with the same call after a person approves a held call (see [Approving a held call](approvals.md)).

| Field | Meaning |
|---|---|
| `band` | GREEN, YELLOW, ORANGE or RED |
| `decision` | `execute`, `approve` or `block` |
| `blocked` | true unless `decision` is `execute` |
| `reason` | the rationale text |
| `policy_version`, `policy_hash` | the policy version and the content hash of the loaded policy |
| `decision_id`, `audit_log_id` | the audit row for this check |
| `scores`, `composite_score` | per-dimension scores and the composite, or null before scoring |
| `error`, `error_type` | set when the input was invalid or a layer failed |
| `approval_id` | on a held ORANGE call, the id of its approval record; on a call that ran on an approval, the id it used |
| `approval_error` | why a held call has no approval record |

An invalid input or an internal error returns a blocking result (RED, `blocked` true), never an allow.

## Audit

Every check writes one row to the audit log with `source` set to `mcp-server`. The hash chain covers the row like any other.

## Limits

- The server advises. Nothing enforces the answer.
- The server has one tool. It has no HTTP transport, resources or prompts. It does not approve a held call itself: a person approves it with `fivedrisk approvals approve`, the `on_pending` callback or your own review step.
- The agent chooses what to send. A call that is never sent for checking is never scored.
- Policy and log load once at start. Restart the server after a policy change.
