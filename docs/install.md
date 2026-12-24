# Install

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
"$PYTHON_BIN" -I -m pip install "fivedrisk>=0.9.0,<0.10.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'

# With LangGraph integration
"$PYTHON_BIN" -I -m pip install "fivedrisk[langgraph]>=0.9.0,<0.10.0"
"$PYTHON_BIN" -I -c 'import importlib.machinery as m, importlib.metadata as d, pathlib, sys; x=d.distribution("fivedrisk"); r=next((p for p in x.files or () if str(p).replace("\\","/")=="fivedrisk/__init__.py"), None); r is not None or sys.exit("fivedrisk distribution has no recorded package"); e=pathlib.Path(x.locate_file(r)).resolve(strict=True); s=m.PathFinder.find_spec("fivedrisk",[str(e.parent.parent)]); a=pathlib.Path(s.origin).resolve(strict=True) if s and s.origin else None; a==e or sys.exit("fivedrisk provenance mismatch"); print(f"verified fivedrisk {x.version}: {e}")'
```

Or from an exact VCS ref, only after the user approves both the repository URL and
that ref. Prefer an immutable full commit; never silently substitute VCS after an
index failure. Replace `<FULL_COMMIT>` with the approved commit:

```bash
"$PYTHON_BIN" -I -m pip install "git+https://github.com/theDoc001/fivedrisk.git@<FULL_COMMIT>"
"$PYTHON_BIN" -I -m pip install "git+https://github.com/theDoc001/fivedrisk.git@<FULL_COMMIT>#egg=fivedrisk[langgraph]"
```

## Quickstart in 5 minutes

Wrap any function. The gate scores the call, and the action only runs if the band clears.

```python
from fivedrisk.hooks import gate

@gate(tool_name="write_to_database", autonomy_context=2)
async def write_record(table: str, data: dict) -> None:
    ...  # only executes if 5D scores GREEN or YELLOW
         # Shipped @gate default: ORANGE and RED → on_block
```

`@gate` snapshots and executes the same detached action data it scores. Action
arguments must use exact built-in `None`, `bool`, `int`, finite `float`, `str`,
`list`, `tuple`, or string-keyed `dict` values; subclasses and custom objects
raise `GateInputError` (or route through `on_block`) before the function runs.
Convert paths, dataclasses, handles, and other objects explicitly at the call boundary.
Instance and class methods are unsupported because their receivers are custom objects;
gate a static or free data-only boundary function instead. A `Bash` gate accepts one
exact built-in string in its `command` parameter, never an argv list or tuple.

Full walkthrough including scope-narrowing guidance and per-deployment tuning: [`docs/quickstart.md`](quickstart.md). Copy-paste-runnable integrations: [`examples/`](../examples/). Policy presets for common deployment archetypes: [`fivedrisk/policies/presets/`](../fivedrisk/policies/presets/).

![fivedrisk demo, injection blocked, rm -rf stopped, SafetyDrift escalation](https://github.com/user-attachments/assets/5d6b9631-c36b-4674-bd3f-3897555f26f8)

## Quick start (30 seconds)

```python
from fivedrisk import classify_tool_call, score, load_policy, Band

policy = load_policy("policy.yaml")  # or use defaults
action = classify_tool_call("Bash", {"command": "rm -rf /tmp/cache"}, policy)
result = score(action, policy)

print(result.band)                      # Band.RED
print(result.rationale)                 # "RED — Bash: Tool Privilege=4 ...; Reversibility=4 ..."
print(result.routing.approval_required) # True (routing metadata); RED is still denied by the gate.
```

**With the `@gate` decorator:**

```python
from fivedrisk.hooks import gate, configure

configure(policy_path="policy.yaml")

@gate(tool_name="send_email", autonomy_context=1)
def send_email(to: str, body: str) -> None:
    # only executes if 5D scores GREEN or YELLOW
    smtp.send(to, body)
```

**With the Anthropic Claude Agent SDK:**

```python
from fivedrisk.hooks import fivedrisk_pre_tool, fivedrisk_post_tool

# Register as PreToolUse and PostToolUse hooks in your agent
```

**With LangGraph:**

```python
from fivedrisk.langgraph_node import fivedrisk_gate_node
# Add fivedrisk_gate_node to your StateGraph before any tool-executing node
```
