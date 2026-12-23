# Identity

fivedrisk captures two distinct kinds of identity. They are easy to confuse, so keep them straight:

- **Agent identity** is the AI agent's own workload identity. Which agent is acting.
- **Acting identity** is the principal the action is taken on behalf of. Who authorized it.

Both flow through to the audit log and NDJSON events unchanged.

## Agent identity, the agent's own workload identity

fivedrisk accepts opaque agent identity claims through `Action.metadata["agent_identity"]`. The string flows through unchanged into the audit log, where SOC and SIEM tools can correlate decisions by issuer, subject, or workload URI. SVID, JWT, and X.509 subject DN strings are all supported as opaque data today.

```python
from fivedrisk import classify_tool_call, score

action = classify_tool_call("Bash", {"command": "rm -rf /tmp/cache"})
action.metadata["agent_identity"] = "spiffe://example.org/agents/triage-bot"
result = score(action)
# audit log entry now carries the identity string verbatim
```

Cryptographic validation, structured parsing (JWT claim extraction, X.509 chain verification), and identity-aware policy hooks are not implemented yet.

**Reserved metadata keys.** Some keys in `Action.metadata` have reserved semantics; do not overwrite them with arbitrary values. Today the list is `agent_identity` (the opaque identity claim string above). It will grow over time. Any other key you set on `Action.metadata` is passed through unchanged.

## Acting identity, who authorized the action

`Action.acting_identity` is a typed pass-through primitive for the principal an action is taken on behalf of. Distinct from `agent_identity`, which is the agent's own workload identity, `acting_identity` is who authorized the action.

```python
from fivedrisk import gate, ActingIdentity, PrincipalType, AttestationSource

# Decorator default applies unless the caller overrides per-call
@gate(tool_name="approve_invoice", acting_identity=ActingIdentity(
    principal_id="svc-payroll",
    principal_type=PrincipalType.SERVICE,
    attestation_source=AttestationSource.JWT_CLAIM,
    roles=["finance.approve"],
))
def approve_invoice(invoice_id: str, session_id: str) -> None:
    ...

# Per-call override via the _fivedrisk_acting_identity kwarg
approve_invoice(
    "inv-123",
    session_id="s1",
    _fivedrisk_acting_identity=ActingIdentity(
        principal_id="user-42",
        principal_type=PrincipalType.USER,
        attestation_source=AttestationSource.HTTP_HEADER,
    ),
)
```

**Admission check.** Declare `identity_required: true` in `policy.yaml` to deny actions where the caller supplied no identity (or ANONYMOUS). The deny surfaces as `IdentityRequiredError` and emits an `identity_required_denial` NDJSON event. Only `@gate` enforces this key: every other surface refuses a policy that sets it, and blocks the call.

```yaml
# @gate-only fragment; other adapters need upstream identity admission
identity_required: true
```

**What ships.** Opaque pass-through capture of `principal_id`, `principal_type` (USER / SERVICE / ROLE / AGENT / ANONYMOUS), `attestation_source` (HTTP_HEADER / JWT_CLAIM / ENV_VAR / AGENT_DECLARED / NONE), and optional `roles` and `data_scope`. Identity-aware policy evaluation beyond the `identity_required` admission check, cryptographic validation, and SPIFFE/SPIRE native binding are on the roadmap.
