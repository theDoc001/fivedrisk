"""Denial exceptions raised by @gate. Every one derives from FivedriskDenial."""

from __future__ import annotations


class FivedriskDenial(Exception):
    """Base for security DENY exceptions raised by @gate.

    Low-9: these deliberately do NOT subclass ValueError. A gate DENY that was a
    ValueError got silently swallowed by any caller's broad `except ValueError`
    (JSON parsing, input validation) — the action then proceeded as if allowed,
    a fail-open. Catch `FivedriskDenial` (or the specific subclasses) explicitly.
    """


class BudgetExceededError(FivedriskDenial):
    """Raised by @gate when a tool call would exceed the session budget."""


class IdentityRequiredError(FivedriskDenial):
    """Raised by @gate when policy.identity_required is True and the
    caller supplied no acting_identity (or ANONYMOUS)."""


class BandBlockError(FivedriskDenial):
    """Raised by @gate when an action's risk band (RED or ORANGE) blocks it.

    Like the other FivedriskDenial subclasses, this deliberately does NOT
    subclass ValueError. The band decision is the PRIMARY security verdict of
    the gate; if it were a ValueError a caller's broad `except ValueError`
    (JSON parsing, input validation) would swallow a RED/ORANGE block and the
    action would proceed as if allowed — a fail-open. Catch `FivedriskDenial`
    (or `BandBlockError`) explicitly to handle a block."""


class ApprovalRequired(BandBlockError):
    """Raised by @gate when an ORANGE call is held and has a pending approval record.

    The message is the one `BandBlockError` carries. `approval_id` names the record: approve
    it, then call `fivedrisk.gate_approval.resume(approval_id)` to run the held call once."""

    def __init__(self, message: str, approval_id: str) -> None:
        super().__init__(message)
        self.approval_id = approval_id


class GateInputError(FivedriskDenial):
    """Raised when @gate cannot detach caller action data safely.

    Security-sensitive action data is restricted to exact built-in data types.
    Custom conversion and iteration hooks are never invoked to prepare a call.
    """


class SessionRequiredError(FivedriskDenial):
    """Raised by @gate when policy requires a session id and none was supplied.

    Sibling of the OSS-1 BandBlockError fix: this security block deliberately
    does NOT subclass ValueError, so a caller's broad `except ValueError` cannot
    silently swallow it and let the action run without the required session
    identity — a fail-open. Catch `FivedriskDenial` (or `SessionRequiredError`)."""


class RetryBudgetExceededError(FivedriskDenial):
    """Raised when one action is attempted more times in a session than `policy.retry_budget`.

    A refusal ends an ACTION. Without a budget, an agent is free to attempt the same action
    indefinitely, and a control that refuses individual actions in an unbounded loop is not a
    control on the agent. This bounds the loop.

    Opt-in: `retry_budget` defaults to None and enforces nothing until a deployment declares a
    number. The right number is per action class — low for an irreversible external effect,
    higher for something idempotent — and it also depends on whether this interception point
    sits below the caller's own retry policy, so it is not a value to pick on their behalf.
    """


class DestinationBlockError(FivedriskDenial):
    """Raised by @gate when a tool call targets a blocked destination.

    Fires on a denylisted host, or, when an allowlist is declared, on a host not
    on the allowlist. Sibling of the OSS-1 BandBlockError fix: this security
    block deliberately does NOT subclass ValueError, so a caller's broad
    `except ValueError` cannot silently swallow it and let the egress proceed —
    a fail-open. Catch `FivedriskDenial` (or `DestinationBlockError`)."""
