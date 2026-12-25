"""Held @gate calls, kept in memory so an approved one can run once.

When @gate holds an ORANGE call that has an approval record, it keeps the call as it was
scored: the detached arguments and the input built from them. `resume(approval_id)` uses the
approval and calls the function once with those arguments. A change the caller makes to its
own objects after the hold does not reach the function.

The store is per process and bounded: past `MAX_SNAPSHOTS` the oldest held call is dropped,
and its id can no longer be resumed here.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from .errors import BandBlockError

MAX_SNAPSHOTS = 1_000

_snapshots: "OrderedDict[str, Any]" = OrderedDict()
_lock = threading.Lock()


@dataclass(frozen=True)
class Snapshot:
    """One held @gate call, as it was scored."""

    fn: Callable[..., Any]
    args: tuple
    kwargs: Dict[str, Any]
    tool_name: str
    tool_input: Dict[str, Any]
    policy: Any
    log: Any
    session_id: Optional[str]
    admission: Any = None  # the identity and token estimate of the held call


def hold(approval_id: str, snapshot: Any) -> None:
    """Keep one held call. The oldest goes first when the store is full."""
    with _lock:
        _snapshots[approval_id] = snapshot
        _snapshots.move_to_end(approval_id)
        while len(_snapshots) > MAX_SNAPSHOTS:
            _snapshots.popitem(last=False)


def clear() -> None:
    with _lock:
        _snapshots.clear()


def resume(approval_id: str) -> Any:
    """Use an approved record and call the held function once with its scored arguments.

    Returns what the function returns (a coroutine for an async function). Raises
    `BandBlockError` when the id is not held here or the approval cannot be used, and the
    `@gate` error of an admission check (budget, identity, session) that refuses the call.
    The call is charged to the session budget as a fresh call is. A record that is still
    pending keeps its call, so it can be resumed after approval."""
    from .core import EXECUTE, GATE, decide
    from .hooks import _GATE_ERRORS, _GateRun

    with _lock:
        snap = _snapshots.get(approval_id)
    if snap is None:
        raise BandBlockError(f"5D approval {approval_id}: no held @gate call with this id "
                             f"in this process")
    d = decide(snap.tool_name, snap.tool_input, snap.policy, snap.log, GATE,
               session_id=snap.session_id, approval_id=approval_id, admission=snap.admission)
    if d.rule_id != "approval.not_approved":
        with _lock:
            _snapshots.pop(approval_id, None)
    if d.stage == "error" and d.exc is not None:
        raise d.exc
    if d.sentinel != EXECUTE:
        raise _GATE_ERRORS.get(d.stage, BandBlockError)(d.finding)
    step = _GateRun(snap.args, snap.kwargs, snap.session_id, d.reservation_id or "",
                    d.reserved_tokens)
    try:
        return snap.fn(*step.args, **step.kwargs)
    finally:
        step.commit()
