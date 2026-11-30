"""Session state read from the audit log, so session drift builds up on every surface.

The latest row of a session holds the state after that call in its chained `session_state`
column. Each new row reads it, checks that row's hash, folds one call into it and stores the
result, all inside the logger's write transaction. No row history is replayed.

Fail closed: a latest row that does not verify, or a snapshot that cannot be read, gives a
state marked `unverified`. That mark is sticky, and every later scored call in the session is
held at ORANGE or above. Deleting rows or the file, or rewriting the tail with fresh hashes,
resets the state undetected: that is the hash chain's stated limit.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Callable, Optional

from .markov import MarkovDriftTracker
from .policy import Policy
from .schema import Band, ScoredAction
from .scorer import _BAND_ORDER, _route_model

VERSION = 1
#: The state key of an Agent SDK call with no session id and no tool-use id: such calls share
#: one state, as they shared one in-memory tracker before.
NO_SESSION_KEY = "agent-sdk:none"
UNVERIFIED_NOTE = ("session_state_unverifiable: the latest audit row of this session does not "
                   "verify")
_INT_KEYS = ("data_tier", "band_tier", "calls", "external", "irreversible", "max_privilege",
             "green_streak", "refusals")


def fresh() -> dict:
    return {"v": VERSION, **{k: 0 for k in _INT_KEYS}, "data_classes": [], "unverified": False}


def _unverified() -> dict:
    return {**fresh(), "unverified": True}


def _valid(state: Any) -> bool:
    return (isinstance(state, dict) and state.get("v") == VERSION
            and all(type(state.get(k)) is int and state[k] >= 0 for k in _INT_KEYS)
            and isinstance(state.get("data_classes"), list)
            and all(type(c) is str for c in state["data_classes"])
            and type(state.get("unverified")) is bool)


def read(conn: sqlite3.Connection, session_id: str, chain_hash: Callable[..., str]) -> dict:
    """The state after the latest row of the session, checked against that row's hash.

    No row: a fresh state. A row that verifies and has no snapshot was written before this
    column existed: a fresh state, as a new process started before. Any other row that does
    not verify, or a snapshot that is not a valid state: unverified.
    """
    cursor = conn.execute("SELECT * FROM decisions WHERE session_id = ? ORDER BY id DESC LIMIT 1",
                          (session_id,))
    found = cursor.fetchone()
    if found is None:
        return fresh()
    row = dict(zip([c[0] for c in cursor.description], found))
    if row.get("record_hash") is None or chain_hash(row.get("prev_hash"), row) != row["record_hash"]:
        return _unverified()
    if row.get("session_state") is None:
        return fresh()
    try:
        state = json.loads(row["session_state"])
    except ValueError:
        return _unverified()
    return state if _valid(state) else _unverified()


def latest(log: Any, session_id: str) -> dict:
    """The state of a session in a `DecisionLog`, as the next call would read it."""
    with log._connect() as conn:
        return read(conn, session_id, log._chain_hash)


def encode(state: dict) -> str:
    return json.dumps(state, sort_keys=True, separators=(",", ":"))


def hold(scored: ScoredAction, policy: Policy, note: str) -> None:
    """Raise to at least ORANGE and say why. Never lowers."""
    if _BAND_ORDER.index(scored.band) < _BAND_ORDER.index(Band.ORANGE):
        scored.band = Band.ORANGE
        scored.routing = _route_model(Band.ORANGE, scored.action.data_class, policy=policy)
    scored.rationale += f" [{note}; held at ORANGE or above]"


def _fold(state: dict, scored: ScoredAction, matrix: list, session_id: str):
    """(new state, drift bump) after one call, with the call's own band before drift."""
    tracker = MarkovDriftTracker.from_state(matrix, session_id, state)
    bump = tracker.record(scored)
    return {**state, **tracker.to_state()}, bump


def changes_state(scored: ScoredAction, policy: Policy) -> bool:
    """A call that can change state or reach outside; a tool with no default is assumed to."""
    action = scored.action
    return (action.reversibility >= 1 or action.external_impact >= 1
            or action.tool_name not in policy.tool_defaults)


def scored_op(policy: Policy, matrix: list) -> Callable[..., dict]:
    """The step for a scored call: drift, then the holds; a final RED counts as a refusal.

    The refusal hold reads the count before this call."""
    def step(state: dict, scored: ScoredAction) -> dict:
        limit, refused = policy.refusal_hold, state["refusals"]
        held = limit is not None and refused >= limit and changes_state(scored, policy)
        new, bump = _fold(state, scored, matrix, scored.session_id or "")
        if bump is not None:
            scored.band = bump.escalated_band
            scored.rationale = f"{scored.rationale} [SafetyDrift: {bump.reason}]"
            scored.routing = _route_model(scored.band, scored.action.data_class, policy=policy)
        if state["unverified"]:
            hold(scored, policy, UNVERIFIED_NOTE)
        if held:
            hold(scored, policy, f"refusal_hold: {refused} refused calls in this session")
        return {**new, "refusals": new["refusals"] + (scored.band == Band.RED)}
    return step


def refused_op(matrix: list, scored: Optional[ScoredAction]) -> Callable[..., dict]:
    """The step for a call refused at the scan, a destination list or the retry count: its own
    score, when there is one, still feeds drift, and the refusal is counted."""
    def step(state: dict, _row: Any = None) -> dict:
        new = state if scored is None else _fold(state, scored, matrix, scored.session_id or "")[0]
        return {**new, "refusals": new["refusals"] + 1}
    return step
