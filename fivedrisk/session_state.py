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
FALLBACK_FLAG = "audit_log_fallback"
FALLBACK_NOTE = "audit_log_fallback: the configured audit log could not be opened"
PRINCIPAL_NOTE = ("principal_state_unverifiable: the latest audit row of this caller does not "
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


def hold_spec(policy: Policy) -> Optional[tuple[int, str, int]]:
    """`refusal_hold` as (count, scope, last_calls), or None when it is off."""
    value = policy.refusal_hold
    if value is None:
        return None
    if isinstance(value, int):
        return value, "session", 50
    return value["count"], value.get("scope", "session"), value.get("last_calls", 50)


def read_principal(conn: sqlite3.Connection, principal_id: str,
                   chain_hash: Callable[..., str]) -> Optional[str]:
    """The caller's recent calls ("1" refused, "0" not), oldest first, from its latest row with
    a session id (such a row always carries a chained snapshot); "" when there is none, None
    when that row does not verify."""
    cursor = conn.execute("SELECT * FROM decisions WHERE acting_principal_id = ? AND "
                          "session_id IS NOT NULL ORDER BY id DESC LIMIT 1", (principal_id,))
    found = cursor.fetchone()
    if found is None:
        return ""
    row = dict(zip([c[0] for c in cursor.description], found))
    if row.get("record_hash") is None or chain_hash(row.get("prev_hash"), row) != row["record_hash"]:
        return None
    try:
        recent = json.loads(row.get("session_state") or "{}").get("principal_recent", "")
    except (ValueError, AttributeError):
        return None
    return recent if isinstance(recent, str) and set(recent) <= {"0", "1"} else None


def _with_recent(state: dict, principal: Optional[str], recent: Optional[str], last_calls: int,
                 refused: bool) -> dict:
    """The state with this call added to the caller's recent calls. A caller row that did not
    verify (`recent` None) restarts as `last_calls` refusals, so its hold drains, never stays."""
    state = {k: v for k, v in state.items() if k != "principal_recent"}
    if principal is not None:
        recent = "1" * last_calls if recent is None else recent
        state["principal_recent"] = (recent + ("1" if refused else "0"))[-last_calls:]
    return state


def latest(log: Any, session_id: str) -> dict:
    """The state of a session in a `DecisionLog`, as the next call would read it."""
    with log._connect() as conn:
        return read(conn, session_id, log._chain_hash)


def encode(state: dict) -> str:
    return json.dumps(state, sort_keys=True, separators=(",", ":"))


def hold(scored: ScoredAction, policy: Policy, note: str, rule_id: Optional[str] = None) -> None:
    """Raise to at least ORANGE and say why. Never lowers. When it raises, `rule_id` names it."""
    if _BAND_ORDER.index(scored.band) < _BAND_ORDER.index(Band.ORANGE):
        scored.band = Band.ORANGE
        scored.routing = _route_model(Band.ORANGE, scored.action.data_class, policy=policy)
        if rule_id is not None:
            scored.take_rule(rule_id)
    scored.rationale += f" [{note}; held at ORANGE or above]"


def drift_rule_ids(reason: str) -> list[str]:
    """`drift.<name>` for each part of a drift reason, such as `markov_absorption: ...`."""
    names = [part.split(":")[0].strip() for part in reason.split(";")]
    return [f"drift.{n}" for n in names if n] or ["drift.session"]


_DRIFT_KEYS = ("data_tier", "band_tier", "calls", "data_classes", "external", "irreversible",
               "max_privilege", "green_streak")


def _fold(state: dict, scored: ScoredAction, matrix: list, session_id: str,
          memory: str = "session"):
    """(new state, drift bump) after one call, with the call's own band before drift. With
    `drift_memory: call` the drift part starts empty; the rest of the state carries on."""
    start = {**state, **{k: fresh()[k] for k in _DRIFT_KEYS}} if memory == "call" else state
    tracker = MarkovDriftTracker.from_state(matrix, session_id, start)
    bump = tracker.record(scored)
    return {**state, **tracker.to_state()}, bump


def changes_state(scored: ScoredAction, policy: Policy) -> bool:
    """A call that can change state or reach outside; a tool with no default is assumed to."""
    action = scored.action
    return (action.reversibility >= 1 or action.external_impact >= 1
            or action.tool_name not in policy.tool_defaults)


def scored_op(policy: Policy, matrix: list, principal: Optional[str] = None,
              memory: str = "session") -> Callable[..., dict]:
    """The step for a scored call: drift, then the holds; a final RED counts as a refusal.

    The refusal hold reads the counts before this call: the session's, and with `scope:
    principal` the caller's over its last calls. `principal` is set only for that scope."""
    spec = hold_spec(policy)

    def step(state: dict, scored: ScoredAction, lookup: Any = None) -> dict:
        refused = state["refusals"]
        recent = lookup(principal) if principal is not None and lookup is not None else ""
        top = max(refused, (recent or "").count("1"))
        held = spec is not None and recent is not None and top >= spec[0] \
            and changes_state(scored, policy)
        new, bump = _fold(state, scored, matrix, scored.session_id or "", memory)
        if bump is not None:
            names = drift_rule_ids(bump.reason)
            for name in names:
                scored.take_rule(name)
            scored.rule_id = names[0]
            scored.band = bump.escalated_band
            scored.rationale = f"{scored.rationale} [SafetyDrift: {bump.reason}]"
            scored.routing = _route_model(scored.band, scored.action.data_class, policy=policy)
        if state["unverified"]:
            hold(scored, policy, UNVERIFIED_NOTE, "session.unverified")
        if state.get(FALLBACK_FLAG):
            hold(scored, policy, FALLBACK_NOTE, "session.log_fallback")
        if held:
            hold(scored, policy, f"refusal_hold: {top} refused calls in this "
                                 + ("session" if refused >= top else "caller's last calls"),
                 "refusal_hold")
        if recent is None:
            hold(scored, policy, PRINCIPAL_NOTE, "session.principal_unverified")
        red = scored.band == Band.RED
        return _with_recent({**new, "refusals": new["refusals"] + red}, principal, recent,
                            spec[2] if spec else 50, red)
    return step


def refused_op(matrix: list, scored: Optional[ScoredAction], principal: Optional[str] = None,
               last_calls: int = 50, memory: str = "session") -> Callable[..., dict]:
    """The step for a call refused at the scan, a destination list or the retry count: its own
    score, when there is one, still feeds drift, and the refusal is counted."""
    def step(state: dict, _row: Any = None, lookup: Any = None) -> dict:
        new = state if scored is None else _fold(state, scored, matrix, scored.session_id or "",
                                                  memory)[0]
        recent = lookup(principal) if principal is not None and lookup is not None else ""
        return _with_recent({**new, "refusals": new["refusals"] + 1}, principal, recent,
                            last_calls, True)
    return step
