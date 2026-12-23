"""Helpers that detach and validate the call data an @gate-wrapped function receives."""

from __future__ import annotations

import inspect
import math
from typing import Any, Callable, Dict

from .errors import GateInputError


def _snapshot_gate_value(
    value: Any,
    memo: Dict[int, Any],
    active: set[int],
) -> Any:
    """Detach exact built-in action data without invoking conversion hooks."""
    value_type = type(value)
    if value is None or value_type in {bool, int, str}:
        return value
    if value_type is float:
        if not math.isfinite(value):
            raise GateInputError("@gate action data contains a non-finite float")
        return value
    if value_type not in {list, tuple, dict}:
        raise GateInputError(
            "@gate action data uses an unsupported custom type; convert it to "
            "exact built-in data before calling"
        )

    identity = id(value)
    if identity in active:
        raise GateInputError("@gate action data contains a cycle")
    if identity in memo:
        return memo[identity]
    active.add(identity)
    try:
        if value_type is list:
            detached: list[Any] = []
            memo[identity] = detached
            detached.extend(_snapshot_gate_value(item, memo, active) for item in value)
            return detached
        if value_type is tuple:
            detached_tuple = tuple(
                _snapshot_gate_value(item, memo, active) for item in value
            )
            memo[identity] = detached_tuple
            return detached_tuple

        detached_dict: Dict[str, Any] = {}
        memo[identity] = detached_dict
        for key, item in value.items():
            if type(key) is not str:
                raise GateInputError("@gate action-data dict keys must be exact strings")
            detached_dict[key] = _snapshot_gate_value(item, memo, active)
        return detached_dict
    finally:
        active.remove(identity)


def _snapshot_gate_call(
    fn: Callable,
    args: tuple[Any, ...],
    kwargs: Dict[str, Any],
) -> tuple[tuple[Any, ...], Dict[str, Any]]:
    """Return detached execution arguments containing exact built-in data only."""
    memo: Dict[int, Any] = {}
    active: set[int] = set()
    detached_args = [
        _snapshot_gate_value(value, memo, active)
        for value in args
    ]
    detached_kwargs: Dict[str, Any] = {}
    for key, value in kwargs.items():
        if type(key) is not str:
            raise GateInputError("@gate keyword names must be exact strings")
        detached_kwargs[key] = _snapshot_gate_value(value, memo, active)
    return tuple(detached_args), detached_kwargs


def _validate_gate_tool_contract(
    fn: Callable,
    args: tuple[Any, ...],
    kwargs: Dict[str, Any],
    tool_name: str,
) -> None:
    """Enforce tool-specific score/execute shape invariants before scoring."""
    if tool_name != "Bash":
        return
    try:
        signature = inspect.signature(fn)
        bound = signature.bind(*args, **kwargs)
    except (TypeError, ValueError):
        return
    if any(
        parameter.kind is inspect.Parameter.VAR_POSITIONAL
        for parameter in signature.parameters.values()
    ):
        raise GateInputError("@gate Bash does not support variadic positional arguments")
    command = bound.arguments.get("command")
    if type(command) is not str:
        raise GateInputError("@gate Bash command must be one exact built-in string")

def _build_gate_tool_input(
    fn: Callable,
    args: tuple[Any, ...],
    kwargs: Dict[str, Any],
) -> Dict[str, Any]:
    """Build policy input without losing names from positional arguments.

    ``_args`` is retained for compatibility with existing policies and audit
    fingerprints.  Signature binding adds the names the wrapped function will
    use, so positional and keyword calls reach the same policy fields.  Invalid
    calls keep the legacy representation and are left for Python to reject with
    the wrapped callable's native ``TypeError``.
    """
    tool_input: Dict[str, Any] = {}
    if args:
        tool_input["_args"] = str(args)
    if kwargs:
        tool_input.update({key: str(value) for key, value in kwargs.items()})

    try:
        signature = inspect.signature(fn)
        bound = signature.bind(*args, **kwargs)
    except TypeError:
        return tool_input

    for name, value in bound.arguments.items():
        parameter = signature.parameters[name]
        if parameter.kind is inspect.Parameter.VAR_KEYWORD and isinstance(value, dict):
            for key, item in value.items():
                if key != "_args":
                    tool_input[key] = str(item)
        elif name != "_args":
            tool_input[name] = str(value)
    return tool_input
