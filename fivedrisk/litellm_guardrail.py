"""LiteLLM guardrail: score the tool calls a model returns, and MCP gateway calls.

One class, ``FiveDRiskGuardrail``, subclasses LiteLLM's ``CustomGuardrail`` and
implements ``apply_guardrail``. Every tool call goes through the one public verdict
path, :func:`fivedrisk.adapters.to_verdict`. GREEN passes. YELLOW passes unless
``allow_yellow=False``. ORANGE and RED are refused: the error the client receives
names the band and the reason. A held ORANGE call also names its approval id. After a
person approves it (``fivedrisk approvals approve``), send the same call again with the id
in ``request_data["fivedrisk_approval_ids"]`` (a map from the tool call id to the approval id)
or, for an MCP gateway call, ``request_data["fivedrisk_approval_id"]``. The id works once.

Two inputs are scored:
  * ``input_type="response"`` with ``inputs["tool_calls"]``: tool calls the model
    returned (mode ``post_call``).
  * ``input_type="request"`` with ``mcp_tool_name`` in ``request_data``: a call passing
    through LiteLLM's MCP gateway (modes ``pre_mcp_call`` and ``during_mcp_call``).

VALIDATION STATUS: tested against an in-repo fake base class, constructed litellm
objects and a live litellm 1.115.0 proxy (chat, streamed and not). Streamed chunks are
held until the check passes. Latency is not measured. It sees only what LiteLLM routes.

Importing this module never needs litellm. Creating the guardrail does.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from .adapters import APPROVE, to_verdict
from .logger import DecisionLog
from .policy import Policy, load_policy

try:  # lazy: the module imports without litellm; only the class needs it
    from litellm.integrations.custom_guardrail import CustomGuardrail as _Base
    from litellm.exceptions import GuardrailRaisedException as _Blocked
    from litellm.types.guardrails import GuardrailEventHooks as _Hooks

    _HAVE_LITELLM = True
except ImportError:  # pragma: no cover - exercised through the fake in tests
    _Base = object  # type: ignore[assignment,misc]
    _HAVE_LITELLM = False
    _Hooks = None  # type: ignore[assignment]

    class _Blocked(Exception):  # type: ignore[no-redef]
        """Stand-in with the same constructor shape as litellm's exception."""

        def __init__(self, guardrail_name=None, message="", should_wrap_with_default_message=True,
                     status_code=400, blocked_content=False):
            self.guardrail_name = guardrail_name
            self.status_code = status_code
            self.blocked_content = blocked_content
            self.message = message
            super().__init__(message)

_SOURCE = "litellm-guardrail"
_MISSING = "fivedrisk.litellm_guardrail needs litellm: pip install litellm"


def _name_and_args(call: Any) -> Tuple[Any, Any]:
    """Read (name, arguments) from a litellm tool call object or an OpenAI-shaped dict."""
    fn = call.get("function") if isinstance(call, dict) else getattr(call, "function", None)
    if fn is None:
        return None, None
    if isinstance(fn, dict):
        return fn.get("name"), fn.get("arguments")
    return getattr(fn, "name", None), getattr(fn, "arguments", None)


def _parse_arguments(raw: Any) -> Any:
    """Return a dict for valid JSON-object arguments, else the raw value.

    A non-dict result flows into ``to_verdict``, which refuses it (fail closed).
    """
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return {}
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return raw
    return raw


class FiveDRiskGuardrailMixin:
    """The scoring logic, free of any LiteLLM import. Tests pair it with a fake base."""

    def _init_fivedrisk(self, policy_path: Optional[str], log_path: Optional[str],
                        allow_yellow: bool, session_id: Optional[str]) -> None:
        self._policy: Policy = load_policy(policy_path) if policy_path else Policy()
        self._log = DecisionLog(log_path) if log_path else DecisionLog()
        self._allow_yellow = bool(allow_yellow)
        self._session_id = session_id

    def _refuse(self, band: str, reason: str, decision_id: Optional[str], where: str) -> Exception:
        message = f"5D {band} blocked {where}: {reason}"
        if decision_id:
            message += f" ({decision_id})"
        return _Blocked(
            guardrail_name=getattr(self, "guardrail_name", None),
            message=message,
            should_wrap_with_default_message=False,
            status_code=400,
            blocked_content=True,
        )

    def _check(self, name: Any, raw_args: Any, where: str, approval_id: Any = None) -> None:
        verdict = to_verdict(
            name, _parse_arguments(raw_args), self._policy,
            session_id=self._session_id, log=self._log, source=_SOURCE,
            approval_id=approval_id,
        )
        if verdict.blocked or (verdict.band == "YELLOW" and not self._allow_yellow):
            reason = verdict.reason
            if verdict.approval_id and verdict.sentinel == APPROVE:
                reason += f" [approval id: {verdict.approval_id}]"
            raise self._refuse(verdict.band, reason, verdict.decision_id, where)

    async def apply_guardrail(
        self,
        inputs: Dict[str, Any],
        request_data: Dict[str, Any],
        input_type: str,
        logging_obj: Any = None,
    ) -> Dict[str, Any]:
        """Raise on the first tool call that is not allowed. Return ``inputs`` unchanged."""
        if input_type == "response":
            calls: List[Any] = list(inputs.get("tool_calls") or [])
            ids = (request_data or {}).get("fivedrisk_approval_ids") or {}
            for call in calls:
                name, args = _name_and_args(call)
                call_id = call.get("id") if isinstance(call, dict) else getattr(call, "id", None)
                approval = ids.get(call_id) if isinstance(ids, dict) else None
                self._check(name, args, "in the model response", approval)
        elif input_type == "request":
            data = request_data or {}
            mcp_name = data.get("mcp_tool_name")
            if mcp_name:
                self._check(mcp_name, data.get("mcp_arguments"), "at the MCP gateway",
                            data.get("fivedrisk_approval_id"))
        return inputs


class FiveDRiskGuardrail(FiveDRiskGuardrailMixin, _Base):  # type: ignore[misc,valid-type]
    """LiteLLM ``CustomGuardrail`` that refuses tool calls the 5D verdict does not execute.

    Extra ``litellm_params`` keys it reads: ``policy_path``, ``log_path``,
    ``allow_yellow`` (default true), ``session_id``.
    """

    # LiteLLM streams chunks to the client before a custom guardrail's verdict unless
    # this is true; then it withholds them until the check passes, so no tool call leaks.
    streaming_buffer_until_moderated = True

    def __init__(self, *, policy_path: Optional[str] = None, log_path: Optional[str] = None,
                 allow_yellow: bool = True, session_id: Optional[str] = None, **kwargs: Any) -> None:
        if not _HAVE_LITELLM:
            raise RuntimeError(_MISSING)
        kwargs.setdefault("supported_event_hooks", self.get_supported_event_hooks())
        super().__init__(**kwargs)
        self._init_fivedrisk(policy_path, log_path, allow_yellow, session_id)

    @classmethod
    def get_supported_event_hooks(cls):
        if not _HAVE_LITELLM:
            return None
        return [_Hooks.post_call, _Hooks.pre_mcp_call, _Hooks.during_mcp_call]
