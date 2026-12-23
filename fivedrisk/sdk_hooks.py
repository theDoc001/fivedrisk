"""Agent SDK PreToolUse and PostToolUse hooks. Module state is read from the hooks module."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, Optional

from .core import EXECUTE, SDK
from .detectors import RETRIEVAL_TOOLS
from .schema import Band


def _extract_tool_info(input_data: Dict[str, Any]) -> tuple[str, Dict[str, Any]]:
    """Extract tool name and input from Agent SDK hook input_data."""
    tool_name = input_data.get("tool_name", input_data.get("name"))  # absent: refused
    tool_input = input_data.get("tool_input", input_data.get("input", {}))
    if isinstance(tool_input, str):
        tool_input = {"command": tool_input}
    return tool_name, tool_input


def _context_get(context: Any, key: str) -> Optional[str]:
    """Read a string identifier from dict-like or object hook context."""
    if context is None:
        return None
    if isinstance(context, dict):
        value = context.get(key)
    else:
        value = getattr(context, key, None)
    return value if isinstance(value, str) and value else None


def _resolve_session_id(
    input_data: Dict[str, Any],
    tool_use_id: str,
    context: Any,
) -> Optional[str]:
    """Resolve the session identifier used for logging and drift tracking."""
    from . import hooks  # read at call time: configure() and tests rebind these globals
    for key in hooks.SESSION_ID_KEYS:
        value = input_data.get(key)
        if isinstance(value, str) and value:
            return value
    for key in hooks.SESSION_ID_KEYS:
        value = _context_get(context, key)
        if value:
            return value
    if hooks._require_session_id:
        return None
    return tool_use_id


async def fivedrisk_pre_tool(
    input_data: Dict[str, Any],
    tool_use_id: str,
    context: Any = None,
) -> Dict[str, Any]:
    """PreToolUse hook: score the action, gate execution.

    Also scans tool input text for injection patterns (L1 defense).

    Returns:
        Empty dict → allow (GREEN band).
        {"decision": "block", "reason": "..."} → block (ORANGE or RED band,
        or injection detected).
    """
    from . import hooks  # read at call time: configure() and tests rebind these globals
    if not isinstance(input_data, dict):
        reason = "Agent SDK hook input must be a JSON object"
        hooks._log_unscored_block(
            hooks._effective_log(), "Unknown", reason, None, "pre-tool-input-error", hooks._policy
        )
        return {"decision": "block", "reason": reason}
    tool_name, tool_input = _extract_tool_info(input_data)
    session_id = _resolve_session_id(input_data, tool_use_id, context)
    try:
        d = hooks.decide(
            tool_name, tool_input, hooks._policy, hooks._effective_log(), SDK, session_id=session_id,
            autonomy=hooks._autonomy_context, semantic_patterns=hooks._semantic_review_patterns,
            classify=hooks.classify_tool_call, score=hooks.score,
        )
    except sqlite3.Error as exc:  # no row could be written: still a block, never a raise
        return {"decision": "block", "reason": f"5D audit log unavailable: {exc}"}
    if d.stage == "error":  # a returned block does not depend on how the host treats a raise
        return {"decision": "block", "reason": f"5D error ({d.error_type}): {d.finding}",
                "log_id": d.log_id}
    if d.stage == "scan":
        response: Dict[str, Any] = {"decision": "block", "reason": f"5D {d.finding}"}
        if d.semantic_review:
            response["semantic_review"] = True
        return response
    if d.stage == "destination":
        return {"decision": "block", "reason": d.finding, "destinations": list(d.destinations)}
    if d.stage != "score":
        return {"decision": "block", "reason": d.finding}
    result = d.scored
    if result.band == Band.RED:
        return {
            "decision": "block",
            "reason": f"5D STOP: {result.rationale}",
            "5d_score": result.to_dict(),
            "log_id": d.log_id,
        }
    elif d.sentinel != EXECUTE:
        return {
            "decision": "block",
            "reason": f"5D ASK: {result.rationale}. Approve? (yes/no)",
            "5d_score": result.to_dict(),
            "log_id": d.log_id,
        }

    # GREEN/YELLOW — allow execution
    return {}


async def fivedrisk_post_tool(
    input_data: Dict[str, Any],
    tool_use_id: str,
    context: Any = None,
) -> Dict[str, Any]:
    """PostToolUse hook: validate output for leakage and injection echoes.

    Scans:
    1. Sensitive data patterns (credentials, PII, crypto keys)
    2. Injection-echo patterns (LLM output echoing injection trigger phrases —
       indicates the model was successfully corrupted by a prompt injection)
    3. Suspicious exfiltration commands in output

    Returns:
        Empty dict → output is clean.
        {"decision": "block", "reason": "..."} → output blocked.
    """
    from . import hooks  # read at call time: configure() and tests rebind these globals
    if not isinstance(input_data, dict):
        reason = "Agent SDK hook input must be a JSON object"
        row_id = hooks._log_unscored_block(
            hooks._effective_log(), "Unknown", reason, None, "post-tool-input-error", hooks._policy
        )
        return {"decision": "block", "reason": reason, "log_id": row_id}
    tool_name, _ = _extract_tool_info(input_data)
    if tool_name is None:  # the output is scanned whatever the name; only a bad name refuses
        tool_name = "Unknown"
    if type(tool_name) is not str or not tool_name.strip():
        reason = "tool_name must be a non-empty string"
        row_id = hooks._log_unscored_block(
            hooks._effective_log(), "Unknown", reason, None, "post-tool-input-error", hooks._policy
        )
        return {"decision": "block", "reason": reason, "log_id": row_id}
    output = str(input_data.get("tool_result", input_data.get("output", "")))
    session_id = _resolve_session_id(input_data, tool_use_id, context)

    def _block(reason: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        # M7: egress blocks are now written to the audit trail (they were not
        # before), so an operator can reconstruct why an output was blocked.
        row_id = hooks._log_unscored_block(
            hooks._effective_log(), tool_name, reason, session_id, "post-tool-egress", hooks._policy
        )
        result = {"decision": "block", "reason": reason, "log_id": row_id}
        if extra:
            result.update(extra)
        return result

    normalize = hooks._policy.normalize_input
    if tool_name in RETRIEVAL_TOOLS:
        retrieved_injection = hooks.scan_retrieved_content(output, source=f"tool:{tool_name}",
                                                     normalize=normalize)
        if retrieved_injection:
            return _block(f"5D retrieved-content block: {retrieved_injection}")

    leak = hooks.scan_output_for_leakage(output, normalize=normalize)
    if leak:
        return _block(f"5D egress block: {leak}")

    semantic_review = hooks.scan_semantic_review(output, normalize=normalize)
    if semantic_review:
        return _block(
            f"5D ASK: semantic review required in tool output: {semantic_review}",
            {"semantic_review": True},
        )

    return {}
