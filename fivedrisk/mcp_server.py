"""A stdio MCP server with one advisory tool, ``check_tool_call``.

The server ADVISES. It does not intercept anything: the calling agent can ignore the
answer. Use a hook or a framework adapter when a call must be stopped.

The tool scores one proposed tool call through :func:`fivedrisk.adapters.to_verdict`, the
same path the gateway and the framework adapters use, and returns the fields of that
verdict. Each check writes one audit row with ``source`` = ``mcp-server``.

The MCP SDK is an optional dependency. It is imported inside :func:`build_server` only,
so importing this module works without it. Supported SDK: ``mcp`` 2.x (``MCPServer``).
The 1.x class (``FastMCP``) is used if present, but is not tested here.

stdout is the protocol channel: this module never prints to it.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any, Dict, List, Optional

from .adapters import to_verdict
from .logger import DecisionLog
from .policy import Policy, load_policy

SOURCE = "mcp-server"
TOOL_NAME = "check_tool_call"
SDK_MESSAGE = (
    "the MCP SDK is required for fivedrisk.mcp_server (supported: mcp 2.x on Python 3.11 or later). "
    "Install it with: pip install mcp"
)


def check_call(
    tool_name: Any,
    tool_input: Any,
    session_id: Optional[str] = None,
    policy: Optional[Policy] = None,
    log: Optional[DecisionLog] = None,
    approval_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Score one proposed tool call and return the verdict fields as a plain dict.

    Never raises. Any error returns a blocking result (``blocked`` true, ``band`` RED).
    A held ORANGE call returns ``approval_id``. After a person approves it, call again with
    the same call and ``approval_id``: ``decision`` is ``execute`` once, then ``block``.
    """
    policy = policy or Policy()
    try:
        v = to_verdict(tool_name, tool_input, policy, session_id=session_id, log=log, source=SOURCE,
                       approval_id=approval_id)
        return {
            "band": v.band,
            "decision": v.sentinel,
            "blocked": v.blocked,
            "reason": v.reason,
            "policy_version": v.policy_version,
            "policy_hash": policy.content_hash(),
            "decision_id": v.decision_id,
            "audit_log_id": v.audit_log_id,
            "scores": v.scores,
            "composite_score": v.composite_score,
            "error": v.error,
            "error_type": v.error_type,
            "approval_id": v.approval_id,
            "approval_error": v.approval_error,
        }
    except Exception as exc:  # fail closed: an error is never an allow
        return {
            "band": "RED", "decision": "block", "blocked": True,
            "reason": f"5D check failed: {type(exc).__name__}",
            "policy_version": None, "policy_hash": None, "decision_id": None,
            "audit_log_id": None, "scores": None, "composite_score": None,
            "error": f"check failed: {type(exc).__name__}", "error_type": type(exc).__name__,
            "approval_id": None, "approval_error": None,
        }


def build_server(policy: Optional[Policy] = None, log: Optional[DecisionLog] = None) -> Any:
    """Build the MCP server object. Imports the SDK here, not at module import."""
    try:
        try:
            from mcp.server import MCPServer as _Server  # mcp 2.x
        except ImportError:
            from mcp.server.fastmcp import FastMCP as _Server  # mcp 1.x
    except ImportError as exc:
        raise ImportError(SDK_MESSAGE) from exc

    policy = policy or Policy()
    log = log or DecisionLog()
    server = _Server("fivedrisk")

    @server.tool(name=TOOL_NAME)
    def check_tool_call(
        tool_name: str, tool_input: Dict[str, Any], session_id: Optional[str] = None,
        approval_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Advisory only: score one proposed tool call with fivedrisk and return the verdict.

        The caller may ignore the answer. Nothing is blocked by this tool. A held call
        returns an approval_id: pass it back, with the same call, once a person approves it.
        """
        return check_call(tool_name, tool_input, session_id, policy, log, approval_id)

    return server


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fivedrisk.mcp_server",
        description="Advisory stdio MCP server with one tool: check_tool_call.",
    )
    parser.add_argument("--policy", type=str, default=None, help="Path to policy.yaml")
    parser.add_argument("--log-path", type=str, default=None, help="Audit log path")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        log = DecisionLog(args.log_path) if args.log_path else DecisionLog()
        server = build_server(policy, log)
    except ImportError as exc:
        sys.stderr.write(f"fivedrisk.mcp_server: {exc}\n")
        return 1
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
