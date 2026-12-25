"""agentgateway guardrail: score MCP tool calls through agentgateway's remote guardrail.

agentgateway (https://agentgateway.dev) calls a remote MCP guardrail over gRPC
(``ExtMcp``, proto vendored in ``fivedrisk/_vendor/agentgateway``). This module serves
that protocol. Each ``tools/call`` goes through :func:`fivedrisk.adapters.to_verdict`.
A call whose verdict is not execute is refused with ``PERMISSION_DENIED`` and the band
and reason. A held ORANGE call also names its approval id. After a person approves it
(``fivedrisk approvals approve``), the same call in the same session with the id in the
``approval_id`` metadata field runs once. Other MCP methods pass (``tools/call`` is matched case-insensitively). Tool results (the response phase) pass unchecked.

Params larger than ``max_params_bytes`` (default 256 KiB) are refused before scoring.
Invalid params (not JSON, not an object, no string ``name``, arguments not an object)
are refused. An error inside the check is not caught: the gateway receives a gRPC
error, and with ``failureMode: failClosed`` (its default) it refuses the call.

Run: ``python -m fivedrisk.agentgateway_guardrail --listen 127.0.0.1:19090``.
It binds to a loopback address or a ``unix:`` socket only; there is no TLS.

VALIDATION STATUS: tested in-process over gRPC, and live against agentgateway 1.8.1
when ``FIVEDRISK_AGENTGATEWAY_BIN`` names the binary. Checks run one at a time.

Importing this module never needs grpcio. Serving does: ``pip install fivedrisk[agentgateway]``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import threading
from typing import Any, Dict, Optional, Tuple

from .adapters import APPROVE, to_verdict
from .logger import DecisionLog
from .policy import Policy, load_policy

_SOURCE = "agentgateway-guardrail"
MAX_PARAMS_BYTES = 256 * 1024  # a 1 MB shell command takes seconds to score and would hold the queue
_MISSING = "fivedrisk.agentgateway_guardrail needs grpcio: pip install fivedrisk[agentgateway]"


class FiveDRiskExtMcp:
    """The scoring logic, free of any gRPC import."""

    def __init__(self, policy: Optional[Policy] = None, log: Optional[DecisionLog] = None,
                 max_params_bytes: int = MAX_PARAMS_BYTES) -> None:
        self._max = max_params_bytes
        self._policy = policy or Policy()
        self._log = log or DecisionLog()
        # One check at a time. Scoring holds the GIL anyway; without this, parallel audit
        # writes wait in SQLite's sleep-and-retry lock (p99 above 100 ms at 8 clients).
        self._lock = threading.Lock()

    def check(self, method: str, params: Optional[bytes],
              metadata: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        """Return ``(allowed, reason)`` for one MCP request. Raise on an internal error."""
        if method.strip().lower() != "tools/call":  # case-folded: never let a spelling skip the check
            return True, ""
        if params and len(params) > self._max:
            return False, f"5D refused: tools/call params are larger than {self._max} bytes"
        try:
            data = json.loads(params) if params else None
        except ValueError:
            return False, "5D refused: tools/call params are not JSON"
        if not isinstance(data, dict) or not isinstance(data.get("name"), str):
            return False, "5D refused: tools/call params need a string name"
        args = data.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return False, "5D refused: tools/call arguments are not an object"
        meta = metadata or {}
        with self._lock:
            verdict = to_verdict(
                data["name"], args, self._policy, log=self._log, source=_SOURCE,
                session_id=_text(meta.get("session_id")), call_id=_text(meta.get("call_id")),
                approval_id=_text(meta.get("approval_id")),
            )
        if verdict.allowed:
            return True, ""
        reason = f"5D {verdict.band}: {verdict.reason}"
        if verdict.approval_id and verdict.sentinel == APPROVE:
            reason += f" [approval id: {verdict.approval_id}]"
        if verdict.decision_id:
            reason += f" ({verdict.decision_id})"
        return False, reason


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _loopback(listen: str) -> bool:
    if listen.startswith("unix:"):
        return True
    host = listen.rsplit(":", 1)[0].strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def build_server(gate: FiveDRiskExtMcp, listen: str, max_workers: int = 8):
    """Return ``(server, port)``: a ``grpc.Server`` for ``ExtMcp`` bound to ``listen``, not started.

    ``port`` is the bound TCP port (``0`` for a ``unix:`` socket)."""
    if not _loopback(listen):
        raise ValueError(f"refusing to listen on {listen}: use a loopback address or unix: socket")
    try:
        from concurrent import futures

        import grpc
        from google.protobuf import json_format

        from ._vendor.agentgateway import ext_mcp_pb2 as pb
        from ._vendor.agentgateway import ext_mcp_pb2_grpc as rpc
    except ImportError as exc:
        raise RuntimeError(_MISSING) from exc

    class _Servicer(rpc.ExtMcpServicer):
        def CheckRequest(self, request, context):  # noqa: N802 (gRPC method name)
            params = request.mcp_request if request.HasField("mcp_request") else None
            meta = json_format.MessageToDict(request.metadata_context)
            allowed, reason = gate.check(request.method, params, meta)
            if allowed:
                return pb.McpRequestResult(**{"pass": pb.Pass()})
            return pb.McpRequestResult(error=pb.AuthorizationError(
                code=pb.AuthorizationError.PERMISSION_DENIED, reason=reason))

        def CheckResponse(self, request, context):  # noqa: N802
            return pb.McpResponseResult(**{"pass": pb.Pass()})

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=max_workers))
    rpc.add_ExtMcpServicer_to_server(_Servicer(), server)
    port = server.add_insecure_port(listen)
    if port == 0 and not listen.startswith("unix:"):
        raise RuntimeError(f"could not bind {listen}")
    return server, port


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fivedrisk.agentgateway_guardrail",
                                 description="Serve the agentgateway ExtMcp guardrail.")
    ap.add_argument("--listen", default="127.0.0.1:19090", help="loopback host:port or unix:/path")
    ap.add_argument("--policy", help="policy YAML; default rules when omitted")
    ap.add_argument("--log", help="decision log path; the default log when omitted")
    ap.add_argument("--max-params-bytes", type=int, default=MAX_PARAMS_BYTES,
                    help="refuse tools/call params larger than this, before scoring (default 262144)")
    a = ap.parse_args(argv)
    if a.max_params_bytes < 1:
        ap.error("--max-params-bytes must be 1 or more")
    gate = FiveDRiskExtMcp(load_policy(a.policy) if a.policy else None,
                           DecisionLog(a.log) if a.log else None, a.max_params_bytes)
    server, _ = build_server(gate, a.listen)
    server.start()
    server.wait_for_termination()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
