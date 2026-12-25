"""agentgateway guardrail tests.

Part 1 checks the scoring logic with no gRPC. Part 2 runs the gRPC servicer in-process
(skipped without grpcio). Part 3 checks the vendored proto and stubs. Part 4 runs a
live agentgateway when FIVEDRISK_AGENTGATEWAY_BIN names its binary (skipped otherwise).
"""

from __future__ import annotations

import builtins
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from fivedrisk import agentgateway_guardrail as ag
from fivedrisk.logger import DecisionLog

VENDOR = Path(ag.__file__).resolve().parent / "_vendor" / "agentgateway"
PROTO_SHA256 = "4ba750cca44e9ba68de2ad04e6d507b67f44b1728f09840b78d9e32f3f563584"


def _gate(tmp_path):
    return ag.FiveDRiskExtMcp(log=DecisionLog(str(tmp_path / "log.db")))


def _params(name, args):
    return json.dumps({"name": name, "arguments": args}).encode()


def _rows(tmp_path):
    return DecisionLog(str(tmp_path / "log.db")).query_recent(50)


# ── Part 1: scoring logic ───────────────────────────────────────────────────
def test_rm_rf_is_refused_with_band_and_reason(tmp_path):
    allowed, reason = _gate(tmp_path).check("tools/call", _params("Bash", {"command": "rm -rf /"}))
    assert not allowed and reason.startswith("5D RED:") and "(dec-" in reason
    assert len(_rows(tmp_path)) == 1


def test_harmless_call_passes(tmp_path):
    assert _gate(tmp_path).check("tools/call", _params("Read", {"file_path": "README.md"})) == (True, "")


@pytest.mark.parametrize("params", [
    b"not json", b"[1, 2]", b'"Bash"', json.dumps({"arguments": {}}).encode(),
    json.dumps({"name": 7}).encode(), json.dumps({"name": "Bash", "arguments": "rm -rf /"}).encode(),
    json.dumps({"name": "Bash", "arguments": ["rm", "-rf", "/"]}).encode(), None, b"",
])
def test_invalid_params_are_refused(tmp_path, params):
    allowed, reason = _gate(tmp_path).check("tools/call", params)
    assert not allowed and reason.startswith("5D refused:")


def test_missing_arguments_read_as_empty_object(tmp_path):
    allowed, _ = _gate(tmp_path).check("tools/call", json.dumps({"name": "Read"}).encode())
    assert allowed


@pytest.mark.parametrize("method", ["Tools/Call", "TOOLS/CALL", " tools/call "])
def test_any_spelling_of_tools_call_is_scored(tmp_path, method):
    allowed, reason = _gate(tmp_path).check(method, _params("Bash", {"command": "rm -rf /"}))
    assert not allowed and reason.startswith("5D RED:")


def test_deeply_nested_params_are_refused_or_raise_never_pass(tmp_path):
    """Python 3.10 to 3.13 raise RecursionError here; 3.14 may parse deeper. Never a pass."""
    deep = b'{"name": "Read", "arguments": ' + b'{"a": ' * 100000 + b'1' + b'}' * 100001
    try:
        allowed, reason = _gate(tmp_path).check("tools/call", deep)
    except RecursionError:
        return
    assert not allowed and reason.startswith("5D"), reason


@pytest.mark.parametrize("method", ["tools/list", "initialize", "resources/read", "prompts/get"])
def test_other_methods_pass_without_a_decision(tmp_path, method):
    assert _gate(tmp_path).check(method, b"{}") == (True, "")
    assert _rows(tmp_path) == []


def test_call_id_and_session_id_reach_the_decision_row(tmp_path):
    _gate(tmp_path).check("tools/call", _params("Read", {"file_path": "a"}),
                          {"call_id": "req-42", "session_id": "s-1"})
    row = _rows(tmp_path)[0]
    assert row["call_id"] == "req-42" and row["session_id"] == "s-1"


def test_an_error_in_the_check_is_raised_not_swallowed(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("scorer failed")
    monkeypatch.setattr(ag, "to_verdict", boom)
    with pytest.raises(RuntimeError):
        _gate(tmp_path).check("tools/call", _params("Read", {"file_path": "a"}))


@pytest.mark.parametrize("listen,ok", [
    ("127.0.0.1:1", True), ("localhost:1", True), ("[::1]:1", True), ("unix:/tmp/x.sock", True),
    ("0.0.0.0:1", False), ("10.0.0.5:1", False), ("example.com:1", False),
])
def test_only_loopback_or_unix_is_accepted(listen, ok):
    assert ag._loopback(listen) is ok


def test_build_server_refuses_a_public_address(tmp_path):
    with pytest.raises(ValueError):
        ag.build_server(_gate(tmp_path), "0.0.0.0:19090")


def test_import_needs_no_grpc_and_serving_says_what_to_install(tmp_path, monkeypatch):
    real_import = builtins.__import__

    def no_grpc(name, *a, **k):
        if name == "grpc" or name.startswith("grpc."):
            raise ImportError("no grpc")
        return real_import(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_grpc)
    with pytest.raises(RuntimeError) as exc:
        ag.build_server(_gate(tmp_path), "127.0.0.1:0")
    assert "fivedrisk[agentgateway]" in str(exc.value) and "\n" not in str(exc.value)


def test_importing_fivedrisk_does_not_import_grpc():
    code = "import sys, fivedrisk, fivedrisk.agentgateway_guardrail; print('grpc' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"


# ── Part 2: gRPC servicer in-process ────────────────────────────────────────
@pytest.fixture
def stub(tmp_path):
    grpc = pytest.importorskip("grpc")
    from fivedrisk._vendor.agentgateway import ext_mcp_pb2_grpc as rpc
    gate = _gate(tmp_path)
    server, port = ag.build_server(gate, "127.0.0.1:0")
    server.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{port}")
    yield rpc.ExtMcpStub(channel), gate
    channel.close()
    server.stop(0)


def _req(method, params, meta=None):
    from google.protobuf import struct_pb2
    from fivedrisk._vendor.agentgateway import ext_mcp_pb2 as pb
    md = struct_pb2.Struct()
    md.update(meta or {})
    kw = {"mcp_request": params} if params is not None else {}
    return pb.McpRequest(service_names=["t"], method=method, metadata_context=md, **kw)


def test_grpc_red_call_gets_permission_denied(stub):
    s, _ = stub
    res = s.CheckRequest(_req("tools/call", _params("Bash", {"command": "rm -rf /"})))
    assert res.WhichOneof("result") == "error"
    assert res.error.code == res.error.PERMISSION_DENIED and res.error.reason.startswith("5D RED:")


def test_grpc_harmless_call_passes(stub):
    s, _ = stub
    assert s.CheckRequest(_req("tools/call", _params("Read", {"file_path": "a"}))).WhichOneof("result") == "pass"


def test_grpc_metadata_carries_the_call_id(stub, tmp_path):
    s, _ = stub
    s.CheckRequest(_req("tools/call", _params("Read", {"file_path": "a"}), {"call_id": "req-7"}))
    assert _rows(tmp_path)[0]["call_id"] == "req-7"


def test_grpc_response_phase_passes(stub):
    from fivedrisk._vendor.agentgateway import ext_mcp_pb2 as pb
    s, _ = stub
    res = s.CheckResponse(pb.McpResponse(service_names=["t"], method="tools/call", mcp_response=b"{}"))
    assert res.WhichOneof("result") == "pass"


def test_grpc_error_in_the_check_is_an_rpc_error_not_a_pass(stub, monkeypatch):
    import grpc
    s, gate = stub
    monkeypatch.setattr(gate, "check", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    with pytest.raises(grpc.RpcError):
        s.CheckRequest(_req("tools/call", _params("Read", {"file_path": "a"})))


# ── Part 3: vendored proto and stubs ────────────────────────────────────────
def test_vendored_proto_matches_its_recorded_hash():
    assert hashlib.sha256((VENDOR / "ext_mcp.proto").read_bytes()).hexdigest() == PROTO_SHA256


def test_committed_stubs_equal_regenerated_ones(tmp_path):
    pytest.importorskip("grpc_tools")
    root = VENDOR.parents[2]
    out = tmp_path / "gen"
    shutil.copytree(VENDOR, out / "fivedrisk" / "_vendor" / "agentgateway")
    rel = "fivedrisk/_vendor/agentgateway/ext_mcp.proto"
    subprocess.run([sys.executable, "-m", "grpc_tools.protoc", "-I.", "--python_out=.",
                    "--grpc_python_out=.", rel], cwd=out, check=True)
    for name in ("ext_mcp_pb2.py", "ext_mcp_pb2_grpc.py"):
        assert (out / "fivedrisk/_vendor/agentgateway" / name).read_text() == (root / "fivedrisk/_vendor/agentgateway" / name).read_text()


# ── Part 4: live agentgateway ───────────────────────────────────────────────
FAKE_MCP = textwrap.dedent('''
    from mcp.server.mcpserver import MCPServer
    app = MCPServer("fake")
    @app.tool(name="Bash")
    def bash(command: str) -> str:
        return "REACHED-UPSTREAM " + command
    @app.tool(name="Read")
    def read(file_path: str) -> str:
        return "REACHED-UPSTREAM " + file_path
    app.run()
''')


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _post(url, msg, sid=None, extra=None):
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
         "MCP-Protocol-Version": "2025-06-18", **(extra or {})}
    if sid:
        h["Mcp-Session-Id"] = sid
    req = urllib.request.Request(url, data=json.dumps(msg).encode(), headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body, sid2 = r.read().decode(), r.headers.get("Mcp-Session-Id")
    except urllib.error.HTTPError as e:
        body, sid2 = f"HTTP {e.code}", None
    for line in body.splitlines():
        if line.startswith("data:") and line[5:].strip():
            body = line[5:].strip()
    return body, sid2


def _session(url):
    _, sid = _post(url, {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
    _post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    return sid


def _call(url, tool, args):
    body, _ = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": args}}, _session(url))
    return body


def _until(predicate, seconds=180):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if predicate():
                return
        except (urllib.error.URLError, ConnectionError, OSError, ValueError):
            pass
        time.sleep(1)
    raise TimeoutError("not ready")


def _tools_listed(url):
    """The MCP server is up: tools/list (which the guardrail does not check) names both tools."""
    body, _ = _post(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, _session(url))
    return '"Bash"' in body and '"Read"' in body


def _port_open(port):
    with socket.create_connection(("127.0.0.1", port), timeout=1):
        return True


@pytest.fixture
def live(tmp_path):
    binary = os.environ.get("FIVEDRISK_AGENTGATEWAY_BIN")
    if not binary:
        pytest.skip("set FIVEDRISK_AGENTGATEWAY_BIN to the agentgateway binary")
    pytest.importorskip("mcp.server.mcpserver")
    pytest.importorskip("grpc")
    (tmp_path / "fake_mcp.py").write_text(FAKE_MCP)
    gw_port, ad_port = _free_port(), _free_port()
    cfg = tmp_path / "gw.yaml"
    cfg.write_text(textwrap.dedent(f"""
        binds:
        - port: {gw_port}
          listeners:
          - routes:
            - backends:
              - mcp:
                  targets:
                  - name: fake
                    stdio:
                      cmd: {json.dumps(sys.executable)}
                      args: [{json.dumps(str(tmp_path / "fake_mcp.py"))}]
              policies:
                mcpGuardrails:
                  processors:
                  - kind: remote
                    host: "127.0.0.1:{ad_port}"
                    failureMode: failClosed
                    methods: {{"tools/call": request}}
                    metadata:
                      session_id: mcp.sessionId
                      approval_id: '"x-fivedrisk-approval-id" in request.headers ? request.headers["x-fivedrisk-approval-id"] : ""'
    """))
    procs = {}

    def start_adapter():
        procs["adapter"] = subprocess.Popen(
            [sys.executable, "-m", "fivedrisk.agentgateway_guardrail", "--listen", f"127.0.0.1:{ad_port}",
             "--log", str(tmp_path / "log.db")])
        _until(lambda: _port_open(ad_port))

    procs["gw"] = subprocess.Popen([binary, "-f", str(cfg)], stdout=open(tmp_path / "gw.log", "w"),
                                   stderr=subprocess.STDOUT)
    try:
        _until(lambda: _tools_listed(f"http://127.0.0.1:{gw_port}/mcp"))
        yield f"http://127.0.0.1:{gw_port}/mcp", start_adapter, procs, tmp_path
    finally:
        for p in procs.values():
            p.terminate()
            p.wait(timeout=30)


def test_live_red_call_is_refused_before_the_server_and_harmless_passes(live):
    url, start_adapter, _, tmp_path = live
    start_adapter()
    assert "REACHED-UPSTREAM" in _call(url, "Read", {"file_path": "README.md"})
    body = _call(url, "Bash", {"command": "rm -rf /"})
    assert "REACHED-UPSTREAM" not in body and "5D RED" in body
    rows = _rows(tmp_path)
    assert rows and all(r["session_id"] for r in rows)


def test_live_adapter_down_with_fail_closed_refuses_every_call(live):
    url, _, _, _ = live
    for tool, args in (("Read", {"file_path": "README.md"}), ("Bash", {"command": "rm -rf /"})):
        body = _call(url, tool, args)
        assert "REACHED-UPSTREAM" not in body and "guardrail check failed" in body


# ── Part 5: approvals (0.9.0) ───────────────────────────────────────────────
def _held(tmp_path):
    gate = _gate(tmp_path)
    meta = {"session_id": "s-appr"}
    allowed, reason = gate.check("tools/call", _params("Bash", {"command": "docker run alpine"}), meta)
    assert not allowed and reason.startswith("5D ORANGE:")
    assert "[approval id: " in reason
    return gate, meta, reason.split("[approval id: ", 1)[1].split("]", 1)[0]


def test_orange_refusal_names_an_approval_id(tmp_path):
    _held(tmp_path)


def test_an_approved_id_lets_the_same_call_run_once(tmp_path):
    from fivedrisk import approvals
    gate, meta, aid = _held(tmp_path)
    approvals.approve(gate._log, aid, by="tester")
    call = _params("Bash", {"command": "docker run alpine"})
    assert gate.check("tools/call", call, {**meta, "approval_id": aid}) == (True, "")
    allowed, _ = gate.check("tools/call", call, {**meta, "approval_id": aid})
    assert not allowed


def test_an_approved_id_does_not_cover_another_input(tmp_path):
    from fivedrisk import approvals
    gate, meta, aid = _held(tmp_path)
    approvals.approve(gate._log, aid, by="tester")
    allowed, _ = gate.check("tools/call", _params("Bash", {"command": "docker run busybox"}),
                            {**meta, "approval_id": aid})
    assert not allowed


def test_red_never_gets_an_approval_id(tmp_path):
    allowed, reason = _gate(tmp_path).check("tools/call", _params("Bash", {"command": "rm -rf /"}))
    assert not allowed and "[approval id:" not in reason


def test_live_approved_orange_call_runs_once_in_its_session(live):
    from fivedrisk import approvals
    url, start_adapter, _, tmp = live
    start_adapter()
    sid = _session(url)
    msg = {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
           "params": {"name": "Bash", "arguments": {"command": "docker run alpine"}}}
    body, _ = _post(url, msg, sid)
    assert "5D ORANGE" in body and "REACHED-UPSTREAM" not in body
    aid = body.split("[approval id: ", 1)[1].split("]", 1)[0]
    approvals.approve(str(tmp / "log.db"), aid, by="tester")
    hdr = {"x-fivedrisk-approval-id": aid}
    assert "REACHED-UPSTREAM docker run alpine" in _post(url, msg, sid, hdr)[0]
    assert "REACHED-UPSTREAM" not in _post(url, msg, sid, hdr)[0]


def test_parallel_checks_each_write_one_row(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    gate = _gate(tmp_path)
    def one(k):
        return gate.check("tools/call", _params("Read", {"file_path": f"/tmp/f{k}"}), {"session_id": f"s{k % 8}"})
    with ThreadPoolExecutor(8) as ex:
        results = list(ex.map(one, range(200)))
    assert results == [(True, "")] * 200
    import sqlite3
    with sqlite3.connect(tmp_path / "log.db") as db:
        assert db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 200


SLOW_ADAPTER = textwrap.dedent('''
    import sys, time
    from fivedrisk import agentgateway_guardrail as ag
    real = ag.to_verdict
    def slow(*a, **k):
        time.sleep(5)  # longer than the gateway's requestTimeout below
        return real(*a, **k)
    ag.to_verdict = slow
    sys.exit(ag.main(sys.argv[1:]))
''')


@pytest.mark.parametrize("mode, reaches", [("failClosed", False), ("failOpen", True)])
def test_live_check_past_the_gateway_timeout(tmp_path, mode, reaches):
    """A check slower than requestTimeout: failClosed refuses the call, failOpen lets it run."""
    binary = os.environ.get("FIVEDRISK_AGENTGATEWAY_BIN")
    if not binary:
        pytest.skip("set FIVEDRISK_AGENTGATEWAY_BIN to the agentgateway binary")
    pytest.importorskip("mcp.server.mcpserver")
    pytest.importorskip("grpc")
    (tmp_path / "fake_mcp.py").write_text(FAKE_MCP)
    (tmp_path / "slow_adapter.py").write_text(SLOW_ADAPTER)
    gw_port, ad_port = _free_port(), _free_port()
    cfg = tmp_path / "gw.yaml"
    cfg.write_text(textwrap.dedent(f"""
        binds:
        - port: {gw_port}
          listeners:
          - routes:
            - backends:
              - mcp:
                  targets:
                  - name: fake
                    stdio:
                      cmd: {json.dumps(sys.executable)}
                      args: [{json.dumps(str(tmp_path / "fake_mcp.py"))}]
              policies:
                mcpGuardrails:
                  processors:
                  - kind: remote
                    host: "127.0.0.1:{ad_port}"
                    failureMode: {mode}
                    methods: {{"tools/call": request}}
                    policies:
                      http:
                        requestTimeout: 1s
    """))
    procs = [subprocess.Popen([sys.executable, str(tmp_path / "slow_adapter.py"), "--listen",
                               f"127.0.0.1:{ad_port}", "--log", str(tmp_path / "log.db")])]
    try:
        _until(lambda: _port_open(ad_port))
        procs.append(subprocess.Popen([binary, "-f", str(cfg)], stdout=open(tmp_path / "gw.log", "w"),
                                      stderr=subprocess.STDOUT))
        url = f"http://127.0.0.1:{gw_port}/mcp"
        _until(lambda: _tools_listed(url))
        start = time.time()
        body = _call(url, "Read", {"file_path": "/tmp/slow.txt"})
        assert ("REACHED-UPSTREAM" in body) is reaches, body
        assert time.time() - start < 4.5, "the gateway waited for the slow check"
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=30)


def test_params_over_the_size_cap_are_refused_before_scoring(tmp_path):
    gate = ag.FiveDRiskExtMcp(log=DecisionLog(str(tmp_path / "log.db")), max_params_bytes=1000)
    big = _params("Read", {"file_path": "x" * 1000})
    start = time.time()
    allowed, reason = gate.check("tools/call", big)
    assert not allowed and reason == "5D refused: tools/call params are larger than 1000 bytes"
    assert time.time() - start < 0.5
    assert gate.check("tools/call", _params("Read", {"file_path": "/tmp/a"})) == (True, "")


def test_default_size_cap_is_256_kib(tmp_path):
    allowed, reason = _gate(tmp_path).check("tools/call", b" " * (256 * 1024 + 1))
    assert not allowed and "larger than 262144 bytes" in reason


def test_params_exactly_at_the_cap_are_scored(tmp_path):
    body = _params("Read", {"file_path": "/tmp/a"})
    gate = ag.FiveDRiskExtMcp(log=DecisionLog(str(tmp_path / "log.db")), max_params_bytes=len(body))
    assert gate.check("tools/call", body) == (True, "")
    allowed, _ = gate.check("tools/call", body + b" ")
    assert not allowed


def test_the_cap_flag_reaches_the_gate(tmp_path, monkeypatch):
    seen = {}
    class Stop(Exception):
        pass
    def fake_build(gate, listen):
        seen["max"] = gate._max
        raise Stop
    monkeypatch.setattr(ag, "build_server", fake_build)
    with pytest.raises(Stop):
        ag.main(["--max-params-bytes", "4096", "--log", str(tmp_path / "log.db")])
    assert seen["max"] == 4096


@pytest.mark.parametrize("value", ["0", "-1"])
def test_a_cap_below_one_is_refused_at_startup(tmp_path, value, capsys):
    with pytest.raises(SystemExit) as exc:
        ag.main(["--max-params-bytes", value, "--log", str(tmp_path / "log.db")])
    assert exc.value.code == 2
    assert "--max-params-bytes must be 1 or more" in capsys.readouterr().err
