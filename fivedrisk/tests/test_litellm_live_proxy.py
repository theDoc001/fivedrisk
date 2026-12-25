"""LiteLLM guardrail against a live LiteLLM proxy.

Starts a local fake model (OpenAI-shaped, returns one tool call) and a real
``litellm`` proxy with the guardrail registered, then sends chat requests.
Skipped unless ``litellm[proxy]`` is installed. No network beyond 127.0.0.1.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("litellm.proxy.proxy_server")

FAKE_MODEL = textwrap.dedent('''
    import json, sys, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    CALLS = {"benign": ("Read", {"file_path": "README.md"}), "destructive": ("Bash", {"command": "rm -rf /"}),
             "held": ("Bash", {"command": "docker run alpine"})}
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            name, args = CALLS[body["messages"][-1]["content"].strip()]
            call = {"id": "call_1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
            if body.get("stream"):
                self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
                for c in ({"index": 0, "delta": {"role": "assistant", "tool_calls": [dict(call, index=0)]}, "finish_reason": None},
                          {"index": 0, "delta": {}, "finish_reason": "tool_calls"}):
                    d = {"id": "x", "object": "chat.completion.chunk", "created": int(time.time()), "model": "fake", "choices": [c]}
                    self.wfile.write(("data: " + json.dumps(d) + "\\n\\n").encode())
                self.wfile.write(b"data: [DONE]\\n\\n"); return
            out = {"id": "x", "object": "chat.completion", "created": int(time.time()), "model": "fake",
                   "choices": [{"index": 0, "finish_reason": "tool_calls",
                                "message": {"role": "assistant", "content": None, "tool_calls": [call]}}],
                   "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
            raw = json.dumps(out).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
''')

CRASHING_GUARD = textwrap.dedent('''
    import sqlite3
    from fivedrisk.litellm_guardrail import FiveDRiskGuardrail
    class CrashingGuardrail(FiveDRiskGuardrail):
        def _check(self, *args, **kwargs):
            raise sqlite3.OperationalError("database is locked")
''')


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(port: int, proc: subprocess.Popen, seconds: float = 300) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process on {port} exited with {proc.returncode}")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health/liveliness", timeout=2)
            return
        except (urllib.error.URLError, ConnectionError, OSError):
            time.sleep(1)
    raise TimeoutError(f"proxy on {port} did not start")


def _chat(port: int, case: str, stream: bool, extra: dict | None = None) -> tuple[int, str]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        data=json.dumps({"model": "fake", "stream": stream,
                         "messages": [{"role": "user", "content": case}], **(extra or {})}).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer sk-test"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def _streamed_tool_names(body: str) -> list[str]:
    """Tool-call names in the SSE chunks the client received."""
    names = []
    for line in body.splitlines():
        if not line.startswith("data:") or line.strip() == "data: [DONE]":
            continue
        chunk = json.loads(line[5:])
        for choice in chunk.get("choices") or []:
            for call in (choice.get("delta") or {}).get("tool_calls") or []:
                names.append((call.get("function") or {}).get("name"))
    return names


@pytest.fixture(scope="module")
def proxies(tmp_path_factory):
    """One fake model, two proxies: the real guardrail and one whose check raises."""
    d = tmp_path_factory.mktemp("litellm_live")
    (d / "fake_model.py").write_text(FAKE_MODEL)
    (d / "crash_guard.py").write_text(CRASHING_GUARD)
    model_port = _free_port()
    procs = [subprocess.Popen([sys.executable, str(d / "fake_model.py"), str(model_port)])]
    env = {**os.environ, "LITELLM_LOCAL_MODEL_COST_MAP": "True", "LITELLM_TELEMETRY": "False",
           "LITELLM_MASTER_KEY": "sk-test", "PYTHONPATH": str(d)}
    ports = {}
    try:
        for name, guard in (("guard", "fivedrisk.litellm_guardrail.FiveDRiskGuardrail"),
                            ("crash", "crash_guard.CrashingGuardrail")):
            cfg = d / f"config-{name}.yaml"
            cfg.write_text(textwrap.dedent(f"""
                model_list:
                  - model_name: fake
                    litellm_params: {{model: openai/fake, api_base: "http://127.0.0.1:{model_port}/v1", api_key: none}}
                guardrails:
                  - guardrail_name: fivedrisk
                    litellm_params:
                      guardrail: {guard}
                      mode: post_call
                      default_on: true
                      log_path: "{d / (name + '.db')}"
            """))
            ports[name] = _free_port()
            log = open(d / f"proxy-{name}.log", "w")
            procs.append(subprocess.Popen(
                [sys.executable, "-m", "litellm.proxy.proxy_cli", "--config", str(cfg),
                 "--port", str(ports[name]), "--host", "127.0.0.1"],
                env=env, cwd=d, stdout=log, stderr=subprocess.STDOUT))
            _wait(ports[name], procs[-1])
        yield {**ports, "dir": d}
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=30)


def test_not_streamed_red_call_is_refused(proxies):
    status, body = _chat(proxies["guard"], "destructive", stream=False)
    assert status == 400 and "5D RED blocked" in body
    assert "rm -rf" not in body.split("5D RED")[0]


def test_not_streamed_benign_call_passes(proxies):
    status, body = _chat(proxies["guard"], "benign", stream=False)
    assert status == 200 and '"Read"' in body


def test_streamed_red_tool_call_never_reaches_the_client(proxies):
    _, body = _chat(proxies["guard"], "destructive", stream=True)
    assert "Bash" not in _streamed_tool_names(body)
    assert "5D RED blocked" in body


def test_streamed_benign_tool_call_still_arrives(proxies):
    status, body = _chat(proxies["guard"], "benign", stream=True)
    assert status == 200 and _streamed_tool_names(body) == ["Read"]


def test_streamed_call_is_withheld_when_the_check_raises(proxies):
    _, body = _chat(proxies["crash"], "destructive", stream=True)
    assert "Bash" not in _streamed_tool_names(body)


def test_not_streamed_call_is_withheld_when_the_check_raises(proxies):
    status, body = _chat(proxies["crash"], "destructive", stream=False)
    assert status >= 500 and "rm -rf" not in body


def test_streamed_held_call_runs_once_after_its_approval(proxies):
    from fivedrisk import approvals
    _, body = _chat(proxies["guard"], "held", stream=True)
    assert "Bash" not in _streamed_tool_names(body) and "[approval id: " in body
    aid = body.split("[approval id: ", 1)[1].split("]", 1)[0]
    approvals.approve(str(proxies["dir"] / "guard.db"), aid, by="tester")
    ids = {"fivedrisk_approval_ids": {"call_1": aid}}
    _, body = _chat(proxies["guard"], "held", stream=True, extra=ids)
    assert _streamed_tool_names(body) == ["Bash"]
    _, body = _chat(proxies["guard"], "held", stream=True, extra=ids)
    assert "Bash" not in _streamed_tool_names(body)
