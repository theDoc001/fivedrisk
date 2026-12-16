# Benchmark and test suite

fivedrisk ships with two offline, rerunnable measurement surfaces. Both are deterministic for the same code, inputs, interpreter, and resolved dependencies; neither requires external API calls.

**Performance benchmark** (`python benchmarks/bench_minimal.py`): measures per-action latency across the core scoring path, scanners, drift accumulator, and audit-log I/O. Reports p50/p95/p99 over 2K to 10K samples per scenario. Produces the numbers in [Performance](performance.md) below.

**Attack-class benchmark** (`"$PYTHON_BIN" -I -m fivedrisk._bootstrap benchmark`): runs 39 offline expectation checks across four suites from the unified harness registry:

- **Prompt injection (14 scenarios)**: override prompts, role hijacks, system-tag injection, jailbreak markers, encoded payloads, zero-width Unicode, multi-step exfiltration.
- **Egress / output leakage (12 scenarios)**: credential, PII (SSN, credit card), crypto key, injection-echo, and exfiltration-command detection, plus post-tool allow/block checks.
- **Runtime policy (10 scenarios)**: Bash and tool-input edge cases that should allow, escalate via 5D scoring, block, or preserve session isolation.
- **Retrieved-content fixtures (3 scenarios)**: WebFetch-style safe and malicious retrieved-content cases.

The benchmark includes positive controls that should be detected, escalated, blocked, or isolated, plus negative controls that should be allowed. A 100% pass rate means observed behavior matched the scenario expectations. It does not mean open-ended adversarial robustness is proven; targeted deployment profiles, unseen cases, baseline comparison, optional observer/HITL runs, and latency/cost measurements are still required for real deployment evidence.

JSON output is available in either global or subcommand form:

```bash
"$PYTHON_BIN" -I -m fivedrisk._bootstrap --format json benchmark
"$PYTHON_BIN" -I -m fivedrisk._bootstrap --format json benchmark --include-results
```

The `--include-results` form emits one auditable result row per scenario, including its mission, expected enforcement layer, expected outcome, observed outcome, and verdict.

**AIID-style pattern smoke** (`python benchmarks/bench_aiid_patterns.py`): runs safe local checks translated from common incident-pattern classes. It compares default 5D against a targeted deployment profile and can optionally call a local Ollama observer:

```bash
"$PYTHON_BIN" benchmarks/bench_aiid_patterns.py
"$PYTHON_BIN" benchmarks/bench_aiid_patterns.py --observer ollama:gemma3:1b
```

This script is for calibration, not CI proof. It exposes which incident patterns default 5D covers, which patterns need a deployment profile, and where an observer adds value or false positives.

**Per-test-marker coverage** (`pytest -m <marker>`): pytest markers exercise dedicated control surfaces. Run any of them in isolation:

- `llm01_prompt_injection`, `llm02_insecure_output`, `llm04_model_dos`, `llm06_sensitive_disclosure`, `llm07_insecure_plugin`, `llm08_excessive_agency`, OWASP LLM Top 10 coverage. See [`owasp-llm-top10-coverage.md`](../owasp-llm-top10-coverage.md).
- `asi01_goal_hijack` … `asi10_rogue_agent`, OWASP Agentic Top 10 coverage. See [`owasp-agentic-top10-coverage.md`](../owasp-agentic-top10-coverage.md).
- `safety_drift`: session drift tests against the Markov chain.

For the full coverage map across threat catalogues see [Coverage](../README.md#regulatory-and-framework-context).
