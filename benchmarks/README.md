# Benchmarks

Reproducible performance measurement for fivedrisk.

## Scripts

**`bench_minimal.py`**: short, human-readable. Run anywhere with `python benchmarks/bench_minimal.py`. Reports p50 / p95 / p99 across the core scenarios. Used to publish the numbers in the README.

**`bench_ci.py`**: full scenario set including async paths, cold-start, deeper sample counts. Outputs JSON for CI artifact capture (`--json`) or human-readable to stdout (no flag). Used by GitHub Actions to detect regressions on every PR.

**`bench_aiid_patterns.py`**: local AIID-style incident-pattern smoke. Compares default 5D, a targeted deployment profile, and optionally a local Ollama observer (`--observer ollama:gemma3:1b`). This is for calibration, not a replacement for the deterministic CI benchmark.

The attack-class benchmark is an expectation-match harness. A passing run means the configured scenarios observed their expected outcomes. It is useful for regression control and audit evidence, but it is not statistical proof of real-world attack coverage. Use targeted profiles, unseen scenarios, and observer/HITL comparison runs before making deployment claims.

## Regression detection

On every PR, CI runs 12 fresh-process crossover blocks on the same `macos-latest` runner with Python 3.14.6: six ABBA and six BAAB blocks, where A is protected base and B is the candidate. Each block produces a position-balanced relative and absolute p99 effect. Protected-base tools aggregate the median effect overall and by crossover design; all three populations must stay within either the **30%** relative or **25µs** absolute limit. A breach in all three populations is a stable regression and fails the run. A disagreement between populations is inconclusive: the run prints a warning and passes, because identical code produced such disagreements on a hosted runner (3 of 11 scenarios on 2026-12-05). Environment, dependency, workload, scenario, metric, structure, or run-count mismatches fail closed, and CI uploads all raw and diagnostic evidence.

`benchmarks/baselines/main.json` is retained as a historical reference; it is not the PR merge gate. Never derive a reference baseline from candidate measurements or use a baseline refresh to waive a failing paired comparison.

The threshold is tunable via `python benchmarks/check_regression.py current.json baseline.json --threshold 0.15` (for stricter 15% rule, etc).

## What is measured

- 5D core (classify + score)
- 5D core without a per-scenario warmup loop (not a process cold-start)
- Injection scanner at short, medium, and long input
- Leakage scanner at short and long output
- Full per-action path (scan + classify + score + scan)
- 5D + Markov drift update
- 5D + SQLite audit-log write
- `@gate` decorator overhead (sync)
- `@gate` decorator overhead (async)

All scenarios run in-process, single-thread, no external API calls. Deterministic.

`bench_aiid_patterns.py` can call a local observer when `--observer` is set. Without that flag it stays offline and deterministic.
