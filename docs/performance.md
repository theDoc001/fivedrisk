# Performance

Measured on 2026-11-29 on Apple silicon (arm64, macOS, Darwin 25.6), CPython 3.14.6, single-thread, with `benchmarks/bench_minimal.py` and `benchmarks/bench_ci.py` (the `@gate` rows). Absolute numbers vary with hardware, interpreter, and resolved dependencies.

| Operation | p50 | p95 | p99 |
|---|---|---|---|
| **5D core (classify + score)** | **62µs** | **64µs** | **74µs** |
| Injection scan, 30-char clean input | 17µs | 17µs | 17µs |
| Injection scan, 310-char with match | 2µs | 2µs | 2µs |
| Injection scan, 3000-char clean input | 1.05ms | 1.07ms | 1.11ms |
| Leakage scan, 200-char clean output | 35µs | 35µs | 44µs |
| Leakage scan, 500-char with credential | 63µs | 64µs | 69µs |
| 5D + injection + leakage scan (short input) | 100µs | 104µs | 111µs |
| 5D + Markov drift update | 65µs | 67µs | 74µs |
| 5D + SQLite audit-log write (I/O hot path) | 382µs | 488µs | 948µs |
| `@gate` sync decorator overhead (includes audit-log write) | 574µs | 676µs | 3.0ms |
| `@gate` async decorator overhead | 574µs | 668µs | 3.0ms |

The input normaliser, `decide()` with an audit-log write, on and off in the same run:

| Call | p50 on | p50 off | p99 on | p99 off |
|---|---|---|---|---|
| Quoted Bash command (n=2000) | 763µs | 575µs | 3.3ms | 1.1ms |
| 3,000 characters of non-English text (n=500) | 6.4ms | 5.7ms | 6.9ms | 8.4ms |
| 1,000,000 characters of non-English text (n=7) | 1.48s | 1.32s | 1.48s | 1.48s |

The numbers above are fivedrisk's own, measured on the stated hardware. This project publishes no timing for any other tool: a number we did not measure under conditions we controlled is not evidence, and a side-by-side table invites a comparison this project has not earned the right to make. If you are sizing a two-stage deployment, measure your chosen semantic scanner on your own traffic.

**Caveats.** The injection scanner is linear in input length; for large RAG contexts (3000+ chars), chunk and parallelize. Run `python benchmarks/bench_minimal.py` on your target hardware for numbers that match your install.
