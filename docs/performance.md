# Performance

Measured on 2026-12-25 for 0.9.0 on Apple silicon (arm64, macOS 26.6, Darwin 25.6), CPython 3.14.11, single-thread, with `benchmarks/bench_minimal.py` and `benchmarks/bench_ci.py` (the `@gate` rows), 2K to 10K samples per scenario. The machine was not quiet: other jobs ran, the one-minute load average was 3.8 to 6.7, and macOS offers no CPU pinning. Each benchmark ran three times on 0.9.0 and three times on 0.8.2, taking turns. Each row is the run with the lowest p50, and the 0.8.2 column is the same choice from the same session. Read the ratio, not the absolute figure; the p99 figures carry the most noise.

| Operation | p50 | p95 | p99 | 0.8.2 p50, same session | 0.9.0 / 0.8.2 |
|---|---|---|---|---|---|
| **5D core (classify + score)** | **122µs** | **128µs** | **147µs** | 62µs | 1.97 |
| Injection scan, 30-char clean input | 27µs | 28µs | 33µs | 17µs | 1.59 |
| Injection scan, 310-char with match | 2µs | 2µs | 3µs | 2µs | 1.00 |
| Injection scan, 3000-char clean input | 1.73ms | 1.75ms | 1.81ms | 1.08ms | 1.60 |
| Leakage scan, 200-char clean output | 35µs | 36µs | 48µs | 35µs | 1.00 |
| Leakage scan, 500-char with credential | 64µs | 65µs | 67µs | 64µs | 1.00 |
| 5D + injection + leakage scan (short input) | 161µs | 169µs | 187µs | 101µs | 1.60 |
| 5D + Markov drift update | 126µs | 133µs | 174µs | 66µs | 1.93 |
| 5D + SQLite audit-log write (I/O hot path) | 503µs | 702µs | 3.2ms | 426µs | 1.18 |
| `@gate` sync decorator overhead (includes audit-log write) | 793µs | 1.0ms | 2.6ms | 612µs | 1.30 |
| `@gate` async decorator overhead | 814µs | 1.1ms | 2.7ms | 638µs | 1.28 |

0.9.0 reads 32 default command rules on the raw command and on each normalized view of it,; 0.8.2 read 5 rules on the raw command only. The injection scan reads three more marked forms.

The input normaliser, `decide()` with an audit-log write, on and off in the same run. Each figure is the lowest of 15 runs (5 in each of 3 sessions):

| Call | p50 on | p50 off | p99 on | p99 off |
|---|---|---|---|---|
| Quoted Bash command (n=2000) | 1.33ms | 950µs | 2.0ms | 2.9ms |
| 3,000 characters of non-English text (n=500) | 8.4ms | 7.5ms | 10.6ms | 9.5ms |
| 1,000,000 characters of non-English text (n=7) | 1.90s | 1.68s | 1.92s | 1.70s |

The numbers above are fivedrisk's own, measured on the stated hardware. This project publishes no timing for any other tool: a number we did not measure under conditions we controlled is not evidence, and a side-by-side table invites a comparison this project has not earned the right to make. If you are sizing a two-stage deployment, measure your chosen semantic scanner on your own traffic.

**Caveats.** The injection scanner is linear in input length; for large RAG contexts (3000+ chars), chunk and parallelize. Run `python benchmarks/bench_minimal.py` on your target hardware for numbers that match your install.
