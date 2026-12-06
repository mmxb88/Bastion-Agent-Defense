# V0.58 — bounded runtime performance characterization

No production code was changed. The benchmark uses the actual signed runtime, temporary SQLite files, a real loopback HTTP server, synthetic identities, four concurrent clients and three repetitions in each mode. It compares schema 5 without contextual registration to schema 6 with witnessed encrypted contextual registration. Each mode receives 128 requests (64 permitted, 64 contained) per repetition. HTTP timing excludes the later annotation phase; asynchronous denial delivery is checked separately. In each enabled repetition 64 signed annotations are then persisted sequentially and context health is sampled ten times. All six repetitions verify exact decisions, zero observed loss and queue drops, healthy runtime and matching checkpoints. The two checkpoints reside on the same runner; they are not physically independent. The test fixture uses a synthetic horizon clock and a trivial application, not a production workload.

Median of three per-run statistics (not pooled percentiles):

| Phase | p50 ms | p95 ms | Operations/s |
|---|---:|---:|---:|
| without_context | 2.2584 | 36.0853 | 352.75 |
| with_context | 2.4131 | 23.5944 | 388.87 |
| journal_first_32 | 4.8219 | 7.5763 | 188.81 |
| journal_next_32 | 5.2845 | 8.9254 | 172.5 |
| journal_health_at_64 | 1.4132 | 1.52 | 702.93 |

All 768 HTTP requests matched expected status: 384 HTTP 200 and 384 HTTP 403. All 384 denied events were observed; 192 signed annotations persisted in three independent temporary journals. Peak process RSS across all phases was 45124 KiB (about 44.1 MiB); not per-mode memory. Each populated journal data file occupied 40960 bytes, excluding the checkpoint files. CPU measurements are process-wide, and HTTP tail latency varies considerably by run. The observed HTTP difference cannot establish a speedup or a general overhead bound. Later journal writes have higher median latency, consistent with full-chain verification on every append; storage latency also contributes. No profiling attribution, production SLA, long-duration test, TLS cost, or attack efficacy is established. Next: test larger journal histories and profile before making security-preserving optimizations.

Run locally with the optional context crypto dependency installed:
`PYTHONPATH=.:tests python -W error -m benchmarks.runtime_v58`

One branch-only GitHub Actions run was used after local Git DNS failure. No regression suite rerun; the 592/592 qualification of V0.57 remains applicable to unchanged source and test files. See [captured sample summaries](../evidence/v58-results.json) and [run metadata](../evidence/v58-ci.txt).
