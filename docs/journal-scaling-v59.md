# V0.59 — journal scaling and profiling

The unchanged V0.57 runtime's witnessed rotating ContextJournal is exercised directly via its trusted record API with synthetic signed claims, temporary SQLite files and two local authenticated checkpoints. One sequential series appends 1024 records; at 64, 256, 512 and 1024 records it verifies the chain five times. Transparent timing wrappers measure the complete scan and checkpoint advance without skipping operations. The benchmark signs claims but does not use the ContextVerifier admission path, HTTP, concurrent writers or an actual external witness. No rotation is performed. After reopening, all 1024 canonical records are compared with their expected values and a repeated identity is rejected without advancing the checkpoint.

| History at end of group | New records | Median append (ms) | p95 append (ms) | Median complete scan during append (ms) | Median verify at end (ms) |
|---:|---:|---:|---:|---:|---:|
| 64 | 64 | 2.3597 | 3.0548 | 0.4765 | 1.1165 |
| 256 | 192 | 4.2063 | 5.3396 | 2.0342 | 3.441 |
| 512 | 256 | 7.0388 | 8.3944 | 4.7767 | 6.5995 |
| 1024 | 512 | 11.42 | 14.4643 | 9.3621 | 12.7711 |

Across the last 512 appends, full scans accounted for 81.51% of measured append wall time (4.801485s out of 5.89057s). Checkpoint advancement accounted for 0.661057s. These are nested measurements, not independent additive benchmarks. A separate instrumented verification at 1024 records showed 1024 calls each to the nonce parser, chain tag computation, and decryption. Its profiling overhead makes its duration incomparable to uninstrumented verification. Nested cumulative profile durations must not be added together. The profile identifies the repeated full scan as the main scaling cost, with claim identity JSON parsing a candidate for targeted optimization. Do not cache away verification of stored bytes, relax replay checks or skip either checkpoint.

All records recovered and duplicate rejected; peak process RSS 39232 KiB (38.31 MiB). The final data file is 364544 bytes excluding both checkpoints. Single runner, single series, no production latency guarantee, no attack effectiveness measurement. Next: compare a security-preserving parsing optimization with the unchanged baseline and corruption/replay tests before adopting it.

Local Git retrieval failed with DNS resolution error. One branch-only GitHub Actions run executed the exact candidate. No production source or existing test changed. The last full regression remains V0.57 (592/592). Reproduce with the optional crypto dependency installed: `PYTHONPATH=. python -W error -m benchmarks.journal_v59`.
