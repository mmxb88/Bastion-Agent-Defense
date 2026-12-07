# V0.60 — verified identity parsing cache

The journal still reads every retained row, recomputes and verifies its HMAC chain tag, decrypts and authenticates encrypted rows, checks all rotation markers and compares the full chain against the configured checkpoint(s). Only the parsed issuer/claim identity is cached in memory, indexed by row position and authenticated tag. A cache hit requires successful current row authentication; the cache is replaced only after the full scan matches its supplied checkpoint. No plaintext evidence payload or persistent cache is introduced. Parsed identities do remain in trusted process memory. Reopen starts with a fresh cache; storage format, encryption and replay policy are unchanged. Cache size is bounded by the journal capacity (at most 4096 entries), excluding rotation markers. The scan remains linear in the number of records and cumulative append work remains quadratic. Trusted process and key assumptions, all-stores rollback limitation and external witness requirement remain.

Nine new tests verify warm scans still authenticate and decrypt each row, new row parsing, tamper and rollback detection, duplicate handling despite later corruption, decryption failure, rotation, reopen and bounded memory entries. All 117 targeted tests passed, including 108 affected existing tests. No complete regression rerun.

Paired benchmark: exact parent journal implementation loaded from Git, same unchanged dependencies, temporary witnessed encrypted journals, two 512-record runs per version with alternating order. Every run recovers all records, checks both checkpoints and rejects a duplicate. Means of two runs:

| Metric | Baseline | Candidate | Reduction |
|---|---:|---:|---:|
| append_s | 4.452163 | 3.406934 | 23.48% |
| scan_s | 1.769046 | 1.273848 | 27.99% |
| cpu_s | 2.693180 | 2.174587 | 19.26% |
| last_128_median_ms | 9.349300 | 7.585750 | 18.86% |

The last-128 latency statistic is the mean of two per-run medians, not a pooled median. The benchmark calls the trusted journal API directly; no HTTP, actual external witness or rotation during timed runs. Two paired runs on one runner are not a production guarantee; memory overhead in bytes has not been measured. One branch-only Actions run after confirmed local Git DNS failure. No external deployment or real ARTEX efficacy established. Last complete suite: V0.57, 592/592.
