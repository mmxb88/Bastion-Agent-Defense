# v0.17.0-alpha — bounded HTTP availability characterization

Three real loopback HTTP tests use four client workers, synthetic identities and the existing monitored startup stack. The fixture sets a shared peer budget of 64 and global budget of 128 in a 60-second window. Each test starts with fresh state.

- Benign traffic: 48/48 allowed.
- Mixed traffic within budget: 32/32 benign requests allowed; 16/16 requests from an explicitly contained identity rejected.
- Shared-peer collateral denial: after 64 requests from the contained identity, all 16 subsequent legitimate requests receive HTTP 429. This test passes by reproducing a known limitation, not by demonstrating successful defense.

The outer peer limiter charges requests before the containment gate. Multiple legitimate identities sharing a peer can lose access. Preserve coarse transport admission and consider separately bounded authenticated-identity budgets and containment ordering, with explicit resource limits. Do not simply remove the global guard. A follow-up must retain this characterization and demonstrate improvement without weakening overload protection.

These are small bounded local workloads, not a throughput benchmark, real attack or distributed-source test. All clients use one loopback IP. The denial rates apply only to these fixtures and do not estimate population false positives. No ARTEX-specific efficacy established.

Run: python -W error -m unittest discover -s tests -p test_availability.py -v
